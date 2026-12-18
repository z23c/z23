/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure-integer empirical model cost and effort recommendations. */
#include "vcs/zcode_model_router.h"

#include "base/checked.h"

#include <string.h>

#define VCS_ZCODE_ROUTER_ACCEPT_SCALE UINT64_C(10000)
#define VCS_ZCODE_ROUTER_USD_X1000_SCALE UINT64_C(1000000000)

struct vcs_zcode_router_accumulator {
    struct vcs_zcode_router_summary summary;
    uint64_t elapsed_totals[VCS_ZCODE_ROUTER_MAX_OBSERVATIONS];
    uint64_t priced_accepted[VCS_ZCODE_ROUTER_MAX_OBSERVATIONS];
};

static bool router_text_valid(const char *text, size_t capacity)
{
    if (!text || !text[0])
        return false;
    for (size_t i = 0; i < capacity; i++) {
        unsigned char c = (unsigned char)text[i];
        if (c == 0u)
            return true;
        if (c < 32u || c > 126u)
            return false;
    }
    return false;
}

static bool router_task_valid(enum vcs_zcode_router_task_class task_class)
{
    return task_class >= VCS_ZCODE_ROUTER_TASK_KPI_PREDICT &&
        task_class <= VCS_ZCODE_ROUTER_TASK_AUDIT;
}

static bool router_effort_valid(enum vcs_zcode_effort_tier effort)
{
    return effort >= VCS_ZCODE_EFFORT_LOW && effort <= VCS_ZCODE_EFFORT_XHIGH;
}

static bool router_obs_valid(const struct vcs_zcode_router_obs *obs)
{
    return router_text_valid(obs->engine_id, VCS_ZCODE_ROUTER_ENGINE_ID_BYTES) &&
        router_text_valid(obs->family, VCS_ZCODE_ROUTER_FAMILY_BYTES) &&
        router_task_valid(obs->task_class) && router_effort_valid(obs->effort);
}

static enum vcs_zcode_router_error router_validate_observations(
    const struct vcs_zcode_router_obs *obs, size_t obs_count)
{
    if (obs_count > VCS_ZCODE_ROUTER_MAX_OBSERVATIONS)
        return VCS_ZCODE_ROUTER_CAPACITY;
    if (obs_count > 0u && !obs)
        return VCS_ZCODE_ROUTER_NULL;
    for (size_t i = 0; i < obs_count; i++) {
        if (!router_obs_valid(&obs[i]))
            return VCS_ZCODE_ROUTER_INVALID;
    }
    return VCS_ZCODE_ROUTER_OK;
}

static bool router_spans_overlap(const void *a, size_t a_len,
                                 const void *b, size_t b_len)
{
    if (!a || !b || a_len == 0u || b_len == 0u)
        return false;
    uintptr_t a0 = (uintptr_t)a;
    uintptr_t b0 = (uintptr_t)b;
    if (a0 > UINTPTR_MAX - a_len || b0 > UINTPTR_MAX - b_len)
        return true;
    return a0 <= b0 ? b0 - a0 < a_len : a0 - b0 < b_len;
}

static bool router_observation_aliases_output(
    const struct vcs_zcode_router_obs *obs, size_t obs_count,
    const void *out, size_t out_size)
{
    size_t obs_bytes = 0u;
    if (!zcl_size_mul(obs_count, sizeof(*obs), &obs_bytes))
        return true;
    if (router_spans_overlap(obs, obs_bytes, out, out_size))
        return true;
    for (size_t i = 0; i < obs_count; i++) {
        size_t engine_len = strlen(obs[i].engine_id) + 1u;
        size_t family_len = strlen(obs[i].family) + 1u;
        if (router_spans_overlap(obs[i].engine_id, engine_len, out, out_size) ||
            router_spans_overlap(obs[i].family, family_len, out, out_size))
            return true;
    }
    return false;
}

static bool router_same_key(const struct vcs_zcode_router_summary_row *row,
                            const struct vcs_zcode_router_obs *obs)
{
    return strcmp(row->engine_id, obs->engine_id) == 0 &&
        strcmp(row->family, obs->family) == 0 &&
        row->task_class == obs->task_class && row->effort == obs->effort;
}

static size_t router_group_index(const struct vcs_zcode_router_accumulator *acc,
                                 const struct vcs_zcode_router_obs *obs)
{
    for (size_t i = 0; i < acc->summary.group_count; i++) {
        if (router_same_key(&acc->summary.rows[i], obs))
            return i;
    }
    return acc->summary.group_count;
}

static void router_init_group(struct vcs_zcode_router_accumulator *acc,
                              size_t index,
                              const struct vcs_zcode_router_obs *obs)
{
    struct vcs_zcode_router_summary_row *row = &acc->summary.rows[index];
    memcpy(row->engine_id, obs->engine_id, strlen(obs->engine_id) + 1u);
    memcpy(row->family, obs->family, strlen(obs->family) + 1u);
    row->task_class = obs->task_class;
    row->effort = obs->effort;
    acc->summary.group_count++;
}

static bool router_accumulate_one(struct vcs_zcode_router_accumulator *acc,
                                  size_t index,
                                  const struct vcs_zcode_router_obs *obs)
{
    struct vcs_zcode_router_summary_row *row = &acc->summary.rows[index];
    if (!zcl_u64_add(row->sample_count, 1u, &row->sample_count) ||
        !zcl_u64_add(acc->elapsed_totals[index], obs->elapsed_ms,
                     &acc->elapsed_totals[index]))
        return false;
    if (obs->accepted &&
        !zcl_u64_add(row->accepted_count, 1u, &row->accepted_count))
        return false;
    if (obs->first_attempt &&
        !zcl_u64_add(row->first_attempt_count, 1u,
                     &row->first_attempt_count))
        return false;
    if (obs->cost_micro_usd == 0u)
        return true;
    if (!zcl_u64_add(row->cost_known_count, 1u, &row->cost_known_count) ||
        !zcl_u64_add(row->total_cost_micro_usd, obs->cost_micro_usd,
                     &row->total_cost_micro_usd))
        return false;
    if (obs->accepted &&
        !zcl_u64_add(acc->priced_accepted[index], 1u,
                     &acc->priced_accepted[index]))
        return false;
    return true;
}

static bool router_finalize_group(struct vcs_zcode_router_accumulator *acc,
                                  size_t index)
{
    struct vcs_zcode_router_summary_row *row = &acc->summary.rows[index];
    uint64_t scaled = 0u;
    if (!zcl_u64_mul(row->accepted_count, VCS_ZCODE_ROUTER_ACCEPT_SCALE,
                     &scaled))
        return false;
    row->accept_rate_bp = (uint32_t)(scaled / row->sample_count);
    row->mean_elapsed_ms = acc->elapsed_totals[index] / row->sample_count;
    row->cost_observed = row->cost_known_count > 0u;
    if (!row->cost_observed)
        return true;
    if (!zcl_u64_mul(acc->priced_accepted[index],
                     VCS_ZCODE_ROUTER_USD_X1000_SCALE, &scaled))
        return false;
    row->accepted_per_usd_x1000 = scaled / row->total_cost_micro_usd;
    return true;
}

static int router_canonical_compare(
    const struct vcs_zcode_router_summary_row *a,
    const struct vcs_zcode_router_summary_row *b)
{
    int cmp = strcmp(a->engine_id, b->engine_id);
    if (cmp != 0)
        return cmp;
    if (a->effort != b->effort)
        return a->effort < b->effort ? -1 : 1;
    cmp = strcmp(a->family, b->family);
    if (cmp != 0)
        return cmp;
    if (a->task_class != b->task_class)
        return a->task_class < b->task_class ? -1 : 1;
    return 0;
}

static void router_sort_summary(struct vcs_zcode_router_summary *summary)
{
    for (size_t i = 1u; i < summary->group_count; i++) {
        struct vcs_zcode_router_summary_row key = summary->rows[i];
        size_t j = i;
        while (j > 0u &&
               router_canonical_compare(&key, &summary->rows[j - 1u]) < 0) {
            summary->rows[j] = summary->rows[j - 1u];
            j--;
        }
        summary->rows[j] = key;
    }
}

static void router_set_advisory(bool *advisory_only, bool *may_execute,
                                bool *may_accept, bool *may_schedule)
{
    *advisory_only = true;
    *may_execute = false;
    *may_accept = false;
    *may_schedule = false;
}

enum vcs_zcode_router_error vcs_zcode_model_router_summarize(
    const struct vcs_zcode_router_obs *obs, size_t obs_count,
    struct vcs_zcode_router_summary *out)
{
    if (!out)
        return VCS_ZCODE_ROUTER_NULL;
    enum vcs_zcode_router_error error =
        router_validate_observations(obs, obs_count);
    if (error != VCS_ZCODE_ROUTER_OK)
        return error;
    if (router_observation_aliases_output(obs, obs_count, out, sizeof(*out)))
        return VCS_ZCODE_ROUTER_ALIAS;

    struct vcs_zcode_router_accumulator acc;
    memset(&acc, 0, sizeof(acc));
    for (size_t i = 0; i < obs_count; i++) {
        size_t index = router_group_index(&acc, &obs[i]);
        if (index == acc.summary.group_count)
            router_init_group(&acc, index, &obs[i]);
        if (!router_accumulate_one(&acc, index, &obs[i]))
            return VCS_ZCODE_ROUTER_OVERFLOW;
    }
    for (size_t i = 0; i < acc.summary.group_count; i++) {
        if (!router_finalize_group(&acc, i))
            return VCS_ZCODE_ROUTER_OVERFLOW;
    }
    router_sort_summary(&acc.summary);
    router_set_advisory(&acc.summary.advisory_only, &acc.summary.may_execute,
                        &acc.summary.may_accept, &acc.summary.may_schedule);
    *out = acc.summary;
    return VCS_ZCODE_ROUTER_OK;
}

static bool router_request_valid(const struct vcs_zcode_router_request *request)
{
    if (!request)
        return false;
    if (request->selection < VCS_ZCODE_ROUTER_SELECT_BUILDER ||
        request->selection > VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR ||
        !router_task_valid(request->task_class) ||
        !router_effort_valid(request->effort))
        return false;
    if (request->author_family &&
        !router_text_valid(request->author_family,
                           VCS_ZCODE_ROUTER_FAMILY_BYTES))
        return false;
    if (request->selection == VCS_ZCODE_ROUTER_SELECT_REVIEWER &&
        !request->author_family)
        return false;
    return request->selection != VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR ||
        request->task_class == VCS_ZCODE_ROUTER_TASK_KPI_PREDICT;
}

static bool router_request_aliases_output(
    const struct vcs_zcode_router_request *request,
    const struct vcs_zcode_router_recommendation *out)
{
    if (router_spans_overlap(request, sizeof(*request), out, sizeof(*out)))
        return true;
    if (!request->author_family)
        return false;
    return router_spans_overlap(request->author_family,
                                strlen(request->author_family) + 1u,
                                out, sizeof(*out));
}

static bool router_candidate_qualified(
    const struct vcs_zcode_router_summary_row *row,
    const struct vcs_zcode_router_request *request)
{
    if (row->sample_count < request->min_samples ||
        row->task_class != request->task_class)
        return false;
    if (request->selection != VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR &&
        row->effort != request->effort)
        return false;
    return request->selection != VCS_ZCODE_ROUTER_SELECT_REVIEWER ||
        strcmp(row->family, request->author_family) != 0;
}

static bool router_candidate_better(
    const struct vcs_zcode_router_summary_row *candidate,
    const struct vcs_zcode_router_summary_row *best, bool predictor)
{
    if (!best)
        return true;
    if (predictor && candidate->effort != best->effort)
        return candidate->effort < best->effort;
    if (candidate->cost_observed != best->cost_observed)
        return candidate->cost_observed;
    if (candidate->accepted_per_usd_x1000 != best->accepted_per_usd_x1000)
        return candidate->accepted_per_usd_x1000 >
            best->accepted_per_usd_x1000;
    if (candidate->accept_rate_bp != best->accept_rate_bp)
        return candidate->accept_rate_bp > best->accept_rate_bp;
    if (candidate->mean_elapsed_ms != best->mean_elapsed_ms)
        return candidate->mean_elapsed_ms < best->mean_elapsed_ms;
    return router_canonical_compare(candidate, best) < 0;
}

static const struct vcs_zcode_router_summary_row *router_best_candidate(
    const struct vcs_zcode_router_summary *summary,
    const struct vcs_zcode_router_request *request)
{
    const struct vcs_zcode_router_summary_row *best = NULL;
    for (size_t i = 0; i < summary->group_count; i++) {
        const struct vcs_zcode_router_summary_row *row = &summary->rows[i];
        if (!router_candidate_qualified(row, request))
            continue;
        if (router_candidate_better(row, best, false))
            best = row;
    }
    return best;
}

static bool router_pair_compatible(
    const struct vcs_zcode_router_summary_row *a,
    const struct vcs_zcode_router_summary_row *b)
{
    return strcmp(a->family, b->family) != 0 &&
        strcmp(a->engine_id, b->engine_id) != 0;
}

/* Best-first insertion. The first compatible (i, j) with i < j is the
 * best-ranked valid pair: primary is the better row, secondary the best
 * partner of that primary. */
static void router_rank_qualified(
    const struct vcs_zcode_router_summary *summary,
    const struct vcs_zcode_router_request *request,
    const struct vcs_zcode_router_summary_row **ranked, size_t *count)
{
    *count = 0u;
    for (size_t i = 0; i < summary->group_count; i++) {
        const struct vcs_zcode_router_summary_row *row = &summary->rows[i];
        size_t insert;
        if (!router_candidate_qualified(row, request))
            continue;
        insert = *count;
        while (insert > 0u &&
               router_candidate_better(row, ranked[insert - 1u], true)) {
            ranked[insert] = ranked[insert - 1u];
            insert--;
        }
        ranked[insert] = row;
        (*count)++;
    }
}

static void router_select_predictor_pair(
    const struct vcs_zcode_router_summary *summary,
    const struct vcs_zcode_router_request *request,
    struct vcs_zcode_router_recommendation *out)
{
    const struct vcs_zcode_router_summary_row
        *ranked[VCS_ZCODE_ROUTER_MAX_OBSERVATIONS];
    size_t count = 0u;
    router_rank_qualified(summary, request, ranked, &count);
    for (size_t i = 0; i < count; i++) {
        for (size_t j = i + 1u; j < count; j++) {
            if (!router_pair_compatible(ranked[i], ranked[j]))
                continue;
            out->primary = *ranked[i];
            out->secondary = *ranked[j];
            out->insufficient_evidence = false;
            return;
        }
    }
}

static void router_recommend_from_summary(
    const struct vcs_zcode_router_summary *summary,
    const struct vcs_zcode_router_request *request,
    struct vcs_zcode_router_recommendation *out)
{
    if (request->selection == VCS_ZCODE_ROUTER_SELECT_PREDICTOR_PAIR) {
        router_select_predictor_pair(summary, request, out);
        return;
    }
    const struct vcs_zcode_router_summary_row *primary =
        router_best_candidate(summary, request);
    if (!primary)
        return;
    out->primary = *primary;
    out->insufficient_evidence = false;
}

enum vcs_zcode_router_error vcs_zcode_model_router_recommend(
    const struct vcs_zcode_router_obs *obs, size_t obs_count,
    const struct vcs_zcode_router_request *request,
    struct vcs_zcode_router_recommendation *out)
{
    if (!out || !request)
        return VCS_ZCODE_ROUTER_NULL;
    enum vcs_zcode_router_error error =
        router_validate_observations(obs, obs_count);
    if (error != VCS_ZCODE_ROUTER_OK)
        return error;
    if (!router_request_valid(request))
        return VCS_ZCODE_ROUTER_INVALID;
    if (router_observation_aliases_output(obs, obs_count, out, sizeof(*out)) ||
        router_request_aliases_output(request, out))
        return VCS_ZCODE_ROUTER_ALIAS;

    struct vcs_zcode_router_summary summary = {0};
    error = vcs_zcode_model_router_summarize(obs, obs_count, &summary);
    if (error != VCS_ZCODE_ROUTER_OK)
        return error;
    struct vcs_zcode_router_recommendation staged;
    memset(&staged, 0, sizeof(staged));
    staged.selection = request->selection;
    staged.insufficient_evidence = true;
    router_set_advisory(&staged.advisory_only, &staged.may_execute,
                        &staged.may_accept, &staged.may_schedule);
    router_recommend_from_summary(&summary, request, &staged);
    *out = staged;
    return VCS_ZCODE_ROUTER_OK;
}

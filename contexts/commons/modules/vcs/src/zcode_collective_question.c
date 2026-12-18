/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure integer C23 advisory QUESTION policy, zcl.question.v1 view,
 * and 20-question pilot projection. */
#include "zcode_collective_internal.h"

#include "base/serialize_le.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint8_t col_policy_magic[8] = {'Z','C','Q','P','L','1','\r','\n'};
static const uint8_t col_quest_magic[8] = {'Z','C','Q','S','T','1','\r','\n'};
static const uint8_t col_pilot_magic[8] = {'Z','C','P','I','L','1','\r','\n'};

void vcs_zcode_question_policy_init(
    struct vcs_zcode_question_policy_v1 *policy)
{
    if (!policy) return;
    *policy = (struct vcs_zcode_question_policy_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .advisory_only = true,
    };
}

enum vcs_zcode_collective_error vcs_zcode_question_policy_validate(
    const struct vcs_zcode_question_policy_v1 *policy)
{
    if (!policy) return VCS_ZCODE_COLLECTIVE_NULL;
    if (policy->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(policy->advisory_only, policy->may_execute,
                             policy->may_accept, policy->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    if (policy->min_information_gain_bp > VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX ||
        policy->min_decision_value_bp > VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX)
        return VCS_ZCODE_COLLECTIVE_RANGE;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_policy_serialize(
    const struct vcs_zcode_question_policy_v1 *p,
    uint8_t out[VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES])
{
    enum vcs_zcode_collective_error err = zcl_col_prep_serialize(
        p, sizeof(*p), out, VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = vcs_zcode_question_policy_validate(p);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    memcpy(out + 0, col_policy_magic, 8);
    zcl_write_u16_le(out + 8, p->schema_version);
    out[10] = VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY;
    out[11] = 0u;
    zcl_write_u16_le(out + 12, p->min_information_gain_bp);
    zcl_write_u16_le(out + 14, p->min_decision_value_bp);
    zcl_write_u64_le(out + 16, p->max_acquisition_cost_milliunits);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_policy_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_question_policy_v1 *out)
{
    enum vcs_zcode_collective_error err = zcl_col_prep_parse(
        wire, wire_len, VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES, col_policy_magic,
        VCS_ZCODE_QUESTION_POLICY_WIRE_AUTH_OFFSET, out, sizeof(*out));
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (wire[11] != 0u) return VCS_ZCODE_COLLECTIVE_RESERVED;

    out->schema_version = zcl_read_u16_le(wire + 8);
    out->advisory_only = true;
    out->min_information_gain_bp = zcl_read_u16_le(wire + 12);
    out->min_decision_value_bp = zcl_read_u16_le(wire + 14);
    out->max_acquisition_cost_milliunits = zcl_read_u64_le(wire + 16);
    err = vcs_zcode_question_policy_validate(out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) memset(out, 0, sizeof(*out));
    return err;
}

static enum vcs_zcode_collective_error col_policy_ser_cb(
    const void *obj, uint8_t *wire)
{
    return vcs_zcode_question_policy_serialize(
        (const struct vcs_zcode_question_policy_v1 *)obj, wire);
}

enum vcs_zcode_collective_error vcs_zcode_question_policy_root(
    const struct vcs_zcode_question_policy_v1 *policy, uint8_t out[32])
{
    uint8_t wire[VCS_ZCODE_QUESTION_POLICY_WIRE_BYTES];
    return zcl_col_object_root(policy, sizeof(*policy), col_policy_ser_cb,
                               VCS_ZCODE_QUESTION_POLICY_DOMAIN,
                               wire, sizeof(wire), out);
}

void vcs_zcode_question_input_init(struct vcs_zcode_question_input_v1 *input)
{
    if (!input) return;
    *input = (struct vcs_zcode_question_input_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .advisory_only = true,
    };
}

void vcs_zcode_question_init(struct vcs_zcode_question_v1 *question)
{
    if (!question) return;
    *question = (struct vcs_zcode_question_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .advisory_only = true,
    };
}

static enum vcs_zcode_collective_error col_question_kind_shape_ok(
    uint8_t kind, uint8_t option_count)
{
    if (kind == VCS_ZCODE_QUESTION_CLASSIFY ||
        kind == VCS_ZCODE_QUESTION_SELECT) {
        bool ok = (option_count >= VCS_ZCODE_QUESTION_MIN_OPTIONS) &
            (option_count <= VCS_ZCODE_QUESTION_MAX_OPTIONS);
        return ok ? VCS_ZCODE_COLLECTIVE_OK : VCS_ZCODE_COLLECTIVE_SHAPE;
    }
    if (kind == VCS_ZCODE_QUESTION_COMPARE)
        return option_count == 2u ? VCS_ZCODE_COLLECTIVE_OK
                                  : VCS_ZCODE_COLLECTIVE_SHAPE;
    if (kind == VCS_ZCODE_QUESTION_PREDICT)
        return option_count == 0u ? VCS_ZCODE_COLLECTIVE_OK
                                  : VCS_ZCODE_COLLECTIVE_SHAPE;
    return VCS_ZCODE_COLLECTIVE_SHAPE;
}

static enum vcs_zcode_collective_error col_question_validate_metrics(
    const struct vcs_zcode_question_v1 *q)
{
    if ((q->observed_metrics & ~VCS_ZCODE_ATTENTION_METRIC_REQUIRED) != 0u)
        return VCS_ZCODE_COLLECTIVE_RESERVED;
    if (q->information_gain_bp > VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX ||
        q->expected_user_value_bp > VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX)
        return VCS_ZCODE_COLLECTIVE_RANGE;
    bool leak_ig = !(q->observed_metrics &
                     VCS_ZCODE_ATTENTION_METRIC_INFORMATION_GAIN) &&
        q->information_gain_bp != 0u;
    bool leak_val = !(q->observed_metrics &
                      VCS_ZCODE_ATTENTION_METRIC_EXPECTED_USER_VALUE) &&
        q->expected_user_value_bp != 0u;
    bool leak_cost = !(q->observed_metrics &
                       VCS_ZCODE_ATTENTION_METRIC_COST) &&
        q->expected_cost_milliunits != 0u;
    bool all_obs = (q->observed_metrics == VCS_ZCODE_ATTENTION_METRIC_REQUIRED);
    bool is_worth_dec = (q->verdict == VCS_ZCODE_QUESTION_WORTH) |
        (q->verdict == VCS_ZCODE_QUESTION_NOT_WORTH);
    bool bad_verdict_obs = (is_worth_dec & (!all_obs)) |
        ((q->verdict == VCS_ZCODE_QUESTION_INSUFFICIENT) & all_obs);
    return (leak_ig | leak_val | leak_cost | bad_verdict_obs)
        ? VCS_ZCODE_COLLECTIVE_SHAPE : VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_validate(
    const struct vcs_zcode_question_v1 *q)
{
    if (!q) return VCS_ZCODE_COLLECTIVE_NULL;
    if (q->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(q->advisory_only, q->may_execute,
                             q->may_accept, q->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    enum vcs_zcode_collective_error err =
        col_question_kind_shape_ok(q->kind, q->option_count);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    bool bad_enum = (q->target_story_step < ZCL_STORY_EVENT_USER_ASKS) |
        (q->target_story_step > ZCL_STORY_EVENT_USER_ACCEPTS) |
        (q->verdict < VCS_ZCODE_QUESTION_WORTH) |
        (q->verdict > VCS_ZCODE_QUESTION_ALREADY_KNOWN);
    if (bad_enum) return VCS_ZCODE_COLLECTIVE_SHAPE;
    err = col_question_validate_metrics(q);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    const uint8_t *const req[] = {
        q->focus_root, q->story_graph_root, q->evidence_root,
        q->attention_bid_root, q->subject_root, q->policy_root,
    };
    if (!zcl_col_all_roots_nonzero(req, 6))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    return zcl_col_check_root_list_ordered(
        q->option_roots, q->option_count, VCS_ZCODE_QUESTION_MAX_OPTIONS, true);
}

enum vcs_zcode_collective_error vcs_zcode_question_serialize(
    const struct vcs_zcode_question_v1 *q,
    uint8_t out[VCS_ZCODE_QUESTION_WIRE_BYTES])
{
    enum vcs_zcode_collective_error err =
        zcl_col_prep_serialize(q, sizeof(*q), out, VCS_ZCODE_QUESTION_WIRE_BYTES);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = vcs_zcode_question_validate(q);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    memcpy(out + 0, col_quest_magic, 8);
    zcl_write_u16_le(out + 8, q->schema_version);
    out[10] = q->kind;
    out[11] = q->option_count;
    out[12] = q->target_story_step;
    out[13] = q->verdict;
    out[14] = VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY;
    out[15] = 0u;
    zcl_write_u16_le(out + 16, q->observed_metrics);
    zcl_write_u16_le(out + 18, q->information_gain_bp);
    zcl_write_u16_le(out + 20, q->expected_user_value_bp);
    zcl_write_u16_le(out + 22, 0u);
    zcl_write_u64_le(out + 24, q->expected_cost_milliunits);
    memcpy(out + 32, q->focus_root, 32);
    memcpy(out + 64, q->story_graph_root, 32);
    memcpy(out + 96, q->evidence_root, 32);
    memcpy(out + 128, q->attention_bid_root, 32);
    memcpy(out + 160, q->subject_root, 32);
    memcpy(out + 192, q->applicability_root, 32);
    memcpy(out + 224, q->policy_root, 32);
    for (size_t i = 0; i < VCS_ZCODE_QUESTION_MAX_OPTIONS; i++)
        memcpy(out + 256u + i * 32u, q->option_roots[i], 32);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_parse(
    const uint8_t *wire, size_t wire_len, struct vcs_zcode_question_v1 *out)
{
    enum vcs_zcode_collective_error err = zcl_col_prep_parse(
        wire, wire_len, VCS_ZCODE_QUESTION_WIRE_BYTES, col_quest_magic,
        VCS_ZCODE_QUESTION_WIRE_AUTH_OFFSET, out, sizeof(*out));
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (wire[15] != 0u || zcl_read_u16_le(wire + 22) != 0u)
        return VCS_ZCODE_COLLECTIVE_RESERVED;

    out->schema_version = zcl_read_u16_le(wire + 8);
    out->kind = wire[10];
    out->option_count = wire[11];
    out->target_story_step = wire[12];
    out->verdict = wire[13];
    out->advisory_only = true;
    out->observed_metrics = zcl_read_u16_le(wire + 16);
    out->information_gain_bp = zcl_read_u16_le(wire + 18);
    out->expected_user_value_bp = zcl_read_u16_le(wire + 20);
    out->expected_cost_milliunits = zcl_read_u64_le(wire + 24);
    memcpy(out->focus_root, wire + 32, 32);
    memcpy(out->story_graph_root, wire + 64, 32);
    memcpy(out->evidence_root, wire + 96, 32);
    memcpy(out->attention_bid_root, wire + 128, 32);
    memcpy(out->subject_root, wire + 160, 32);
    memcpy(out->applicability_root, wire + 192, 32);
    memcpy(out->policy_root, wire + 224, 32);
    for (size_t i = 0; i < VCS_ZCODE_QUESTION_MAX_OPTIONS; i++)
        memcpy(out->option_roots[i], wire + 256u + i * 32u, 32);

    err = vcs_zcode_question_validate(out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) memset(out, 0, sizeof(*out));
    return err;
}

static enum vcs_zcode_collective_error col_question_ser_cb(
    const void *obj, uint8_t *wire)
{
    return vcs_zcode_question_serialize(
        (const struct vcs_zcode_question_v1 *)obj, wire);
}

enum vcs_zcode_collective_error vcs_zcode_question_root(
    const struct vcs_zcode_question_v1 *question, uint8_t out[32])
{
    uint8_t wire[VCS_ZCODE_QUESTION_WIRE_BYTES];
    return zcl_col_object_root(question, sizeof(*question), col_question_ser_cb,
                               VCS_ZCODE_QUESTION_DOMAIN,
                               wire, sizeof(wire), out);
}

static enum vcs_zcode_collective_error col_question_check_focus(
    const struct vcs_zcode_question_input_v1 *in)
{
    if (!in->focus || !in->story_graph || !in->attention_bid)
        return VCS_ZCODE_COLLECTIVE_NULL;
    uint8_t derived_focus[32];
    if (vcs_zcode_focus_root(in->focus, derived_focus) != VCS_ZCODE_FOCUS_OK)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    bool match = memcmp(derived_focus, in->focus_root, 32) == 0 &&
        memcmp(in->focus->story_graph_root, in->story_graph_root, 32) == 0;
    return match ? VCS_ZCODE_COLLECTIVE_OK : VCS_ZCODE_COLLECTIVE_BINDING;
}

static enum vcs_zcode_collective_error col_question_check_story(
    const struct vcs_zcode_question_input_v1 *in)
{
    struct zcl_story_show_v1 show;
    if (!zcl_story_graph_v1_validate(in->story_graph) ||
        !zcl_story_show_v1_build(in->story_graph, &show) ||
        memcmp(show.story_root, in->story_graph_root, 32) != 0)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    if (in->target_story_step < ZCL_STORY_EVENT_USER_ASKS ||
        in->target_story_step > ZCL_STORY_EVENT_USER_ACCEPTS)
        return VCS_ZCODE_COLLECTIVE_SHAPE;
    uint32_t step_bit = 1u << (in->target_story_step - 1u);
    if ((show.observed_mask & step_bit) == 0u)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    for (size_t i = 0; i < in->story_graph->event_count; i++) {
        const struct zcl_story_event_v1 *ev = &in->story_graph->events[i];
        if (ev->kind == in->target_story_step) {
            return memcmp(ev->evidence_root, in->evidence_root, 32) == 0
                ? VCS_ZCODE_COLLECTIVE_OK : VCS_ZCODE_COLLECTIVE_BINDING;
        }
    }
    return VCS_ZCODE_COLLECTIVE_BINDING;
}

static enum vcs_zcode_collective_error col_question_check_bid_fields(
    const struct vcs_zcode_attention_bid_v1 *bid)
{
    bool bad_prio = (bid->priority_class < VCS_ZCODE_ATTENTION_P0_SECURITY) |
        (bid->priority_class > VCS_ZCODE_ATTENTION_P3_RESEARCH);
    if (bad_prio) return VCS_ZCODE_COLLECTIVE_RANGE;
    const uint8_t *const bid_roots[] = {
        bid->focus_root, bid->task_root, bid->source_root,
        bid->heuristic_root, bid->priority_policy_root,
        bid->bid_evaluator_root, bid->evidence_root,
    };
    if (!zcl_col_all_roots_nonzero(bid_roots, 7))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    const uint16_t bp_vals[] = {
        bid->expected_user_value_bp, bid->information_gain_bp,
        bid->blocker_relief_bp, bid->reuse_potential_bp,
        bid->evidence_strength_bp, bid->risk_bp, bid->overlap_bp,
    };
    for (size_t i = 0; i < 7; i++) {
        if (bp_vals[i] > VCS_ZCODE_ATTENTION_BASIS_POINTS_MAX)
            return VCS_ZCODE_COLLECTIVE_RANGE;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

static enum vcs_zcode_collective_error col_question_check_bid(
    const struct vcs_zcode_question_input_v1 *in)
{
    const struct vcs_zcode_attention_bid_v1 *bid = in->attention_bid;
    enum vcs_zcode_collective_error err = col_question_check_bid_fields(bid);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    bool bind_ok = (bid->schema_version == VCS_ZCODE_ATTENTION_BID_VERSION) &&
        memcmp(bid->focus_root, in->focus_root, 32) == 0 &&
        memcmp(bid->task_root, in->focus->task_root, 32) == 0 &&
        memcmp(bid->source_root, in->focus->source_universe_root, 32) == 0;
    if (!bind_ok) return VCS_ZCODE_COLLECTIVE_BINDING;
    if ((bid->observed_metrics & ~VCS_ZCODE_ATTENTION_METRIC_REQUIRED) != 0u)
        return VCS_ZCODE_COLLECTIVE_RESERVED;
    if (bid->observed_metrics == VCS_ZCODE_ATTENTION_METRIC_REQUIRED) {
        uint8_t bid_root[32];
        if (vcs_zcode_attention_bid_root(bid, bid_root) !=
                VCS_ZCODE_ATTENTION_OK ||
            memcmp(bid_root, in->attention_bid_root, 32) != 0)
            return VCS_ZCODE_COLLECTIVE_BINDING;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

static enum vcs_zcode_collective_error col_question_check_predict(
    const struct vcs_zcode_question_input_v1 *in)
{
    if (in->kind != VCS_ZCODE_QUESTION_PREDICT)
        return in->binary_forecast == NULL ? VCS_ZCODE_COLLECTIVE_OK
                                           : VCS_ZCODE_COLLECTIVE_SHAPE;
    if (!in->binary_forecast) return VCS_ZCODE_COLLECTIVE_BINDING;
    const struct vcs_zcode_forecast_v1 *f = in->binary_forecast;
    if (!zcl_col_advisory_ok(f->advisory_only, f->may_execute,
                             f->may_accept, f->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    if (vcs_zcode_forecast_validate(f) != VCS_ZCODE_FORECAST_OK)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    if (f->forecast_kind != VCS_ZCODE_FORECAST_BINARY_OUTCOME)
        return VCS_ZCODE_COLLECTIVE_SHAPE;
    bool bind = memcmp(f->subject_root, in->subject_root, 32) == 0 &&
        memcmp(f->focus_root, in->focus_root, 32) == 0 &&
        memcmp(f->story_graph_root, in->story_graph_root, 32) == 0 &&
        memcmp(f->attention_bid_root, in->attention_bid_root, 32) == 0;
    return bind ? VCS_ZCODE_COLLECTIVE_OK : VCS_ZCODE_COLLECTIVE_BINDING;
}

static enum vcs_zcode_collective_error col_question_check_knowledge(
    const struct vcs_zcode_knowledge_card_v1 *cards, size_t count,
    const uint8_t applicability_root[32], bool *already_known_out)
{
    *already_known_out = false;
    if (count > VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES)
        return VCS_ZCODE_COLLECTIVE_CAPACITY;
    if (count > 0 && !cards) return VCS_ZCODE_COLLECTIVE_NULL;
    bool app_nonzero = zcl_col_root_nonzero(applicability_root);
    for (size_t i = 0; i < count; i++) {
        enum vcs_zcode_collective_error err =
            vcs_zcode_knowledge_card_validate(&cards[i]);
        if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
        bool hit = app_nonzero && cards[i].reusable && !cards[i].invalidated &&
            memcmp(cards[i].applicability_root, applicability_root, 32) == 0;
        if (hit) *already_known_out = true;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

static enum vcs_zcode_collective_error col_question_sort_options(
    const struct vcs_zcode_question_input_v1 *in,
    uint8_t sorted_opts[VCS_ZCODE_QUESTION_MAX_OPTIONS][32])
{
    memset(sorted_opts, 0, VCS_ZCODE_QUESTION_MAX_OPTIONS * 32u);
    for (size_t i = 0; i < in->option_count; i++) {
        if (!zcl_col_root_nonzero(in->option_roots[i]))
            return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
        memcpy(sorted_opts[i], in->option_roots[i], 32);
    }
    for (size_t i = in->option_count; i < VCS_ZCODE_QUESTION_MAX_OPTIONS; i++) {
        if (zcl_col_root_nonzero(in->option_roots[i]))
            return VCS_ZCODE_COLLECTIVE_SHAPE;
    }
    return zcl_col_sort_unique_roots(sorted_opts, in->option_count);
}

static void col_question_fill_verdict(
    const struct vcs_zcode_attention_bid_v1 *bid,
    const struct vcs_zcode_question_policy_v1 *policy,
    bool already_known, struct vcs_zcode_question_v1 *out)
{
    uint16_t obs = bid->observed_metrics;
    uint16_t ig = (obs & VCS_ZCODE_ATTENTION_METRIC_INFORMATION_GAIN)
        ? bid->information_gain_bp : 0u;
    uint16_t val = (obs & VCS_ZCODE_ATTENTION_METRIC_EXPECTED_USER_VALUE)
        ? bid->expected_user_value_bp : 0u;
    uint64_t cost = (obs & VCS_ZCODE_ATTENTION_METRIC_COST)
        ? bid->expected_cost_milliunits : 0u;

    uint8_t verdict = VCS_ZCODE_QUESTION_NOT_WORTH;
    if (already_known) {
        verdict = VCS_ZCODE_QUESTION_ALREADY_KNOWN;
    } else if (obs != VCS_ZCODE_ATTENTION_METRIC_REQUIRED) {
        verdict = VCS_ZCODE_QUESTION_INSUFFICIENT;
    } else {
        bool pass = (ig >= policy->min_information_gain_bp) &
            (val >= policy->min_decision_value_bp) &
            (cost <= policy->max_acquisition_cost_milliunits);
        if (pass) verdict = VCS_ZCODE_QUESTION_WORTH;
    }
    out->verdict = verdict;
    out->observed_metrics = obs;
    out->information_gain_bp = ig;
    out->expected_user_value_bp = val;
    out->expected_cost_milliunits = cost;
}

static enum vcs_zcode_collective_error col_question_validate_input(
    const struct vcs_zcode_question_input_v1 *in,
    const struct vcs_zcode_question_policy_v1 *policy,
    uint8_t policy_root[32])
{
    if (in->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(in->advisory_only, in->may_execute,
                             in->may_accept, in->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    enum vcs_zcode_collective_error err =
        vcs_zcode_question_policy_root(policy, policy_root);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    const uint8_t *const req[] = {
        in->focus_root, in->story_graph_root, in->evidence_root,
        in->attention_bid_root, in->subject_root,
    };
    if (!zcl_col_all_roots_nonzero(req, 5))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    err = col_question_kind_shape_ok(in->kind, in->option_count);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = col_question_check_focus(in);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = col_question_check_story(in);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = col_question_check_bid(in);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    return col_question_check_predict(in);
}

static enum vcs_zcode_collective_error col_question_check_project_args(
    const struct vcs_zcode_question_input_v1 *input,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    struct vcs_zcode_question_v1 *out)
{
    unsigned alias = 0u;
    if (input) {
        alias |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), input, sizeof(*input)) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    if (policy) {
        alias |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), policy, sizeof(*policy)) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    if (alias != 0u) return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (knowledge_card_count > VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_COLLECTIVE_CAPACITY;
    }
    if (knowledge_card_count > 0 && knowledge_cards &&
        zcl_col_check_disjoint(out, sizeof(*out), knowledge_cards,
            knowledge_card_count * sizeof(*knowledge_cards)) !=
            VCS_ZCODE_COLLECTIVE_OK)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    memset(out, 0, sizeof(*out));
    if (!input || !policy || (knowledge_card_count > 0 && !knowledge_cards))
        return VCS_ZCODE_COLLECTIVE_NULL;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_project(
    const struct vcs_zcode_question_input_v1 *input,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    struct vcs_zcode_question_v1 *out)
{
    if (!out) return VCS_ZCODE_COLLECTIVE_NULL;
    enum vcs_zcode_collective_error err = col_question_check_project_args(
        input, policy, knowledge_cards, knowledge_card_count, out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    uint8_t policy_root[32];
    err = col_question_validate_input(input, policy, policy_root);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    bool already_known = false;
    err = col_question_check_knowledge(knowledge_cards, knowledge_card_count,
                                       input->applicability_root, &already_known);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    uint8_t sorted_opts[VCS_ZCODE_QUESTION_MAX_OPTIONS][32];
    err = col_question_sort_options(input, sorted_opts);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    vcs_zcode_question_init(out);
    out->kind = input->kind;
    out->option_count = input->option_count;
    out->target_story_step = input->target_story_step;
    col_question_fill_verdict(input->attention_bid, policy, already_known, out);
    memcpy(out->focus_root, input->focus_root, 32);
    memcpy(out->story_graph_root, input->story_graph_root, 32);
    memcpy(out->evidence_root, input->evidence_root, 32);
    memcpy(out->attention_bid_root, input->attention_bid_root, 32);
    memcpy(out->subject_root, input->subject_root, 32);
    memcpy(out->applicability_root, input->applicability_root, 32);
    memcpy(out->policy_root, policy_root, 32);
    memcpy(out->option_roots, sorted_opts, sizeof(sorted_opts));
    return vcs_zcode_question_validate(out);
}

void vcs_zcode_question_pilot_init(struct vcs_zcode_question_pilot_v1 *pilot)
{
    if (!pilot) return;
    *pilot = (struct vcs_zcode_question_pilot_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .advisory_only = true,
    };
}

enum vcs_zcode_collective_error vcs_zcode_question_pilot_validate(
    const struct vcs_zcode_question_pilot_v1 *p)
{
    if (!p) return VCS_ZCODE_COLLECTIVE_NULL;
    if (p->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(p->advisory_only, p->may_execute,
                             p->may_accept, p->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    if (p->returned_count > VCS_ZCODE_QUESTION_PILOT_MAX)
        return VCS_ZCODE_COLLECTIVE_CAPACITY;
    uint32_t total = (uint32_t)p->worth_count + (uint32_t)p->not_worth_count +
        (uint32_t)p->insufficient_count + (uint32_t)p->already_known_count;
    if (total != p->returned_count) return VCS_ZCODE_COLLECTIVE_SHAPE;
    if (!zcl_col_root_nonzero(p->policy_root))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    return zcl_col_check_root_list_ordered(
        p->question_roots, p->returned_count,
        VCS_ZCODE_QUESTION_PILOT_MAX, false);
}

enum vcs_zcode_collective_error vcs_zcode_question_pilot_serialize(
    const struct vcs_zcode_question_pilot_v1 *p,
    uint8_t out[VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES])
{
    enum vcs_zcode_collective_error err = zcl_col_prep_serialize(
        p, sizeof(*p), out, VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = vcs_zcode_question_pilot_validate(p);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    memcpy(out + 0, col_pilot_magic, 8);
    zcl_write_u16_le(out + 8, p->schema_version);
    out[10] = VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY;
    out[11] = 0u;
    zcl_write_u16_le(out + 12, p->returned_count);
    zcl_write_u16_le(out + 14, p->worth_count);
    zcl_write_u16_le(out + 16, p->not_worth_count);
    zcl_write_u16_le(out + 18, p->insufficient_count);
    zcl_write_u16_le(out + 20, p->already_known_count);
    zcl_write_u16_le(out + 22, 0u);
    memcpy(out + 24, p->policy_root, 32);
    for (size_t i = 0; i < VCS_ZCODE_QUESTION_PILOT_MAX; i++)
        memcpy(out + 56u + i * 32u, p->question_roots[i], 32);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_pilot_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_question_pilot_v1 *out)
{
    enum vcs_zcode_collective_error err = zcl_col_prep_parse(
        wire, wire_len, VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES, col_pilot_magic,
        VCS_ZCODE_QUESTION_PILOT_WIRE_AUTH_OFFSET, out, sizeof(*out));
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (wire[11] != 0u || zcl_read_u16_le(wire + 22) != 0u)
        return VCS_ZCODE_COLLECTIVE_RESERVED;

    out->schema_version = zcl_read_u16_le(wire + 8);
    out->advisory_only = true;
    out->returned_count = zcl_read_u16_le(wire + 12);
    out->worth_count = zcl_read_u16_le(wire + 14);
    out->not_worth_count = zcl_read_u16_le(wire + 16);
    out->insufficient_count = zcl_read_u16_le(wire + 18);
    out->already_known_count = zcl_read_u16_le(wire + 20);
    memcpy(out->policy_root, wire + 24, 32);
    for (size_t i = 0; i < VCS_ZCODE_QUESTION_PILOT_MAX; i++)
        memcpy(out->question_roots[i], wire + 56u + i * 32u, 32);

    err = vcs_zcode_question_pilot_validate(out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) memset(out, 0, sizeof(*out));
    return err;
}

static enum vcs_zcode_collective_error col_pilot_ser_cb(
    const void *obj, uint8_t *wire)
{
    return vcs_zcode_question_pilot_serialize(
        (const struct vcs_zcode_question_pilot_v1 *)obj, wire);
}

enum vcs_zcode_collective_error vcs_zcode_question_pilot_root(
    const struct vcs_zcode_question_pilot_v1 *pilot, uint8_t out[32])
{
    uint8_t wire[VCS_ZCODE_QUESTION_PILOT_WIRE_BYTES];
    return zcl_col_object_root(pilot, sizeof(*pilot), col_pilot_ser_cb,
                               VCS_ZCODE_COLLECTIVE_DOMAIN,
                               wire, sizeof(wire), out);
}

static void col_pilot_tally_verdict(struct vcs_zcode_question_pilot_v1 *pilot,
                                    uint8_t verdict)
{
    if (verdict == VCS_ZCODE_QUESTION_WORTH) pilot->worth_count++;
    else if (verdict == VCS_ZCODE_QUESTION_NOT_WORTH) pilot->not_worth_count++;
    else if (verdict == VCS_ZCODE_QUESTION_INSUFFICIENT)
        pilot->insufficient_count++;
    else pilot->already_known_count++;
}

static void col_pilot_sort(uint8_t (*roots)[32],
                           struct vcs_zcode_question_v1 *qbuf, size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint8_t rkey[32];
        struct vcs_zcode_question_v1 qkey = qbuf[i];
        memcpy(rkey, roots[i], 32);
        size_t j = i;
        while (j > 0 && memcmp(roots[j - 1u], rkey, 32) > 0) {
            memcpy(roots[j], roots[j - 1u], 32);
            qbuf[j] = qbuf[j - 1u];
            j--;
        }
        memcpy(roots[j], rkey, 32);
        qbuf[j] = qkey;
    }
}

static bool col_pilot_has_alias(
    const struct vcs_zcode_question_input_v1 *inputs, size_t input_count,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    const struct vcs_zcode_question_pilot_v1 *pilot_out,
    const struct vcs_zcode_question_v1 *questions_out)
{
    size_t in_bytes = input_count * sizeof(*inputs);
    size_t qout_bytes = input_count * sizeof(*questions_out);
    size_t k_bytes = knowledge_card_count * sizeof(*knowledge_cards);
    unsigned bad = 0u;
    if (policy) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            pilot_out, sizeof(*pilot_out), policy, sizeof(*policy)) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    bad |= (unsigned)(zcl_col_check_disjoint(
        pilot_out, sizeof(*pilot_out), inputs, in_bytes) !=
        VCS_ZCODE_COLLECTIVE_OK);
    bad |= (unsigned)(zcl_col_check_disjoint(
        pilot_out, sizeof(*pilot_out), knowledge_cards, k_bytes) !=
        VCS_ZCODE_COLLECTIVE_OK);
    if (questions_out && qout_bytes > 0) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            questions_out, qout_bytes, pilot_out, sizeof(*pilot_out)) !=
            VCS_ZCODE_COLLECTIVE_OK);
        if (policy) {
            bad |= (unsigned)(zcl_col_check_disjoint(
                questions_out, qout_bytes, policy, sizeof(*policy)) !=
                VCS_ZCODE_COLLECTIVE_OK);
        }
        bad |= (unsigned)(zcl_col_check_disjoint(
            questions_out, qout_bytes, inputs, in_bytes) !=
            VCS_ZCODE_COLLECTIVE_OK);
        bad |= (unsigned)(zcl_col_check_disjoint(
            questions_out, qout_bytes, knowledge_cards, k_bytes) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    return bad != 0u;
}

static enum vcs_zcode_collective_error col_pilot_check_args(
    const struct vcs_zcode_question_input_v1 *inputs, size_t input_count,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    struct vcs_zcode_question_pilot_v1 *pilot_out,
    const struct vcs_zcode_question_v1 *questions_out)
{
    if (policy && zcl_col_check_disjoint(
            pilot_out, sizeof(*pilot_out), policy, sizeof(*policy)) !=
            VCS_ZCODE_COLLECTIVE_OK)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (input_count > VCS_ZCODE_QUESTION_PILOT_MAX ||
        knowledge_card_count > VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES) {
        memset(pilot_out, 0, sizeof(*pilot_out));
        return VCS_ZCODE_COLLECTIVE_CAPACITY;
    }
    if (col_pilot_has_alias(inputs, input_count, policy, knowledge_cards,
                            knowledge_card_count, pilot_out, questions_out))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    memset(pilot_out, 0, sizeof(*pilot_out));
    if (!policy || (input_count > 0 && !inputs) ||
        (knowledge_card_count > 0 && !knowledge_cards))
        return VCS_ZCODE_COLLECTIVE_NULL;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_question_pilot_project(
    const struct vcs_zcode_question_input_v1 *inputs,
    size_t input_count,
    const struct vcs_zcode_question_policy_v1 *policy,
    const struct vcs_zcode_knowledge_card_v1 *knowledge_cards,
    size_t knowledge_card_count,
    struct vcs_zcode_question_pilot_v1 *pilot_out,
    struct vcs_zcode_question_v1 *questions_out)
{
    if (!pilot_out) return VCS_ZCODE_COLLECTIVE_NULL;
    enum vcs_zcode_collective_error err = col_pilot_check_args(
        inputs, input_count, policy, knowledge_cards, knowledge_card_count,
        pilot_out, questions_out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    uint8_t policy_root[32];
    err = vcs_zcode_question_policy_root(policy, policy_root);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    struct vcs_zcode_question_v1 qbuf[VCS_ZCODE_QUESTION_PILOT_MAX];
    uint8_t roots[VCS_ZCODE_QUESTION_PILOT_MAX][32];
    vcs_zcode_question_pilot_init(pilot_out);
    memcpy(pilot_out->policy_root, policy_root, 32);

    for (size_t i = 0; i < input_count; i++) {
        err = vcs_zcode_question_project(&inputs[i], policy, knowledge_cards,
                                         knowledge_card_count, &qbuf[i]);
        if (err == VCS_ZCODE_COLLECTIVE_OK)
            err = vcs_zcode_question_root(&qbuf[i], roots[i]);
        if (err != VCS_ZCODE_COLLECTIVE_OK) {
            memset(pilot_out, 0, sizeof(*pilot_out));
            return err;
        }
        col_pilot_tally_verdict(pilot_out, qbuf[i].verdict);
    }
    col_pilot_sort(roots, qbuf, input_count);
    pilot_out->returned_count = (uint16_t)input_count;
    for (size_t i = 0; i < input_count; i++) {
        memcpy(pilot_out->question_roots[i], roots[i], 32);
        if (questions_out) questions_out[i] = qbuf[i];
    }
    return vcs_zcode_question_pilot_validate(pilot_out);
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Build canonical KPI prompts and settle ex-ante advisory forecasts. */
#include "vcs/zcode_kpi_predict.h"

#include "base/bytes.h"
#include "base/hex.h"

#include <inttypes.h>
#include <stdio.h>

static const struct {
    const char *name;
    uint8_t subject_kind;
} kpi_kinds[] = {
    [VCS_ZCODE_KPI_LAND_PASS] = {"LAND_PASS", VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE},
    [VCS_ZCODE_KPI_REVIEW_DEFECT] = {"REVIEW_DEFECT", VCS_ZCODE_FORECAST_SUBJECT_CANDIDATE},
    [VCS_ZCODE_KPI_KPI_WIN] = {"KPI_WIN", VCS_ZCODE_FORECAST_SUBJECT_EXPERIMENT},
    [VCS_ZCODE_KPI_NODE_HEALTH] = {"NODE_HEALTH", VCS_ZCODE_FORECAST_SUBJECT_SITUATION},
};

static bool kpi_root(const char *hex, uint8_t root[32])
{
    return zcl_hex_decode_lower(hex, root, 32) && zcl_bytes_any_set(root, 32);
}

static bool kpi_fact_allowed(const char *key)
{
    static const char *const keys[] = {
        "baseline_bp", "candidate_bp", "defect_count", "elapsed_seconds",
        "peer_count", "queue_depth", "sample_count", "tip_gap",
    };
    if (!key) return false;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (strcmp(key, keys[i]) == 0) return true;
    return false;
}

static bool kpi_sort_facts(const struct vcs_zcode_kpi_query *query,
                           const struct vcs_zcode_kpi_fact *sorted[])
{
    if (query->fact_count > VCS_ZCODE_KPI_FACT_MAX) return false;
    if (query->fact_count && !query->facts) return false;
    for (size_t i = 0; i < query->fact_count; i++) {
        const struct vcs_zcode_kpi_fact *fact = &query->facts[i];
        if (!kpi_fact_allowed(fact->key)) return false;
        size_t pos = i;
        while (pos > 0 && strcmp(sorted[pos - 1]->key, fact->key) > 0) {
            sorted[pos] = sorted[pos - 1];
            pos--;
        }
        if (pos > 0 && strcmp(sorted[pos - 1]->key, fact->key) == 0)
            return false;
        sorted[pos] = fact;
    }
    return true;
}

static bool kpi_format_prompt(const struct vcs_zcode_kpi_query *query,
                              const struct vcs_zcode_kpi_fact *const sorted[],
                              char *out, size_t cap)
{
    int n = snprintf(out, cap,
        "zcl.kpi_predict_prompt.v1\nkpi=%s\nsubject_root=%s\nbasis_root=%s\n"
        "deadline_unix=%" PRId64 "\n"
        "Reply with exactly one token: 0..10000 (basis points) or UNKNOWN.\n",
        kpi_kinds[query->kind].name, query->subject_root, query->basis_root,
        query->deadline_unix);
    if (n < 0 || (size_t)n >= cap) return false;
    size_t used = (size_t)n;
    for (size_t i = 0; i < query->fact_count; i++) {
        n = snprintf(out + used, cap - used, "%s=%" PRId64 "\n",
                     sorted[i]->key, sorted[i]->value);
        if (n < 0 || (size_t)n >= cap - used) return false;
        used += (size_t)n;
    }
    return true;
}

bool vcs_zcode_kpi_predict_build_prompt(const struct vcs_zcode_kpi_query *query,
                                       char *out, size_t cap)
{
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (!query || (unsigned)query->kind >= sizeof(kpi_kinds) / sizeof(kpi_kinds[0]))
        return false;
    uint8_t root[32];
    if (!kpi_root(query->subject_root, root) || !kpi_root(query->basis_root, root))
        return false;
    if (query->deadline_unix <= 0) return false;

    const struct vcs_zcode_kpi_fact *sorted[VCS_ZCODE_KPI_FACT_MAX];
    if (!kpi_sort_facts(query, sorted)) return false;
    if (cap > VCS_ZCODE_KPI_PROMPT_MAX) cap = VCS_ZCODE_KPI_PROMPT_MAX;
    if (kpi_format_prompt(query, sorted, out, cap))
        return true;
    out[0] = '\0';
    return false;
}

enum vcs_zcode_kpi_parse_status vcs_zcode_kpi_predict_parse(
    const char *bytes, size_t len, uint16_t *prob_bp)
{
    if (!bytes) return VCS_ZCODE_KPI_PARSE_MALFORMED;
    if (len == VCS_ZCODE_KPI_TOKEN_MAX && memcmp(bytes, "UNKNOWN", len) == 0)
        return VCS_ZCODE_KPI_PARSE_UNKNOWN;
    if (len == 0 || len > 5 || (len > 1 && bytes[0] == '0'))
        return VCS_ZCODE_KPI_PARSE_MALFORMED;
    unsigned value = 0;
    for (size_t i = 0; i < len; i++) {
        if (bytes[i] < '0' || bytes[i] > '9')
            return VCS_ZCODE_KPI_PARSE_MALFORMED;
        value = value * 10u + (unsigned)(bytes[i] - '0');
    }
    if (value > VCS_ZCODE_FORECAST_PROB_BP_MAX)
        return VCS_ZCODE_KPI_PARSE_MALFORMED;
    if (prob_bp) *prob_bp = (uint16_t)value;
    return VCS_ZCODE_KPI_PARSE_VALID;
}

static bool kpi_decisive(uint16_t bp)
{
    return bp < 4500u || bp > 5500u;
}

static bool kpi_opposed(uint16_t primary, uint16_t secondary)
{
    return (primary < 5000u && secondary > 5000u) ||
           (primary > 5000u && secondary < 5000u);
}

static bool kpi_engine_present(const struct vcs_zcode_kpi_engine *engine)
{
    return engine->engine && engine->engine[0] &&
           engine->family && engine->family[0];
}

static bool kpi_secondary_allowed(const struct vcs_zcode_kpi_policy *policy)
{
    const struct vcs_zcode_kpi_engine *a = &policy->engine_a;
    const struct vcs_zcode_kpi_engine *b = &policy->engine_b;
    if (!b->engine && !b->family) return true;
    return kpi_engine_present(b) && strcmp(a->family, b->family) != 0 &&
           strcmp(a->engine, b->engine) != 0;
}

static bool kpi_ex_ante(const struct vcs_zcode_kpi_policy *policy,
                        int64_t deadline, struct vcs_zcode_kpi_state *state)
{
    *state = (struct vcs_zcode_kpi_state){0};
    return policy->observe(policy->ctx, state) && state->now_unix > 0 &&
           state->now_unix < deadline && !state->outcome_already_recorded;
}

static enum vcs_zcode_kpi_predict_status kpi_call(
    const struct vcs_zcode_kpi_policy *policy, const char *engine,
    const char *prompt, int64_t deadline, struct vcs_zcode_kpi_state *state,
    struct vcs_zcode_kpi_result *out, uint16_t *bp)
{
    if (!kpi_ex_ante(policy, deadline, state))
        return VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE;
    char bytes[VCS_ZCODE_KPI_TOKEN_MAX] = {0};
    size_t len = 0;
    out->calls++;
    bool ok = policy->invoke(policy->ctx, engine, prompt, bytes,
                             sizeof(bytes), &len);
    if (!kpi_ex_ante(policy, deadline, state))
        return VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE;
    if (!ok || len > sizeof(bytes)) return VCS_ZCODE_KPI_PREDICT_MALFORMED;
    switch (vcs_zcode_kpi_predict_parse(bytes, len, bp)) {
    case VCS_ZCODE_KPI_PARSE_VALID: return VCS_ZCODE_KPI_PREDICT_SETTLED;
    case VCS_ZCODE_KPI_PARSE_UNKNOWN: return VCS_ZCODE_KPI_PREDICT_ABSTAIN;
    case VCS_ZCODE_KPI_PARSE_MALFORMED: return VCS_ZCODE_KPI_PREDICT_MALFORMED;
    }
    return VCS_ZCODE_KPI_PREDICT_MALFORMED;
}

static enum vcs_zcode_kpi_predict_status kpi_choose(
    const struct vcs_zcode_kpi_policy *policy, const char *prompt,
    int64_t deadline, struct vcs_zcode_kpi_state *state,
    struct vcs_zcode_kpi_result *out, uint16_t *bp)
{
    uint16_t primary = 5000u;
    enum vcs_zcode_kpi_predict_status status = kpi_call(
        policy, policy->engine_a.engine, prompt, deadline, state, out, &primary);
    if (status == VCS_ZCODE_KPI_PREDICT_SETTLED && kpi_decisive(primary)) {
        *bp = primary;
        return status;
    }
    if (status != VCS_ZCODE_KPI_PREDICT_SETTLED &&
        status != VCS_ZCODE_KPI_PREDICT_ABSTAIN)
        return status;
    if (!policy->engine_b.engine) return VCS_ZCODE_KPI_PREDICT_ABSTAIN;

    status = kpi_call(policy, policy->engine_b.engine, prompt, deadline,
                      state, out, bp);
    if (status != VCS_ZCODE_KPI_PREDICT_SETTLED) return status;
    if (!kpi_decisive(*bp) || kpi_opposed(primary, *bp))
        return VCS_ZCODE_KPI_PREDICT_ABSTAIN;
    return status;
}

static bool kpi_bind(const struct vcs_zcode_kpi_query *query, uint16_t bp,
                     int64_t now, struct vcs_zcode_forecast_v1 *forecast)
{
    forecast->subject_kind = kpi_kinds[query->kind].subject_kind;
    forecast->prob_bp = bp;
    forecast->created_unix = now;
    forecast->horizon_unix = query->deadline_unix;
    memcpy(forecast->predictor_id, "zcode_kpi_predict", sizeof("zcode_kpi_predict"));
    return kpi_root(query->subject_root, forecast->subject_root) &&
           kpi_root(query->basis_root, forecast->resolved_basis_root) &&
           vcs_zcode_forecast_set_rationale(forecast, kpi_kinds[query->kind].name)
               == VCS_ZCODE_FORECAST_OK &&
           vcs_zcode_forecast_validate(forecast) == VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_kpi_predict_status vcs_zcode_kpi_predict_run(
    const struct vcs_zcode_kpi_query *query,
    const struct vcs_zcode_kpi_policy *policy,
    struct vcs_zcode_kpi_result *out)
{
    if (!out) return VCS_ZCODE_KPI_PREDICT_INVALID;
    out->calls = 0;
    vcs_zcode_forecast_init(&out->forecast);
    char prompt[VCS_ZCODE_KPI_PROMPT_MAX];
    if (!policy || !policy->observe ||
        !vcs_zcode_kpi_predict_build_prompt(query, prompt, sizeof(prompt)))
        return VCS_ZCODE_KPI_PREDICT_INVALID;
    if (policy->has_det && policy->det_prob_bp > VCS_ZCODE_FORECAST_PROB_BP_MAX)
        return VCS_ZCODE_KPI_PREDICT_INVALID;

    struct vcs_zcode_kpi_state state;
    uint16_t bp = 0;
    if (policy->has_det && kpi_decisive(policy->det_prob_bp)) {
        bp = policy->det_prob_bp;
        if (!kpi_ex_ante(policy, query->deadline_unix, &state))
            return VCS_ZCODE_KPI_PREDICT_NOT_EX_ANTE;
    } else {
        if (!policy->invoke || !kpi_engine_present(&policy->engine_a) ||
            !kpi_secondary_allowed(policy))
            return VCS_ZCODE_KPI_PREDICT_INVALID;
        enum vcs_zcode_kpi_predict_status status =
            kpi_choose(policy, prompt, query->deadline_unix, &state, out, &bp);
        if (status != VCS_ZCODE_KPI_PREDICT_SETTLED) return status;
    }
    struct vcs_zcode_forecast_v1 forecast = out->forecast;
    if (!kpi_bind(query, bp, state.now_unix, &forecast))
        return VCS_ZCODE_KPI_PREDICT_INVALID;
    out->forecast = forecast;
    return VCS_ZCODE_KPI_PREDICT_SETTLED;
}

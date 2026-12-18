/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Native CLI handlers for passive advisory forecasts
 * (zcode.focus.forecast, zcode.focus.calibrate) and optional read-only
 * StoryGraph advisory_forecasts[] projection.
 *
 * Strictly passive and non-authoritative: zero money, zero tokens, zero
 * wallets, zero competing schedulers, zero raw free() calls. */
#include "command/native_command.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "command/native_story_internal.h"
#include "controllers/strong_params.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "vcs/zcode_forecast.h"
#include "vcs/zcode_forecast_market.h"
#include "vcs/zcode_task_index.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZFC_STORY_MAX_QUESTIONS 8u

static void zfc_fail(struct zcl_command_reply *reply, const char *code,
                     const char *phase, const char *message)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, phase, false,
                           false, message, "zcl.forecast.v1");
}

static const char *zfc_text(const struct json_value *obj, const char *key,
                            const char *fallback)
{
    const char *s = obj ? rpc_json_string(obj, key) : NULL;
    return s ? s : fallback;
}

/* Absent key -> returns true with *present = false (*out untouched).
 * Present key with valid JSON_INT in [lo..hi] -> true with *present = true.
 * Present key with wrong type or out-of-range -> false (fail-closed). */
static bool zfc_opt_i64_checked(const struct json_value *obj, const char *key,
                                int64_t lo, int64_t hi,
                                bool *present, int64_t *out)
{
    if (present) *present = false;
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    if (!v) return true;
    if (v->type != JSON_INT) return false;
    int64_t val = json_get_int(v);
    if (val < lo || val > hi) return false;
    if (present) *present = true;
    *out = val;
    return true;
}

static bool zfc_decode_root_hex(const char *text, uint8_t out[32],
                                bool allow_empty)
{
    if (!text || !text[0]) return allow_empty;
    return strlen(text) == 64u && zcl_hex_decode_lower(text, out, 32);
}

static bool zfc_push_opt_root(struct json_value *obj, const char *key,
                              bool present, const uint8_t root[32])
{
    if (!present) {
        struct json_value v;
        json_init(&v);
        json_set_null(&v);
        bool ok = json_push_kv(obj, key, &v);
        json_free(&v);
        return ok;
    }
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    return json_push_kv_str(obj, key, hex);
}

static bool zfc_push_opt_i64(struct json_value *obj, const char *key,
                             bool valid, int64_t val)
{
    if (valid) return json_push_kv_int(obj, key, val);
    return zfc_push_opt_root(obj, key, false, NULL);
}

static bool zfc_push_advisory_flags(struct json_value *obj, bool include_deploy)
{
    bool ok = json_push_kv_bool(obj, "advisory_only", true) &&
        json_push_kv_bool(obj, "may_execute", false) &&
        json_push_kv_bool(obj, "may_accept", false) &&
        json_push_kv_bool(obj, "may_schedule", false);
    if (ok && include_deploy)
        ok = json_push_kv_bool(obj, "may_deploy", false);
    return ok;
}

static bool zfc_resolve_work_roots(const char *workspace, const char *work,
                                   int64_t now_unix,
                                   uint8_t task_root_out[32],
                                   uint8_t cand_root_out[32])
{
    memset(task_root_out, 0, 32);
    memset(cand_root_out, 0, 32);
    if (!workspace || !workspace[0] || !work || !work[0]) return false;
    const char *prefix = strncmp(work, "work-", 5) == 0 ? work + 5 : work;
    if (!prefix[0]) return false;
    struct vcs_zcode_task_index *tidx =
        vcs_zcode_task_index_build(workspace, now_unix > 0 ? now_unix : 1);
    if (!tidx) return false;
    struct vcs_zcode_task_search q = { .task_root = prefix };
    const struct vcs_zcode_task_index_entry *matches[2];
    size_t n = vcs_zcode_task_index_search(tidx, &q, matches, 2u);
    bool ok = false;
    if (n == 1u) {
        ok = zfc_decode_root_hex(matches[0]->task_root_hex, task_root_out, false);
        if (matches[0]->latest_candidate_root_hex[0])
            (void)zfc_decode_root_hex(matches[0]->latest_candidate_root_hex,
                                      cand_root_out, false);
    }
    vcs_zcode_task_index_free(tidx);
    return ok;
}

/* ── zcode.focus.forecast ──────────────────────────────────────────────── */

static bool zfc_parse_subject(const struct json_value *input,
                              const char *workspace, int64_t now_unix,
                              uint8_t subject_kind, uint8_t out_root[32])
{
    const char *subj_hex = zfc_text(input, "subject_root", "");
    if (subj_hex[0]) return zfc_decode_root_hex(subj_hex, out_root, false);

    const char *tip = zfc_text(input, "submitted_tip", "");
    const char *base = zfc_text(input, "remote_base", "");
    if (tip[0]) {
        char preimage[256];
        int n = snprintf(preimage, sizeof(preimage), "%s:%s", tip, base);
        if (n <= 0 || (size_t)n >= sizeof(preimage)) return false;
        return vcs_zcode_forecast_subject_root(
            subject_kind, (const uint8_t *)preimage, (size_t)n, out_root) ==
            VCS_ZCODE_FORECAST_OK;
    }

    const char *work = zfc_text(input, "work", "");
    if (!work[0]) return false;
    uint8_t task_root[32], cand_root[32];
    if (!zfc_resolve_work_roots(workspace, work, now_unix,
                                task_root, cand_root))
        return false;
    memcpy(out_root, zcl_bytes_any_set(cand_root, 32) ? cand_root : task_root,
           32);
    return true;
}

static bool zfc_parse_optional_root(const struct json_value *input,
                                    const char *key, uint8_t out[32])
{
    return zfc_decode_root_hex(zfc_text(input, key, ""), out, true);
}

static bool zfc_build_forecast_roots(const struct json_value *input,
                                     const char *domain, uint8_t pred_op,
                                     int64_t threshold,
                                     struct vcs_zcode_forecast_v1 *f)
{
    return vcs_zcode_forecast_question_root(domain, pred_op, threshold, NULL,
                                            NULL, f->resolved_basis_root) ==
            VCS_ZCODE_FORECAST_OK &&
        zfc_parse_optional_root(input, "focus_root", f->focus_root) &&
        zfc_parse_optional_root(input, "story_graph_root",
                                f->story_graph_root) &&
        zfc_parse_optional_root(input, "attention_bid_root",
                                f->attention_bid_root);
}

static bool zfc_fill_forecast_scalars(const struct json_value *input,
                                      uint8_t def_subj,
                                      struct vcs_zcode_forecast_v1 *f,
                                      int64_t *threshold_out)
{
    int64_t prob_bp = -1, horizon = 0, created = 0, sk = def_subj;
    bool has_prob = false, has_hor = false, has_cr = false;
    *threshold_out = 0;
    unsigned ok = 1u;
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "prob_bp", 0, VCS_ZCODE_FORECAST_PROB_BP_MAX,
        &has_prob, &prob_bp);
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "horizon_unix", 1, INT64_MAX, &has_hor, &horizon);
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "created_unix", 1, INT64_MAX, &has_cr, &created);
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "threshold", INT64_MIN, INT64_MAX, NULL, threshold_out);
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "subject_kind", VCS_ZCODE_FORECAST_SUBJECT_CLAIM,
        VCS_ZCODE_FORECAST_SUBJECT_BUILD_GATE, NULL, &sk);
    if (!ok || !has_prob || !has_hor) return false;
    if (!has_cr) created = (int64_t)platform_time_wall_unix();
    vcs_zcode_forecast_init(f);
    f->subject_kind = (uint8_t)sk;
    f->prob_bp = (uint16_t)prob_bp;
    f->created_unix = created;
    f->horizon_unix = horizon;
    return true;
}

static bool zfc_build_forecast(const struct json_value *input,
                               const char *workspace, const char *domain,
                               struct vcs_zcode_forecast_v1 *f,
                               struct zcl_command_reply *reply)
{
    enum vcs_zcode_forecast_domain dkind = VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN;
    uint8_t def_subj = 0, pred_op = 0;
    if (!vcs_zcode_forecast_domain_parse(domain, &dkind, &def_subj, &pred_op)) {
        zfc_fail(reply, "FORECAST_DOMAIN_INVALID", "validate",
                 "domain must be one of the 5 supported forecast domains");
        return false;
    }
    int64_t threshold = 0;
    if (!zfc_fill_forecast_scalars(input, def_subj, f, &threshold)) {
        zfc_fail(reply, "FORECAST_SCALARS_INVALID", "validate",
                 "prob_bp (0..10000) and positive horizon_unix are required");
        return false;
    }
    if (!zfc_parse_subject(input, workspace, f->created_unix, f->subject_kind,
                           f->subject_root)) {
        zfc_fail(reply, "FORECAST_SUBJECT_INVALID", "validate",
                 "subject_root, submitted_tip, or resolvable work is required");
        return false;
    }
    if (!zfc_build_forecast_roots(input, domain, pred_op, threshold, f)) {
        zfc_fail(reply, "FORECAST_ROOTS_INVALID", "validate",
                 "optional focus/story/bid roots must be 64 lowercase hex");
        return false;
    }
    const char *pred = zfc_text(input, "predictor_id", "");
    size_t plen = strlen(pred);
    if (plen == 0 || plen >= sizeof(f->predictor_id)) {
        zfc_fail(reply, "FORECAST_PREDICTOR_INVALID", "validate",
                 "predictor_id must be 1..63 ASCII slug bytes");
        return false;
    }
    memcpy(f->predictor_id, pred, plen);
    if (vcs_zcode_forecast_set_rationale(f, zfc_text(input, "rationale", "")) !=
            VCS_ZCODE_FORECAST_OK ||
        vcs_zcode_forecast_validate(f) != VCS_ZCODE_FORECAST_OK) {
        zfc_fail(reply, "FORECAST_INVALID", "validate",
                 "forecast failed structural or temporal validation");
        return false;
    }
    return true;
}

static bool zfc_parse_evidence_roots(const struct json_value *arr,
                                     struct vcs_zcode_forecast_provenance_v1 *p)
{
    if (!arr || arr->type != JSON_ARR) return false;
    size_t n = json_size(arr);
    if (n == 0 || n > VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE) return false;
    uint8_t roots[VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE][32];
    for (size_t i = 0; i < n; i++) {
        const struct json_value *it = json_at(arr, i);
        const char *s = it && it->type == JSON_STR ? json_get_str(it) : NULL;
        if (!zfc_decode_root_hex(s, roots[i], false)) return false;
    }
    uint16_t uniq = 0;
    if (vcs_zcode_forecast_evidence_set_root(
            roots, n, p->evidence_set_root, &uniq) != VCS_ZCODE_FORECAST_OK ||
        uniq == 0)
        return false;
    p->evidence_root_count = uniq;
    p->observed_mask |= VCS_ZCODE_FORECAST_PROV_OBS_EVIDENCE;
    return true;
}

static bool zfc_has_any_provenance_key(const struct json_value *input)
{
    static const char *const keys[] = {
        "context_digest", "model_family", "host_id", "parent_lineage_id",
        "evidence_roots", "prompt_tokens", "completion_tokens",
        "forecast_latency_ms",
    };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (json_get(input, keys[i]) != NULL) return true;
    return false;
}

static bool zfc_prov_metrics(const struct json_value *input,
                             struct vcs_zcode_forecast_provenance_v1 *p)
{
    int64_t ptok = 0, ctok = 0, lat = 0;
    bool has_pt = false, has_ct = false, has_lat = false;
    unsigned ok = 1u;
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "prompt_tokens", 0, UINT32_MAX, &has_pt, &ptok);
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "completion_tokens", 0, UINT32_MAX, &has_ct, &ctok);
    ok &= (unsigned)zfc_opt_i64_checked(
        input, "forecast_latency_ms", 0, UINT32_MAX, &has_lat, &lat);
    if (!ok) return false;
    if (has_pt || has_ct) {
        p->observed_mask |= VCS_ZCODE_FORECAST_PROV_OBS_TOKENS;
        p->prompt_tokens = (uint32_t)ptok;
        p->completion_tokens = (uint32_t)ctok;
    }
    if (has_lat) {
        p->observed_mask |= VCS_ZCODE_FORECAST_PROV_OBS_LATENCY;
        p->forecast_latency_ms = (uint32_t)lat;
    }
    return true;
}

static bool zfc_build_provenance(const struct json_value *input,
                                 const uint8_t forecast_root[32],
                                 bool *has_prov_out,
                                 struct vcs_zcode_forecast_provenance_v1 *p)
{
    *has_prov_out = false;
    if (!zfc_has_any_provenance_key(input)) return true;

    vcs_zcode_forecast_provenance_init(p);
    memcpy(p->forecast_root, forecast_root, 32);
    if (!zfc_parse_optional_root(input, "context_digest", p->context_digest) ||
        !zfc_parse_optional_root(input, "host_id", p->host_id) ||
        !zfc_parse_optional_root(input, "parent_lineage_id",
                                 p->parent_lineage_id))
        return false;
    const char *mod = zfc_text(input, "model_family", "");
    if (mod[0]) {
        size_t mlen = strlen(mod);
        if (mlen >= sizeof(p->model_family)) return false;
        memcpy(p->model_family, mod, mlen);
    }
    const struct json_value *ev = json_get(input, "evidence_roots");
    if (ev && !zfc_parse_evidence_roots(ev, p)) return false;
    if (!zfc_prov_metrics(input, p)) return false;
    if (vcs_zcode_forecast_provenance_validate(p) != VCS_ZCODE_FORECAST_OK)
        return false;
    *has_prov_out = true;
    return true;
}

static bool zfc_render_forecast_reply(struct zcl_command_reply *reply,
                                      const char *domain,
                                      const struct vcs_zcode_forecast_v1 *f,
                                      const uint8_t forecast_root[32],
                                      bool has_prov,
                                      const uint8_t prov_root[32])
{
    unsigned ok = 1u;
    ok &= (unsigned)zfc_push_opt_root(&reply->data, "forecast_root", true,
                                      forecast_root);
    ok &= (unsigned)zfc_push_opt_root(&reply->data, "provenance_root",
                                      has_prov, prov_root);
    ok &= (unsigned)json_push_kv_str(&reply->data, "domain", domain);
    ok &= (unsigned)zfc_push_opt_root(&reply->data, "subject_root", true,
                                      f->subject_root);
    ok &= (unsigned)zfc_push_opt_root(&reply->data, "resolved_basis_root", true,
                                      f->resolved_basis_root);
    ok &= (unsigned)json_push_kv_int(&reply->data, "prob_bp", f->prob_bp);
    ok &= (unsigned)json_push_kv_int(&reply->data, "created_unix",
                                     f->created_unix);
    ok &= (unsigned)json_push_kv_int(&reply->data, "horizon_unix",
                                     f->horizon_unix);
    ok &= (unsigned)json_push_kv_bool(&reply->data, "persisted", true);
    ok &= (unsigned)zfc_push_advisory_flags(&reply->data, true);
    return ok != 0u;
}

void zcl_native_handle_zcode_focus_forecast(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply) return;
    const char *workspace = zfc_text(request->input, "workspace", "");
    const char *domain = zfc_text(request->input, "domain", "");
    if (!workspace[0]) {
        zfc_fail(reply, "FORECAST_WORKSPACE_REQUIRED", "validate",
                 "workspace path is required");
        return;
    }
    struct vcs_zcode_forecast_v1 forecast;
    if (!zfc_build_forecast(request->input, workspace, domain, &forecast, reply))
        return;

    uint8_t forecast_root[32], prov_root[32] = {0};
    if (vcs_zcode_forecast_root(&forecast, forecast_root) !=
        VCS_ZCODE_FORECAST_OK) {
        zfc_fail(reply, "FORECAST_ROOT_FAILED", "validate",
                 "forecast root derivation failed");
        return;
    }

    bool has_prov = false;
    struct vcs_zcode_forecast_provenance_v1 prov;
    if (!zfc_build_provenance(request->input, forecast_root, &has_prov, &prov)) {
        zfc_fail(reply, "FORECAST_PROVENANCE_INVALID", "validate",
                 "provenance fields failed structural validation");
        return;
    }
    if (vcs_zcode_forecast_store(workspace, &forecast, forecast_root) !=
        VCS_ZCODE_FORECAST_OK) {
        zfc_fail(reply, "FORECAST_STORE_FAILED", "persist",
                 "zcl.forecast.v1 CAS store or readback verification failed");
        return;
    }
    if (has_prov && vcs_zcode_forecast_provenance_store(
            workspace, &prov, prov_root) != VCS_ZCODE_FORECAST_OK) {
        zfc_fail(reply, "FORECAST_PROVENANCE_STORE_FAILED", "persist",
                 "zcl.forecast.provenance.v1 CAS store failed");
        return;
    }
    if (!zfc_render_forecast_reply(reply, domain, &forecast, forecast_root,
                                   has_prov, prov_root))
        zfc_fail(reply, "FORECAST_OUTPUT_FAILED", "render",
                 "forecast reply could not be rendered");
}

/* ── zcode.focus.calibrate ─────────────────────────────────────────────── */

struct zfc_cal_filter {
    bool has_subject;
    uint8_t subject_root[32];
    bool has_work_alt;
    uint8_t work_alt_root[32];
    bool has_basis;
    uint8_t basis_root[32];
    const char *predictor_id;
};

static bool zfc_filter_matches(
    const struct zfc_cal_filter *flt,
    const struct vcs_zcode_forecast_v1 *f)
{
    if (flt->has_subject) {
        bool m = memcmp(f->subject_root, flt->subject_root, 32) == 0 ||
            (flt->has_work_alt &&
             memcmp(f->subject_root, flt->work_alt_root, 32) == 0);
        if (!m) return false;
    }
    if (flt->has_basis &&
        memcmp(f->resolved_basis_root, flt->basis_root, 32) != 0)
        return false;
    if (flt->predictor_id && flt->predictor_id[0] &&
        strcmp(f->predictor_id, flt->predictor_id) != 0)
        return false;
    return true;
}

static const struct vcs_zcode_forecast_outcome_record_v1 *zfc_find_outcome(
    const struct vcs_zcode_forecast_outcome_feed_v1 *feed,
    const uint8_t forecast_root[32],
    const struct vcs_zcode_forecast_v1 *f)
{
    for (size_t i = 0; i < feed->outcome_count; i++) {
        const struct vcs_zcode_forecast_outcome_record_v1 *r =
            &feed->outcomes[i];
        if (r->has_forecast_root) {
            if (memcmp(r->outcome.forecast_root, forecast_root, 32) == 0)
                return r;
        } else if (memcmp(r->outcome.subject_root, f->subject_root, 32) == 0 &&
                   memcmp(r->outcome.resolved_basis_root,
                          f->resolved_basis_root, 32) == 0) {
            return r;
        }
    }
    return NULL;
}

static uint32_t zfc_median_u32(uint32_t *vals, size_t n)
{
    for (size_t i = 1; i < n; i++) {
        uint32_t v = vals[i];
        size_t j = i;
        while (j > 0 && vals[j - 1u] > v) {
            vals[j] = vals[j - 1u];
            j--;
        }
        vals[j] = v;
    }
    return vals[n / 2u];
}

static bool zfc_push_bucket_row(struct json_value *buckets, size_t idx,
                                const struct vcs_zcode_forecast_bucket_v1 *b)
{
    struct json_value row;
    json_init(&row); json_set_object(&row);
    unsigned ok = 1u;
    ok &= (unsigned)json_push_kv_int(&row, "decile", (int64_t)idx);
    ok &= (unsigned)json_push_kv_int(&row, "count", (int64_t)b->count);
    ok &= (unsigned)json_push_kv_int(&row, "mean_prob_bp", b->mean_prob_bp);
    ok &= (unsigned)json_push_kv_int(&row, "empirical_rate_bp",
                                     b->empirical_rate_bp);
    ok &= (unsigned)json_push_kv_int(&row, "mean_brier_e8",
                                     (int64_t)b->mean_brier_e8);
    ok &= (unsigned)json_push_kv_int(&row, "mean_log_mnat", b->mean_log_mnat);
    if (ok) ok &= (unsigned)json_push_back(buckets, &row);
    json_free(&row);
    return ok != 0u;
}

static bool zfc_push_calibration(
    struct json_value *data,
    const struct vcs_zcode_forecast_calibration_v1 *cal)
{
    struct json_value obj, buckets;
    json_init(&obj); json_set_object(&obj);
    json_init(&buckets); json_set_array(&buckets);
    unsigned ok = 1u;
    for (size_t i = 0; ok && i < VCS_ZCODE_FORECAST_DECILE_BUCKETS; i++)
        ok &= (unsigned)zfc_push_bucket_row(&buckets, i, &cal->buckets[i]);
    ok &= (unsigned)json_push_kv_int(&obj, "total_inputs",
                                     (int64_t)cal->total_inputs);
    ok &= (unsigned)json_push_kv_int(&obj, "scored_count",
                                     (int64_t)cal->scored_count);
    ok &= (unsigned)json_push_kv_int(&obj, "unresolved_count",
                                     (int64_t)cal->unresolved_count);
    ok &= (unsigned)json_push_kv_int(&obj, "rejected_post_hoc_count",
                                     (int64_t)cal->rejected_post_hoc_count);
    ok &= (unsigned)json_push_kv_int(&obj, "rejected_expired_count",
                                     (int64_t)cal->rejected_expired_count);
    ok &= (unsigned)json_push_kv_int(&obj, "rejected_invalid_count",
                                     (int64_t)cal->rejected_invalid_count);
    ok &= (unsigned)json_push_kv_int(&obj, "mean_brier_e8",
                                     (int64_t)cal->mean_brier_e8);
    ok &= (unsigned)json_push_kv_int(&obj, "mean_log_mnat", cal->mean_log_mnat);
    ok &= (unsigned)json_push_kv_int(&obj, "ece_bp", cal->ece_bp);
    ok &= (unsigned)json_push_kv(&obj, "buckets", &buckets);
    if (ok) ok &= (unsigned)json_push_kv(data, "calibration", &obj);
    json_free(&buckets);
    json_free(&obj);
    return ok != 0u;
}

static bool zfc_push_correlation(
    struct json_value *data,
    const struct vcs_zcode_forecast_ensemble_v1 *ens)
{
    struct json_value obj;
    json_init(&obj); json_set_object(&obj);
    unsigned ok = 1u;
    ok &= (unsigned)json_push_kv_int(&obj, "raw_count", ens->raw_count);
    ok &= (unsigned)json_push_kv_int(&obj, "cluster_count", ens->cluster_count);
    ok &= (unsigned)json_push_kv_int(&obj, "unattested_count",
                                     ens->unattested_count);
    ok &= (unsigned)json_push_kv_int(&obj, "n_eff_bp", ens->n_eff_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "weighted_prob_bp",
                                     ens->weighted_prob_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "raw_mean_prob_bp",
                                     ens->raw_mean_prob_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "echo_shift_bp", ens->echo_shift_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "stdev_bp", ens->stdev_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "raw_stdev_bp", ens->raw_stdev_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "iqr_bp", ens->iqr_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "cluster_iqr_bp",
                                     ens->cluster_iqr_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "evidence_coverage_bp",
                                     ens->evidence_coverage_bp);
    ok &= (unsigned)json_push_kv_int(&obj, "distinct_evidence_roots",
                                     ens->distinct_evidence_roots);
    if (ok) ok &= (unsigned)json_push_kv(data, "correlation", &obj);
    json_free(&obj);
    return ok != 0u;
}

static bool zfc_push_baselines(
    struct json_value *data,
    const struct vcs_zcode_forecast_baseline_eval_v1 *ev)
{
    struct json_value obj;
    json_init(&obj); json_set_object(&obj);
    unsigned ok = 1u;
    ok &= (unsigned)json_push_kv_int(&obj, "window_n", ev->window_n);
    ok &= (unsigned)json_push_kv_int(&obj, "min_samples", ev->min_samples);
    ok &= (unsigned)json_push_kv_bool(&obj, "h0_available", ev->h0_available);
    ok &= (unsigned)json_push_kv_int(&obj, "matched_count",
                                     (int64_t)ev->matched_count);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "h0_prob_bp", ev->h0_available,
                                     ev->h0_prob_bp);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "h0_mean_brier_e8", ev->h0_available,
                                     (int64_t)ev->h0_mean_brier_e8);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "h0_mean_log_mnat", ev->h0_available,
                                     ev->h0_mean_log_mnat);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "bss_bp", ev->bss_available,
                                     ev->bss_bp);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "lss_mnat_delta", ev->lss_available,
                                     ev->lss_mnat_delta);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "lss_mnat_delta_trimmed1",
                                     ev->trimmed1_available,
                                     ev->lss_mnat_delta_trimmed1);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "bootstrap_bss_ci95_lo_bp",
                                     ev->bootstrap_ci_available,
                                     ev->bootstrap_bss_ci95_lo_bp);
    if (ok) ok &= (unsigned)json_push_kv(data, "baselines", &obj);
    json_free(&obj);
    return ok != 0u;
}

static bool zfc_push_overhead(struct json_value *data, size_t fc_count,
                              size_t prov_count, bool has_tok,
                              uint64_t total_tok, bool has_lat,
                              uint32_t median_lat)
{
    struct json_value obj;
    json_init(&obj); json_set_object(&obj);
    uint64_t cas_bytes = fc_count * VCS_ZCODE_FORECAST_WIRE_BYTES +
        prov_count * VCS_ZCODE_FORECAST_PROVENANCE_WIRE_BYTES;
    unsigned ok = 1u;
    ok &= (unsigned)json_push_kv_int(&obj, "forecast_count", (int64_t)fc_count);
    ok &= (unsigned)json_push_kv_int(&obj, "provenance_count",
                                     (int64_t)prov_count);
    ok &= (unsigned)json_push_kv_int(&obj, "cas_bytes", (int64_t)cas_bytes);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "observed_tokens", has_tok,
                                     (int64_t)total_tok);
    ok &= (unsigned)zfc_push_opt_i64(&obj, "median_latency_ms", has_lat,
                                     median_lat);
    if (ok) ok &= (unsigned)json_push_kv(data, "overhead", &obj);
    json_free(&obj);
    return ok != 0u;
}

static bool zfc_parse_cal_filter(const struct json_value *input,
                                 const char *workspace, int64_t now_unix,
                                 int64_t threshold,
                                 struct zfc_cal_filter *flt,
                                 struct zcl_command_reply *reply)
{
    memset(flt, 0, sizeof(*flt));
    const char *subj = zfc_text(input, "subject_root", "");
    const char *work = zfc_text(input, "work", "");
    const char *domain = zfc_text(input, "domain", "");
    flt->predictor_id = zfc_text(input, "predictor_id", "");

    if (subj[0]) {
        if (!zfc_decode_root_hex(subj, flt->subject_root, false)) {
            zfc_fail(reply, "CALIBRATE_SUBJECT_INVALID", "validate",
                     "subject_root must be 64 lowercase hex");
            return false;
        }
        flt->has_subject = true;
    } else if (work[0]) {
        uint8_t tr[32], cr[32];
        if (!zfc_resolve_work_roots(workspace, work, now_unix, tr, cr)) {
            zfc_fail(reply, "CALIBRATE_WORK_UNKNOWN", "resolve",
                     "work id could not be uniquely resolved in workspace CAS");
            return false;
        }
        memcpy(flt->subject_root, tr, 32);
        flt->has_subject = true;
        if (zcl_bytes_any_set(cr, 32)) {
            memcpy(flt->work_alt_root, cr, 32);
            flt->has_work_alt = true;
        }
    }
    if (domain[0]) {
        enum vcs_zcode_forecast_domain dk = VCS_ZCODE_FORECAST_DOMAIN_UNKNOWN;
        uint8_t op = 0;
        if (!vcs_zcode_forecast_domain_parse(domain, &dk, NULL, &op) ||
            vcs_zcode_forecast_question_root(domain, op, threshold, NULL, NULL,
                                             flt->basis_root) !=
                VCS_ZCODE_FORECAST_OK) {
            zfc_fail(reply, "CALIBRATE_DOMAIN_INVALID", "validate",
                     "domain must be one of the 5 supported forecast domains");
            return false;
        }
        flt->has_basis = true;
    }
    return true;
}

struct zfc_cal_accum {
    struct vcs_zcode_forecast_calibration_v1 cal;
    struct vcs_zcode_forecast_ensemble_v1 ens;
    struct vcs_zcode_forecast_baseline_eval_v1 base_eval;
    size_t matched_forecasts;
    size_t matched_provs;
    bool has_tokens;
    uint64_t total_tokens;
    bool has_latency;
    uint32_t median_latency;
};

static void zfc_note_provenance(
    struct zfc_cal_accum *acc,
    const struct vcs_zcode_forecast_index_provenance_entry *pe,
    uint32_t *lats, size_t *lat_count)
{
    if (!pe) return;
    acc->matched_provs++;
    if (pe->provenance.observed_mask & VCS_ZCODE_FORECAST_PROV_OBS_TOKENS) {
        acc->has_tokens = true;
        acc->total_tokens += (uint64_t)pe->provenance.prompt_tokens +
            (uint64_t)pe->provenance.completion_tokens;
    }
    if (pe->provenance.observed_mask & VCS_ZCODE_FORECAST_PROV_OBS_LATENCY)
        lats[(*lat_count)++] = pe->provenance.forecast_latency_ms;
}

static void zfc_maybe_add_ensemble(
    struct vcs_zcode_forecast_ensemble_item_v1 *ens_items, size_t *ens_count,
    const struct vcs_zcode_forecast_v1 *f,
    const struct vcs_zcode_forecast_index_provenance_entry *pe)
{
    if (*ens_count >= VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE) return;
    if (*ens_count > 0 &&
        (memcmp(f->subject_root, ens_items[0].forecast.subject_root, 32) != 0 ||
         memcmp(f->resolved_basis_root,
                ens_items[0].forecast.resolved_basis_root, 32) != 0))
        return;
    ens_items[*ens_count].forecast = *f;
    if (pe) {
        ens_items[*ens_count].has_provenance = true;
        ens_items[*ens_count].provenance = pe->provenance;
    }
    (*ens_count)++;
}

static void zfc_fold_one_outcome(
    struct zfc_cal_accum *acc,
    const struct vcs_zcode_forecast_index_forecast_entry *fe,
    const struct vcs_zcode_forecast_outcome_feed_v1 *feed,
    uint32_t window_n,
    struct vcs_zcode_forecast_skill_item_v1 *skills, size_t *skill_count)
{
    const struct vcs_zcode_forecast_outcome_record_v1 *rec =
        zfc_find_outcome(feed, fe->forecast_root, &fe->forecast);
    if (!rec) {
        acc->cal.total_inputs++;
        acc->cal.unresolved_count++;
        return;
    }
    struct vcs_zcode_forecast_outcome_v1 bound = rec->outcome;
    memcpy(bound.forecast_root, fe->forecast_root, 32);
    if (bound.outcome != VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED) {
        enum vcs_zcode_forecast_error ea = vcs_zcode_forecast_check_ex_ante(
            &fe->forecast, rec->event_start_unix, bound.resolved_unix);
        if (ea == VCS_ZCODE_FORECAST_POST_HOC) {
            acc->cal.total_inputs++;
            acc->cal.rejected_post_hoc_count++;
            return;
        }
        if (ea == VCS_ZCODE_FORECAST_TIMESTAMP) {
            acc->cal.total_inputs++;
            acc->cal.rejected_invalid_count++;
            return;
        }
    }
    if (vcs_zcode_forecast_calibration_add(&acc->cal, &fe->forecast, &bound) !=
        VCS_ZCODE_FORECAST_OK)
        return;
    struct vcs_zcode_forecast_baseline_h0_v1 h0;
    vcs_zcode_forecast_baseline_h0_compute(
        feed->history, feed->history_count, feed->history_capped,
        feed->history_omitted_rows, fe->forecast.created_unix,
        window_n, VCS_ZCODE_FORECAST_BASELINE_MIN_SAMPLES, &h0);
    skills[(*skill_count)++] = (struct vcs_zcode_forecast_skill_item_v1){
        .model_prob_bp = fe->forecast.prob_bp,
        .h0_prob_bp = h0.prob_bp,
        .h0_available = h0.available,
        .outcome_true = (bound.outcome == VCS_ZCODE_FORECAST_OUTCOME_TRUE),
    };
}

static bool zfc_run_calibration(
    struct zcl_command_reply *reply,
    const struct vcs_zcode_forecast_index *idx,
    const struct vcs_zcode_forecast_outcome_feed_v1 *feed,
    const struct zfc_cal_filter *flt, uint32_t window_n,
    struct zfc_cal_accum *acc)
{
    memset(acc, 0, sizeof(*acc));
    vcs_zcode_forecast_calibration_init(&acc->cal);
    acc->ens.advisory_only = true;
    acc->base_eval.advisory_only = true;
    acc->base_eval.window_n = window_n;
    acc->base_eval.min_samples = VCS_ZCODE_FORECAST_BASELINE_MIN_SAMPLES;

    size_t total_fc = vcs_zcode_forecast_index_forecast_count(idx);
    size_t skill_cap = total_fc > 0 ? total_fc : 1u;
    struct vcs_zcode_forecast_ensemble_item_v1 *ens_items = zcl_reply_alloc(
        reply, VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE * sizeof(*ens_items),
        "zfc_ens_items");
    struct vcs_zcode_forecast_skill_item_v1 *skills = zcl_reply_alloc(
        reply, skill_cap * sizeof(*skills), "zfc_skills");
    uint32_t *lats = zcl_reply_alloc(
        reply, skill_cap * sizeof(*lats), "zfc_lats");
    if (!ens_items || !skills || !lats) return false;

    size_t ens_count = 0, skill_count = 0, lat_count = 0;
    for (size_t i = 0; i < total_fc; i++) {
        const struct vcs_zcode_forecast_index_forecast_entry *fe =
            vcs_zcode_forecast_index_forecast_at(idx, i);
        if (!zfc_filter_matches(flt, &fe->forecast)) continue;
        acc->matched_forecasts++;
        const struct vcs_zcode_forecast_index_provenance_entry *pe =
            vcs_zcode_forecast_index_find_provenance(idx, fe->forecast_root);
        zfc_note_provenance(acc, pe, lats, &lat_count);
        zfc_maybe_add_ensemble(ens_items, &ens_count, &fe->forecast, pe);
        zfc_fold_one_outcome(acc, fe, feed, window_n, skills, &skill_count);
    }
    (void)vcs_zcode_forecast_calibration_finalize(&acc->cal);
    if (ens_count > 0)
        (void)vcs_zcode_forecast_ensemble_compute(ens_items, ens_count,
                                                  &acc->ens);
    (void)vcs_zcode_forecast_baseline_evaluate(
        skills, skill_count, window_n,
        VCS_ZCODE_FORECAST_BASELINE_MIN_SAMPLES, 200u, &acc->base_eval);
    if (lat_count > 0) {
        acc->has_latency = true;
        acc->median_latency = zfc_median_u32(lats, lat_count);
    }
    return true;
}

static bool zfc_render_calibrate_reply(struct zcl_command_reply *reply,
                                       const struct zfc_cal_accum *acc)
{
    unsigned ok = 1u;
    ok &= (unsigned)zfc_push_advisory_flags(&reply->data, false);
    ok &= (unsigned)json_push_kv_bool(&reply->data, "stored", false);
    ok &= (unsigned)json_push_kv_str(&reply->data, "authority",
                                     "canonical_zcode_readonly_projection");
    ok &= (unsigned)zfc_push_calibration(&reply->data, &acc->cal);
    ok &= (unsigned)zfc_push_correlation(&reply->data, &acc->ens);
    ok &= (unsigned)zfc_push_baselines(&reply->data, &acc->base_eval);
    ok &= (unsigned)zfc_push_overhead(&reply->data, acc->matched_forecasts,
                                      acc->matched_provs, acc->has_tokens,
                                      acc->total_tokens, acc->has_latency,
                                      acc->median_latency);
    return ok != 0u;
}

void zcl_native_handle_zcode_focus_calibrate(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    if (!request || !reply) return;
    const char *workspace = zfc_text(request->input, "workspace", "");
    if (!workspace[0]) {
        zfc_fail(reply, "CALIBRATE_WORKSPACE_REQUIRED", "validate",
                 "workspace path is required");
        return;
    }
    int64_t threshold = 0, bwin = VCS_ZCODE_FORECAST_BASELINE_DEFAULT_WINDOW;
    int64_t now_unix = 0;
    unsigned sc_ok = 1u;
    sc_ok &= (unsigned)zfc_opt_i64_checked(
        request->input, "threshold", INT64_MIN, INT64_MAX, NULL, &threshold);
    sc_ok &= (unsigned)zfc_opt_i64_checked(
        request->input, "baseline_window", 1,
        VCS_ZCODE_FORECAST_BASELINE_MAX_WINDOW, NULL, &bwin);
    sc_ok &= (unsigned)zfc_opt_i64_checked(
        request->input, "now", 0, INT64_MAX, NULL, &now_unix);
    if (!sc_ok) {
        zfc_fail(reply, "CALIBRATE_SCALARS_INVALID", "validate",
                 "threshold, baseline_window (1..512), and now must be valid integers");
        return;
    }

    struct zfc_cal_filter flt;
    if (!zfc_parse_cal_filter(request->input, workspace, now_unix,
                              threshold, &flt, reply))
        return;

    struct vcs_zcode_forecast_outcome_feed_v1 feed;
    memset(&feed, 0, sizeof(feed));
    const char *outcomes_path = zfc_text(request->input, "outcomes", "");
    if (outcomes_path[0] &&
        !vcs_zcode_forecast_outcome_feed_load_jsonl(
            outcomes_path, zfc_text(request->input, "domain", ""),
            threshold, &feed)) {
        zfc_fail(reply, "CALIBRATE_OUTCOMES_UNREADABLE", "read",
                 "outcomes JSONL feed could not be read");
        return;
    }

    struct vcs_zcode_forecast_index *idx =
        vcs_zcode_forecast_index_build(workspace);
    if (!idx) {
        vcs_zcode_forecast_outcome_feed_free(&feed);
        zfc_fail(reply, "CALIBRATE_INDEX_FAILED", "read",
                 "workspace CAS forecast index could not be built");
        return;
    }

    struct zfc_cal_accum acc;
    bool ok = zfc_run_calibration(reply, idx, &feed, &flt, (uint32_t)bwin, &acc);
    vcs_zcode_forecast_index_free(idx);
    vcs_zcode_forecast_outcome_feed_free(&feed);

    if (!ok || !zfc_render_calibrate_reply(reply, &acc))
        zfc_fail(reply, "CALIBRATE_OUTPUT_FAILED", "render",
                 "calibration projection could not be rendered");
}

/* ── Optional read-only StoryGraph advisory_forecasts[] projection ─────── */

static bool zfc_story_forecast_matches(
    const struct vcs_zcode_forecast_v1 *f,
    bool has_task, const uint8_t task_root[32],
    bool has_cand, const uint8_t cand_root[32],
    const uint8_t story_root[32])
{
    if (has_task && memcmp(f->subject_root, task_root, 32) == 0) return true;
    if (has_cand && memcmp(f->subject_root, cand_root, 32) == 0) return true;
    if (zcl_bytes_any_set(story_root, 32) &&
        (memcmp(f->subject_root, story_root, 32) == 0 ||
         memcmp(f->story_graph_root, story_root, 32) == 0))
        return true;
    return false;
}

static bool zfc_story_push_row(
    struct json_value *arr,
    const uint8_t subject_root[32], const uint8_t basis_root[32],
    const struct vcs_zcode_forecast_ensemble_v1 *ens)
{
    struct json_value row;
    json_init(&row); json_set_object(&row);
    unsigned ok = 1u;
    ok &= (unsigned)zfc_push_opt_root(&row, "subject_root", true, subject_root);
    ok &= (unsigned)zfc_push_opt_root(&row, "resolved_basis_root", true,
                                      basis_root);
    ok &= (unsigned)json_push_kv_int(&row, "weighted_prob_bp",
                                     ens->weighted_prob_bp);
    ok &= (unsigned)json_push_kv_int(&row, "raw_mean_prob_bp",
                                     ens->raw_mean_prob_bp);
    ok &= (unsigned)json_push_kv_int(&row, "n_eff_bp", ens->n_eff_bp);
    ok &= (unsigned)json_push_kv_int(&row, "raw_count", ens->raw_count);
    ok &= (unsigned)json_push_kv_int(&row, "cluster_count", ens->cluster_count);
    ok &= (unsigned)json_push_kv_int(&row, "unattested_count",
                                     ens->unattested_count);
    ok &= (unsigned)json_push_kv_int(&row, "echo_shift_bp", ens->echo_shift_bp);
    ok &= (unsigned)json_push_kv_int(&row, "iqr_bp", ens->iqr_bp);
    ok &= (unsigned)json_push_kv_int(&row, "cluster_iqr_bp",
                                     ens->cluster_iqr_bp);
    ok &= (unsigned)json_push_kv_int(&row, "evidence_coverage_bp",
                                     ens->evidence_coverage_bp);
    ok &= (unsigned)json_push_kv_int(&row, "distinct_evidence_roots",
                                     ens->distinct_evidence_roots);
    ok &= (unsigned)zfc_push_advisory_flags(&row, false);
    if (ok) ok &= (unsigned)json_push_back(arr, &row);
    json_free(&row);
    return ok != 0u;
}

static size_t zfc_story_collect_questions(
    const struct vcs_zcode_forecast_index *idx,
    bool has_task, const uint8_t task_root[32],
    bool has_cand, const uint8_t cand_root[32],
    const uint8_t story_root[32],
    uint8_t q_subj[ZFC_STORY_MAX_QUESTIONS][32],
    uint8_t q_basis[ZFC_STORY_MAX_QUESTIONS][32])
{
    size_t q_count = 0;
    size_t total = vcs_zcode_forecast_index_forecast_count(idx);
    for (size_t i = 0; i < total && q_count < ZFC_STORY_MAX_QUESTIONS; i++) {
        const struct vcs_zcode_forecast_index_forecast_entry *fe =
            vcs_zcode_forecast_index_forecast_at(idx, i);
        if (!zfc_story_forecast_matches(&fe->forecast, has_task, task_root,
                                        has_cand, cand_root, story_root))
            continue;
        bool seen = false;
        for (size_t q = 0; q < q_count; q++) {
            if (memcmp(q_subj[q], fe->forecast.subject_root, 32) == 0 &&
                memcmp(q_basis[q], fe->forecast.resolved_basis_root, 32) == 0)
                seen = true;
        }
        if (!seen) {
            memcpy(q_subj[q_count], fe->forecast.subject_root, 32);
            memcpy(q_basis[q_count], fe->forecast.resolved_basis_root, 32);
            q_count++;
        }
    }
    return q_count;
}

static size_t zfc_story_gather_group(
    const struct vcs_zcode_forecast_index *idx,
    const uint8_t subj[32], const uint8_t basis[32],
    struct vcs_zcode_forecast_ensemble_item_v1 *items)
{
    size_t n = 0, total = vcs_zcode_forecast_index_forecast_count(idx);
    memset(items, 0, VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE * sizeof(*items));
    for (size_t i = 0; i < total &&
         n < VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE; i++) {
        const struct vcs_zcode_forecast_index_forecast_entry *fe =
            vcs_zcode_forecast_index_forecast_at(idx, i);
        if (memcmp(fe->forecast.subject_root, subj, 32) != 0 ||
            memcmp(fe->forecast.resolved_basis_root, basis, 32) != 0)
            continue;
        items[n].forecast = fe->forecast;
        const struct vcs_zcode_forecast_index_provenance_entry *pe =
            vcs_zcode_forecast_index_find_provenance(idx, fe->forecast_root);
        if (pe) {
            items[n].has_provenance = true;
            items[n].provenance = pe->provenance;
        }
        n++;
    }
    return n;
}

bool story_push_advisory_forecasts(
    const char *workspace, const struct story_loaded_work *loaded,
    struct zcl_command_reply *reply)
{
    if (!loaded || !reply) return false;
    struct json_value arr;
    json_init(&arr); json_set_array(&arr);
    if (!workspace || !workspace[0]) {
        bool empty_ok = json_push_kv(&reply->data, "advisory_forecasts", &arr);
        json_free(&arr);
        return empty_ok;
    }

    uint8_t task_root[32], cand_root[32];
    bool has_task = zfc_decode_root_hex(loaded->task_root, task_root, false);
    bool has_cand = zfc_decode_root_hex(loaded->candidate_root, cand_root, false);

    struct vcs_zcode_forecast_index *idx =
        vcs_zcode_forecast_index_build(workspace);
    if (!idx) {
        json_free(&arr);
        return false;
    }

    uint8_t q_subj[ZFC_STORY_MAX_QUESTIONS][32];
    uint8_t q_basis[ZFC_STORY_MAX_QUESTIONS][32];
    size_t q_count = zfc_story_collect_questions(
        idx, has_task, task_root, has_cand, cand_root,
        loaded->show.story_root, q_subj, q_basis);

    struct vcs_zcode_forecast_ensemble_item_v1 *items = zcl_reply_alloc(
        reply, VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE * sizeof(*items),
        "story_fc_items");
    bool ok = (items != NULL);
    for (size_t q = 0; ok && q < q_count; q++) {
        size_t n = zfc_story_gather_group(idx, q_subj[q], q_basis[q], items);
        struct vcs_zcode_forecast_ensemble_v1 ens;
        if (n > 0 && vcs_zcode_forecast_ensemble_compute(items, n, &ens) ==
            VCS_ZCODE_FORECAST_OK)
            ok = zfc_story_push_row(&arr, q_subj[q], q_basis[q], &ens);
    }
    vcs_zcode_forecast_index_free(idx);
    ok = ok && json_push_kv(&reply->data, "advisory_forecasts", &arr);
    json_free(&arr);
    return ok;
}

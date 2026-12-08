/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse and emit the volunteer contribution JSON schemas. */
#include "command/native_contrib_schema.h"
#include "command/native_contrib_schema_priv.h"
#include "command/native_dev_intake_contrib.h"

#include <stdint.h>
#include <string.h>

static const char k_card[] = "abcdefghijklmnopqrstuvwxyz0123456789-";
static const char k_group[] = "abcdefghijklmnopqrstuvwxyz0123456789_";

bool zcl_contrib_path_ok(const char *path)
{
    if (!path || !path_shape(path)) return false;
    if (zcl_dev_intake_contrib_restricted(path)) return false;
    if (path_custody(path)) return false;
    return true;
}

bool zcl_contrib_glob_ok(const char *glob)
{
    size_t n;
    char pre[ZCL_CONTRIB_PATH_MAX + 1];
    if (!glob) return false;
    n = strlen(glob);
    if (n >= 3 && memcmp(glob + n - 3, "/**", 3) == 0) {
        if (n - 3 == 0 || n - 3 > ZCL_CONTRIB_PATH_MAX) return false;
        memcpy(pre, glob, n - 3);
        pre[n - 3] = '\0';
        return path_shape(pre) && !strchr(pre, '*');
    }
    return path_shape(glob) && !strchr(glob, '*');
}

static const char *const k_job_keys[] = {
    "card_id", "area", "difficulty", "base_commit", "owned_paths",
    "test_group", "offload_ok", "lease_ttl_s", "max_attempts", "est_tokens",
    "reserved_for", "summary", "focus_ranges", "expires_at"
};

static bool job_ids(const struct json_value *obj, struct zcl_contrib_job *j,
                    char *err, size_t cap)
{
    int area = 0;
    int diff = 0;
    const struct json_value *summary;
    if (!cs_token(obj, "card_id", j->card_id, sizeof j->card_id, 3, 64,
                  k_card, err, cap, "bad_card_id"))
        return false;
    if (!cs_enum(obj, "area", k_areas, ZCL_CONTRIB_AREA_COUNT, &area,
                 err, cap, "bad_area"))
        return false;
    j->area = (enum zcl_contrib_area)area;
    if (!cs_enum(obj, "difficulty", k_diff, ZCL_CONTRIB_DIFF_COUNT, &diff,
                 err, cap, "bad_difficulty"))
        return false;
    j->difficulty = (enum zcl_contrib_difficulty)diff;
    if (!cs_hex(obj, "base_commit", j->base_commit, 40, err, cap,
                "bad_base_commit"))
        return false;
    if (!cs_strs(obj, "owned_paths", &j->owned_paths[0][0],
                 sizeof j->owned_paths[0], 1, ZCL_CONTRIB_PATHS_MAX,
                 &j->owned_path_count, zcl_contrib_path_ok, err, cap,
                 "bad_path"))
        return false;
    if (!cs_token(obj, "test_group", j->test_group, sizeof j->test_group,
                  1, 64, k_group, err, cap, "bad_test_group"))
        return false;
    summary = json_get(obj, "summary");
    if (!summary || summary->type != JSON_STR || !summary->val.s ||
        !cs_span(summary->val.s, 1, ZCL_CONTRIB_SUMMARY_MAX))
        return cs_fail(err, cap, "bad_summary");
    memcpy(j->summary, summary->val.s, strlen(summary->val.s) + 1);
    return cs_strs(obj, "focus_ranges", &j->focus_ranges[0][0],
                   sizeof j->focus_ranges[0], 0, ZCL_CONTRIB_FOCUS_MAX,
                   &j->focus_count, focus_ok, err, cap, "bad_focus");
}

static bool job_limits(const struct json_value *obj, struct zcl_contrib_job *j,
                       char *err, size_t cap)
{
    if (!cs_bool(obj, "offload_ok", &j->offload_ok, err, cap, "bad_offload"))
        return false;
    if (!cs_int(obj, "lease_ttl_s", &j->lease_ttl_s, 300, 3600, err, cap,
                "bad_lease_ttl"))
        return false;
    if (!cs_int(obj, "max_attempts", &j->max_attempts, 1, 5, err, cap,
                "bad_attempts"))
        return false;
    if (!cs_int(obj, "est_tokens", &j->est_tokens, 0, 500000, err, cap,
                "bad_tokens"))
        return false;
    if (!cs_opt_pub(obj, "reserved_for", j->reserved_for, err, cap,
                    "bad_reserved"))
        return false;
    return cs_i64(obj, "expires_at", 1, INT64_MAX, &j->expires_at, err, cap,
                  "bad_expires");
}

bool zcl_contrib_job_parse(const struct json_value *obj,
                           struct zcl_contrib_job *out,
                           char *err, size_t err_cap)
{
    struct zcl_contrib_job tmp;
    if (!out) return cs_fail(err, err_cap, "bad_args");
    memset(out, 0, sizeof *out);
    memset(&tmp, 0, sizeof tmp);
    if (!cs_keys(obj, k_job_keys, sizeof k_job_keys / sizeof k_job_keys[0],
                 err, err_cap))
        return false;
    if (!job_ids(obj, &tmp, err, err_cap)) return false;
    if (!job_limits(obj, &tmp, err, err_cap)) return false;
    *out = tmp;
    if (err && err_cap) err[0] = '\0';
    return true;
}

static bool job_emit_head(struct json_value *o, const struct zcl_contrib_job *j,
                          const char *area, const char *diff)
{
    if (!area || !diff) return false;
    if (j->owned_path_count > ZCL_CONTRIB_PATHS_MAX ||
        j->focus_count > ZCL_CONTRIB_FOCUS_MAX)
        return false;
    if (!json_push_kv_str(o, "card_id", j->card_id)) return false;
    if (!json_push_kv_str(o, "area", area)) return false;
    if (!json_push_kv_str(o, "difficulty", diff)) return false;
    if (!json_push_kv_str(o, "base_commit", j->base_commit)) return false;
    if (!put_list(o, "owned_paths", &j->owned_paths[0][0],
                  sizeof j->owned_paths[0], j->owned_path_count))
        return false;
    return json_push_kv_str(o, "test_group", j->test_group);
}

static bool job_emit_tail(struct json_value *o, const struct zcl_contrib_job *j)
{
    if (!json_push_kv_bool(o, "offload_ok", j->offload_ok)) return false;
    if (!json_push_kv_int(o, "lease_ttl_s", j->lease_ttl_s)) return false;
    if (!json_push_kv_int(o, "max_attempts", j->max_attempts)) return false;
    if (!json_push_kv_int(o, "est_tokens", j->est_tokens)) return false;
    if (!json_push_kv_str(o, "reserved_for", j->reserved_for)) return false;
    if (!json_push_kv_str(o, "summary", j->summary)) return false;
    if (!put_list(o, "focus_ranges", &j->focus_ranges[0][0],
                  sizeof j->focus_ranges[0], j->focus_count))
        return false;
    return json_push_kv_int(o, "expires_at", j->expires_at);
}

bool zcl_contrib_job_to_json(const struct zcl_contrib_job *job,
                             struct json_value *out)
{
    const char *area;
    const char *diff;
    if (!job || !out) return false;
    area = cs_name(job->area, k_areas, ZCL_CONTRIB_AREA_COUNT);
    diff = cs_name(job->difficulty, k_diff, ZCL_CONTRIB_DIFF_COUNT);
    json_set_object(out);
    if (!job_emit_head(out, job, area, diff) || !job_emit_tail(out, job))
        return emit_fail(out);
    return true;
}

static const char *const k_claim_keys[] = {
    "card_id", "need_post_id", "claim_seq", "base_commit", "execution_mode",
    "agent_family", "grant_sha256", "progress_diff_sha256", "lease_until"
};

static bool claim_progress(const struct json_value *obj,
                           struct zcl_contrib_claim *c, char *err, size_t cap)
{
    const struct json_value *v = json_get(obj, "progress_diff_sha256");
    uint8_t raw[32];
    if (!v || v->type != JSON_STR || !v->val.s)
        return cs_fail(err, cap, "bad_progress");
    if (c->claim_seq == 1) {
        if (v->val.s[0]) return cs_fail(err, cap, "bad_progress");
        c->progress_diff_sha256[0] = '\0';
        return true;
    }
    if (c->claim_seq != 2) return cs_fail(err, cap, "bad_claim_seq");
    if (!zcl_hex_decode_lower(v->val.s, raw, 32))
        return cs_fail(err, cap, "bad_progress");
    memcpy(c->progress_diff_sha256, v->val.s, 65);
    return true;
}

static bool claim_fields(const struct json_value *obj,
                         struct zcl_contrib_claim *c, char *err, size_t cap)
{
    int mode = 0;
    if (!cs_token(obj, "card_id", c->card_id, sizeof c->card_id, 3, 64,
                  k_card, err, cap, "bad_card_id"))
        return false;
    if (!cs_hex(obj, "need_post_id", c->need_post_id, 64, err, cap, "bad_need"))
        return false;
    if (!cs_int(obj, "claim_seq", &c->claim_seq, 1, 2, err, cap, "bad_claim_seq"))
        return false;
    if (!cs_hex(obj, "base_commit", c->base_commit, 40, err, cap,
                "bad_base_commit"))
        return false;
    if (!cs_enum(obj, "execution_mode", k_exec, ZCL_CONTRIB_EXEC_COUNT, &mode,
                 err, cap, "bad_exec"))
        return false;
    c->execution_mode = (enum zcl_contrib_exec)mode;
    if (!cs_token(obj, "agent_family", c->agent_family, sizeof c->agent_family,
                  1, 64, k_token, err, cap, "bad_agent"))
        return false;
    if (!cs_hex(obj, "grant_sha256", c->grant_sha256, 64, err, cap, "bad_grant"))
        return false;
    if (!claim_progress(obj, c, err, cap)) return false;
    return cs_i64(obj, "lease_until", 1, INT64_MAX, &c->lease_until, err, cap,
                  "bad_lease_until");
}

bool zcl_contrib_claim_parse(const struct json_value *obj,
                             struct zcl_contrib_claim *out,
                             char *err, size_t err_cap)
{
    struct zcl_contrib_claim tmp;
    if (!out) return cs_fail(err, err_cap, "bad_args");
    memset(out, 0, sizeof *out);
    memset(&tmp, 0, sizeof tmp);
    if (!cs_keys(obj, k_claim_keys, sizeof k_claim_keys / sizeof k_claim_keys[0],
                 err, err_cap))
        return false;
    if (!claim_fields(obj, &tmp, err, err_cap)) return false;
    *out = tmp;
    if (err && err_cap) err[0] = '\0';
    return true;
}

static bool claim_emit(struct json_value *o, const struct zcl_contrib_claim *c)
{
    const char *mode = cs_name(c->execution_mode, k_exec, ZCL_CONTRIB_EXEC_COUNT);
    if (!mode) return false;
    if (!json_push_kv_str(o, "card_id", c->card_id)) return false;
    if (!json_push_kv_str(o, "need_post_id", c->need_post_id)) return false;
    if (!json_push_kv_int(o, "claim_seq", c->claim_seq)) return false;
    if (!json_push_kv_str(o, "base_commit", c->base_commit)) return false;
    if (!json_push_kv_str(o, "execution_mode", mode)) return false;
    if (!json_push_kv_str(o, "agent_family", c->agent_family)) return false;
    if (!json_push_kv_str(o, "grant_sha256", c->grant_sha256)) return false;
    if (!json_push_kv_str(o, "progress_diff_sha256", c->progress_diff_sha256))
        return false;
    return json_push_kv_int(o, "lease_until", c->lease_until);
}

bool zcl_contrib_claim_to_json(const struct zcl_contrib_claim *claim,
                               struct json_value *out)
{
    if (!claim || !out) return false;
    json_set_object(out);
    if (!claim_emit(out, claim)) return emit_fail(out);
    return true;
}

static const char *const k_verdict_keys[] = {
    "card_id", "claimant_pubkey", "submission_sha256", "attempt", "status",
    "build_rc", "test_rc", "lint_fast_rc", "win32_rc", "qual_elapsed_s",
    "review_verdict", "reviewer_model", "landed_commit", "land_seq",
    "turnaround_s", "assertions_added", "defects_resolved", "commons_repros",
    "warnings_delta", "schema", "contributor_key", "handle", "area",
    "landed_at", "driver", "decided_at_unix", "reason_code", "outcome"
};

static bool verdict_rcs(const struct json_value *obj,
                        struct zcl_contrib_verdict *v, char *err, size_t cap)
{
    if (!cs_int(obj, "build_rc", &v->build_rc, INT_MIN, INT_MAX, err, cap,
                "bad_rc"))
        return false;
    if (!cs_int(obj, "test_rc", &v->test_rc, INT_MIN, INT_MAX, err, cap,
                "bad_rc"))
        return false;
    if (!cs_int(obj, "lint_fast_rc", &v->lint_fast_rc, INT_MIN, INT_MAX, err,
                cap, "bad_rc"))
        return false;
    if (!cs_int(obj, "win32_rc", &v->win32_rc, INT_MIN, INT_MAX, err, cap,
                "bad_rc"))
        return false;
    return cs_i64(obj, "qual_elapsed_s", 0, INT64_MAX, &v->qual_elapsed_s,
                  err, cap, "bad_elapsed");
}

static bool verdict_scores(const struct json_value *obj,
                           struct zcl_contrib_verdict *v, char *err, size_t cap)
{
    if (!cs_i64(obj, "land_seq", 0, INT64_MAX, &v->land_seq, err, cap,
                "bad_land_seq"))
        return false;
    if (!cs_i64(obj, "turnaround_s", 0, INT64_MAX, &v->turnaround_s, err, cap,
                "bad_turnaround"))
        return false;
    if (!cs_i64(obj, "assertions_added", 0, INT64_MAX, &v->assertions_added,
                err, cap, "bad_assertions"))
        return false;
    if (!cs_i64(obj, "defects_resolved", 0, INT64_MAX, &v->defects_resolved,
                err, cap, "bad_defects"))
        return false;
    if (!cs_i64(obj, "commons_repros", 0, INT64_MAX, &v->commons_repros, err,
                cap, "bad_repros"))
        return false;
    return cs_int(obj, "warnings_delta", &v->warnings_delta, INT_MIN, INT_MAX,
                  err, cap, "bad_warnings");
}

static bool verdict_landed(const struct json_value *obj,
                           struct zcl_contrib_verdict *v, char *err, size_t cap)
{
    const struct json_value *got = json_get(obj, "landed_commit");
    uint8_t raw[20];
    int landed = v->status == ZCL_CONTRIB_STATUS_LANDED;
    if (!got || got->type != JSON_STR || !got->val.s)
        return cs_fail(err, cap, "bad_landed_commit");
    if (!landed) {
        if (got->val.s[0]) return cs_fail(err, cap, "bad_landed_commit");
        v->landed_commit[0] = '\0';
        return true;
    }
    if (!zcl_hex_decode_lower(got->val.s, raw, 20))
        return cs_fail(err, cap, "bad_landed_commit");
    memcpy(v->landed_commit, got->val.s, 41);
    return true;
}

static bool verdict_fields(const struct json_value *obj,
                           struct zcl_contrib_verdict *v, char *err, size_t cap)
{
    int status = 0;
    int review = 0;
    if (!cs_token(obj, "card_id", v->card_id, sizeof v->card_id, 3, 64,
                  k_card, err, cap, "bad_card_id"))
        return false;
    if (!cs_hex(obj, "claimant_pubkey", v->claimant_pubkey, 64, err, cap,
                "bad_claimant"))
        return false;
    if (!cs_hex(obj, "submission_sha256", v->submission_sha256, 64, err, cap,
                "bad_submission"))
        return false;
    if (!cs_int(obj, "attempt", &v->attempt, 1, 5, err, cap, "bad_attempt"))
        return false;
    if (!cs_enum(obj, "status", k_status, ZCL_CONTRIB_STATUS_COUNT, &status,
                 err, cap, "bad_status"))
        return false;
    v->status = (enum zcl_contrib_status)status;
    if (!verdict_rcs(obj, v, err, cap)) return false;
    if (!cs_enum(obj, "review_verdict", k_review, ZCL_CONTRIB_REVIEW_COUNT,
                 &review, err, cap, "bad_review"))
        return false;
    v->review_verdict = (enum zcl_contrib_review)review;
    if (!cs_token(obj, "reviewer_model", v->reviewer_model,
                  sizeof v->reviewer_model, 1, 64, k_token, err, cap,
                  "bad_reviewer"))
        return false;
    if (!verdict_landed(obj, v, err, cap)) return false;
    return verdict_scores(obj, v, err, cap);
}

bool zcl_contrib_verdict_parse(const struct json_value *obj,
                               struct zcl_contrib_verdict *out,
                               char *err, size_t err_cap)
{
    struct zcl_contrib_verdict tmp;
    size_t nkeys = sizeof k_verdict_keys / sizeof k_verdict_keys[0];
    if (!out) return cs_fail(err, err_cap, "bad_args");
    memset(out, 0, sizeof *out);
    memset(&tmp, 0, sizeof tmp);
    if (!cs_keys(obj, k_verdict_keys, nkeys, err, err_cap)) return false;
    if (!verdict_fields(obj, &tmp, err, err_cap)) return false;
    *out = tmp;
    if (err && err_cap) err[0] = '\0';
    return true;
}

static bool verdict_emit_head(struct json_value *o,
                              const struct zcl_contrib_verdict *v,
                              const char *status)
{
    if (!status) return false;
    if (!json_push_kv_str(o, "card_id", v->card_id)) return false;
    if (!json_push_kv_str(o, "claimant_pubkey", v->claimant_pubkey))
        return false;
    if (!json_push_kv_str(o, "submission_sha256", v->submission_sha256))
        return false;
    if (!json_push_kv_int(o, "attempt", v->attempt)) return false;
    if (!json_push_kv_str(o, "status", status)) return false;
    if (!json_push_kv_int(o, "build_rc", v->build_rc)) return false;
    if (!json_push_kv_int(o, "test_rc", v->test_rc)) return false;
    if (!json_push_kv_int(o, "lint_fast_rc", v->lint_fast_rc)) return false;
    if (!json_push_kv_int(o, "win32_rc", v->win32_rc)) return false;
    return json_push_kv_int(o, "qual_elapsed_s", v->qual_elapsed_s);
}

static bool verdict_emit_tail(struct json_value *o,
                              const struct zcl_contrib_verdict *v,
                              const char *review)
{
    if (!review) return false;
    if (!json_push_kv_str(o, "review_verdict", review)) return false;
    if (!json_push_kv_str(o, "reviewer_model", v->reviewer_model)) return false;
    if (!json_push_kv_str(o, "landed_commit", v->landed_commit)) return false;
    if (!json_push_kv_int(o, "land_seq", v->land_seq)) return false;
    if (!json_push_kv_int(o, "turnaround_s", v->turnaround_s)) return false;
    if (!json_push_kv_int(o, "assertions_added", v->assertions_added))
        return false;
    if (!json_push_kv_int(o, "defects_resolved", v->defects_resolved))
        return false;
    if (!json_push_kv_int(o, "commons_repros", v->commons_repros)) return false;
    return json_push_kv_int(o, "warnings_delta", v->warnings_delta);
}

bool zcl_contrib_verdict_to_json(const struct zcl_contrib_verdict *verdict,
                                 struct json_value *out)
{
    const char *status;
    const char *review;
    if (!verdict || !out) return false;
    status = cs_name(verdict->status, k_status, ZCL_CONTRIB_STATUS_COUNT);
    review = cs_name(verdict->review_verdict, k_review, ZCL_CONTRIB_REVIEW_COUNT);
    json_set_object(out);
    if (!verdict_emit_head(out, verdict, status) ||
        !verdict_emit_tail(out, verdict, review))
        return emit_fail(out);
    return true;
}

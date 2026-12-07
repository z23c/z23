/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zcl.contrib_proposal.v1 volunteer proposals: strict
 *          validation, JSON parse/format, and the endorsement bridge
 *          that turns a signed offer or problem into a job card. */
#include "command/native_contrib_propose.h"
#include "command/native_contrib_schema_priv.h"
#include "json/json.h"

#include <stdint.h>
#include <string.h>

static const char k_cp_id[] = "abcdefghijklmnopqrstuvwxyz0123456789._-";
static const char k_cp_group[] = "abcdefghijklmnopqrstuvwxyz0123456789_";
static const char k_cp_card[] = "abcdefghijklmnopqrstuvwxyz0123456789-";
static const char *const k_cp_kinds[] = { "offer", "problem" };

static const char *const k_cp_keys[] = {
    "schema", "kind", "proposal_id", "proposer_pubkey", "area",
    "difficulty", "owned_paths", "verify_group", "title", "created_at"
};
#define CP_NKEYS (sizeof k_cp_keys / sizeof k_cp_keys[0])

/* --- struct validation --- */

/* Length of a NUL-terminated fixed field; false when unterminated. */
static bool cp_len(const char *field, size_t cap, size_t *n)
{
    const char *z = memchr(field, '\0', cap);
    if (!z) return false;
    *n = (size_t)(z - field);
    return true;
}

/* Bounded token: min_n..max_n chars, every one in alpha. */
static bool cp_token(const char *s, size_t n, size_t min_n, size_t max_n,
                     const char *alpha)
{
    size_t i;
    if (n < min_n || n > max_n) return false;
    for (i = 0; i < n; i++)
        if (!strchr(alpha, s[i])) return false;
    return true;
}

static bool cp_kind_ok(const struct zcl_contrib_proposal *p)
{
    return p->kind == ZCL_CPROP_OFFER || p->kind == ZCL_CPROP_PROBLEM;
}

static bool cp_id_ok(const struct zcl_contrib_proposal *p)
{
    size_t n;
    if (!cp_len(p->proposal_id, sizeof p->proposal_id, &n)) return false;
    return cp_token(p->proposal_id, n, 1, 64, k_cp_id);
}

static bool cp_pub_ok(const struct zcl_contrib_proposal *p)
{
    uint8_t raw[32];
    size_t n;
    if (!cp_len(p->proposer_pubkey, sizeof p->proposer_pubkey, &n)) return false;
    if (n != 64) return false;
    return zcl_hex_decode_lower(p->proposer_pubkey, raw, 32);
}

static bool cp_area_ok(const struct zcl_contrib_proposal *p)
{
    size_t n;
    if (!cp_len(p->area, sizeof p->area, &n)) return false;
    return cs_area_index(p->area, n) >= 0;
}

static bool cp_diff_ok(const struct zcl_contrib_proposal *p)
{
    char c = p->difficulty[1] == '\0' ? p->difficulty[0] : '?';
    return c == 'S' || c == 'M' || c == 'L';
}

static bool cp_paths_ok(const struct zcl_contrib_proposal *p)
{
    size_t i;
    if (p->owned_path_count < 1 ||
        p->owned_path_count > ZCL_CPROP_MAX_PATHS)
        return false;
    for (i = 0; i < p->owned_path_count; i++) {
        size_t n;
        if (!cp_len(p->owned_paths[i], sizeof p->owned_paths[i], &n))
            return false;
        if (!zcl_contrib_path_ok(p->owned_paths[i])) return false;
    }
    return true;
}

static bool cp_group_ok(const struct zcl_contrib_proposal *p)
{
    size_t n;
    if (!cp_len(p->verify_group, sizeof p->verify_group, &n)) return false;
    return cp_token(p->verify_group, n, 1, 63, k_cp_group);
}

static bool cp_title_ok(const struct zcl_contrib_proposal *p)
{
    size_t n;
    if (!cp_len(p->title, sizeof p->title, &n)) return false;
    return cs_span(p->title, 1, 255);
}

bool zcl_contrib_proposal_validate(const struct zcl_contrib_proposal *p,
                                   char *err, size_t err_cap)
{
    if (!p) return cs_fail(err, err_cap, "bad_args");
    if (!cp_kind_ok(p)) return cs_fail(err, err_cap, "bad_kind");
    if (!cp_id_ok(p)) return cs_fail(err, err_cap, "bad_proposal_id");
    if (!cp_pub_ok(p)) return cs_fail(err, err_cap, "bad_proposer");
    if (!cp_area_ok(p)) return cs_fail(err, err_cap, "bad_area");
    if (!cp_diff_ok(p)) return cs_fail(err, err_cap, "bad_difficulty");
    if (!cp_paths_ok(p)) return cs_fail(err, err_cap, "bad_path");
    if (!cp_group_ok(p)) return cs_fail(err, err_cap, "bad_verify_group");
    if (!cp_title_ok(p)) return cs_fail(err, err_cap, "bad_title");
    if (p->created_at <= 0) return cs_fail(err, err_cap, "bad_created_at");
    if (err && err_cap) err[0] = '\0';
    return true;
}

/* --- JSON parse --- */

static bool cp_schema_read(const struct json_value *obj, char *err, size_t cap)
{
    const struct json_value *v = json_get(obj, "schema");
    if (!v || v->type != JSON_STR || !v->val.s)
        return cs_fail(err, cap, "bad_schema");
    if (strcmp(v->val.s, ZCL_CONTRIB_PROPOSAL_SCHEMA) != 0)
        return cs_fail(err, cap, "bad_schema");
    return true;
}

static bool cp_title_read(const struct json_value *obj,
                          struct zcl_contrib_proposal *p, char *err, size_t cap)
{
    const struct json_value *v = json_get(obj, "title");
    if (!v || v->type != JSON_STR || !v->val.s)
        return cs_fail(err, cap, "bad_title");
    if (!cs_span(v->val.s, 1, 255))
        return cs_fail(err, cap, "bad_title");
    memcpy(p->title, v->val.s, strlen(v->val.s) + 1);
    return true;
}

static bool fields_read(const struct json_value *obj,
                        struct zcl_contrib_proposal *p, char *err, size_t cap)
{
    int kind = 0;
    int area = 0;
    int diff = 0;
    if (!cs_keys(obj, k_cp_keys, CP_NKEYS, err, cap)) return false;
    if (!cp_schema_read(obj, err, cap)) return false;
    if (!cs_enum(obj, "kind", k_cp_kinds, 2, &kind, err, cap, "bad_kind"))
        return false;
    p->kind = (enum zcl_contrib_proposal_kind)kind;
    if (!cs_token(obj, "proposal_id", p->proposal_id,
                  sizeof p->proposal_id, 1, 64, k_cp_id, err, cap,
                  "bad_proposal_id"))
        return false;
    if (!cs_hex(obj, "proposer_pubkey", p->proposer_pubkey, 64, err, cap,
                "bad_proposer"))
        return false;
    if (!cs_enum(obj, "area", k_areas, ZCL_CONTRIB_AREA_COUNT, &area, err,
                 cap, "bad_area"))
        return false;
    memcpy(p->area, k_areas[area], strlen(k_areas[area]) + 1);
    if (!cs_enum(obj, "difficulty", k_diff, ZCL_CONTRIB_DIFF_COUNT, &diff,
                 err, cap, "bad_difficulty"))
        return false;
    memcpy(p->difficulty, k_diff[diff], 2);
    if (!cs_strs(obj, "owned_paths", &p->owned_paths[0][0],
                 sizeof p->owned_paths[0], 1, ZCL_CPROP_MAX_PATHS,
                 &p->owned_path_count, zcl_contrib_path_ok, err, cap,
                 "bad_path"))
        return false;
    if (!cs_token(obj, "verify_group", p->verify_group,
                  sizeof p->verify_group, 1, 63, k_cp_group, err, cap,
                  "bad_verify_group"))
        return false;
    if (!cp_title_read(obj, p, err, cap)) return false;
    return cs_i64(obj, "created_at", 1, INT64_MAX, &p->created_at, err, cap,
                  "bad_created_at");
}

bool zcl_contrib_proposal_parse(const char *json_text,
                                struct zcl_contrib_proposal *out,
                                char *err, size_t err_cap)
{
    struct json_value root;
    struct zcl_contrib_proposal tmp;
    bool ok;
    if (!out) return cs_fail(err, err_cap, "bad_args");
    memset(out, 0, sizeof *out);
    if (!json_text) return cs_fail(err, err_cap, "bad_json");
    memset(&tmp, 0, sizeof tmp);
    json_init(&root);
    if (!json_read(&root, json_text, strlen(json_text))) {
        json_free(&root);
        return cs_fail(err, err_cap, "bad_json");
    }
    ok = fields_read(&root, &tmp, err, err_cap);
    json_free(&root);
    if (ok) ok = zcl_contrib_proposal_validate(&tmp, err, err_cap);
    if (!ok) return false;
    *out = tmp;
    return true;
}

/* --- JSON format --- */

static bool prop_emit(const struct zcl_contrib_proposal *p, struct json_value *o)
{
    if (!json_push_kv_str(o, "schema", ZCL_CONTRIB_PROPOSAL_SCHEMA)) return false;
    if (!json_push_kv_str(o, "kind", k_cp_kinds[p->kind])) return false;
    if (!json_push_kv_str(o, "proposal_id", p->proposal_id)) return false;
    if (!json_push_kv_str(o, "proposer_pubkey", p->proposer_pubkey)) return false;
    if (!json_push_kv_str(o, "area", p->area)) return false;
    if (!json_push_kv_str(o, "difficulty", p->difficulty)) return false;
    if (!put_list(o, "owned_paths", &p->owned_paths[0][0],
                  sizeof p->owned_paths[0], p->owned_path_count))
        return false;
    if (!json_push_kv_str(o, "verify_group", p->verify_group)) return false;
    if (!json_push_kv_str(o, "title", p->title)) return false;
    return json_push_kv_int(o, "created_at", p->created_at);
}

size_t zcl_contrib_proposal_format(const struct zcl_contrib_proposal *p,
                                   char *out, size_t cap)
{
    struct json_value root;
    size_t n;
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (!p || !zcl_contrib_proposal_validate(p, NULL, 0)) return 0;
    json_init(&root);
    json_set_object(&root);
    if (!prop_emit(p, &root)) {
        json_free(&root);
        return 0;
    }
    n = json_write(&root, out, cap);
    json_free(&root);
    if (n >= cap) {
        out[0] = '\0';
        return 0;
    }
    return n;
}

/* --- endorsement bridge --- */

/* Job card id from a proposal id: dots become dashes, 3..64 chars. */
static bool cp_card_id(const char *id, char *card)
{
    size_t n = strlen(id);
    size_t i;
    if (n < 3 || n > 64) return false;
    for (i = 0; i < n; i++) {
        char c = id[i] == '.' ? '-' : id[i];
        if (!strchr(k_cp_card, c)) return false;
        card[i] = c;
    }
    card[n] = '\0';
    return true;
}

static int cp_diff_index(const char *diff)
{
    if (diff[0] == 'S' && diff[1] == '\0') return ZCL_CONTRIB_DIFF_S;
    if (diff[0] == 'M' && diff[1] == '\0') return ZCL_CONTRIB_DIFF_M;
    if (diff[0] == 'L' && diff[1] == '\0') return ZCL_CONTRIB_DIFF_L;
    return -1;
}

static bool job_from_proposal(const struct zcl_contrib_proposal *p,
                              const char *base, int64_t expires_at,
                              struct zcl_contrib_job *job,
                              char *err, size_t cap)
{
    size_t n_title = strlen(p->title);
    int area = cs_area_index(p->area, strlen(p->area));
    int diff = cp_diff_index(p->difficulty);
    size_t i;
    memset(job, 0, sizeof *job);
    if (!cp_card_id(p->proposal_id, job->card_id))
        return cs_fail(err, cap, "bad_card_id");
    if (area < 0 || diff < 0) return cs_fail(err, cap, "bad_area");
    job->area = (enum zcl_contrib_area)area;
    job->difficulty = (enum zcl_contrib_difficulty)diff;
    memcpy(job->base_commit, base, 41);
    for (i = 0; i < p->owned_path_count; i++)
        memcpy(job->owned_paths[i], p->owned_paths[i], 128);
    job->owned_path_count = p->owned_path_count;
    memcpy(job->test_group, p->verify_group, sizeof p->verify_group);
    job->offload_ok = true;
    job->lease_ttl_s = p->kind == ZCL_CPROP_OFFER
        ? ZCL_CPROP_RESERVE_TTL_S : 3600;
    job->max_attempts = 3;
    job->est_tokens = 0;
    if (p->kind == ZCL_CPROP_OFFER)
        memcpy(job->reserved_for, p->proposer_pubkey, 65);
    if (n_title > ZCL_CONTRIB_SUMMARY_MAX)
        return cs_fail(err, cap, "bad_summary");
    memcpy(job->summary, p->title, n_title + 1);
    job->focus_count = 0;
    job->expires_at = expires_at;
    return true;
}

/* Emit, re-read and re-parse: out is exactly what job parsing yields. */
static bool job_roundtrip(const struct zcl_contrib_job *job,
                          struct zcl_contrib_job *out, char *err, size_t cap)
{
    struct json_value root;
    struct zcl_contrib_job back;
    char buf[4096];
    size_t n;
    json_init(&root);
    if (!zcl_contrib_job_to_json(job, &root)) {
        json_free(&root);
        return cs_fail(err, cap, "job_emit");
    }
    n = json_write(&root, buf, sizeof buf);
    json_free(&root);
    if (n == 0 || n >= sizeof buf) return cs_fail(err, cap, "job_emit");
    if (!json_read(&root, buf, n)) return cs_fail(err, cap, "job_parse");
    if (!zcl_contrib_job_parse(&root, &back, err, cap)) {
        json_free(&root);
        return false;
    }
    json_free(&root);
    *out = back;
    return true;
}

bool zcl_contrib_proposal_endorse(const struct zcl_contrib_proposal *p,
                                  const char *base_commit_40hex,
                                  int64_t now_unix, int64_t job_ttl_s,
                                  struct zcl_contrib_job *out_job,
                                  char *err, size_t err_cap)
{
    struct zcl_contrib_job job;
    uint8_t raw[20];
    int64_t ttl;
    if (!out_job) return cs_fail(err, err_cap, "bad_args");
    memset(out_job, 0, sizeof *out_job);
    if (!zcl_contrib_proposal_validate(p, err, err_cap)) return false;
    if (!base_commit_40hex || strlen(base_commit_40hex) != 40 ||
        !zcl_hex_decode_lower(base_commit_40hex, raw, 20))
        return cs_fail(err, err_cap, "bad_base_commit");
    if (now_unix <= 0) return cs_fail(err, err_cap, "bad_now");
    ttl = job_ttl_s == 0 ? 3600 : job_ttl_s;
    if (ttl < 300 || ttl > 86400) return cs_fail(err, err_cap, "bad_ttl");
    if (ttl > INT64_MAX - now_unix) return cs_fail(err, err_cap, "bad_expires");
    if (!job_from_proposal(p, base_commit_40hex, now_unix + ttl, &job, err,
                           err_cap))
        return false;
    if (!job_roundtrip(&job, out_job, err, err_cap)) return false;
    if (err && err_cap) err[0] = '\0';
    return true;
}

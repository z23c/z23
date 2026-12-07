/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: match a volunteer worker policy to a job and pick one winner. */
#include "command/native_contrib_schema.h"
#include "command/native_contrib_schema_priv.h"
#include "sha3/sha3.h"

#include <stdint.h>
#include <string.h>

static const char *const k_policy_keys[] = {
    "pinned_maintainers", "allowed_areas", "allowed_path_globs",
    "denied_path_globs", "execution_mode", "max_concurrency",
    "max_est_tokens_per_job", "max_walltime_s", "daily_jobs_max", "handle",
    "include_coauthored_email"
};

static bool policy_lists(const struct json_value *obj,
                         struct zcl_contrib_worker_policy *p,
                         char *err, size_t cap)
{
    int mode = 0;
    if (!cs_pubs(obj, "pinned_maintainers", p->pinned_maintainers, 1,
                 ZCL_CONTRIB_MAINTAINERS_MAX, &p->pinned_count, err, cap,
                 "bad_maintainers"))
        return false;
    if (!cs_areas(obj, "allowed_areas", p->allowed_areas, 1,
                  ZCL_CONTRIB_AREAS_MAX, &p->allowed_area_count, err, cap,
                  "bad_allowed_areas"))
        return false;
    if (!cs_strs(obj, "allowed_path_globs", &p->allowed_path_globs[0][0],
                 sizeof p->allowed_path_globs[0], 1, ZCL_CONTRIB_GLOBS_MAX,
                 &p->allowed_glob_count, zcl_contrib_glob_ok, err, cap,
                 "bad_allowed_globs"))
        return false;
    if (!cs_strs(obj, "denied_path_globs", &p->denied_path_globs[0][0],
                 sizeof p->denied_path_globs[0], 0, ZCL_CONTRIB_GLOBS_MAX,
                 &p->denied_glob_count, zcl_contrib_glob_ok, err, cap,
                 "bad_denied_globs"))
        return false;
    if (!cs_enum(obj, "execution_mode", k_exec, ZCL_CONTRIB_EXEC_COUNT, &mode,
                 err, cap, "bad_exec"))
        return false;
    p->execution_mode = (enum zcl_contrib_exec)mode;
    return cs_int(obj, "max_concurrency", &p->max_concurrency, 1, 4, err, cap,
                  "bad_concurrency");
}

static bool policy_caps(const struct json_value *obj,
                        struct zcl_contrib_worker_policy *p,
                        char *err, size_t cap)
{
    if (!cs_i64(obj, "max_est_tokens_per_job", 0, 500000,
                &p->max_est_tokens_per_job, err, cap, "bad_token_cap"))
        return false;
    if (!cs_i64(obj, "max_walltime_s", 1, 604800, &p->max_walltime_s, err, cap,
                "bad_walltime"))
        return false;
    if (!cs_i64(obj, "daily_jobs_max", 1, 10000, &p->daily_jobs_max, err, cap,
                "bad_daily"))
        return false;
    if (!cs_token(obj, "handle", p->handle, sizeof p->handle, 1, 32, k_token,
                  err, cap, "bad_handle"))
        return false;
    return cs_bool(obj, "include_coauthored_email", &p->include_coauthored_email,
                   err, cap, "bad_email");
}

bool zcl_contrib_worker_policy_parse(const struct json_value *obj,
                                     struct zcl_contrib_worker_policy *out,
                                     char *err, size_t err_cap)
{
    struct zcl_contrib_worker_policy tmp;
    size_t nkeys = sizeof k_policy_keys / sizeof k_policy_keys[0];
    if (!out) return cs_fail(err, err_cap, "bad_args");
    memset(out, 0, sizeof *out);
    memset(&tmp, 0, sizeof tmp);
    if (!cs_keys(obj, k_policy_keys, nkeys, err, err_cap)) return false;
    if (!policy_lists(obj, &tmp, err, err_cap)) return false;
    if (!policy_caps(obj, &tmp, err, err_cap)) return false;
    *out = tmp;
    if (err && err_cap) err[0] = '\0';
    return true;
}

static bool policy_emit_areas(struct json_value *o,
                              const struct zcl_contrib_worker_policy *p)
{
    int vals[ZCL_CONTRIB_AREAS_MAX];
    size_t i;
    if (p->allowed_area_count > ZCL_CONTRIB_AREAS_MAX) return false;
    for (i = 0; i < p->allowed_area_count; i++)
        vals[i] = (int)p->allowed_areas[i];
    return put_names(o, "allowed_areas", vals, p->allowed_area_count, k_areas,
                     ZCL_CONTRIB_AREA_COUNT);
}

static bool policy_emit_head(struct json_value *o,
                             const struct zcl_contrib_worker_policy *p,
                             const char *mode)
{
    if (!mode) return false;
    if (p->pinned_count > ZCL_CONTRIB_MAINTAINERS_MAX) return false;
    if (p->allowed_glob_count > ZCL_CONTRIB_GLOBS_MAX) return false;
    if (p->denied_glob_count > ZCL_CONTRIB_GLOBS_MAX) return false;
    if (!put_list(o, "pinned_maintainers", &p->pinned_maintainers[0][0],
                  sizeof p->pinned_maintainers[0], p->pinned_count))
        return false;
    if (!policy_emit_areas(o, p)) return false;
    if (!put_list(o, "allowed_path_globs", &p->allowed_path_globs[0][0],
                  sizeof p->allowed_path_globs[0], p->allowed_glob_count))
        return false;
    if (!put_list(o, "denied_path_globs", &p->denied_path_globs[0][0],
                  sizeof p->denied_path_globs[0], p->denied_glob_count))
        return false;
    return json_push_kv_str(o, "execution_mode", mode);
}

static bool policy_emit_tail(struct json_value *o,
                             const struct zcl_contrib_worker_policy *p)
{
    if (!json_push_kv_int(o, "max_concurrency", p->max_concurrency))
        return false;
    if (!json_push_kv_int(o, "max_est_tokens_per_job",
                          p->max_est_tokens_per_job))
        return false;
    if (!json_push_kv_int(o, "max_walltime_s", p->max_walltime_s)) return false;
    if (!json_push_kv_int(o, "daily_jobs_max", p->daily_jobs_max)) return false;
    if (!json_push_kv_str(o, "handle", p->handle)) return false;
    return json_push_kv_bool(o, "include_coauthored_email",
                             p->include_coauthored_email);
}

bool zcl_contrib_worker_policy_to_json(const struct zcl_contrib_worker_policy *p,
                                       struct json_value *out)
{
    const char *mode;
    if (!p || !out) return false;
    mode = cs_name(p->execution_mode, k_exec, ZCL_CONTRIB_EXEC_COUNT);
    json_set_object(out);
    if (!policy_emit_head(out, p, mode) || !policy_emit_tail(out, p))
        return emit_fail(out);
    return true;
}

static bool glob_one(const char *glob, const char *path)
{
    size_t n = strlen(glob);
    size_t pre;
    if (n >= 3 && memcmp(glob + n - 3, "/**", 3) == 0) {
        pre = n - 3;
        if (strncmp(path, glob, pre) != 0) return false;
        return path[pre] == '\0' || path[pre] == '/';
    }
    return strcmp(glob, path) == 0;
}

static bool list_hits(const char *base, size_t stride, size_t n,
                      const char *path)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (glob_one(base + i * stride, path)) return true;
    return false;
}

static bool pinned(const struct zcl_contrib_worker_policy *p, const char *hex)
{
    uint8_t want[32];
    uint8_t got[32];
    int found = 0;
    size_t i;
    if (!hex || !zcl_hex_decode_lower(hex, want, 32)) return false;
    for (i = 0; i < p->pinned_count; i++) {
        unsigned diff = 0;
        size_t b;
        if (!zcl_hex_decode_lower(p->pinned_maintainers[i], got, 32))
            return false;
        for (b = 0; b < 32; b++)
            diff |= (unsigned)(want[b] ^ got[b]);
        found |= (diff == 0);
    }
    return found != 0;
}

static bool area_allowed(const struct zcl_contrib_worker_policy *p, int area)
{
    size_t i;
    for (i = 0; i < p->allowed_area_count; i++)
        if ((int)p->allowed_areas[i] == area) return true;
    return false;
}

static bool paths_allowed(const struct zcl_contrib_worker_policy *p,
                          const struct zcl_contrib_job *job,
                          char *reason, size_t cap)
{
    size_t i;
    if (job->owned_path_count == 0 ||
        job->owned_path_count > ZCL_CONTRIB_PATHS_MAX)
        return cs_fail(reason, cap, "path_not_allowed");
    for (i = 0; i < job->owned_path_count; i++) {
        const char *path = job->owned_paths[i];
        if (!zcl_contrib_path_ok(path) ||
            list_hits(&p->denied_path_globs[0][0],
                      sizeof p->denied_path_globs[0], p->denied_glob_count,
                      path))
            return cs_fail(reason, cap, "path_denied");
        if (!list_hits(&p->allowed_path_globs[0][0],
                       sizeof p->allowed_path_globs[0], p->allowed_glob_count,
                       path))
            return cs_fail(reason, cap, "path_not_allowed");
    }
    return true;
}

bool zcl_contrib_policy_matches_job(const struct zcl_contrib_worker_policy *policy,
                                    const char *maintainer_pubkey_hex,
                                    const struct zcl_contrib_job *job,
                                    char *reason, size_t reason_cap)
{
    if (!policy || !maintainer_pubkey_hex || !job)
        return cs_fail(reason, reason_cap, "bad_args");
    if (!pinned(policy, maintainer_pubkey_hex))
        return cs_fail(reason, reason_cap, "unpinned_maintainer");
    if (!area_allowed(policy, (int)job->area))
        return cs_fail(reason, reason_cap, "area_not_allowed");
    if (policy->execution_mode == ZCL_CONTRIB_EXEC_OFFLOAD && !job->offload_ok)
        return cs_fail(reason, reason_cap, "offload_not_allowed");
    if (policy->max_est_tokens_per_job > 0 &&
        (int64_t)job->est_tokens > policy->max_est_tokens_per_job)
        return cs_fail(reason, reason_cap, "token_budget_exceeded");
    if (!paths_allowed(policy, job, reason, reason_cap)) return false;
    if (reason && reason_cap) reason[0] = '\0';
    return true;
}

static bool pub_ok(const char *s)
{
    uint8_t raw[32];
    return s && zcl_hex_decode_lower(s, raw, 32);
}

static void cand_hash(const char *need, const char *pub, uint8_t out[32])
{
    unsigned char buf[129];
    memcpy(buf, need, 64);
    buf[64] = ':';
    memcpy(buf + 65, pub, 64);
    zcl_sha3_256(buf, 129, out);
}

static bool cand_ids(const struct zcl_contrib_job *job, const char *need,
                     const struct zcl_contrib_claim *c)
{
    if (strcmp(c->card_id, job->card_id) != 0) return false;
    if (strcmp(c->need_post_id, need) != 0) return false;
    if (strcmp(c->base_commit, job->base_commit) != 0) return false;
    return true;
}

static bool cand_time(const struct zcl_contrib_claim_candidate *c,
                      int64_t need_at, int64_t now)
{
    int64_t skew = INT64_MAX;
    if (c->claim_created_at < need_at) return false;
    if (now <= INT64_MAX - 10) skew = now + 10;
    if (c->claim_created_at > skew) return false;
    if (c->claim.lease_until <= now) return false;
    return true;
}

static bool cand_room(const struct zcl_contrib_claim_candidate *c)
{
    if (c->active_leases_for_key >= c->max_leases_for_key) return false;
    if (c->claim.claim_seq != 1 && c->claim.claim_seq != 2) return false;
    if (c->claim.claim_seq == 2 && c->claim.progress_diff_sha256[0] == '\0')
        return false;
    return true;
}

static bool cand_ok(const struct zcl_contrib_job *job, const char *need,
                    int64_t need_at, int64_t now,
                    const struct zcl_contrib_claim_candidate *c)
{
    if (!job || !need || !c) return false;
    if (!cand_ids(job, need, &c->claim)) return false;
    if (!cand_time(c, need_at, now)) return false;
    if (!cand_room(c)) return false;
    return pub_ok(c->claimant_pubkey_hex);
}

static bool in_reserve_window(int64_t created, int64_t need)
{
    if (need > INT64_MAX - 900) return false;
    return created < need + 900;
}

static int better(int win, const uint8_t cur[32], const uint8_t best[32])
{
    return win < 0 || memcmp(cur, best, 32) < 0;
}

static int reserved_pick(const struct zcl_contrib_job *job, const char *need,
                         int64_t need_at, int64_t now,
                         const struct zcl_contrib_claim_candidate *cs,
                         size_t count)
{
    uint8_t best[32];
    uint8_t cur[32];
    int win = -1;
    size_t i;
    if (!job->reserved_for[0]) return -1;
    for (i = 0; i < count; i++) {
        if (!cand_ok(job, need, need_at, now, &cs[i])) continue;
        if (strcmp(cs[i].claimant_pubkey_hex, job->reserved_for) != 0)
            continue;
        if (!in_reserve_window(cs[i].claim_created_at, need_at)) continue;
        cand_hash(need, cs[i].claimant_pubkey_hex, cur);
        if (better(win, cur, best)) {
            memcpy(best, cur, 32);
            win = (int)i;
        }
    }
    return win;
}

static bool find_emin(const struct zcl_contrib_job *job, const char *need,
                      int64_t need_at, int64_t now,
                      const struct zcl_contrib_claim_candidate *cs,
                      size_t count, int64_t *e_min)
{
    int any = 0;
    int64_t m = 0;
    size_t i;
    for (i = 0; i < count; i++) {
        int64_t epoch;
        if (!cand_ok(job, need, need_at, now, &cs[i])) continue;
        epoch = (cs[i].claim_created_at - need_at) / 15;
        if (!any || epoch < m) {
            m = epoch;
            any = 1;
        }
    }
    if (!any) return false;
    *e_min = m;
    return true;
}

static bool epoch_settled(int64_t need, int64_t e_min, int64_t now)
{
    int64_t steps;
    if (e_min < 0) return false;
    if (e_min > (INT64_MAX / 15) - 1) return false;
    steps = (e_min + 1) * 15;
    if (need > INT64_MAX - steps) return false;
    return now >= need + steps;
}

static int epoch_pick(const struct zcl_contrib_job *job, const char *need,
                      int64_t need_at, int64_t now, int64_t e_min,
                      const struct zcl_contrib_claim_candidate *cs,
                      size_t count)
{
    uint8_t best[32];
    uint8_t cur[32];
    int win = -1;
    size_t i;
    for (i = 0; i < count; i++) {
        int64_t epoch;
        if (!cand_ok(job, need, need_at, now, &cs[i])) continue;
        epoch = (cs[i].claim_created_at - need_at) / 15;
        if (epoch != e_min) continue;
        cand_hash(need, cs[i].claimant_pubkey_hex, cur);
        if (better(win, cur, best)) {
            memcpy(best, cur, 32);
            win = (int)i;
        }
    }
    return win;
}

int zcl_contrib_select_winner(const struct zcl_contrib_job *job,
                              const char *need_post_id_hex,
                              int64_t need_created_at, int64_t now_ts,
                              const struct zcl_contrib_claim_candidate *candidates,
                              size_t count)
{
    int reserved;
    int64_t e_min = 0;
    if (!job || !need_post_id_hex || (count && !candidates)) return -1;
    if (count > (size_t)INT_MAX) return -1;
    if (!pub_ok(need_post_id_hex)) return -1;
    reserved = reserved_pick(job, need_post_id_hex, need_created_at, now_ts,
                             candidates, count);
    if (reserved >= 0) return reserved;
    if (!find_emin(job, need_post_id_hex, need_created_at, now_ts, candidates,
                   count, &e_min))
        return -1;
    if (!epoch_settled(need_created_at, e_min, now_ts)) return -1;
    return epoch_pick(job, need_post_id_hex, need_created_at, now_ts, e_min,
                      candidates, count);
}

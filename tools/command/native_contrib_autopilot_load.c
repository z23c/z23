/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: symlink-safe policy and board load for contributor autopilot. */
#include "native_contrib_autopilot_cmd_priv.h"
#include "native_contrib_next_priv.h"

#include "command/native_contrib_init.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { APC_POLICY_CAP = 65536, APC_BOARD_CAP = 262144, APC_CLAIMS_MAX = 32,
       APC_PATH_MAX = 900 };

static int apc_ctrl(unsigned char c)
{
    return c < 0x20 || c == 0x7f;
}

static int apc_bad_comp(const char *s, size_t n, int allow_dot)
{
    if (n == 2 && s[0] == '.' && s[1] == '.') return 1;
    if (allow_dot || n != 1) return 0;
    return s[0] == '.';
}

int apc_path_ok(const char *path, int allow_dot)
{
    const char *start;
    const char *p;
    if (!path || !path[0] || strlen(path) > APC_PATH_MAX) return 0;
    start = path;
    for (p = path;; p++) {
        unsigned char c = (unsigned char)*p;
        if (c != 0 && apc_ctrl(c)) return 0;
        if (c != '/' && c != '\\' && c != 0) continue;
        if (apc_bad_comp(start, (size_t)(p - start), allow_dot)) return 0;
        if (c == 0) return 1;
        start = p + 1;
    }
}

int apc_hex64(const char *text)
{
    uint8_t raw[32];
    return text && zcl_hex_decode_lower(text, raw, 32);
}

static int apc_quiet_set(const struct json_value *doc)
{
    const struct json_value *v = json_get(doc, "quiet_hours_local");
    const char *text;
    if (!v || v->type != JSON_STR) return 0;
    text = json_get_str(v);
    return text && text[0] ? 1 : 0;
}

static int apc_load_set(const struct json_value *doc)
{
    const struct json_value *v = json_get(doc, "max_host_load_pct");
    if (!v || v->type != JSON_INT) return 0;
    return v->val.i > 0;
}

/* A zeroed or round-tripped test policy emits quiet_hours_local "" and
 * max_host_load_pct 0. Those stay disarmed so a busy or battery-powered
 * host cannot change an existing tick. A real worker file with a window
 * or a positive load cap arms the live sample; battery is then enforced
 * from the parsed allow_on_battery flag. */
static int apc_policy_guard(const struct json_value *doc)
{
    if (apc_quiet_set(doc)) return 1;
    return apc_load_set(doc);
}

int apc_load_policy(struct zcl_command_reply *reply, const char *path,
                    struct zcl_contrib_worker_policy *out, int *host_guard)
{
    char *raw;
    struct json_value doc;
    char err[64];
    size_t n = 0;
    int ok;
    if (host_guard) *host_guard = 0;
    raw = zcl_reply_alloc(reply, APC_POLICY_CAP, "contrib.autopilot.policy");
    if (!raw) return 0;
    if (!zcl_contrib_init_read(path, raw, APC_POLICY_CAP, &n, true)) return 0;
    json_init(&doc);
    ok = json_read(&doc, raw, n) &&
         zcl_contrib_worker_policy_parse(&doc, out, err, sizeof err);
    if (ok && host_guard) *host_guard = apc_policy_guard(&doc);
    json_free(&doc);
    return ok;
}

static int64_t apc_sat_mul(int64_t a, int64_t b)
{
    if (a <= 0 || b <= 0) return 0;
    if (a > INT64_MAX / b) return INT64_MAX;
    return a * b;
}

void apc_limits(const struct zcl_contrib_worker_policy *policy,
                struct zcl_contrib_budget_limits *out)
{
    int64_t jobs = policy->daily_jobs_max;
    int64_t wall = policy->max_walltime_s;
    memset(out, 0, sizeof *out);
    if (jobs < 0) jobs = 0;
    if (wall < 0) wall = 0;
    out->max_jobs_per_day = jobs;
    out->max_tokens_per_day = apc_sat_mul(policy->max_est_tokens_per_job, jobs);
    out->max_driver_minutes_per_day = wall / 60;
    out->max_submissions_per_hour = jobs;
    out->circuit_breaker_fails = 5;
}

static int apc_copy_state(char *buf, size_t cap, const char *root,
                          const char *tail)
{
    int n = snprintf(buf, cap, "%s/%s", root, tail);
    if (n < 0 || (size_t)n >= cap) return 0;
    return apc_path_ok(buf, 0);
}

static const char *apc_home(void)
{
    const char *home = getenv("HOME");
#ifdef _WIN32
    if (!home || !home[0]) home = getenv("USERPROFILE");
#endif
    if (!home || !home[0] || !apc_path_ok(home, 0)) return NULL;
    return home;
}

int apc_default_state(char *buf, size_t cap)
{
    const char *xdg = getenv("XDG_STATE_HOME");
    const char *home;
    if (!buf || cap < 32) return 0;
    if (xdg) {
        if (!apc_path_ok(xdg, 0)) return 0;
        return apc_copy_state(buf, cap, xdg, "z23/contrib");
    }
    home = apc_home();
    if (!home) return 0;
    return apc_copy_state(buf, cap, home, ".local/state/z23/contrib");
}

int apc_default_config(char *buf, size_t cap)
{
    const char *home = apc_home();
    int n;
    if (!buf || cap < 64 || !home) return 0;
    n = snprintf(buf, cap, "%s/.config/z23/contrib-worker.json", home);
    if (n < 0 || (size_t)n >= cap) return 0;
    return apc_path_ok(buf, 1);
}

int apc_default_board(char *buf, size_t cap, const char *state_dir)
{
    char state[1024];
    const char *root = state_dir;
    if (!buf || cap < 64) return 0;
    if (!root) {
        if (!apc_default_state(state, sizeof state)) return 0;
        root = state;
    }
    return apc_copy_state(buf, cap, root, "board.json");
}

static int apc_stop(enum zcl_contrib_tick_outcome outcome)
{
    switch (outcome) {
    case ZCL_AP_TICK_PAUSED:
    case ZCL_AP_TICK_CIRCUIT_BREAKER:
    case ZCL_AP_TICK_BUDGET_COOLDOWN:
    case ZCL_AP_TICK_IDLE_NO_JOB:
    case ZCL_AP_TICK_NO_DRIVER:
    case ZCL_AP_TICK_YIELDED:
    case ZCL_AP_TICK_ERROR:
        return 1;
    default:
        return 0;
    }
}

void apc_run(const struct zcl_contrib_autopilot_cfg *cfg,
             const struct zcl_contrib_autopilot_candidate *cands, size_t count,
             int max_ticks, struct zcl_contrib_autopilot_result *last,
             int *ticks)
{
    int i;
    memset(last, 0, sizeof *last);
    *ticks = 0;
    for (i = 0; i < max_ticks; i++) {
        (void)zcl_contrib_autopilot_tick(cfg, cands, count, last);
        *ticks = i + 1;
        if (apc_stop(last->outcome)) return;
    }
}

int apc_env_pubkey(const char **out)
{
    const char *env = getenv("Z23_CONTRIB_PUBKEY");
    if (!out || !apc_hex64(env)) return 0;
    *out = env;
    return 1;
}

static int apc_targets(const struct cn_post *post, const char *need)
{
    const struct json_value *value;
    const char *nid;
    if (strcmp(post->kind, "claim") != 0) return 0;
    if (post->ref[0] && strcmp(post->ref, need) == 0) return 1;
    value = json_get(post->body, "need_post_id");
    if (!value || value->type != JSON_STR) return 0;
    nid = json_get_str(value);
    if (!nid || strcmp(nid, need) != 0) return 0;
    return 1;
}

static void apc_copy_hex(char *dst, const char *src)
{
    memcpy(dst, src, 64);
    dst[64] = '\0';
}

static int apc_claim_copy(const struct cn_post *post, const char *need,
                          struct zcl_contrib_claim_candidate *out)
{
    struct zcl_contrib_claim claim;
    char err[32];
    if (!apc_hex64(post->author)) return 0;
    if (!zcl_contrib_claim_parse(post->body, &claim, err, sizeof err)) return 0;
    if (strcmp(claim.need_post_id, need) != 0) return 0;
    memset(out, 0, sizeof *out);
    out->claim = claim;
    apc_copy_hex(out->claimant_pubkey_hex, post->author);
    out->claim_created_at = post->created;
    out->active_leases_for_key = 0;
    out->max_leases_for_key = 4;
    return 1;
}

static int apc_claims_for(struct zcl_command_reply *reply,
                          const struct cn_post *posts, size_t n,
                          const char *need,
                          const struct zcl_contrib_claim_candidate **out,
                          size_t *count)
{
    struct zcl_contrib_claim_candidate *buf;
    size_t i;
    size_t got = 0;
    buf = zcl_reply_alloc(reply, APC_CLAIMS_MAX * sizeof *buf,
                          "contrib.autopilot.claims");
    if (!buf) return 0;
    for (i = 0; i < n; i++) {
        if (!apc_targets(&posts[i], need)) continue;
        if (got >= APC_CLAIMS_MAX) return 0;
        if (!apc_claim_copy(&posts[i], need, &buf[got])) return 0;
        got++;
    }
    *out = got ? buf : NULL;
    *count = got;
    return 1;
}

static int apc_need_kind(const struct cn_post *post)
{
    if (strcmp(post->kind, "need") != 0) return 0;
    if (!apc_hex64(post->id)) return 2;
    if (!apc_hex64(post->author)) return 2;
    if (post->created <= 0) return 2;
    return 1;
}

static int apc_store_need(struct zcl_command_reply *reply,
                          const struct cn_post *posts, size_t n,
                          const struct cn_post *post,
                          struct zcl_contrib_autopilot_candidate *out)
{
    char err[64];
    const struct zcl_contrib_claim_candidate *claims = NULL;
    size_t count = 0;
    int kind = apc_need_kind(post);
    if (kind != 1) return kind;
    memset(out, 0, sizeof *out);
    if (!zcl_contrib_job_parse(post->body, &out->job, err, sizeof err))
        return 2;
    if (!apc_claims_for(reply, posts, n, post->id, &claims, &count)) return 2;
    apc_copy_hex(out->need_post_id, post->id);
    apc_copy_hex(out->maintainer_pubkey, post->author);
    out->need_created_at = post->created;
    out->claims = claims;
    out->claim_count = count;
    return 1;
}

static int apc_keep_one(struct zcl_contrib_autopilot_candidate *cands,
                        size_t cap, size_t *got,
                        const struct zcl_contrib_autopilot_candidate *src)
{
    if (*got >= cap) return 0;
    cands[*got] = *src;
    *got += 1;
    return 1;
}

static int apc_store_all(struct zcl_command_reply *reply,
                         const struct cn_post *posts, size_t n,
                         struct zcl_contrib_autopilot_candidate *cands,
                         size_t cap, size_t *got)
{
    size_t i;
    *got = 0;
    for (i = 0; i < n; i++) {
        struct zcl_contrib_autopilot_candidate one;
        int rc;
        memset(&one, 0, sizeof one);
        rc = apc_store_need(reply, posts, n, &posts[i], &one);
        if (rc > 1) return 0;
        if (rc == 1 && !apc_keep_one(cands, cap, got, &one)) return 0;
    }
    return 1;
}

static int apc_board_keep(struct zcl_command_reply *reply,
                          const struct cn_post *posts, size_t n,
                          struct zcl_contrib_autopilot_candidate **out,
                          size_t *count)
{
    struct zcl_contrib_autopilot_candidate *cands;
    size_t got = 0;
    cands = zcl_reply_alloc(reply, ZCL_CONTRIB_NEXT_POSTS_MAX * sizeof *cands,
                            "contrib.autopilot.cands");
    if (!cands) return 0;
    if (!apc_store_all(reply, posts, n, cands, ZCL_CONTRIB_NEXT_POSTS_MAX, &got))
        return 0;
    *out = cands;
    *count = got;
    return 1;
}

int apc_board_from_doc(struct zcl_command_reply *reply,
                       const struct json_value *doc,
                       struct zcl_contrib_autopilot_candidate **out,
                       size_t *count)
{
    struct json_value bodies;
    struct cn_post posts[ZCL_CONTRIB_NEXT_POSTS_MAX];
    size_t n = 0;
    int64_t board_now = 0;
    int ok = 0;
    if (!reply || !doc || !out || !count) return 0;
    json_init(&bodies);
    json_set_array(&bodies);
    /* board_now == 0 is a live envelope with no clock. Lease time stays the
     * command now (or the wall clock the command already resolved). */
    if (zcl_contrib_next_posts(doc, posts, ZCL_CONTRIB_NEXT_POSTS_MAX, &n,
                               &board_now, &bodies) &&
        board_now >= 0)
        ok = apc_board_keep(reply, posts, n, out, count);
    json_free(&bodies);
    return ok;
}

int apc_load_board(struct zcl_command_reply *reply, const char *path,
                   struct zcl_contrib_autopilot_candidate **out, size_t *count)
{
    char *raw;
    struct json_value doc;
    size_t n = 0;
    int ok = 0;
    raw = zcl_reply_alloc(reply, APC_BOARD_CAP, "contrib.autopilot.board");
    if (!raw) return 0;
    if (!zcl_contrib_init_read(path, raw, APC_BOARD_CAP, &n, false)) return 0;
    json_init(&doc);
    if (json_read(&doc, raw, n))
        ok = apc_board_from_doc(reply, &doc, out, count);
    json_free(&doc);
    return ok;
}

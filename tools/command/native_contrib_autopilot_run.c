/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: status, telemetry, and the one-turn runner handoff for one tick. */
#include "command/native_contrib_autopilot_priv.h"

#include "command/native_contrib_init.h"
#include "command/native_contrib_runner.h"
#include "json/json.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <direct.h>
#else
#include <unistd.h>
#endif

void ap_put(char *dst, size_t cap, const char *src)
{
    size_t i;
    if (!dst || cap == 0) return;
    if (!src) src = "";
    for (i = 0; src[i] && i + 1 < cap; i++) dst[i] = src[i];
    dst[i] = '\0';
}

static int ap_bad_comp(const char *s, size_t n)
{
    if (n == 1 && s[0] == '.') return 1;
    return n == 2 && s[0] == '.' && s[1] == '.';
}

int ap_path_safe(const char *path)
{
    const char *start;
    const char *p;
    if (!path || !path[0] || strlen(path) > 900) return 0;
    start = path;
    for (p = path;; p++) {
        unsigned char c = (unsigned char)*p;
        if (c != 0 && (c < 0x20 || c == 0x7f)) return 0;
        if (c != '/' && c != '\\' && c != 0) continue;
        if (ap_bad_comp(start, (size_t)(p - start))) return 0;
        if (c == 0) return 1;
        start = p + 1;
    }
}

int ap_join(char *out, size_t cap, const char *dir, const char *leaf)
{
    int n;
    if (!out || cap == 0 || !dir || !dir[0] || !leaf || !leaf[0]) return -1;
    if (strchr(leaf, '/') || strchr(leaf, '\\')) return -1;
    if (strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) return -1;
    n = snprintf(out, cap, "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int ap_mkdir(const char *path)
{
#if defined(_WIN32)
    return _mkdir(path);
#else
    return mkdir(path, 0700);
#endif
}

static int ap_lstat(const char *path, struct stat *st)
{
#if defined(_WIN32)
    return stat(path, st);
#else
    return lstat(path, st);
#endif
}

static int ap_dir_now(const char *path)
{
    struct stat st;
    if (ap_lstat(path, &st) != 0) return 0;
#if !defined(_WIN32)
    if (S_ISLNK(st.st_mode)) return -1;
#endif
    if (!S_ISDIR(st.st_mode)) return -1;
#if !defined(_WIN32)
    return chmod(path, 0700) == 0 ? 1 : -1;
#else
    return 1;
#endif
}

int ap_exists(const char *path)
{
    struct stat st;
    return path && stat(path, &st) == 0;
}

int ap_ensure_dir(const char *path)
{
    int have;
    if (!path || !path[0]) return -1;
    have = ap_dir_now(path);
    if (have != 0) return have > 0 ? 0 : -1;
    if (ap_mkdir(path) != 0 && errno != EEXIST) return -1;
    return ap_dir_now(path) > 0 ? 0 : -1;
}

void ap_status_fill(struct ap_ctx *c, enum zcl_contrib_fsm_state st)
{
    struct zcl_contrib_live_status *s = &c->status;
    memset(s, 0, sizeof *s);
    s->updated_at_unix = c->cfg->now_unix;
    s->state = st;
    ap_put(s->pubkey, sizeof s->pubkey, c->cfg->claimant_pubkey);
    ap_put(s->handle, sizeof s->handle, c->cfg->policy->handle);
    ap_put(s->driver, sizeof s->driver, c->driver_id);
    ap_put(s->compute_mode, sizeof s->compute_mode, c->compute_mode);
    if (c->chosen)
        ap_put(s->active_card_id, sizeof s->active_card_id, c->chosen->job.card_id);
    s->preflight_caught_total = c->caught;
    s->consecutive_local_fails = c->fails;
}

int ap_status_write(struct ap_ctx *c)
{
    if (!zcl_contrib_telemetry_write_status(c->status_path, &c->status)) {
        LOG_WARN("contrib.autopilot", "status write refused");
        return 0;
    }
    c->out->final_state = c->status.state;
    return 1;
}

int ap_finish_idle(struct ap_ctx *c, const char *why, int oc)
{
    ap_status_fill(c, ZCL_CFSM_IDLE);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    ap_put(c->out->reason, sizeof c->out->reason, why);
    return oc;
}

static const char *const k_ap_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static_assert(sizeof k_ap_areas / sizeof k_ap_areas[0] ==
                  (size_t)ZCL_CONTRIB_AREA_COUNT,
              "area names");

const char *ap_area_name(enum zcl_contrib_area area)
{
    if ((unsigned)area >= (unsigned)ZCL_CONTRIB_AREA_COUNT) return "";
    return k_ap_areas[area];
}

int ap_event(struct ap_ctx *c, enum zcl_contrib_fsm_state st,
             const char *outcome, const char *reason, int64_t tokens)
{
    struct zcl_contrib_telemetry_event ev;
    memset(&ev, 0, sizeof ev);
    ev.ts_unix = c->cfg->now_unix < 0 ? 0 : c->cfg->now_unix;
    ev.state = st;
    ap_put(ev.outcome, sizeof ev.outcome, outcome);
    if (c->chosen) {
        ap_put(ev.card_id, sizeof ev.card_id, c->chosen->job.card_id);
        ap_put(ev.area, sizeof ev.area, ap_area_name(c->chosen->job.area));
    }
    ap_put(ev.driver, sizeof ev.driver, c->driver_id);
    ev.tokens_used = tokens < 0 ? 0 : tokens;
    ap_put(ev.reason, sizeof ev.reason, reason);
    if (!zcl_contrib_telemetry_append(c->tel_path, &ev)) {
        LOG_WARN("contrib.autopilot", "telemetry append refused");
        return 0;
    }
    return 1;
}

static void ap_take_nonneg(const struct json_value *doc, const char *key,
                           int64_t *dst, int64_t cap)
{
    int64_t v = json_get_int(json_get(doc, key));
    if (v < 0) v = 0;
    if (v > cap) v = cap;
    *dst = v;
}

void ap_load_counts(struct ap_ctx *c)
{
    char raw[4096];
    size_t n = 0;
    struct json_value doc;
    int64_t caught = 0;
    int64_t fails = 0;
    c->caught = 0;
    c->fails = 0;
    if (!zcl_contrib_init_read(c->status_path, raw, sizeof raw, &n, true))
        return;
    json_init(&doc);
    if (!json_read(&doc, raw, n)) {
        json_free(&doc);
        return;
    }
    ap_take_nonneg(&doc, "preflight_caught_total", &caught, INT64_MAX);
    ap_take_nonneg(&doc, "consecutive_local_fails", &fails, 1000000);
    json_free(&doc);
    c->caught = caught;
    c->fails = (int)fails;
}

int ap_load_events(struct ap_ctx *c, struct zcl_contrib_telemetry_event *ev,
                   size_t max, size_t *n)
{
    struct stat st;
    *n = 0;
    if (stat(c->tel_path, &st) != 0) return 1;
    if (!S_ISREG(st.st_mode)) return 0;
    if (!zcl_contrib_telemetry_read_recent(c->tel_path, ev, max, n)) return 0;
    return 1;
}

static int ap_dry(struct ap_ctx *c)
{
    ap_status_fill(c, ZCL_CFSM_DONE);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    ap_put(c->out->reason, sizeof c->out->reason, "dry_run");
    c->out->attempts_used = 0;
    c->out->preflight_repaired = false;
    ap_feedback_on_success(c);
    return ZCL_AP_TICK_SUBMITTED;
}

static int ap_bundle_leaf(struct ap_ctx *c, char *leaf, size_t cap)
{
    int n = snprintf(leaf, cap, "%s.bundle", c->chosen->job.card_id);
    if (n < 0 || (size_t)n >= cap) return -1;
    return ap_join(c->bundle, sizeof c->bundle, c->cfg->state_dir, leaf);
}

static void ap_fill_req(struct ap_ctx *c, struct zcl_contrib_run_request *req)
{
    const struct zcl_contrib_autopilot_candidate *s = c->chosen;
    memset(req, 0, sizeof *req);
    req->repo_root = c->cfg->repo_root;
    req->scratch_parent = c->cfg->scratch_parent;
    req->maintainer_pubkey = s->maintainer_pubkey;
    req->policy = c->cfg->policy;
    req->job = &s->job;
    req->driver_id = c->driver_id;
    req->driver_bin = c->driver_bin;
    req->model_opt = c->cfg->model_opt ? c->cfg->model_opt : "";
    req->timeout_ms = c->cfg->timeout_ms;
    req->max_local_attempts = s->job.max_attempts;
    req->remaining_ttl_s = s->job.lease_ttl_s;
    req->bundle_out_path = c->bundle;
}

static void ap_apply_run(struct ap_ctx *c, enum zcl_contrib_run_status st,
                         const struct zcl_contrib_run_result *res)
{
    int caught = res->preflight_repaired || st == ZCL_CONTRIB_RUN_PREFLIGHT_REJECTED;
    if (caught && c->caught < INT64_MAX) c->caught++;
    if (st == ZCL_CONTRIB_RUN_OK) c->fails = 0;
    else if (c->fails < 1000000) c->fails++;
}

static int64_t ap_tokens(const struct zcl_contrib_job *job, int ran)
{
    if (!ran || !job || job->est_tokens <= 0) return 0;
    return job->est_tokens;
}

static int ap_record(struct ap_ctx *c, enum zcl_contrib_run_status st,
                     const struct zcl_contrib_run_result *res)
{
    int ok = st == ZCL_CONTRIB_RUN_OK;
    const char *outcome = ok ? "submitted" : "local_fail";
    const char *why = "local_fail";
    enum zcl_contrib_fsm_state end;
    if (ok) why = "submitted";
    else if (res->error_code[0]) why = res->error_code;
    end = ok ? ZCL_CFSM_AWAITING_VERDICT : ZCL_CFSM_COOLDOWN;
    ap_apply_run(c, st, res);
    if (!ap_event(c, end, outcome, why, ap_tokens(&c->chosen->job, res->attempts_used > 0)))
        return ap_fail(c, "telemetry_append");
    ap_status_fill(c, end);
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    c->out->attempts_used = res->attempts_used;
    c->out->preflight_repaired = res->preflight_repaired;
    ap_put(c->out->reason, sizeof c->out->reason, why);
    if (!ok) {
        ap_feedback_on_fail(c, res);
        return ZCL_AP_TICK_EXEC_FAILED;
    }
    ap_put(c->out->bundle_path, sizeof c->out->bundle_path, c->bundle);
    ap_put(c->out->bundle_sha256, sizeof c->out->bundle_sha256, res->bundle_sha256);
    ap_feedback_on_success(c);
    return ZCL_AP_TICK_SUBMITTED;
}

int ap_execute(struct ap_ctx *c)
{
    struct zcl_contrib_run_request req;
    struct zcl_contrib_run_result res;
    char leaf[80];
    if (!c->chosen) return ap_fail(c, "no_selection");
    ap_feedback_guardrails(c);
    if (c->cfg->dry_run) return ap_dry(c);
    if (ap_bundle_leaf(c, leaf, sizeof leaf) != 0) return ap_fail(c, "bad_bundle");
    ap_status_fill(c, ZCL_CFSM_EXECUTING);
    c->status.step_started_unix = c->cfg->now_unix;
    if (!ap_status_write(c)) return ap_fail(c, "status_write");
    ap_fill_req(c, &req);
    memset(&res, 0, sizeof res);
    return ap_record(c, zcl_contrib_runner_execute(&req, &res), &res);
}

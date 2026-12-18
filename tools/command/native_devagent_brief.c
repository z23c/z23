/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: lab.brief - "where is the lab right now?" in one bounded
 *          JSON object, composed from existing leaves only.
 *
 * WHAT IT IS. A read-only composition. It owns no state: every section names
 * the leaf (or the git object) it was read from, and a section whose source
 * fails is a typed {"unavailable":{"code","why"}} field, never a crash and
 * never a guess.
 *
 *   checkout   dev.agent.start + git      branch, head, behind, ahead, dirty
 *   node       core.status.brief            tip, gap, sync, peers, rss_mb,
 *                                           healthy, blocker
 *   land       dev.land.status              queued, in flight, last landed,
 *                                           last failure
 *   plan       docs/work/FORWARD_PLAN.md    first three "Now" titles at HEAD
 *   goals      fleet.goals                  tally and the failing goals
 *   card       fleet.objectives.brief       the one unclaimed work card
 *   agents     dev.agent.queue (status)     queued and running units
 *   deadlines  ops.mesh.device.pair.status  soonest pairing expiry
 *   throughput dev.loop.land_stats          24 h landed, failed, conflict,
 *                                           cancelled, failure rate against
 *                                           its target, landed median and p90,
 *                                           wait median, resubmits, top failure
 *   next       derived from the sections above: one command
 *
 * BUDGET. The data object is at most ZCL_DAB_DATA_CAP bytes (the leaf's
 * response budget of 3072 bytes covers the whole envelope). The cap sits far
 * above the worst case on purpose: a brief that refuses to render is worse
 * than a long one, and what keeps the brief small is what it composes.
 * Every string is
 * clipped to printable ASCII with no quote or backslash, to a per-field cap,
 * and a clipped string ends in "..." so the cut is visible. The per-field
 * caps are chosen so the worst case fits; the final size check is a
 * fail-closed guard (BRIEF_OVER_BUDGET), not a trimming step.
 */

#include "command/native_devagent_brief.h"

#include "base/safe_alloc.h"
#include "kernel/command_registry.h"
#include "util/spawn.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZCL_DAB_LEAF "lab.brief"
/* Leaves ~430 bytes of the 3072 envelope for the header: request id,
 * authority and session can be longer than the local operator's. */
#define ZCL_DAB_DATA_CAP 2560
#define ZCL_DAB_PLAN_ITEMS 3
#define ZCL_DAB_PLAN_PATH "docs/work/FORWARD_PLAN.md"
#define ZCL_DAB_PLAN_CAP (96 * 1024)
#define ZCL_DAB_SUB_CAP (72 * 1024)
#define ZCL_DAB_TIP 12
#define ZCL_DAB_TS 25
#define ZCL_DAB_STATE 12
#define ZCL_DAB_REASON 88
#define ZCL_DAB_TITLE 96
#define ZCL_DAB_WHY 80
#define ZCL_DAB_WORD 20
#define ZCL_DAB_REF 24
#define ZCL_DAB_HEAD 15
#define ZCL_DAB_NAME 24
#define ZCL_DAB_OUTCOME 56
#define ZCL_DAB_BLOCKER 40
#define ZCL_DAB_FAIL 24
#define ZCL_DAB_FAILS 3
#define ZCL_DAB_WINDOW_H 24

static const char *const k_dab_leaf[ZCL_BRIEF_SOURCE_COUNT] = {
    "dev.agent.start", "core.status.brief", "dev.land.status",
    ZCL_DAB_PLAN_PATH "@HEAD", "fleet.goals", "fleet.objectives.brief",
    "dev.agent.queue", "ops.mesh.device.pair.status", "dev.loop.land_stats"};
static const char *const k_dab_key[ZCL_BRIEF_SOURCE_COUNT] = {
    "checkout", "node", "land", "plan", "goals", "card", "agents", "deadlines",
    "throughput"};
/* The literal input each registry source is asked with. The checkout and the
 * plan read no leaf; the deadlines input gains the datadir when one is named. */
#define ZCL_DAB_STR_(x) #x
#define ZCL_DAB_STR(x) ZCL_DAB_STR_(x)
static const char *const k_dab_input[ZCL_BRIEF_SOURCE_COUNT] = {
    "{}", "{}", "{\"json\":true}", "{}", "{\"no_rebuild\":true}", "{}",
    "{\"action\":\"status\"}", "{}",
    "{\"hours\":" ZCL_DAB_STR(ZCL_DAB_WINDOW_H) "}"};

struct dab_res {
    bool ok;
    struct json_value data;
    char code[40];
    char why[ZCL_DAB_WHY + 1];
};

struct dab_facts {
    bool node_bad;
    bool land_bad;
    bool failure_newer;
    bool renew_due;
    bool card_open;
    int64_t inflight;
};

static zcl_devagent_brief_fetch_fn g_dab_fetch;

void zcl_devagent_brief_set_fetch(zcl_devagent_brief_fetch_fn fn)
{
    g_dab_fetch = fn;
}

/* Printable ASCII only, no quote or backslash, at most max bytes with a
 * visible "..." marker when something was cut. */
static void dab_clip(char *dst, size_t max, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    size_t keep = n > max ? max - 3 : n;
    for (size_t i = 0; i < keep; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c > 0x7e || c == '"' || c == '\\') ? ' ' : (char)c;
    }
    if (n > max) {
        memcpy(dst + keep, "...", 3);
        keep += 3;
    }
    dst[keep] = '\0';
}

static void dab_put_str(struct json_value *obj, const char *key, size_t max,
                        const char *src)
{
    char buf[ZCL_DAB_TITLE + 1];
    dab_clip(buf, max, src);
    (void)json_push_kv_str(obj, key, buf);
}

/* Copy one scalar (int or string) from `data[key]` to `obj[out]`. */
static bool dab_copy_scalar(struct json_value *obj, const char *out,
                            const struct json_value *data, const char *key)
{
    const struct json_value *v = json_get(data, key);
    if (v && v->type == JSON_INT) {
        (void)json_push_kv_int(obj, out, json_get_int(v));
        return true;
    }
    if (v && v->type == JSON_STR && json_get_str(v)) {
        dab_put_str(obj, out, ZCL_DAB_WORD, json_get_str(v));
        return true;
    }
    return false;
}

static const char *dab_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    const char *s = v && v->type == JSON_STR ? json_get_str(v) : NULL;
    return s ? s : "";
}

static void dab_unavailable(struct json_value *sec, const char *code,
                            const char *why)
{
    struct json_value u;
    json_init(&u);
    json_set_object(&u);
    dab_put_str(&u, "code", 39, code);
    dab_put_str(&u, "why", ZCL_DAB_WHY, why);
    (void)json_push_kv(sec, "unavailable", &u);
    json_free(&u);
}

/* ---- sections ----------------------------------------------------------- */

/* dev.agent.start: branch and head from situation, the dirt from worktree,
 * and the distance from base.head that dab_live_checkout counted. A detached
 * checkout has an empty branch and still orients. */
static bool dab_fill_checkout(struct json_value *sec,
                              const struct json_value *d)
{
    const struct json_value *sit = json_get(d, "situation");
    const struct json_value *wt = json_get(d, "worktree");
    const struct json_value *tracked = json_get(wt, "dirty_tracked");
    const struct json_value *untracked = json_get(wt, "untracked");
    if (!sit || !dab_str(sit, "head")[0] || !tracked || tracked->type != JSON_INT ||
        !untracked || untracked->type != JSON_INT)
        return false;
    dab_put_str(sec, "branch", ZCL_DAB_REF, dab_str(sit, "branch"));
    dab_put_str(sec, "head", ZCL_DAB_HEAD, dab_str(sit, "head"));
    (void)dab_copy_scalar(sec, "behind", d, "behind");
    (void)dab_copy_scalar(sec, "ahead", d, "ahead");
    (void)json_push_kv_int(sec, "dirty",
                           json_get_int(tracked) + json_get_int(untracked));
    return true;
}

static bool dab_fill_node(struct json_value *sec, const struct json_value *d,
                          struct dab_facts *f)
{
    const struct json_value *gap = json_get(d, "gap");
    const struct json_value *healthy = json_get(d, "healthy");
    const char *sync = dab_str(d, "sync_state");
    if (!dab_copy_scalar(sec, "tip", d, "hstar"))
        return false;
    (void)dab_copy_scalar(sec, "gap", d, "gap");
    (void)dab_copy_scalar(sec, "sync", d, "sync_state");
    (void)dab_copy_scalar(sec, "peers", d, "peer_count");
    (void)dab_copy_scalar(sec, "rss_mb", d, "rss_mb");
    if (healthy && healthy->type == JSON_BOOL)
        (void)json_push_kv_bool(sec, "healthy", json_get_bool(healthy));
    if (dab_str(d, "primary_blocker")[0])
        dab_put_str(sec, "blocker", ZCL_DAB_BLOCKER, dab_str(d, "primary_blocker"));
    /* Behind or not at tip is the brief's "bad"; a node that is at tip and
     * still unhealthy names its blocker and lets the reader judge it. */
    f->node_bad = (gap && gap->type == JSON_INT && json_get_int(gap) > 0) ||
                  (sync[0] && strcmp(sync, "at_tip") != 0);
    return true;
}

static bool dab_is_failure(const char *state)
{
    return strcmp(state, "failed") == 0 || strcmp(state, "conflict") == 0 ||
           strcmp(state, "fenced") == 0 || strcmp(state, "cancelled") == 0;
}

static void dab_land_event(struct json_value *sec, const char *key,
                           const struct json_value *row, bool with_reason)
{
    struct json_value e;
    const char *tip = dab_str(row, "tip_pushed");
    json_init(&e);
    json_set_object(&e);
    if (with_reason)
        dab_put_str(&e, "state", ZCL_DAB_STATE, dab_str(row, "state"));
    dab_put_str(&e, "tip", ZCL_DAB_TIP, tip[0] ? tip : dab_str(row, "tip"));
    dab_put_str(&e, "ts", ZCL_DAB_TS, dab_str(row, "ts"));
    if (with_reason)
        dab_put_str(&e, "reason", ZCL_DAB_REASON, dab_str(row, "detail"));
    (void)json_push_kv(sec, key, &e);
    json_free(&e);
}

/* Outcomes are oldest first: scan from the newest end. */
static void dab_land_outcomes(struct json_value *sec,
                              const struct json_value *outs,
                              struct dab_facts *f)
{
    const struct json_value *landed = NULL, *failed = NULL;
    size_t n = outs && outs->type == JSON_ARR ? outs->num_children : 0;
    for (size_t i = n; i-- > 0 && !(landed && failed);) {
        const struct json_value *row = json_at(outs, i);
        const char *st = dab_str(row, "state");
        if (!landed && strcmp(st, "landed") == 0)
            landed = row;
        else if (!failed && dab_is_failure(st))
            failed = row;
    }
    if (landed)
        dab_land_event(sec, "last_landed", landed, false);
    if (failed)
        dab_land_event(sec, "last_failure", failed, true);
    f->failure_newer = failed &&
        (!landed || strcmp(dab_str(failed, "ts"), dab_str(landed, "ts")) > 0);
}

static bool dab_fill_land(struct json_value *sec, const struct json_value *d,
                          struct dab_facts *f)
{
    const struct json_value *q = json_get(d, "queued");
    const struct json_value *in = json_get(d, "in_flight");
    if (!q || q->type != JSON_ARR)
        return false;
    f->inflight = in && in->type == JSON_OBJ ? 1 : 0;
    (void)json_push_kv_int(sec, "queued", (int64_t)q->num_children);
    (void)json_push_kv_int(sec, "inflight", f->inflight);
    dab_land_outcomes(sec, json_get(d, "outcomes"), f);
    return true;
}

/* "1. **Title.** rest" -> "Title" (the bold title only, never the body). */
static void dab_plan_title(char *dst, size_t max, const char *line)
{
    const char *open = strstr(line, "**");
    const char *close = open ? strstr(open + 2, "**") : NULL;
    char tmp[ZCL_DAB_TITLE * 2 + 8];
    size_t len;
    if (!close) {
        dab_clip(dst, max, line);
        return;
    }
    len = (size_t)(close - (open + 2));
    if (len >= sizeof(tmp))
        len = sizeof(tmp) - 1;
    memcpy(tmp, open + 2, len);
    tmp[len] = '\0';
    dab_clip(dst, max, tmp);
}

static bool dab_fill_plan(struct json_value *sec, const struct json_value *d)
{
    const struct json_value *items = json_get(d, "items");
    struct json_value arr;
    size_t n = items && items->type == JSON_ARR ? items->num_children : 0;
    if (n == 0)
        return false;
    json_init(&arr);
    json_set_array(&arr);
    for (size_t i = 0; i < n && i < ZCL_DAB_PLAN_ITEMS; i++) {
        struct json_value s;
        char title[ZCL_DAB_TITLE + 1];
        dab_clip(title, ZCL_DAB_TITLE, json_get_str(json_at(items, i)));
        json_init(&s);
        json_set_str(&s, title);
        (void)json_push_back(&arr, &s);
        json_free(&s);
    }
    (void)json_push_kv(sec, "now", &arr);
    json_free(&arr);
    return true;
}

static size_t dab_count(const struct json_value *d, const char *key)
{
    const struct json_value *v = json_get(d, key);
    return v && v->type == JSON_ARR ? v->num_children : 0;
}

/* fleet.goals: the four-state tally, then the failing goals as
 * "<id> <title>", at most ZCL_DAB_FAILS of them; the tally already says
 * how many there are. */
static bool dab_fill_goals(struct json_value *sec, const struct json_value *d)
{
    static const char *const k_dab_grade[] = {"pass", "partial", "fail", "unmeasured"};
    const struct json_value *goals = json_get(d, "goals");
    const struct json_value *sum = json_get(d, "summary");
    struct json_value fails;
    size_t n = dab_count(d, "goals"), found = 0;
    if (!sum)
        return false;
    for (size_t i = 0; i < 4; i++)
        if (!dab_copy_scalar(sec, k_dab_grade[i], sum, k_dab_grade[i]))
            return false;
    json_init(&fails);
    json_set_array(&fails);
    for (size_t i = 0; i < n; i++) {
        const struct json_value *g = json_at(goals, i);
        char id[ZCL_DAB_WORD + 1], title[ZCL_DAB_FAIL + 1];
        char label[ZCL_DAB_FAIL + ZCL_DAB_WORD + 4], clip[ZCL_DAB_FAIL + 1];
        struct json_value s;
        if (!strcmp(dab_str(g, "id"), "G7"))
            dab_put_str(sec, "lookup", ZCL_DAB_WORD, dab_str(g, "grade"));
        if (found >= ZCL_DAB_FAILS || strcmp(dab_str(g, "grade"), "fail") != 0)
            continue;
        dab_clip(id, ZCL_DAB_WORD, dab_str(g, "id"));
        dab_clip(title, ZCL_DAB_FAIL, dab_str(g, "title"));
        (void)snprintf(label, sizeof(label), "%s %s", id, title);
        dab_clip(clip, ZCL_DAB_FAIL, label);
        json_init(&s);
        json_set_str(&s, clip);
        (void)json_push_back(&fails, &s);
        json_free(&s);
        found++;
    }
    (void)json_push_kv(sec, "fails", &fails);
    json_free(&fails);
    return true;
}

/* fleet.objectives.brief: the one unclaimed card, or all_taken when every
 * card has an owner. */
static bool dab_fill_card(struct json_value *sec, const struct json_value *d,
                          struct dab_facts *f)
{
    const struct json_value *taken = json_get(d, "all_taken");
    if (taken && taken->type == JSON_BOOL && json_get_bool(taken)) {
        (void)json_push_kv_bool(sec, "all_taken", true);
        return true;
    }
    if (!dab_str(d, "name")[0])
        return false;
    dab_put_str(sec, "name", ZCL_DAB_NAME, dab_str(d, "name"));
    dab_put_str(sec, "level", ZCL_DAB_WORD, dab_str(d, "level"));
    dab_put_str(sec, "outcome", ZCL_DAB_OUTCOME, dab_str(d, "outcome"));
    f->card_open = true;
    return true;
}

static bool dab_fill_agents(struct json_value *sec, const struct json_value *d)
{
    if (!json_get(d, "queued") && !json_get(d, "running"))
        return false;
    (void)json_push_kv_int(sec, "queued", (int64_t)dab_count(d, "queued"));
    (void)json_push_kv_int(sec, "running", (int64_t)dab_count(d, "running"));
    return true;
}

static bool dab_fill_deadlines(struct json_value *sec,
                               const struct json_value *d, struct dab_facts *f)
{
    const struct json_value *soon = json_get(d, "soonest_expiry");
    const struct json_value *now = json_get(d, "now");
    const struct json_value *due = json_get(d, "renew_due");
    if (!soon || soon->type != JSON_INT || !now || now->type != JSON_INT)
        return false;
    (void)dab_copy_scalar(sec, "active", d, "active_count");
    if (json_get_int(soon) > 0)
        (void)json_push_kv_int(sec, "soonest_expiry_in_s",
                               json_get_int(soon) - json_get_int(now));
    f->renew_due = due && due->type == JSON_BOOL && json_get_bool(due);
    (void)json_push_kv_bool(sec, "renew_due", f->renew_due);
    return true;
}

/* dev.loop.land_stats over the window: the queue's own reading of its
 * ledger, copied as it reports it. The totals are the section; the
 * durations are absent when the window held no row to measure. The top
 * failure is the dimension that failed the most rows in the window. The
 * yield is the share of notes that landed on their first row, and lead the
 * median submit to first landing. */
static bool dab_fill_throughput(struct json_value *sec, const struct json_value *d)
{
    const struct json_value *t = json_get(d, "totals");
    const struct json_value *by = json_get(d, "failures_by");
    const struct json_value *fp = json_get(d, "first_pass");
    const char *top = "";
    int64_t top_rows = 0;
    static const char *const k_req[][2] = {
        {"landed", "landed"}, {"failed", "failed"}, {"conflict", "conflict"},
        {"cancelled", "cancelled"}, {"fail_permille", "failure_rate_permille"},
        {"target_permille", "failure_target_permille"}};

    if (!t)
        return false;
    for (size_t i = 0; i < sizeof k_req / sizeof k_req[0]; i++)
        if (!dab_copy_scalar(sec, k_req[i][0], t, k_req[i][1]))
            return false;
    (void)json_push_kv_int(sec, "window_h", ZCL_DAB_WINDOW_H);
    (void)dab_copy_scalar(sec, "median_s", json_get(d, "landed_duration"), "median_s");
    (void)dab_copy_scalar(sec, "p90_s", json_get(d, "landed_duration"), "p90_s");
    (void)dab_copy_scalar(sec, "wait_s", json_get(d, "queue_wait"), "median_s");
    (void)dab_copy_scalar(sec, "resubmits", json_get(d, "notes"), "rows_in_repeated");
    (void)dab_copy_scalar(sec, "first_pass_permille", fp, "permille");
    (void)dab_copy_scalar(sec, "lead_s", fp, "lead_median_s");
    for (size_t i = 0; by && i < dab_count(d, "failures_by"); i++) {
        const struct json_value *row = json_at(by, i);
        int64_t rows = json_get_int(json_get(row, "rows"));
        if (rows > top_rows && dab_str(row, "dimension")[0]) {
            top_rows = rows;
            top = dab_str(row, "dimension");
        }
    }
    if (top[0])
        dab_put_str(sec, "top_failure", ZCL_DAB_FAIL, top);
    return true;
}

static bool dab_fill(enum zcl_devagent_brief_source src,
                     struct json_value *sec, const struct json_value *d,
                     struct dab_facts *f)
{
    switch (src) {
    case ZCL_BRIEF_CHECKOUT:
        return dab_fill_checkout(sec, d);
    case ZCL_BRIEF_NODE:
        return dab_fill_node(sec, d, f);
    case ZCL_BRIEF_LAND:
        return dab_fill_land(sec, d, f);
    case ZCL_BRIEF_PLAN:
        return dab_fill_plan(sec, d);
    case ZCL_BRIEF_GOALS:
        return dab_fill_goals(sec, d);
    case ZCL_BRIEF_CARD:
        return dab_fill_card(sec, d, f);
    case ZCL_BRIEF_AGENTS:
        return dab_fill_agents(sec, d);
    case ZCL_BRIEF_DEADLINES:
        return dab_fill_deadlines(sec, d, f);
    case ZCL_BRIEF_THROUGHPUT:
        return dab_fill_throughput(sec, d);
    default:
        return false;
    }
}

/* One section: provenance first, then either the fields or the typed
 * unavailable. A source that answered without the fields we need is
 * unavailable too (FIELDS_MISSING), never a half-filled section. */
static void dab_section(struct json_value *body, enum zcl_devagent_brief_source src,
                        const struct dab_res *r, struct dab_facts *f)
{
    struct json_value sec;
    json_init(&sec);
    json_set_object(&sec);
    (void)json_push_kv_str(&sec, src == ZCL_BRIEF_PLAN ? "source" : "leaf",
                           k_dab_leaf[src]);
    if (!r->ok) {
        dab_unavailable(&sec, r->code, r->why);
    } else if (!dab_fill(src, &sec, &r->data, f)) {
        dab_unavailable(&sec, "FIELDS_MISSING",
                        "the source answered without the fields the brief reads");
    }
    if (json_get(&sec, "unavailable")) {
        if (src == ZCL_BRIEF_NODE)
            f->node_bad = true;
        if (src == ZCL_BRIEF_LAND)
            f->land_bad = true;
    }
    (void)json_push_kv(body, k_dab_key[src], &sec);
    json_free(&sec);
}

/* The one command to run next, in the order of what is worst. */
static void dab_next(struct json_value *body, const struct dab_facts *f)
{
    const char *cmd = "z23 dev agent start";
    const char *why = f->card_open
        ? "nothing urgent; take the card or the first free Now item"
        : "nothing urgent; orient and take the first free Now item";
    struct json_value n;
    if (f->node_bad) {
        cmd = "z23 core status brief";
        why = "node unreachable, behind or not at tip";
    } else if (f->land_bad || f->failure_newer || f->inflight > 0) {
        cmd = "z23 dev land status";
        why = f->inflight > 0 ? "a land is in flight"
                              : "the land queue failed or is unreadable";
    } else if (f->renew_due) {
        cmd = "z23 ops mesh device pair status";
        why = "a pairing grant is due for renewal";
    }
    json_init(&n);
    json_set_object(&n);
    (void)json_push_kv_str(&n, "command", cmd);
    (void)json_push_kv_str(&n, "why", why);
    (void)json_push_kv(body, "next", &n);
    json_free(&n);
}

/* ---- live sources -------------------------------------------------------- */

static void dab_fail(char *code, size_t ccap, char *why, size_t wcap,
                     const char *c, const char *w)
{
    (void)snprintf(code, ccap, "%s", c);
    (void)snprintf(why, wcap, "%s", w);
}

/* Run one registry leaf in-process and hand back its envelope's data. */
static bool dab_run_leaf(const struct zcl_command_request *rq, const char *path,
                         const char *input_json, struct json_value *data,
                         char *code, size_t ccap, char *why, size_t wcap)
{
    const struct zcl_command_context *ctx = rq ? rq->context : NULL;
    const struct zcl_command_spec *spec;
    struct json_value in, env;
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_INTERNAL;
    bool was_alias = false, ok = false;
    char *out;
    size_t n;

    if (!ctx || !ctx->registry) {
        dab_fail(code, ccap, why, wcap, "NO_REGISTRY", "no command registry in this context");
        return false;
    }
    spec = zcl_command_registry_find(ctx->registry, path, &was_alias);
    out = zcl_malloc(ZCL_DAB_SUB_CAP, "agent brief sub-leaf reply");
    if (!spec || !out) {
        free(out);
        dab_fail(code, ccap, why, wcap, "LEAF_MISSING", "the leaf is not in this build");
        return false;
    }
    json_init(&in);
    json_init(&env);
    if (!json_read(&in, input_json, strlen(input_json))) {
        dab_fail(code, ccap, why, wcap, "BAD_INPUT", "could not prepare the leaf input");
        goto done;
    }
    n = zcl_command_registry_execute_json(ctx->registry, spec, ctx, &in, false,
                                          path, "full", 0, 0, NULL, out,
                                          ZCL_DAB_SUB_CAP, &exit_code);
    if (n == 0 || !json_read(&env, out, n)) {
        dab_fail(code, ccap, why, wcap, "BAD_REPLY", "the leaf produced no readable reply");
    } else if (!json_get_bool(json_get(&env, "ok")) || !json_get(&env, "data")) {
        const char *ec = dab_str(json_get(&env, "error"), "code");
        dab_fail(code, ccap, why, wcap, ec[0] ? ec : "LEAF_FAILED",
                 dab_str(json_get(&env, "error"), "message"));
    } else {
        json_copy(data, json_get(&env, "data"));
        ok = true;
    }
done:
    json_free(&in);
    json_free(&env);
    free(out);
    return ok;
}

/* The "Now" list: numbered lines under "## Now", up to the next "## ". */
static void dab_plan_collect(char *text, struct json_value *items)
{
    char *save = NULL;
    bool in_now = false;
    size_t found = 0;
    for (char *line = strtok_r(text, "\n", &save); line && found < ZCL_DAB_PLAN_ITEMS;
         line = strtok_r(NULL, "\n", &save)) {
        if (strncmp(line, "## ", 3) == 0) {
            in_now = strcmp(line, "## Now") == 0;
        } else if (in_now && line[0] >= '1' && line[0] <= '9' && line[1] == '.') {
            struct json_value s;
            char title[ZCL_DAB_TITLE + 1];
            dab_plan_title(title, ZCL_DAB_TITLE, line + 2);
            json_init(&s);
            json_set_str(&s, title);
            (void)json_push_back(items, &s);
            json_free(&s);
            found++;
        }
    }
}

static bool dab_live_plan(const struct zcl_command_request *rq,
                          struct json_value *data, char *code, size_t ccap,
                          char *why, size_t wcap)
{
    const char *root = rq && rq->context ? rq->context->source_root : NULL;
    const char *argv[8];
    size_t n = 0;
    struct json_value items;
    char *text = zcl_malloc(ZCL_DAB_PLAN_CAP, "agent brief plan text");
    int rc;

    if (!text) {
        dab_fail(code, ccap, why, wcap, "NO_MEMORY", "plan buffer");
        return false;
    }
    argv[n++] = "git";
    if (root && root[0]) {
        argv[n++] = "-C";
        argv[n++] = root;
    }
    argv[n++] = "show";
    argv[n++] = "HEAD:" ZCL_DAB_PLAN_PATH;
    argv[n] = NULL;
    rc = zcl_spawn_capture(argv, text, ZCL_DAB_PLAN_CAP, 10000);
    if (rc != 0) {
        free(text);
        dab_fail(code, ccap, why, wcap, "PLAN_UNREADABLE", "git show HEAD:" ZCL_DAB_PLAN_PATH " failed");
        return false;
    }
    json_init(&items);
    json_set_array(&items);
    dab_plan_collect(text, &items);
    json_set_object(data);
    (void)json_push_kv(data, "items", &items);
    json_free(&items);
    free(text);
    return true;
}

/* behind = commits in base.head that the checkout lacks, ahead = the
 * reverse; added to the dev.agent.start data only when git counts both. */
static void dab_count_gap(const struct zcl_command_request *rq,
                          struct json_value *data)
{
    const char *root = rq && rq->context ? rq->context->source_root : NULL;
    const char *base = dab_str(json_get(data, "base"), "head");
    const char *head = dab_str(json_get(data, "situation"), "head");
    const char *argv[8];
    char range[128], out[64] = "";
    long long behind = 0, ahead = 0;
    size_t n = 0;
    if (!base[0] || !head[0] ||
        strlen(base) + strlen(head) + 4 >= sizeof(range))
        return;
    (void)snprintf(range, sizeof(range), "%s...%s", base, head);
    argv[n++] = "git";
    if (root && root[0]) {
        argv[n++] = "-C";
        argv[n++] = root;
    }
    argv[n++] = "rev-list";
    argv[n++] = "--left-right";
    argv[n++] = "--count";
    argv[n++] = range;
    argv[n] = NULL;
    if (zcl_spawn_capture(argv, out, sizeof(out) - 1, 5000) != 0 ||
        sscanf(out, "%lld %lld", &behind, &ahead) != 2)
        return;
    (void)json_push_kv_int(data, "behind", behind);
    (void)json_push_kv_int(data, "ahead", ahead);
}

/* dev.agent.start for this checkout (cwd = the source root), then the
 * distance from base.head. The leaf alone is the section; the count is
 * additive and its absence only omits two fields. */
static bool dab_live_checkout(const struct zcl_command_request *rq,
                              struct json_value *data, char *code, size_t ccap,
                              char *why, size_t wcap)
{
    const char *root = rq && rq->context ? rq->context->source_root : NULL;
    char input[320] = "{}";
    if (root && root[0] && strlen(root) < 256 && !strpbrk(root, "\"\\"))
        (void)snprintf(input, sizeof(input), "{\"cwd\":\"%s\"}", root);
    if (!dab_run_leaf(rq, k_dab_leaf[ZCL_BRIEF_CHECKOUT], input, data, code,
                      ccap, why, wcap))
        return false;
    dab_count_gap(rq, data);
    return true;
}

static bool dab_live(const struct zcl_command_request *rq,
                     enum zcl_devagent_brief_source src, struct json_value *data,
                     char *code, size_t ccap, char *why, size_t wcap)
{
    char input[320];
    const char *sd = rq && rq->input ? dab_str(rq->input, "state_dir") : "";
    struct zcl_native_rpc_target target;
    bool ok;
    if (src >= ZCL_BRIEF_SOURCE_COUNT)
        return false;
    (void)snprintf(input, sizeof(input), "%s", k_dab_input[src]);
    if (src == ZCL_BRIEF_DEADLINES && sd[0] && strlen(sd) < 256 &&
        !strpbrk(sd, "\"\\"))
        (void)snprintf(input, sizeof(input), "{\"state_dir\":\"%s\"}", sd);
    if (src == ZCL_BRIEF_CHECKOUT)
        return dab_live_checkout(rq, data, code, ccap, why, wcap);
    if (src == ZCL_BRIEF_PLAN)
        return dab_live_plan(rq, data, code, ccap, why, wcap);
    if (src != ZCL_BRIEF_NODE)
        return dab_run_leaf(rq, k_dab_leaf[src], input, data, code, ccap, why, wcap);
    /* The brief asks the release node from whichever build runs it, through
     * the shared rule (native_command.h); a datadir the operator named is
     * kept and the lane node is asked instead. */
    zcl_native_rpc_target_enter(&target, ZCL_NATIVE_RPC_PROBE);
    ok = dab_run_leaf(rq, k_dab_leaf[src], input, data, code, ccap, why, wcap);
    zcl_native_rpc_target_leave(&target);
    return ok;
}

static void dab_fetch(const struct zcl_command_request *rq,
                      enum zcl_devagent_brief_source src, struct dab_res *r)
{
    zcl_devagent_brief_fetch_fn fn = g_dab_fetch ? g_dab_fetch : dab_live;
    json_init(&r->data);
    r->code[0] = r->why[0] = '\0';
    r->ok = fn(rq, src, &r->data, r->code, sizeof(r->code), r->why,
               sizeof(r->why));
    if (!r->ok && !r->code[0])
        (void)snprintf(r->code, sizeof(r->code), "UNAVAILABLE");
}

void zcl_native_handle_lab_brief(const struct zcl_command_request *request,
                                       struct zcl_command_reply *reply)
{
    struct dab_res res[ZCL_BRIEF_SOURCE_COUNT];
    struct dab_facts facts = {0};
    char sized[ZCL_DAB_DATA_CAP + 64];
    size_t len;

    if (!reply)
        return;
    json_set_object(&reply->data);
    (void)json_push_kv_str(&reply->data, "leaf", ZCL_DAB_LEAF);
    for (int i = 0; i < ZCL_BRIEF_SOURCE_COUNT; i++) {
        dab_fetch(request, (enum zcl_devagent_brief_source)i, &res[i]);
        dab_section(&reply->data, (enum zcl_devagent_brief_source)i, &res[i],
                    &facts);
        json_free(&res[i].data);
    }
    dab_next(&reply->data, &facts);
    len = json_write(&reply->data, sized, sizeof(sized));
    if (len > ZCL_DAB_DATA_CAP) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "BRIEF_OVER_BUDGET",
                               "compose", false, false,
                               "the composed brief exceeds its size cap",
                               "tools/command/native_devagent_brief.c");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
}

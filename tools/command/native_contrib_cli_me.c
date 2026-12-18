/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.me reads local telemetry and renders a scorecard. */
#include "native_contrib_cli.h"
#include "native_contrib_cli_priv.h"
#include "native_contrib_schema.h"
#include "native_contrib_stats.h"
#include "native_contrib_telemetry.h"

#include "platform/clock.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { ME_RECENT_MAX = 256, ME_CARD_MAX = 4096 };

struct ccl_me_in {
    char state[4096];
    char verdicts[4096];
    char config[4096];
    char key[65];
    char handle[33];
    int has_verdicts;
    int has_config;
};

struct ccl_me_pack {
    struct ccl_me_in in;
    struct zcl_contrib_telemetry_event *ev;
    size_t n_ev;
    int paused;
    char why[64];
    struct zcl_contrib_stats_ledger *led;
    struct zcl_contrib_budget_limits lim;
    struct zcl_contrib_budget_verdict verdict;
    struct zcl_contrib_live_status st;
    char card[ME_CARD_MAX];
};

static int64_t me_sat_add(int64_t a, int64_t b)
{
    if (a < 0) a = 0;
    if (b < 0) b = 0;
    if (a > INT64_MAX - b) return INT64_MAX;
    return a + b;
}

static int64_t me_sat_mul(int64_t a, int64_t b)
{
    if (a <= 0 || b <= 0) return 0;
    if (a > INT64_MAX / b) return INT64_MAX;
    return a * b;
}

static int me_in_win(int64_t ts, int64_t now, int64_t window)
{
    if (ts < 0 || now < 0 || ts > now) return 0;
    if (now < window) return 1;
    return ts > now - window;
}

static int me_event_bad(const struct zcl_contrib_telemetry_event *ev, int k)
{
    if (!k) return 1;
    if (ev->ts_unix < 0 || ev->tokens_used < 0 || ev->elapsed_s < 0) return 1;
    return 0;
}

static int me_sub_hour(int64_t ts, int64_t now, int k)
{
    return me_in_win(ts, now, 3600) && (k == 1 || k == 4);
}

static void me_window(const struct zcl_contrib_telemetry_event *ev, size_t n,
                      int64_t now, int64_t *jobs, int64_t *tokens,
                      int64_t *elapsed, int64_t *subs)
{
    size_t i;
    *jobs = 0;
    *tokens = 0;
    *elapsed = 0;
    *subs = 0;
    if (!ev) return;
    for (i = 0; i < n; i++) {
        int k = zcl_contrib_telemetry_outcome_kind(ev[i].outcome);
        if (me_event_bad(&ev[i], k) || !me_in_win(ev[i].ts_unix, now, 86400))
            continue;
        *jobs = me_sat_add(*jobs, 1);
        *tokens = me_sat_add(*tokens, ev[i].tokens_used);
        *elapsed = me_sat_add(*elapsed, ev[i].elapsed_s);
        if (me_sub_hour(ev[i].ts_unix, now, k)) *subs = me_sat_add(*subs, 1);
    }
}

static void me_limits_default(struct zcl_contrib_budget_limits *lim)
{
    memset(lim, 0, sizeof *lim);
    lim->max_jobs_per_day = 24;
    lim->max_tokens_per_day = 1000000;
    lim->max_driver_minutes_per_day = 240;
    lim->max_submissions_per_hour = 8;
    lim->circuit_breaker_fails = 5;
}

static int me_limits_set(struct zcl_contrib_budget_limits *lim, const char *key,
                         int64_t n)
{
    if (strcmp(key, "max_jobs_per_day") == 0) lim->max_jobs_per_day = n;
    else if (strcmp(key, "max_tokens_per_day") == 0) lim->max_tokens_per_day = n;
    else if (strcmp(key, "max_driver_minutes_per_day") == 0)
        lim->max_driver_minutes_per_day = n;
    else if (strcmp(key, "max_submissions_per_hour") == 0)
        lim->max_submissions_per_hour = n;
    else if (strcmp(key, "circuit_breaker_fails") == 0 && n <= 1000000)
        lim->circuit_breaker_fails = (int)n;
    else
        return 0;
    return 1;
}

static int me_limits_overlay(struct zcl_contrib_budget_limits *lim,
                             const struct json_value *obj)
{
    size_t i;
    if (obj->num_children > 0 && !obj->keys) return 0;
    for (i = 0; i < obj->num_children; i++) {
        const struct json_value *v = &obj->children[i];
        int64_t n;
        if (!v || v->type != JSON_INT) return 0;
        n = json_get_int(v);
        if (n < 0 || !me_limits_set(lim, obj->keys[i], n)) return 0;
    }
    return 1;
}

static void me_limits_policy(struct zcl_contrib_budget_limits *lim,
                             const struct zcl_contrib_worker_policy *p)
{
    int64_t per = p->max_walltime_s / 60;
    if (per < 1) per = 1;
    lim->max_jobs_per_day = p->daily_jobs_max;
    lim->max_tokens_per_day = me_sat_mul(p->max_est_tokens_per_job, p->daily_jobs_max);
    lim->max_driver_minutes_per_day = me_sat_mul(per, p->daily_jobs_max);
    lim->max_submissions_per_hour = p->max_concurrency > 0 ? p->max_concurrency : 1;
    lim->circuit_breaker_fails = 5;
}

static int me_limits_parse(struct zcl_command_reply *reply, const char *text,
                           size_t n, struct zcl_contrib_budget_limits *lim)
{
    struct json_value v;
    struct zcl_contrib_worker_policy *policy;
    char err[64];
    int ok;
    json_init(&v);
    ok = json_read(&v, text, n) && v.type == JSON_OBJ;
    if (!ok) {
        json_free(&v);
        return 0;
    }
    if (!json_get(&v, "pinned_maintainers")) {
        ok = me_limits_overlay(lim, &v);
        json_free(&v);
        return ok;
    }
    policy = zcl_reply_alloc(reply, sizeof *policy, "contrib.me.policy");
    ok = policy && zcl_contrib_worker_policy_parse(&v, policy, err, sizeof err);
    if (ok) me_limits_policy(lim, policy);
    json_free(&v);
    return ok;
}

static int me_copy_opt(const char *src, char *dst, size_t cap, int *flag)
{
    *flag = 0;
    if (!src) return 0;
    if (!ccl_store_path(dst, cap, src)) return 1;
    *flag = 1;
    return 0;
}

static int me_idents(struct ccl_me_in *q, const char *key, const char *handle)
{
    if (key && !ccl_key64(key)) return 1;
    if (key) memcpy(q->key, key, 65);
    if (handle && !zcl_contrib_stats_handle_ok(handle)) return 1;
    if (handle) snprintf(q->handle, sizeof q->handle, "%s", handle);
    return 0;
}

static int me_paths(const struct json_value *in, struct ccl_me_in *q)
{
    const char *state = NULL, *verd = NULL, *cfg = NULL;
    const char *key = NULL, *handle = NULL;
    memset(q, 0, sizeof *q);
    if (!ccl_opt_str(in, "state_dir", &state)) return 1;
    if (!ccl_opt_str(in, "verdicts_file", &verd)) return 1;
    if (!ccl_opt_str(in, "config", &cfg)) return 1;
    if (!ccl_opt_str(in, "key", &key)) return 1;
    if (!ccl_opt_str(in, "handle", &handle)) return 1;
    if (!ccl_state_dir(state, q->state, sizeof q->state)) return 1;
    if (me_copy_opt(verd, q->verdicts, sizeof q->verdicts, &q->has_verdicts))
        return 1;
    if (me_copy_opt(cfg, q->config, sizeof q->config, &q->has_config)) return 1;
    return me_idents(q, key, handle);
}

static int me_events(struct zcl_command_reply *reply, const char *dir,
                     struct zcl_contrib_telemetry_event **ev, size_t *n)
{
    char path[4096];
    int kind;
    *ev = NULL;
    *n = 0;
    if (!ccl_join(path, sizeof path, dir, "telemetry.jsonl")) return 2;
    kind = ccl_kind(path);
    if (kind == CCL_KIND_ABSENT) return 0;
    if (kind != CCL_KIND_FILE) return 2;
    *ev = zcl_reply_alloc(reply, sizeof **ev * ME_RECENT_MAX, "contrib.me.events");
    if (!*ev || !zcl_contrib_telemetry_read_recent(path, *ev, ME_RECENT_MAX, n))
        return 2;
    return 0;
}

static int me_pause_load(const char *dir, int *paused, char *why, size_t cap)
{
    char path[4096];
    bool immediate = false;
    int kind;
    *paused = 0;
    why[0] = '\0';
    if (!ccl_join(path, sizeof path, dir, "pause.sentinel")) return 2;
    kind = ccl_kind(path);
    if (kind == CCL_KIND_ABSENT) return 0;
    if (kind != CCL_KIND_FILE) return 2;
    if (!zcl_contrib_pause_check(path, &immediate, why, cap)) return 2;
    *paused = 1;
    return 0;
}

static int me_stats(struct zcl_command_reply *reply, const struct ccl_me_in *q,
                    struct zcl_contrib_stats_ledger **led)
{
    char *text = NULL;
    size_t n = 0;
    *led = NULL;
    if (!q->has_verdicts) return 0;
    if (ccl_kind(q->verdicts) != CCL_KIND_FILE) return 2;
    if (!ccl_slurp(reply, q->verdicts, &text, &n)) return 2;
    *led = zcl_reply_alloc(reply, sizeof **led, "contrib.me.ledger");
    if (!*led) return 2;
    zcl_contrib_stats_ledger_reset(*led);
    if (!zcl_contrib_stats_ingest_jsonl(*led, text, n)) return 2;
    if (!zcl_contrib_stats_finalize(*led)) return 2;
    return 0;
}

static int me_limits(struct zcl_command_reply *reply, const struct ccl_me_in *q,
                     struct zcl_contrib_budget_limits *lim)
{
    char *text = NULL;
    size_t n = 0;
    me_limits_default(lim);
    if (!q->has_config) return 0;
    if (ccl_kind(q->config) != CCL_KIND_FILE) return 2;
    if (!ccl_slurp(reply, q->config, &text, &n)) return 2;
    if (!me_limits_parse(reply, text, n, lim)) return 2;
    return 0;
}

static int me_row_match(const struct zcl_contrib_stats_row *row, const char *key,
                        const char *handle)
{
    if (key[0] && strcmp(row->contributor_key, key) != 0) return 0;
    if (handle[0] && strcmp(row->handle, handle) != 0) return 0;
    return key[0] || handle[0];
}

static void me_rank(struct zcl_contrib_live_status *st,
                    const struct zcl_contrib_stats_ledger *led, const char *key,
                    const char *handle)
{
    int i;
    st->tier = 0;
    st->rank = 0;
    st->landed_commits = 0;
    st->total_ranked = 0;
    if (!led || (!key[0] && !handle[0])) return;
    st->total_ranked = led->row_count;
    for (i = 0; i < led->row_count; i++) {
        const struct zcl_contrib_stats_row *row = &led->rows[i];
        if (!me_row_match(row, key, handle)) continue;
        st->tier = row->tier;
        st->rank = i + 1;
        st->landed_commits = row->landed_slices;
        if (!handle[0]) snprintf(st->handle, sizeof st->handle, "%s", row->handle);
        return;
    }
}

static void me_card_note(char *card, size_t cap, int paused, const char *why)
{
    size_t n = strlen(card);
    if (n >= cap) return;
    if (paused)
        snprintf(card + n, cap - n, "Pause: paused reason=%s\n", why ? why : "");
    else
        snprintf(card + n, cap - n, "Pause: running\n");
}

static int me_compute(struct zcl_command_reply *reply, struct ccl_me_pack *p)
{
    int64_t now = clock_now_wall_ms() / 1000;
    int64_t jobs = 0, tokens = 0, elapsed = 0, subs = 0;
    size_t n;
    me_window(p->ev, p->n_ev, now, &jobs, &tokens, &elapsed, &subs);
    memset(&p->st, 0, sizeof p->st);
    p->st.updated_at_unix = now;
    p->st.state = p->paused ? ZCL_CFSM_PAUSED : ZCL_CFSM_IDLE;
    snprintf(p->st.pubkey, sizeof p->st.pubkey, "%s", p->in.key);
    snprintf(p->st.handle, sizeof p->st.handle, "%s", p->in.handle);
    me_rank(&p->st, p->led, p->in.key, p->in.handle);
    if (ccl_me_live_apply(reply, p->in.state, &p->st, p->paused,
                          p->in.key[0] != '\0', p->in.handle[0] != '\0') != 0)
        return 2;
    p->st.jobs_24h = jobs;
    p->st.tokens_24h = tokens;
    p->st.minutes_24h = elapsed / 60;
    p->st.submissions_1h = subs;
    p->st.paused = p->paused != 0;
    if (p->paused) snprintf(p->st.pause_reason, sizeof p->st.pause_reason, "%s", p->why);
    if (!zcl_contrib_telemetry_eval_budget(p->ev, p->n_ev, now, &p->lim, &p->verdict))
        return 2;
    n = zcl_contrib_scorecard_render(&p->st, &p->lim, p->ev, p->n_ev, p->card,
                                     sizeof p->card);
    if (n == 0 && p->card[0] == '\0') return 2;
    me_card_note(p->card, sizeof p->card, p->paused, p->why);
    return 0;
}

static int me_prepare(struct zcl_command_reply *reply, const struct json_value *in,
                      struct ccl_me_pack *p)
{
    int err = me_paths(in, &p->in);
    if (err) return err;
    if (ccl_kind(p->in.state) != CCL_KIND_ABSENT &&
        ccl_kind(p->in.state) != CCL_KIND_DIR)
        return 2;
    err = me_events(reply, p->in.state, &p->ev, &p->n_ev);
    if (err) return err;
    err = me_pause_load(p->in.state, &p->paused, p->why, sizeof p->why);
    if (err) return err;
    err = me_stats(reply, &p->in, &p->led);
    if (err) return err;
    err = me_limits(reply, &p->in, &p->lim);
    if (err) return err;
    return me_compute(reply, p);
}

static const char *me_word(int paused, int allowed)
{
    if (paused) return "paused";
    if (!allowed) return "blocked";
    return "ok";
}

static int me_emit_ids(struct json_value *data, const char *status, int paused,
                       const char *why, size_t recent)
{
    return json_push_kv_str(data, "schema", "zcl.contrib_me.v1") &&
           json_push_kv_str(data, "status", status) &&
           json_push_kv_bool(data, "paused", paused != 0) &&
           json_push_kv_str(data, "pause_reason", why ? why : "") &&
           json_push_kv_int(data, "recent_count", (int64_t)recent);
}

static int me_emit_counts(struct json_value *data,
                          const struct zcl_contrib_live_status *st)
{
    return json_push_kv_int(data, "jobs_24h", st->jobs_24h) &&
           json_push_kv_int(data, "tokens_24h", st->tokens_24h) &&
           json_push_kv_int(data, "landed_commits", st->landed_commits) &&
           json_push_kv_int(data, "tier", st->tier) &&
           json_push_kv_int(data, "rank", st->rank);
}

static int me_emit_live(struct json_value *data,
                        const struct zcl_contrib_live_status *st)
{
    return json_push_kv_str(data, "fsm_state", zcl_contrib_fsm_name(st->state)) &&
           json_push_kv_str(data, "driver", st->driver) &&
           json_push_kv_str(data, "compute_mode", st->compute_mode) &&
           json_push_kv_str(data, "active_card_id", st->active_card_id) &&
           json_push_kv_int(data, "preflight_caught_total",
                            st->preflight_caught_total) &&
           json_push_kv_int(data, "consecutive_local_fails",
                            (int64_t)st->consecutive_local_fails);
}

static int me_emit_budget(struct json_value *data,
                          const struct zcl_contrib_budget_verdict *v)
{
    struct json_value budget;
    int ok;
    json_init(&budget);
    json_set_object(&budget);
    ok = json_push_kv_bool(&budget, "allowed", v->allowed) &&
         json_push_kv_str(&budget, "reason", v->reason) &&
         json_push_kv_bool(&budget, "engage_circuit_breaker",
                           v->engage_circuit_breaker) &&
         json_push_kv_int(&budget, "cooldown_s", v->cooldown_s) &&
         json_push_kv(data, "budget", &budget);
    json_free(&budget);
    return ok;
}

static int me_publish(struct zcl_command_reply *reply, const struct ccl_me_pack *p)
{
    const char *status = me_word(p->paused, p->verdict.allowed);
    const char *why = p->paused ? p->why : "";
    struct json_value *data = &reply->data;
    if (!me_emit_ids(data, status, p->paused, why, p->n_ev)) return 0;
    if (!me_emit_counts(data, &p->st)) return 0;
    if (!me_emit_live(data, &p->st)) return 0;
    if (!me_emit_budget(data, &p->verdict)) return 0;
    if (!ccl_me_emit_drivers(data, p->ev, p->n_ev)) return 0;
    return json_push_kv_str(data, "scorecard_ascii", p->card);
}

void zcl_native_handle_fleet_contrib_me(const struct zcl_command_request *request,
                                        struct zcl_command_reply *reply)
{
    struct ccl_me_pack pack;
    int err;
    if (!request || !reply) return;
    reply->data_schema = "zcl.contrib_me.v1";
    memset(&pack, 0, sizeof pack);
    err = me_prepare(reply, request->input, &pack);
    if (err == 1) {
        ccl_fail(reply, "CONTRIB_ME_BAD_INPUT",
                 "Refuse a key that is not 64 lowercase hex and any path containing '..' or a control character.");
        return;
    }
    if (err || !me_publish(reply, &pack))
        ccl_fail(reply, err ? "CONTRIB_ME_UNREADABLE" : "CONTRIB_ME_RESULT",
                 err ? "Could not read telemetry, live status, the pause sentinel, "
                       "verdicts, or config. Symlinks are refused."
                     : "Could not build the volunteer scorecard.");
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0.
 * Autopilot outcomes and live status.json for fleet.contrib.me.
 * Fixtures stay under test-tmp. */
#include "command/native_contrib_cli.h"
#include "command/native_contrib_cli_priv.h"
#include "command/native_contrib_telemetry.h"
#include "json/json.h"
#include <errno.h>
#include "test/windows_compat.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static int g_fail;
#define CK(name, cond) \
    do { if (!(cond)) { printf("contrib_me_live FAIL %s\n", (name)); g_fail++; } } while (0)

static int passed(const struct zcl_command_reply *reply)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static int failed_code(const struct zcl_command_reply *reply, const char *code)
{
    return reply->status == ZCL_COMMAND_STATUS_FAILED &&
           strcmp(reply->error.code, code) == 0;
}

static const char *jstr(const struct json_value *o, const char *key)
{
    const char *s = json_get_str(json_get(o, key));
    return s ? s : "";
}

static int64_t jint(const struct json_value *o, const char *key)
{
    const struct json_value *v = json_get(o, key);
    if (!v || v->type != JSON_INT) return -1;
    return json_get_int(v);
}

static int jbool(const struct json_value *o, const char *key)
{
    const struct json_value *v = json_get(o, key);
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static int tmpdir(char *dst, size_t cap)
{
    if (mkdir("test-tmp", 0700) != 0 && errno != EEXIST) return 0;
    if (cap < 24) return 0;
    snprintf(dst, cap, "test-tmp/cmelXXXXXX");
    return mkdtemp(dst) != NULL;
}

static int join2(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n = snprintf(dst, cap, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < cap;
}

static int write_text(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n = strlen(text);
    int ok;
    if (!fp) return 0;
    ok = fwrite(text, 1, n, fp) == n;
    fclose(fp);
    return ok;
}

static void key_fill(char *dst, char c)
{
    memset(dst, c, 64);
    dst[64] = '\0';
}

static int put_ev(const char *path, int64_t ts, const char *driver,
                  const char *outcome, int64_t tokens, int64_t elapsed)
{
    struct zcl_contrib_telemetry_event ev;
    memset(&ev, 0, sizeof ev);
    ev.ts_unix = ts;
    ev.state = ZCL_CFSM_DONE;
    snprintf(ev.outcome, sizeof ev.outcome, "%s", outcome);
    snprintf(ev.card_id, sizeof ev.card_id, "card");
    snprintf(ev.area, sizeof ev.area, "cli");
    snprintf(ev.driver, sizeof ev.driver, "%s", driver);
    ev.turnaround_s = 1;
    ev.tokens_used = tokens;
    ev.elapsed_s = elapsed;
    snprintf(ev.landed_commit, sizeof ev.landed_commit, "%s",
             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    snprintf(ev.reason, sizeof ev.reason, "ok");
    return zcl_contrib_telemetry_append(path, &ev) ? 1 : 0;
}

static int call_me(const char *dir, const char *key, const char *handle,
                   struct zcl_command_reply *reply)
{
    struct json_value in;
    struct zcl_command_request req;
    json_init(&in);
    json_set_object(&in);
    if (!json_push_kv_str(&in, "state_dir", dir)) {
        json_free(&in);
        zcl_command_reply_init(reply, NULL);
        return 0;
    }
    if (key && !json_push_kv_str(&in, "key", key)) {
        json_free(&in);
        zcl_command_reply_init(reply, NULL);
        return 0;
    }
    if (handle && !json_push_kv_str(&in, "handle", handle)) {
        json_free(&in);
        zcl_command_reply_init(reply, NULL);
        return 0;
    }
    memset(&req, 0, sizeof req);
    req.input = &in;
    zcl_command_reply_init(reply, NULL);
    zcl_native_handle_fleet_contrib_me(&req, reply);
    json_free(&in);
    return 1;
}

static int card_has(const struct json_value *data, const char *needle)
{
    return strstr(jstr(data, "scorecard_ascii"), needle) != NULL;
}

static void case_outcomes(void)
{
    char dir[64], tel[96];
    struct zcl_command_reply reply;
    const struct json_value *data;
    const char *card;
    int64_t now = (int64_t)time(NULL);
    CK("out-dir", tmpdir(dir, sizeof dir) && join2(tel, sizeof tel, dir, "telemetry.jsonl"));
    CK("out-old", put_ev(tel, now - 90000, "grok", "submitted", 999, 60));
    CK("out-sub", put_ev(tel, now - 30, "grok", "submitted", 10, 60));
    CK("out-fail", put_ev(tel, now - 20, "grok", "local_fail", 20, 60));
    CK("out-yield", put_ev(tel, now - 10, "grok", "yielded", 30, 60));
    CK("out-call", call_me(dir, NULL, NULL, &reply));
    data = &reply.data;
    card = jstr(data, "scorecard_ascii");
    CK("out-ok", passed(&reply) && jint(data, "recent_count") == 4);
    CK("out-jobs", jint(data, "jobs_24h") == 3 && jint(data, "tokens_24h") == 60);
    CK("out-card", card && strstr(card, "jobs 3/") && strstr(card, "tokens 60/") &&
                      strstr(card, "minutes 3/") && strstr(card, "sub/h 2/"));
    CK("out-rows", card && strstr(card, "outcome=submitted") &&
                      strstr(card, "outcome=local_fail") &&
                      strstr(card, "outcome=yielded"));
    zcl_command_reply_free(&reply);
}

static const char k_status[] =
    "{\"schema\":\"zcl.contrib_live_status.v1\",\"state\":\"executing\","
    "\"pubkey\":\"%s\",\"handle\":\"ada\",\"driver\":\"grok\","
    "\"compute_mode\":\"LOCAL_VERIFY\",\"active_card_id\":\"card-live\","
    "\"preflight_caught_total\":4,\"consecutive_local_fails\":2}\n";

static int write_status(const char *path, const char *pub)
{
    char body[512];
    int n = snprintf(body, sizeof body, k_status, pub);
    if (n < 0 || (size_t)n >= sizeof body) return 0;
    return write_text(path, body);
}

static void expect_live(const struct json_value *data, const char *step)
{
    CK("live-fields", strcmp(jstr(data, "fsm_state"), step) == 0 &&
                         strcmp(jstr(data, "driver"), "grok") == 0 &&
                         strcmp(jstr(data, "compute_mode"), "LOCAL_VERIFY") == 0 &&
                         strcmp(jstr(data, "active_card_id"), "card-live") == 0 &&
                         jint(data, "preflight_caught_total") == 4 &&
                         jint(data, "consecutive_local_fails") == 2);
    CK("live-card", card_has(data, "Handle: ada") && card_has(data, "Driver: grok") &&
                        card_has(data, "Mode: LOCAL_VERIFY") &&
                        card_has(data, "Preflight Shield: 4"));
}

static void case_status(void)
{
    char dir[64], path[96], pub[65], pause[96];
    struct zcl_command_reply reply;
    const struct json_value *data;
    key_fill(pub, 'c');
    CK("st-dir", tmpdir(dir, sizeof dir) &&
                     join2(path, sizeof path, dir, "status.json") &&
                     join2(pause, sizeof pause, dir, "pause.sentinel"));
    CK("st-file", write_status(path, pub));
    CK("st-call", call_me(dir, NULL, NULL, &reply));
    data = &reply.data;
    CK("st-ok", passed(&reply) && strcmp(jstr(data, "status"), "ok") == 0 &&
                   !jbool(data, "paused"));
    expect_live(data, "executing");
    CK("st-step", card_has(data, "step=executing") && card_has(data, "Pubkey: cccccccc"));
    zcl_command_reply_free(&reply);
    CK("st-pause", zcl_contrib_pause_set(pause, false, "hold"));
    CK("st-pcall", call_me(dir, NULL, NULL, &reply));
    data = &reply.data;
    CK("st-held", passed(&reply) && jbool(data, "paused") &&
                     strcmp(jstr(data, "status"), "paused") == 0 &&
                     strcmp(jstr(data, "fsm_state"), "paused") == 0 &&
                     card_has(data, "step=paused") &&
                     strcmp(jstr(data, "driver"), "grok") == 0);
    zcl_command_reply_free(&reply);
}

static void case_explicit(void)
{
    char dir[64], path[96], pub[65], mine[65];
    struct zcl_command_reply reply;
    const char *card;
    key_fill(pub, 'c');
    key_fill(mine, 'a');
    CK("ex-dir", tmpdir(dir, sizeof dir) && join2(path, sizeof path, dir, "status.json"));
    CK("ex-file", write_status(path, pub));
    CK("ex-call", call_me(dir, mine, "bea", &reply));
    card = jstr(&reply.data, "scorecard_ascii");
    CK("ex-ids", passed(&reply) && card && strstr(card, "Handle: bea") &&
                    strstr(card, "Pubkey: aaaaaaaa") && strstr(card, "Handle: ada") == NULL);
    CK("ex-drv", strcmp(jstr(&reply.data, "driver"), "grok") == 0 &&
                    strcmp(jstr(&reply.data, "fsm_state"), "executing") == 0);
    zcl_command_reply_free(&reply);
}

static void case_bad_status(void)
{
    char dir[64], path[96];
    struct zcl_command_reply reply;
    CK("bad-dir", tmpdir(dir, sizeof dir) && join2(path, sizeof path, dir, "status.json"));
    CK("bad-text", write_text(path, "{"));
    CK("bad-call", call_me(dir, NULL, NULL, &reply));
    CK("bad-code", failed_code(&reply, "CONTRIB_ME_UNREADABLE"));
    zcl_command_reply_free(&reply);
    remove(path);
    CK("bad-arr", write_text(path, "[]\n"));
    CK("bad-arr-call", call_me(dir, NULL, NULL, &reply));
    CK("bad-arr-code", failed_code(&reply, "CONTRIB_ME_UNREADABLE"));
    zcl_command_reply_free(&reply);
}

static void case_status_link(void)
{
#ifndef _WIN32
    char dir[64], path[96];
    struct zcl_command_reply reply;
    struct stat st;
    CK("lnk-dir", tmpdir(dir, sizeof dir) && join2(path, sizeof path, dir, "status.json"));
    CK("lnk", symlink("missing", path) == 0);
    CK("lnk-kind", lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    CK("lnk-call", call_me(dir, NULL, NULL, &reply));
    CK("lnk-code", failed_code(&reply, "CONTRIB_ME_UNREADABLE"));
    CK("lnk-left", lstat(path, &st) == 0 && S_ISLNK(st.st_mode));
    zcl_command_reply_free(&reply);
    remove(path);
#endif
}

static int row_is(const struct json_value *row, const char *driver,
                 int64_t runs, int64_t suc, int64_t failed, int64_t yielded,
                 int64_t tokens, int64_t elapsed)
{
    return row && strcmp(jstr(row, "driver"), driver) == 0 &&
           jint(row, "runs") == runs && jint(row, "succeeded") == suc &&
           jint(row, "failed") == failed && jint(row, "yielded") == yielded &&
           jint(row, "tokens") == tokens && jint(row, "elapsed_s") == elapsed;
}

static void case_drivers_empty(void)
{
    char dir[64];
    struct zcl_command_reply reply;
    const struct json_value *drivers;
    CK("drv0-dir", tmpdir(dir, sizeof dir));
    CK("drv0-call", call_me(dir, NULL, NULL, &reply));
    drivers = json_get(&reply.data, "drivers");
    CK("drv0-arr", passed(&reply) && drivers && drivers->type == JSON_ARR &&
                      drivers->num_children == 0);
    zcl_command_reply_free(&reply);
}

static void case_drivers_mix(void)
{
    static const struct {
        const char *driver, *outcome;
        int64_t tokens, elapsed;
    } mix[] = {
        {"grok", "submitted", 10, 5},
        {"grok", "landed", 20, 7},
        {"grok", "local_fail", 3, 2},
        {"grok", "yielded", 1, 1},
        {"opencode", "submitted", 8, 4},
        {"opencode", "submitted", 8, 4},
        {"opencode", "rejected", 2, 3},
        {"codex", "landed", 100, 50},
        {"codex", "local_fail", 1, 1},
        {"codex", "yielded", 1, 1},
        {"zed", "submitted", 6, 6},
        {"amy", "submitted", 5, 5},
        {"", "submitted", 999, 999}
    };
    char dir[64], tel[96];
    struct zcl_command_reply reply;
    const struct json_value *drivers;
    int64_t now = (int64_t)time(NULL);
    size_t i;
    CK("mix-dir", tmpdir(dir, sizeof dir) &&
                     join2(tel, sizeof tel, dir, "telemetry.jsonl"));
    for (i = 0; i < sizeof mix / sizeof mix[0]; i++)
        CK("mix-put", put_ev(tel, now - 40, mix[i].driver, mix[i].outcome,
                             mix[i].tokens, mix[i].elapsed));
    CK("mix-call", call_me(dir, NULL, NULL, &reply));
    drivers = json_get(&reply.data, "drivers");
    CK("mix-n", passed(&reply) && drivers && drivers->type == JSON_ARR &&
                   drivers->num_children == 5);
    CK("mix-grok", row_is(json_at(drivers, 0), "grok", 4, 2, 1, 1, 34, 15));
    CK("mix-open", row_is(json_at(drivers, 1), "opencode", 3, 2, 1, 0, 18, 11));
    CK("mix-codex", row_is(json_at(drivers, 2), "codex", 3, 1, 1, 1, 102, 52));
    CK("mix-amy", row_is(json_at(drivers, 3), "amy", 1, 1, 0, 0, 5, 5));
    CK("mix-zed", row_is(json_at(drivers, 4), "zed", 1, 1, 0, 0, 6, 6));
    zcl_command_reply_free(&reply);
}

static void fill_ev(struct zcl_contrib_telemetry_event *ev, const char *driver,
                    const char *outcome, int64_t tokens, int64_t elapsed)
{
    memset(ev, 0, sizeof *ev);
    ev->ts_unix = 1;
    ev->state = ZCL_CFSM_DONE;
    snprintf(ev->outcome, sizeof ev->outcome, "%s", outcome);
    snprintf(ev->driver, sizeof ev->driver, "%s", driver);
    ev->tokens_used = tokens;
    ev->elapsed_s = elapsed;
}

static void case_drivers_skip(void)
{
    struct zcl_contrib_telemetry_event ev[6];
    struct json_value data;
    const struct json_value *drivers;
    fill_ev(&ev[0], "grok", "submitted", -5, -3);
    ev[0].driver[0] = '\n';
    fill_ev(&ev[1], "", "landed", 9, 9);
    fill_ev(&ev[2], "grok", "local_fail", -4, 8);
    fill_ev(&ev[3], "grok", "yielded", 2, -1);
    fill_ev(&ev[4], "grok", "submitted", INT64_MAX, 1);
    fill_ev(&ev[5], "grok", "net_err", 4, 0);
    ev[5].driver[0] = 0x7f;
    json_init(&data);
    json_set_object(&data);
    CK("skip-emit", ccl_me_emit_drivers(&data, ev, 6));
    drivers = json_get(&data, "drivers");
    CK("skip-row", drivers && drivers->num_children == 1 &&
                      row_is(json_at(drivers, 0), "grok", 3, 1, 1, 1,
                             INT64_MAX, 9));
    json_free(&data);
    json_init(&data);
    json_set_object(&data);
    CK("skip-nil", ccl_me_emit_drivers(&data, NULL, 4));
    drivers = json_get(&data, "drivers");
    CK("skip-empty", drivers && drivers->type == JSON_ARR &&
                        drivers->num_children == 0);
    json_free(&data);
}

static void case_drivers_cap(void)
{
    struct zcl_contrib_telemetry_event ev[18];
    struct json_value data;
    const struct json_value *drivers;
    char name[16];
    int i;
    int seen = 0;
    for (i = 0; i < 17; i++) {
        snprintf(name, sizeof name, "d%02d", i);
        fill_ev(&ev[i], name, "submitted", 1, 1);
    }
    fill_ev(&ev[17], "d00", "landed", 3, 2);
    json_init(&data);
    json_set_object(&data);
    CK("cap-emit", ccl_me_emit_drivers(&data, ev, 18));
    drivers = json_get(&data, "drivers");
    CK("cap-n", drivers && drivers->num_children == 16);
    CK("cap-top", row_is(json_at(drivers, 0), "d00", 2, 2, 0, 0, 4, 3));
    if (drivers) {
        for (i = 0; i < (int)drivers->num_children; i++)
            if (strcmp(jstr(json_at(drivers, (size_t)i), "driver"), "d16") == 0)
                seen = 1;
    }
    CK("cap-drop", seen == 0);
    json_free(&data);
}

int contrib_me_live_cases(void)
{
    g_fail = 0;
    case_outcomes();
    case_status();
    case_explicit();
    case_bad_status();
    case_status_link();
    case_drivers_empty();
    case_drivers_mix();
    case_drivers_skip();
    case_drivers_cap();
    if (g_fail) printf("contrib_me_live: FAIL (%d)\n", g_fail);
    else printf("contrib_me_live: OK (0)\n");
    return g_fail;
}

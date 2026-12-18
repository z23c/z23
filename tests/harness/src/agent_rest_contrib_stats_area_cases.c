/* Copyright 2026 Rhett Creiton - Apache License 2.0
 * purpose: Read-only per-area and per-driver breakdown routes for Agent REST. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"

#include "config/boot_agent_rest.h"
#include "platform/directory_compat.h"
#include "../../../engine/controllers/src/api_controller_contrib_internal.h"
#include "../../../engine/composition/src/boot_agent_rest_contrib_stats_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char ar_board[] = "/api/v1/contrib/leaderboard";
static const char ar_me[] = "/api/v1/contrib/me";

static bool ar_call(const char *path, const char *query, const char *datadir,
                    struct json_value *out, int *status)
{
    struct rpc_http_rest_request req = {
        .method = "GET",
        .path = path,
        .query = query ? query : "",
        .datadir = datadir,
        .principal = RPC_REST_PRINCIPAL_PUBLIC,
        .caps = RPC_REST_CAP_PUBLIC_READ,
    };
    struct rpc_http_rest_response resp = {0};
    bool handled = boot_agent_rest_handle(&req, &resp, NULL);
    json_set_null(out);
    *status = handled ? resp.status_code : 0;
    handled = handled && resp.body && json_read(out, resp.body, resp.body_len);
    free(resp.body);
    return handled;
}

static bool ar_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n = strlen(text);
    bool ok;
    if (!fp) return false;
    ok = fwrite(text, 1, n, fp) == n;
    if (fclose(fp) != 0) return false;
    return ok;
}

static bool ar_place(char *dir, size_t cap, char *file, size_t fcap, const char *tag,
                     const char *text)
{
    char sub[576];
    int n;
    if (!test_mkdtemp(dir, cap, tag)) return false;
    n = snprintf(sub, sizeof sub, "%s/contrib", dir);
    if (n < 0 || (size_t)n >= sizeof sub) return false;
    if (!platform_directory_ensure(sub, 0700)) return false;
    n = snprintf(file, fcap, "%s/verdicts.jsonl", sub);
    if (n <= 0 || (size_t)n >= fcap) return false;
    return ar_write(file, text);
}

static void ar_fill(char *dst, char c)
{
    memset(dst, c, 64);
    dst[64] = '\0';
}

static const struct json_value *ar_row(const struct json_value *out,
                                       const char *arr, size_t i)
{
    return json_at(json_get(out, arr), i);
}

static int64_t ar_num(const struct json_value *obj, const char *key)
{
    return json_get_int(json_get(obj, key));
}

static const char *ar_str(const struct json_value *obj, const char *key)
{
    return json_get_str(json_get(obj, key));
}

static int ar_legacy(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char file[640];
    char key[65];
    char query[80];
    int status = 0;
    struct t_ev a1 = t_ev('a', "ada", "crypto-tests", 50, 1700000000LL, 1, 100);
    struct t_ev a2 = t_ev('a', "ada", "cli-ux", 51, 1700000000LL, 1, 40);
    json_init(&out);
    TEST_CASE("legacy verdicts feed by_area and areas_summary with no drivers") {
        a1.assertions = 4;
        a2.assertions = 1;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &a1));
        ASSERT(t_json(csf_text, sizeof csf_text, &a2));
        ASSERT(ar_place(dir, sizeof dir, file, sizeof file, "contrib_area_leg",
                        csf_text));
        ar_fill(key, 'a');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(ar_call(ar_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "known")));
        ASSERT_EQ((int64_t)json_size(json_get(&out, "by_area")), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "by_area", 0), "area"), "cli-ux");
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "landed_slices"), 1);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "by_area", 1), "area"), "crypto-tests");
        ASSERT_EQ((int64_t)json_size(json_get(&out, "drivers")), 0);
        ASSERT(ar_call(ar_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "areas_summary")), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 0), "area"), "cli-ux");
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 1), "area"),
                      "crypto-tests");
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 1), "landed_slices"), 1);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 1), "assertions_added"), 4);
    } TEST_END
    json_free(&out);
    return failures;
}

static int ar_exact(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char file[640];
    char key[65];
    char query[80];
    int status = 0;
    struct t_ev c1 = t_ev('c', "cy", "crypto-tests", 60, 1700000000LL, 1, 10);
    struct t_ev c2 = t_ev('c', "cy", "crypto-tests", 61, 1700000000LL, 1, 10);
    struct t_ev c3 = t_ev('c', "cy", "cli-ux", 62, 1700000000LL, 2, 10);
    struct t_ev c4 = t_ev('c', "cy", "cli-ux", 63, 1700000000LL, 1, 10);
    struct t_ev b1 = t_ev('b', "bob", "rest-api", 64, 1700000000LL, 1, 10);
    json_init(&out);
    TEST_CASE("multi-area multi-driver verdicts produce exact breakdowns") {
        c1.driver = "claude";
        c2.driver = "claude";
        c3.driver = "grok";
        c4.driver = "codex";
        c1.assertions = 3; c1.defects = 1;
        c2.assertions = 2; c2.repros = 1;
        c3.assertions = 1;
        c4.assertions = 4; c4.defects = 2;
        b1.assertions = 5; b1.repros = 2;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &c1));
        ASSERT(t_json(csf_text, sizeof csf_text, &c2));
        ASSERT(t_json(csf_text, sizeof csf_text, &c3));
        ASSERT(t_json(csf_text, sizeof csf_text, &c4));
        ASSERT(t_json(csf_text, sizeof csf_text, &b1));
        ASSERT(ar_place(dir, sizeof dir, file, sizeof file, "contrib_area_mix",
                        csf_text));
        ar_fill(key, 'c');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(ar_call(ar_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "known")));
        /* cli-ux and crypto-tests tie at 2 slices: lexicographical order. */
        ASSERT_EQ((int64_t)json_size(json_get(&out, "by_area")), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "by_area", 0), "area"), "cli-ux");
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "landed_slices"), 2);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "first_try_pct"), 50);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "assertions_added"), 5);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "defects_resolved"), 2);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "commons_repros"), 0);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "by_area", 1), "area"), "crypto-tests");
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 1), "landed_slices"), 2);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 1), "first_try_pct"), 100);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 1), "assertions_added"), 5);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 1), "defects_resolved"), 1);
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 1), "commons_repros"), 1);
        /* claude leads with 2 lands; codex sorts before grok at 1. */
        ASSERT_EQ((int64_t)json_size(json_get(&out, "drivers")), 3);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "drivers", 0), "driver"), "claude");
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 0), "landed"), 2);
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 0), "count"), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "drivers", 1), "driver"), "codex");
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 1), "landed"), 1);
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 1), "count"), 1);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "drivers", 2), "driver"), "grok");
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 2), "landed"), 1);
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 2), "count"), 1);
        /* A driver-less contributor keeps by_area but emits no drivers. */
        ar_fill(key, 'b');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(ar_call(ar_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "known")));
        ASSERT_EQ((int64_t)json_size(json_get(&out, "by_area")), 1);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "by_area", 0), "area"), "rest-api");
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "commons_repros"), 2);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "drivers")), 0);
        ASSERT(ar_call(ar_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "areas_summary")), 3);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 0), "area"), "cli-ux");
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 0), "landed_slices"), 2);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 0), "assertions_added"), 5);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 0), "defects_resolved"), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 1), "area"),
                      "crypto-tests");
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 1), "assertions_added"), 5);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 1), "defects_resolved"), 1);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 1), "commons_repros"), 1);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 2), "area"), "rest-api");
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 2), "landed_slices"), 1);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 2), "assertions_added"), 5);
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 2), "commons_repros"), 2);
    } TEST_END
    json_free(&out);
    return failures;
}

static int ar_unknown(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char file[640];
    char key[65];
    char query[80];
    int status = 0;
    struct t_ev a1 = t_ev('a', "ada", "crypto-tests", 70, 1700000000LL, 1, 10);
    json_init(&out);
    TEST_CASE("an unknown key still emits empty by_area and drivers arrays") {
        a1.assertions = 4;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &a1));
        ASSERT(ar_place(dir, sizeof dir, file, sizeof file, "contrib_area_unk",
                        csf_text));
        ar_fill(key, 'e'); /* valid lowercase hex, absent from the ledger */
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(ar_call(ar_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(!json_get_bool(json_get(&out, "known")));
        ASSERT(json_get(&out, "by_area") != NULL);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "by_area")), 0);
        ASSERT(json_get(&out, "drivers") != NULL);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "drivers")), 0);
    } TEST_END
    json_free(&out);
    return failures;
}

/* The legacy controller surface (api_contrib_serve_stats) serves the same
 * /api/v1/contrib routes through the engine controllers; pin its wiring to
 * the shared emitters with the same fixture. */
static uint8_t ar_ctrl_buf[65536];

static int ar_putenv(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value ? value : "");
#else
    if (!value || !value[0]) return unsetenv(name);
    return setenv(name, value, 1);
#endif
}

static int ar_controller(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char file[640];
    char key[65];
    char query[80];
    char saved[4096];
    const char *old;
    const char *body;
    size_t n;
    struct t_ev c1 = t_ev('c', "cy", "crypto-tests", 80, 1700000000LL, 1, 10);
    struct t_ev c2 = t_ev('c', "cy", "crypto-tests", 81, 1700000000LL, 1, 10);
    struct t_ev c3 = t_ev('c', "cy", "cli-ux", 82, 1700000000LL, 2, 10);
    struct t_ev b1 = t_ev('b', "bob", "rest-api", 83, 1700000000LL, 1, 10);
    json_init(&out);
    TEST_CASE("the controller surface emits identical breakdowns") {
        c1.driver = "claude";
        c2.driver = "claude";
        c3.driver = "grok";
        c1.assertions = 3;
        c2.assertions = 2;
        c3.assertions = 1;
        b1.assertions = 5;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &c1));
        ASSERT(t_json(csf_text, sizeof csf_text, &c2));
        ASSERT(t_json(csf_text, sizeof csf_text, &c3));
        ASSERT(t_json(csf_text, sizeof csf_text, &b1));
        ASSERT(ar_place(dir, sizeof dir, file, sizeof file, "contrib_area_ctl",
                        csf_text));
        old = getenv("Z23_CONTRIB_VERDICTS_FILE");
        saved[0] = '\0';
        if (old && old[0]) snprintf(saved, sizeof saved, "%s", old);
        ASSERT(ar_putenv("Z23_CONTRIB_VERDICTS_FILE", file) == 0);
        ar_fill(key, 'c');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        n = api_contrib_serve_stats(query, true, ar_ctrl_buf, sizeof ar_ctrl_buf);
        ar_ctrl_buf[n < sizeof ar_ctrl_buf ? n : sizeof ar_ctrl_buf - 1] = '\0';
        body = strstr((char *)ar_ctrl_buf, "\r\n\r\n");
        ASSERT(n > 0 && n < sizeof ar_ctrl_buf && body);
        ASSERT(json_read(&out, body + 4, strlen(body + 4)));
        ASSERT(json_get_bool(json_get(&out, "known")));
        ASSERT_EQ((int64_t)json_size(json_get(&out, "by_area")), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "by_area", 0), "area"), "crypto-tests");
        ASSERT_EQ(ar_num(ar_row(&out, "by_area", 0), "landed_slices"), 2);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "drivers")), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "drivers", 0), "driver"), "claude");
        ASSERT_EQ(ar_num(ar_row(&out, "drivers", 0), "landed"), 2);
        n = api_contrib_serve_stats("", false, ar_ctrl_buf, sizeof ar_ctrl_buf);
        ar_ctrl_buf[n < sizeof ar_ctrl_buf ? n : sizeof ar_ctrl_buf - 1] = '\0';
        body = strstr((char *)ar_ctrl_buf, "\r\n\r\n");
        ASSERT(n > 0 && n < sizeof ar_ctrl_buf && body);
        ASSERT(json_read(&out, body + 4, strlen(body + 4)));
        ASSERT_EQ((int64_t)json_size(json_get(&out, "areas_summary")), 3);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 0), "area"),
                      "crypto-tests");
        ASSERT_EQ(ar_num(ar_row(&out, "areas_summary", 0), "landed_slices"), 2);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "areas_summary", 2), "area"), "rest-api");
    } TEST_END
    /* Restore even when a mid-case assertion jumped to the case end. */
    (void)ar_putenv("Z23_CONTRIB_VERDICTS_FILE", saved[0] ? saved : NULL);
    json_free(&out);
    return failures;
}

static int ar_env(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512], file[640], env_file[640], got[640], saved[4096];
    char key[65], query[80];
    int status = 0;
    struct t_ev fen = t_ev('f', "fen", "cli-ux", 90, 1700000000LL, 1, 10);
    const char *old;
    json_init(&out);
    old = getenv("Z23_CONTRIB_VERDICTS_FILE");
    saved[0] = '\0';
    if (old && old[0]) snprintf(saved, sizeof saved, "%s", old);
    TEST_CASE("Z23_CONTRIB_VERDICTS_FILE wins over an explicit datadir") {
        struct rpc_http_rest_request req = {0};
        struct t_ev ada = t_ev('a', "ada", "crypto-tests", 91, 1700000000LL, 1, 10);
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &ada));
        ASSERT(ar_place(dir, sizeof dir, file, sizeof file, "contrib_area_env",
                        csf_text));
        ASSERT(snprintf(env_file, sizeof env_file, "%s/env-verdicts.jsonl", dir) > 0);
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &fen));
        ASSERT(ar_write(env_file, csf_text));
        req.datadir = dir;
        ASSERT(ar_putenv("Z23_CONTRIB_VERDICTS_FILE", env_file) == 0);
        ASSERT(boot_agent_rest_contrib_stats_path(&req, got, sizeof got));
        ASSERT_STR_EQ(got, env_file);
        ar_fill(key, 'f');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(ar_call(ar_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "known")));
        ASSERT_STR_EQ(ar_str(json_get(&out, "stats"), "handle"), "fen");
        ASSERT(ar_call(ar_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 1);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "entries", 0), "handle"), "fen");
        ASSERT(ar_putenv("Z23_CONTRIB_VERDICTS_FILE", NULL) == 0);
        ASSERT(boot_agent_rest_contrib_stats_path(&req, got, sizeof got));
        ASSERT_STR_EQ(got, file);
        ASSERT(ar_call(ar_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 1);
        ASSERT_STR_EQ(ar_str(ar_row(&out, "entries", 0), "handle"), "ada");
    } TEST_END
    /* Restore even when a mid-case assertion jumped to the case end. */
    (void)ar_putenv("Z23_CONTRIB_VERDICTS_FILE", saved[0] ? saved : NULL);
    json_free(&out);
    return failures;
}

int agent_rest_contrib_stats_area_cases(void)
{
    int failures = 0;
    failures += ar_legacy();
    failures += ar_exact();
    failures += ar_unknown();
    failures += ar_controller();
    failures += ar_env();
    return failures;
}

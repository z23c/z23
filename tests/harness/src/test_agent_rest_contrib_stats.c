/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Read-only contributor leaderboard routes for Agent REST. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"

#include "config/boot_agent_rest.h"
#include "platform/directory_compat.h"
#include "../../../engine/controllers/src/api_controller_contrib_internal.h"
#include "views/explorer_contrib_view_priv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int agent_rest_contrib_jobs_cases(void);
extern int agent_rest_contrib_stats_area_cases(void);
#if !defined(_WIN32)
#include <unistd.h>
#endif

static const char cs_board[] = "/api/v1/contrib/leaderboard";
static const char cs_me[] = "/api/v1/contrib/me";

static bool cs_call(const char *method, const char *path, const char *query,
                    const char *datadir, struct json_value *out, int *status)
{
    struct rpc_http_rest_request req = {
        .method = method,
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

static bool cs_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    bool ok;
    if (!fp) return false;
    n = strlen(text);
    ok = fwrite(text, 1, n, fp) == n;
    if (fclose(fp) != 0) return false;
    return ok;
}

static void cs_fill(char *dst, char c)
{
    memset(dst, c, 64);
    dst[64] = '\0';
}

static const char *cs_err(const struct json_value *out)
{
    return json_get_str(json_get(json_get(out, "error"), "code"));
}

static int64_t cs_num(const struct json_value *obj, const char *key)
{
    return json_get_int(json_get(obj, key));
}

static const struct json_value *cs_at(const struct json_value *out, size_t i)
{
    return json_at(json_get(out, "entries"), i);
}

static int64_t cs_prog(const struct json_value *out, const char *key)
{
    return json_get_int(json_get(json_get(out, "tier_progress"), key));
}

static bool cs_dirs(char *dir, size_t cap, char *file, size_t fcap)
{
    char sub[576];
    int n;
    if (!test_mkdtemp(dir, cap, "contrib_rest")) return false;
    n = snprintf(sub, sizeof sub, "%s/contrib", dir);
    if (n < 0 || (size_t)n >= sizeof sub) return false;
    if (!platform_directory_ensure(sub, 0700)) return false;
    n = snprintf(file, fcap, "%s/verdicts.jsonl", sub);
    return n > 0 && (size_t)n < fcap;
}

static bool cs_events(char *text, size_t cap)
{
    struct t_ev a1 = t_ev('a', "ada", "crypto-tests", 1, 1700000000LL, 1, 100);
    struct t_ev a2 = t_ev('a', "ada", "cli-ux", 2, 1700604800LL, 1, 40);
    struct t_ev dup;
    struct t_ev bob = t_ev('b', "bob", "rest-api", 3, 1700000000LL, 2, 5);
    struct t_ev c1 = t_ev('c', "cy", "crypto-tests", 4, 1700000000LL, 1, 10);
    struct t_ev c2 = t_ev('c', "cy", "crypto-tests", 5, 1700001000LL, 1, 10);
    struct t_ev c3 = t_ev('c', "cy", "crypto-tests", 6, 1700002000LL, 1, 10);
    a1.assertions = 4;
    a1.defects = 1;
    a1.warnings = -2;
    a1.warn_on = 1;
    a2.assertions = 1;
    a2.repros = 1;
    a2.warnings = 5;
    a2.warn_on = 1;
    dup = a1;
    dup.assertions = 99;
    bob.assertions = 2;
    bob.repros = 2;
    c1.assertions = 1;
    c1.repros = 3;
    c2.assertions = 1;
    c3.assertions = 1;
    text[0] = '\0';
    return t_json(text, cap, &a1) && t_json(text, cap, &a2) &&
           t_json(text, cap, &dup) && t_json(text, cap, &bob) &&
           t_json(text, cap, &c1) && t_json(text, cap, &c2) &&
           t_json(text, cap, &c3);
}

static bool cs_fixture(char *dir, size_t cap, char *file, size_t fcap)
{
    return cs_dirs(dir, cap, file, fcap) && cs_events(csf_text, sizeof csf_text) &&
           cs_write(file, csf_text);
}

static int cs_empty(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    int status = 0;
    json_init(&out);
    TEST_CASE("missing verdicts file returns an empty leaderboard") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_rest_empty"));
        ASSERT(cs_call("GET", cs_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")),
                      "zcl.contrib_leaderboard_http.v1");
        ASSERT_EQ(cs_num(&out, "total_contributors"), 0);
        ASSERT_EQ(cs_num(&out, "total_landed_slices"), 0);
        ASSERT_EQ(cs_num(&out, "total_assertions_added"), 0);
        ASSERT_EQ(cs_num(&out, "total_defects_resolved"), 0);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 0);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 0);
        ASSERT(cs_call("HEAD", cs_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 0);
    } TEST_END
    json_free(&out);
    return failures;
}

static int cs_board_case(const char *dir)
{
    int failures = 0;
    struct json_value out;
    const struct json_value *ada;
    int status = 0;
    json_init(&out);
    TEST_CASE("leaderboard limit keeps rank order and drops duplicate commits") {
        ASSERT(cs_call("GET", cs_board, "limit=2", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 3);
        ASSERT_EQ(cs_num(&out, "total_landed_slices"), 6);
        ASSERT_EQ(cs_num(&out, "total_assertions_added"), 10);
        ASSERT_EQ(cs_num(&out, "total_defects_resolved"), 1);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 6);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 2);
        ASSERT_EQ(cs_num(cs_at(&out, 0), "rank"), 1);
        ASSERT_STR_EQ(json_get_str(json_get(cs_at(&out, 0), "handle")), "cy");
        ASSERT_EQ(cs_num(cs_at(&out, 0), "tier"), 1);
        ASSERT_EQ(cs_num(cs_at(&out, 0), "landed_slices"), 3);
        ASSERT_EQ(cs_num(cs_at(&out, 0), "areas_distinct"), 1);
        ada = cs_at(&out, 1);
        ASSERT_EQ(cs_num(ada, "rank"), 2);
        ASSERT_STR_EQ(json_get_str(json_get(ada, "handle")), "ada");
        ASSERT_EQ(cs_num(ada, "landed_slices"), 2);
        ASSERT_EQ(cs_num(ada, "assertions_added"), 5);
        ASSERT_EQ(cs_num(ada, "warnings_delta"), 3);
        ASSERT_EQ(cs_num(ada, "commons_repros"), 1);
        ASSERT_EQ(cs_num(ada, "median_turnaround_s"), 70);
        ASSERT_EQ(cs_num(ada, "areas_distinct"), 2);
        ASSERT_EQ(cs_num(ada, "tier"), 0);
    } TEST_END
    json_free(&out);
    return failures;
}

static int cs_me_case(const char *dir)
{
    int failures = 0;
    struct json_value out;
    char key[65];
    char query[80];
    const struct json_value *stats;
    int status = 0;
    json_init(&out);
    TEST_CASE("known and unknown contributor keys both return 200") {
        cs_fill(key, 'c');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(cs_call("GET", cs_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "known")));
        ASSERT_EQ(cs_num(&out, "rank"), 1);
        ASSERT_EQ(cs_num(&out, "total_ranked"), 3);
        ASSERT_EQ(cs_num(&out, "tier"), 1);
        ASSERT_EQ(cs_prog(&out, "current_tier"), 1);
        ASSERT_EQ(cs_prog(&out, "next_tier"), 2);
        ASSERT_EQ(cs_prog(&out, "landed_have"), 3);
        ASSERT_EQ(cs_prog(&out, "landed_need"), 15);
        ASSERT_EQ(cs_prog(&out, "areas_have"), 1);
        ASSERT_EQ(cs_prog(&out, "areas_need"), 2);
        ASSERT_EQ(cs_prog(&out, "first_try_pct_have"), 100);
        ASSERT_EQ(cs_prog(&out, "first_try_pct_need"), 80);
        stats = json_get(&out, "stats");
        ASSERT_EQ(cs_num(stats, "landed_slices"), 3);
        ASSERT_EQ(cs_num(stats, "commons_repros"), 3);
        ASSERT_STR_EQ(json_get_str(json_get(stats, "handle")), "cy");
        cs_fill(key, 'e');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(cs_call("GET", cs_me, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(!json_get_bool(json_get(&out, "known")));
        ASSERT_EQ(cs_num(&out, "rank"), 0);
        ASSERT_EQ(cs_num(&out, "total_ranked"), 3);
        ASSERT_EQ(cs_num(&out, "tier"), 0);
        ASSERT(json_get(&out, "stats") == NULL);
        ASSERT_EQ(cs_prog(&out, "current_tier"), 0);
        ASSERT_EQ(cs_prog(&out, "next_tier"), 1);
        ASSERT_EQ(cs_prog(&out, "landed_have"), 0);
        ASSERT_EQ(cs_prog(&out, "landed_need"), 3);
        ASSERT_EQ(cs_prog(&out, "areas_have"), 0);
        ASSERT_EQ(cs_prog(&out, "areas_need"), 0);
        ASSERT_EQ(cs_prog(&out, "first_try_pct_have"), 0);
        ASSERT_EQ(cs_prog(&out, "first_try_pct_need"), 0);
    } TEST_END
    json_free(&out);
    return failures;
}

/* total_commons_repros sums commons_repros over the matched rows for every
 * leaderboard filter, exactly like the landed, assertion, and defect totals. */
static int cs_repros_case(const char *dir)
{
    int failures = 0;
    struct json_value out;
    char key[65];
    char query[96];
    int status = 0;
    json_init(&out);
    TEST_CASE("total_commons_repros sums matched rows under handle and key filters") {
        ASSERT(cs_call("GET", cs_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 6);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 3);
        ASSERT(cs_call("GET", cs_board, "handle=cy", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 3);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 1);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 1);
        ASSERT(cs_call("GET", cs_board, "handle=bob", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 2);
        ASSERT(cs_call("GET", cs_board, "handle=ada", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 1);
        cs_fill(key, 'b');
        ASSERT(snprintf(query, sizeof query, "key=%s", key) > 0);
        ASSERT(cs_call("GET", cs_board, query, dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 2);
        ASSERT_EQ(cs_num(&out, "total_assertions_added"), 2);
    } TEST_END
    json_free(&out);
    return failures;
}

static uint8_t cs_ctl_buf[65536];

static int cs_env_put(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value ? value : "");
#else
    if (!value || !value[0]) return unsetenv(name);
    return setenv(name, value, 1);
#endif
}

/* The engine controller surface (api_contrib_serve_stats) serves the same
 * /api/v1/contrib/leaderboard route; pin its totals to the same fixture. */
static int cs_controller_totals(const char *file)
{
    int failures = 0;
    struct json_value out;
    char saved[640];
    const char *old;
    const char *body;
    size_t n;
    json_init(&out);
    saved[0] = '\0';
    old = getenv("Z23_CONTRIB_VERDICTS_FILE");
    if (old && old[0]) snprintf(saved, sizeof saved, "%s", old);
    TEST_CASE("controller leaderboard totals include total_commons_repros") {
        ASSERT_EQ(cs_env_put("Z23_CONTRIB_VERDICTS_FILE", file), 0);
        n = api_contrib_serve_stats("", false, cs_ctl_buf, sizeof cs_ctl_buf);
        cs_ctl_buf[n < sizeof cs_ctl_buf ? n : sizeof cs_ctl_buf - 1] = '\0';
        body = strstr((char *)cs_ctl_buf, "\r\n\r\n");
        ASSERT(n > 0 && n < sizeof cs_ctl_buf && body != NULL);
        ASSERT(json_read(&out, body + 4, strlen(body + 4)));
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 6);
        ASSERT_EQ(cs_num(&out, "total_defects_resolved"), 1);
        n = api_contrib_serve_stats("handle=cy", false, cs_ctl_buf,
                                    sizeof cs_ctl_buf);
        cs_ctl_buf[n < sizeof cs_ctl_buf ? n : sizeof cs_ctl_buf - 1] = '\0';
        body = strstr((char *)cs_ctl_buf, "\r\n\r\n");
        ASSERT(n > 0 && n < sizeof cs_ctl_buf && body != NULL);
        ASSERT(json_read(&out, body + 4, strlen(body + 4)));
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 3);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 1);
    } TEST_END
    /* Restore even when a mid-case assertion jumped to the case end. */
    (void)cs_env_put("Z23_CONTRIB_VERDICTS_FILE", saved[0] ? saved : NULL);
    json_free(&out);
    return failures;
}

/* The public /explorer/contrib dashboard renders the new total. */
static int cs_explorer_js(void)
{
    int failures = 0;
    TEST_CASE("explorer contrib JS renders total_commons_repros") {
        ASSERT(strstr(explorer_contrib_js_a, "total_commons_repros") != NULL);
        ASSERT(strstr(explorer_contrib_js_a, "'commons repros'") != NULL);
        ASSERT(strlen(explorer_contrib_js_a) < 4095);
        ASSERT(strlen(explorer_contrib_js_b) < 4095);
        ASSERT(strlen(explorer_contrib_js_c) < 4095);
        ASSERT(strlen(explorer_contrib_js_d) < 4095);
        ASSERT(strlen(explorer_contrib_js_e) < 4095);
        ASSERT(strlen(explorer_contrib_js_f) < 4095);
    } TEST_END
    return failures;
}

static int cs_reject(const char *dir)
{
    int failures = 0;
    struct json_value out;
    char bad[65];
    char query[80];
    int status = 0;
    json_init(&out);
    TEST_CASE("bad keys, unknown query fields, and POST are refused") {
        ASSERT(cs_call("GET", cs_me, "key=abcd", dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cs_err(&out), "INVALID_QUERY");
        ASSERT(cs_call("GET", cs_me, "", dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cs_err(&out), "INVALID_QUERY");
        memset(bad, 'A', 64);
        bad[64] = '\0';
        ASSERT(snprintf(query, sizeof query, "key=%s", bad) == 68);
        ASSERT(cs_call("GET", cs_me, query, dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cs_err(&out), "INVALID_QUERY");
        ASSERT(cs_call("GET", cs_board, "nope=1", dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cs_err(&out), "INVALID_QUERY");
        ASSERT(cs_call("GET", cs_board, "limit=0", dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT(cs_call("GET", cs_board, "limit=101", dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT(cs_call("POST", cs_board, "nope=1", dir, &out, &status));
        ASSERT_EQ(status, 405);
        ASSERT_STR_EQ(cs_err(&out), "METHOD_NOT_ALLOWED");
        ASSERT(cs_call("POST", cs_me, "key=abcd", dir, &out, &status));
        ASSERT_EQ(status, 405);
        ASSERT_STR_EQ(cs_err(&out), "METHOD_NOT_ALLOWED");
        ASSERT(cs_call("GET", cs_board, "limit=1&limit=2", dir, &out, &status));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cs_err(&out), "INVALID_QUERY");
    } TEST_END
    json_free(&out);
    return failures;
}

static bool cs_place(char *dir, size_t cap, char *file, size_t fcap, const char *tag)
{
    char parent[576];
    int n;
    if (!test_mkdtemp(dir, cap, tag)) return false;
    n = snprintf(parent, sizeof parent, "%s/contrib", dir);
    if (n < 0 || (size_t)n >= sizeof parent) return false;
    if (!platform_directory_ensure(parent, 0700)) return false;
    n = snprintf(file, fcap, "%s/verdicts.jsonl", parent);
    return n > 0 && (size_t)n < fcap;
}

static int cs_not_file(void)
{
    int failures = 0;
#if !defined(_WIN32)
    struct json_value out;
    char dir[512];
    char file[640];
    char real[640];
    int status = 0;
    json_init(&out);
    TEST_CASE("a directory or symlink at the verdicts path is refused") {
        ASSERT(cs_place(dir, sizeof dir, file, sizeof file, "contrib_rest_dir"));
        ASSERT(platform_directory_ensure(file, 0700));
        ASSERT(cs_call("GET", cs_board, "", dir, &out, &status));
        ASSERT(status != 200);
        ASSERT_STR_EQ(cs_err(&out), "CONTRIB_STATS_FAILED");
        ASSERT(cs_place(dir, sizeof dir, file, sizeof file, "contrib_rest_link"));
        ASSERT(snprintf(real, sizeof real, "%s/real.jsonl", dir) > 0);
        ASSERT(cs_write(real, csf_text));
        ASSERT(symlink(real, file) == 0);
        ASSERT(cs_call("GET", cs_board, "", dir, &out, &status));
        ASSERT(status != 200);
        ASSERT_STR_EQ(cs_err(&out), "CONTRIB_STATS_FAILED");
    } TEST_END
    json_free(&out);
#endif
    return failures;
}

static int cs_refresh(const char *dir, const char *file)
{
    int failures = 0;
    struct json_value out;
    struct t_ev extra = t_ev('d', "dee", "docs-claims", 7, 1700003000LL, 1, 10);
    int status = 0;
    json_init(&out);
    TEST_CASE("a changed verdicts file is read again") {
        extra.assertions = 1;
        extra.repros = 4;
        ASSERT(t_json(csf_text, sizeof csf_text, &extra));
        ASSERT(cs_write(file, csf_text));
        ASSERT(cs_call("GET", cs_board, "", dir, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 4);
        ASSERT_EQ(cs_num(&out, "total_commons_repros"), 10);
        ASSERT_EQ(cs_num(cs_at(&out, 0), "landed_slices"), 3);
    } TEST_END
    json_free(&out);
    return failures;
}

static int cs_xdg(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char sub[576];
    char file[640];
    char saved[4096];
    const char *old;
    struct t_ev bob = t_ev('b', "bob", "rest-api", 8, 1700000000LL, 1, 5);
    int status = 0;
    int n;
    json_init(&out);
    saved[0] = '\0';
    old = getenv("XDG_STATE_HOME");
    if (old && old[0]) snprintf(saved, sizeof saved, "%s", old);
    TEST_CASE("an empty datadir reads the XDG verdicts file") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_rest_xdg"));
        n = snprintf(sub, sizeof sub, "%s/z23", dir);
        ASSERT(n > 0 && (size_t)n < sizeof sub);
        ASSERT(platform_directory_ensure(sub, 0700));
        n = snprintf(file, sizeof file, "%s/contrib-verdicts.jsonl", sub);
        ASSERT(n > 0 && (size_t)n < sizeof file);
        bob.assertions = 2;
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &bob));
        ASSERT(cs_write(file, csf_text));
        ASSERT_EQ(cs_env_put("XDG_STATE_HOME", dir), 0);
        ASSERT(cs_call("GET", cs_board, "", NULL, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(cs_num(&out, "total_contributors"), 1);
        ASSERT_STR_EQ(json_get_str(json_get(cs_at(&out, 0), "handle")), "bob");
    } TEST_END
    ASSERT_EQ(cs_env_put("XDG_STATE_HOME", saved[0] ? saved : NULL), 0);
    json_free(&out);
    return failures;
}

int test_agent_rest_contrib_stats(void)
{
    int failures;
    char dir[512];
    char file[640];
    set_rpc_warmup_finished();
    failures = cs_empty();
    if (!cs_fixture(dir, sizeof dir, file, sizeof file)) return failures + 1;
    failures += cs_board_case(dir);
    failures += cs_repros_case(dir);
    failures += cs_me_case(dir);
    failures += cs_controller_totals(file);
    failures += cs_explorer_js();
    failures += cs_reject(dir);
    failures += cs_not_file();
    failures += cs_refresh(dir, file);
    failures += cs_xdg();
    failures += agent_rest_contrib_stats_area_cases();
    failures += agent_rest_contrib_jobs_cases();
    set_rpc_warmup_finished();
    return failures;
}

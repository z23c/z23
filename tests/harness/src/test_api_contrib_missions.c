/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public missions JSON and hardened badge SVG on the HTTPS API. */
#include "test/api_test_fixtures.h"

#include "../../../engine/controllers/src/api_controller_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

bool api_contrib_env_push(void);
void api_contrib_env_pop(void);

static uint8_t am_buf[65536];
static const char am_key[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char am_other[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char am_cpu[] =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
static const char am_upper[] =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/* Two AI jobs, two live Tier-0 pure-CPU jobs, one expired Tier-0 job. */
static const char am_jobs[] =
    "{\"card_id\":\"win-card\",\"area\":\"win32-portability\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":1,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"crypto-card\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":2,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"t0-card-a\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":0,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"t0-card-b\",\"area\":\"codecs-parsers\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":0,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"t0-stale\",\"area\":\"review-audit\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":0,"
    "\"reserved_for\":\"\",\"summary\":\"Expired volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":1000}\n";
/* One non-repro landed verdict from am_key, one repro and one non-repro
 * landed verdict from am_cpu. */
static const char am_verd[] =
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    "\"handle\":\"ada\",\"card_id\":\"win-card\",\"area\":\"win32-portability\","
    "\"landed_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000000,\"attempt\":1,\"turnaround_s\":10,"
    "\"assertions_added\":7,\"defects_resolved\":0,\"commons_repros\":0}\n"
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\","
    "\"handle\":\"cpu\",\"card_id\":\"t0-card-a\",\"area\":\"crypto-tests\","
    "\"landed_commit\":\"1123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000001,\"attempt\":1,\"turnaround_s\":9,"
    "\"assertions_added\":2,\"defects_resolved\":0,\"commons_repros\":3}\n"
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\","
    "\"handle\":\"cpu\",\"card_id\":\"t0-card-b\",\"area\":\"codecs-parsers\","
    "\"landed_commit\":\"2123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000002,\"attempt\":1,\"turnaround_s\":8,"
    "\"assertions_added\":5,\"defects_resolved\":0,\"commons_repros\":0}\n";
static const char *const am_ids[] = {
    "windows-exe", "fresh-sync-2x", "fortress-node", "volunteer-ux",
    "zero-warnings", "cpu-verifier", "independent-reviewer"
};

static bool am_env(const char *name, const char *value)
{
    int rc;
#ifdef _WIN32
    const char *stored = value ? value : "";
    rc = _putenv_s(name, stored);
#else
    rc = value ? setenv(name, value, 1) : unsetenv(name);
#endif
    return rc == 0;
}

static bool am_write(const char *path, const char *text)
{
    size_t need = strlen(text);
    FILE *fp = fopen(path, "wb");
    size_t got = 0;
    if (fp) got = fwrite(text, 1, need, fp);
    return fp && fclose(fp) == 0 && got == need;
}

static bool am_fit(int n, size_t cap)
{
    return n > 0 && (size_t)n < cap;
}

static bool am_restored(const char *name, int was_set, const char *prev)
{
    const char *now = getenv(name);
    if (!was_set) return !now || now[0] == '\0';
    return now && strcmp(now, prev) == 0;
}

static bool am_snap(char *dst, size_t cap, int *present, const char *name)
{
    const char *cur = getenv(name);
    if (cap == 0) return false;
    dst[0] = '\0';
    *present = 0;
    if (!cur || cur[0] == '\0') return true;
    if (strlen(cur) >= cap) return false;
    memcpy(dst, cur, strlen(cur) + 1);
    *present = 1;
    return true;
}

static size_t am_call(const char *path)
{
    memset(am_buf, 0, sizeof am_buf);
    return api_serve_contrib(path, am_buf, sizeof am_buf);
}

static size_t am_get(const char *path)
{
    memset(am_buf, 0, sizeof am_buf);
    return api_handle_request("GET", path, NULL, 0, am_buf, sizeof am_buf);
}

static bool am_status(size_t n, const char *code)
{
    char expect[40];
    int wrote;
    if (n == 0 || n >= sizeof am_buf) return false;
    wrote = snprintf(expect, sizeof expect, "HTTP/1.1 %s", code);
    if (wrote < 0 || (size_t)wrote > n) return false;
    return memcmp(am_buf, expect, (size_t)wrote) == 0;
}

static bool am_hdr(const char *needle)
{
    return needle && strstr((char *)am_buf, needle) != NULL;
}

static const struct json_value *am_mission(const struct json_value *root,
                                           const char *id)
{
    const struct json_value *arr = json_get(root, "missions");
    size_t i, n = json_size(arr);
    for (i = 0; i < n; i++) {
        const struct json_value *one = json_at(arr, i);
        const char *got = json_get_str(json_get(one, "mission_id"));
        if (got && strcmp(got, id) == 0) return one;
    }
    return NULL;
}

/* Same seven commands as GET /api/v1/contrib/missions. */
static bool am_joins(const struct json_value *root)
{
    int i;
    for (i = 0; i < 7; i++) {
        char expect[64];
        const struct json_value *one = am_mission(root, am_ids[i]);
        const char *got;
        int wrote = snprintf(expect, sizeof expect,
                             "z23 contrib init --mission=%s", am_ids[i]);
        if (!one || !am_fit(wrote, sizeof expect)) return false;
        got = json_get_str(json_get(one, "join_cmd"));
        if (!got || strcmp(got, expect) != 0) return false;
    }
    return true;
}

static bool am_read(size_t n, struct json_value *out)
{
    const char *body = api_test_body(am_buf, n, sizeof am_buf);
    json_free(out);
    json_init(out);
    if (!body) return false;
    return json_read(out, body, strlen(body));
}

static int am_absent(void)
{
    struct json_value out;
    size_t n;
    int i;
    int failures = 0;
    json_init(&out);
    TEST_CASE("public missions are zero when the ledger files are absent") {
        n = am_call("/api/contrib/missions");
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_hdr("Cache-Control: no-cache"));
        ASSERT(am_hdr("Access-Control-Allow-Origin: *"));
        ASSERT(am_hdr("ETag: \""));
        ASSERT(am_read(n, &out));
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")),
                      "zcl.contrib_missions_http.v1");
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "tier0_open")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "total_landed")), 0);
        ASSERT_EQ(json_size(json_get(&out, "missions")), 7);
        for (i = 0; i < 7; i++) {
            const struct json_value *one = am_mission(&out, am_ids[i]);
            ASSERT(one != NULL);
            ASSERT_EQ(json_get_int(json_get(one, "open_cards")), 0);
            ASSERT_EQ(json_get_int(json_get(one, "landed_slices")), 0);
            ASSERT_EQ(json_get_int(json_get(one, "progress_bps")), 0);
        }
        ASSERT(am_joins(&out));
    } TEST_END
    json_free(&out);
    return failures;
}

static int am_live(const char *jobs_path, const char *verd_path)
{
    struct json_value out;
    const struct json_value *win;
    const struct json_value *fresh;
    const struct json_value *fortress;
    const struct json_value *cpu;
    const struct json_value *reviewer;
    size_t n;
    int failures = 0;
    json_init(&out);
    TEST_CASE("public missions count live jobs and verdicts from the env files") {
        ASSERT(am_env("Z23_CONTRIB_JOBS_FILE", jobs_path));
        ASSERT(am_env("Z23_CONTRIB_VERDICTS_FILE", verd_path));
        n = am_call("/api/contrib/missions");
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_read(n, &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 4);
        ASSERT_EQ(json_get_int(json_get(&out, "tier0_open")), 2);
        ASSERT_EQ(json_get_int(json_get(&out, "total_landed")), 3);
        win = am_mission(&out, "windows-exe");
        fresh = am_mission(&out, "fresh-sync-2x");
        fortress = am_mission(&out, "fortress-node");
        cpu = am_mission(&out, "cpu-verifier");
        reviewer = am_mission(&out, "independent-reviewer");
        ASSERT(win && fresh && fortress && cpu && reviewer);
        ASSERT_STR_EQ(json_get_str(json_get(win, "title")), "Windows executable");
        ASSERT_STR_EQ(json_get_str(json_get(win, "primary_area")),
                      "win32-portability");
        ASSERT_EQ(json_get_int(json_get(win, "open_cards")), 1);
        ASSERT_EQ(json_get_int(json_get(win, "landed_slices")), 1);
        ASSERT_EQ(json_get_int(json_get(win, "progress_bps")), 5000);
        ASSERT_STR_EQ(json_get_str(json_get(win, "badge_url")),
                      "/api/v1/contrib/badge.svg?mission=windows-exe");
        ASSERT_EQ(json_get_int(json_get(fresh, "open_cards")), 3);
        ASSERT_EQ(json_get_int(json_get(fresh, "landed_slices")), 2);
        ASSERT_EQ(json_get_int(json_get(fresh, "progress_bps")), 4000);
        ASSERT_EQ(json_get_int(json_get(fortress, "open_cards")), 0);
        ASSERT_EQ(json_get_int(json_get(cpu, "open_cards")), 2);
        ASSERT_EQ(json_get_int(json_get(cpu, "landed_slices")), 1);
        ASSERT_EQ(json_get_int(json_get(cpu, "progress_bps")), 3333);
        ASSERT_EQ(json_get_int(json_get(reviewer, "open_cards")), 4);
        ASSERT_EQ(json_get_int(json_get(reviewer, "landed_slices")), 3);
        /* cpu-verifier mirrors tier0_open; independent-reviewer mirrors
         * total_open; the expired Tier-0 card stays out of every count. */
        ASSERT_EQ(json_get_int(json_get(cpu, "open_cards")),
                  json_get_int(json_get(&out, "tier0_open")));
        ASSERT_EQ(json_get_int(json_get(reviewer, "open_cards")),
                  json_get_int(json_get(&out, "total_open")));
        ASSERT(am_joins(&out));
        n = am_get("/api/v1/contrib/missions");
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_read(n, &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")),
                      "zcl.contrib_missions_http.v1");
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 4);
        ASSERT_EQ(json_get_int(json_get(&out, "tier0_open")), 2);
        ASSERT_EQ(json_get_int(json_get(&out, "total_landed")), 3);
        ASSERT(am_joins(&out));
    } TEST_END
    json_free(&out);
    return failures;
}

static int am_query_rejected(void)
{
    size_t n;
    int failures = 0;
    TEST_CASE("public missions reject every query") {
        n = am_call("/api/contrib/missions?foo=bar");
        ASSERT(am_status(n, "400 Bad Request"));
        ASSERT(am_hdr("Access-Control-Allow-Origin: *"));
        ASSERT(!am_hdr("foo=bar"));
        ASSERT(!am_hdr("<svg"));
        n = am_get("/api/v1/contrib/missions?foo=bar");
        ASSERT(am_status(n, "400 Bad Request"));
    } TEST_END
    return failures;
}

static int am_badge_ok(const char *jobs_path, const char *verd_path)
{
    char path[640];
    size_t n;
    int failures = 0;
    TEST_CASE("public badge renders a static mission or key shield") {
        ASSERT(am_env("Z23_CONTRIB_JOBS_FILE", jobs_path));
        ASSERT(am_env("Z23_CONTRIB_VERDICTS_FILE", verd_path));
        n = am_call("/api/contrib/badge.svg?mission=windows-exe");
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_hdr("Content-Type: image/svg+xml; charset=utf-8"));
        ASSERT(am_hdr("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'"));
        ASSERT(am_hdr("X-Content-Type-Options: nosniff"));
        ASSERT(am_hdr("Cache-Control: public, max-age=300"));
        ASSERT(am_hdr("Access-Control-Allow-Origin: *"));
        ASSERT(am_hdr("ETag: \""));
        ASSERT(am_hdr("<svg"));
        ASSERT(am_hdr("Z23 Mission: windows-exe"));
        ASSERT(am_hdr("3 landed slices"));
        ASSERT(!am_hdr(am_key));
        n = snprintf(path, sizeof path, "/api/contrib/badge.svg?key=%s", am_key);
        ASSERT(n > 0 && (size_t)n < sizeof path);
        n = am_call(path);
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_hdr("Z23 Verified"));
        ASSERT(am_hdr("1 landed &#183; 7 assertions"));
        ASSERT(!am_hdr(am_key));
        n = snprintf(path, sizeof path, "/api/v1/contrib/badge.svg?key=%s", am_other);
        ASSERT(n > 0 && (size_t)n < sizeof path);
        n = am_get(path);
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_hdr("Content-Type: image/svg+xml"));
        ASSERT(am_hdr("ready to contribute"));
        ASSERT(am_hdr("Z23 Verified"));
        ASSERT(!am_hdr(am_other));
        n = snprintf(path, sizeof path, "/api/v1/contrib/badge.svg?key=%s", am_cpu);
        ASSERT(n > 0 && (size_t)n < sizeof path);
        n = am_get(path);
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_hdr("2 landed &#183; 7 assertions"));
        ASSERT(!am_hdr(am_cpu));
    } TEST_END
    return failures;
}

static int am_badge_active(const char *missing)
{
    size_t n;
    int failures = 0;
    TEST_CASE("a mission badge with no landed slices says active") {
        ASSERT(am_env("Z23_CONTRIB_VERDICTS_FILE", missing));
        n = am_call("/api/contrib/badge.svg?mission=cpu-verifier");
        ASSERT(am_status(n, "200 OK"));
        ASSERT(am_hdr("Z23 Mission: cpu-verifier"));
        ASSERT(am_hdr(">active<"));
        ASSERT(!am_hdr("landed slices"));
    } TEST_END
    return failures;
}

static int am_badge_bad(void)
{
    char path[192];
    size_t n;
    int wrote;
    int failures = 0;
    TEST_CASE("public badge rejects a missing, mixed, or injected query") {
        n = am_call("/api/contrib/badge.svg");
        ASSERT(am_status(n, "400 Bad Request"));
        ASSERT(!am_hdr("<svg"));
        n = am_call("/api/contrib/badge.svg?mission=");
        ASSERT(am_status(n, "400 Bad Request"));
        n = am_call("/api/contrib/badge.svg?mission=Windows-exe");
        ASSERT(am_status(n, "400 Bad Request"));
        n = am_call("/api/contrib/badge.svg?mission=not-a-mission");
        ASSERT(am_status(n, "400 Bad Request"));
        n = am_call("/api/contrib/badge.svg?mission=windows-exe\"><script>");
        ASSERT(am_status(n, "400 Bad Request"));
        ASSERT(!am_hdr("<script"));
        ASSERT(!am_hdr("<svg"));
        wrote = snprintf(path, sizeof path,
                         "/api/contrib/badge.svg?key=%s&mission=windows-exe",
                         am_key);
        ASSERT(wrote > 0 && (size_t)wrote < sizeof path);
        n = am_call(path);
        ASSERT(am_status(n, "400 Bad Request"));
        ASSERT(!am_hdr(am_key));
        wrote = snprintf(path, sizeof path, "/api/contrib/badge.svg?key=%s",
                         am_upper);
        ASSERT(wrote > 0 && (size_t)wrote < sizeof path);
        n = am_get(path);
        ASSERT(am_status(n, "400 Bad Request"));
        ASSERT(!am_hdr("<svg"));
        n = am_call("/api/contrib/badge.svg?foo=bar");
        ASSERT(am_status(n, "400 Bad Request"));
        ASSERT(!am_hdr("foo"));
    } TEST_END
    return failures;
}

int api_contrib_missions_focused_tests(void)
{
    struct api_context saved = g_api_ctx;
    char dir[512], jobs_path[576], verd_path[576], missing[576];
    char jobs_prev[8192], verd_prev[8192];
    int jobs_set = 0, verd_set = 0;
    int failures = 0;
    int jn, vn, mn;
    if (!am_snap(jobs_prev, sizeof jobs_prev, &jobs_set, "Z23_CONTRIB_JOBS_FILE"))
        return 1;
    if (!am_snap(verd_prev, sizeof verd_prev, &verd_set, "Z23_CONTRIB_VERDICTS_FILE"))
        return 1;
    if (!api_contrib_env_push()) return 1;
    if (!test_mkdtemp(dir, sizeof dir, "api_msn")) {
        api_contrib_env_pop();
        return 1;
    }
    jn = snprintf(jobs_path, sizeof jobs_path, "%s/jobs.jsonl", dir);
    vn = snprintf(verd_path, sizeof verd_path, "%s/verdicts.jsonl", dir);
    mn = snprintf(missing, sizeof missing, "%s/missing-verdicts.jsonl", dir);
    if (!am_fit(jn, sizeof jobs_path) || !am_fit(vn, sizeof verd_path) ||
        !am_fit(mn, sizeof missing) || !am_write(jobs_path, am_jobs) ||
        !am_write(verd_path, am_verd)) {
        api_contrib_env_pop();
        return 1;
    }
    api_set_state(saved.main_state, saved.mempool, saved.coins_tip,
                  saved.node_db, dir);
    failures += am_absent();
    failures += am_live(jobs_path, verd_path);
    failures += am_query_rejected();
    failures += am_badge_ok(jobs_path, verd_path);
    failures += am_badge_active(missing);
    failures += am_badge_bad();
    api_set_state(saved.main_state, saved.mempool, saved.coins_tip,
                  saved.node_db, saved.datadir);
    api_contrib_env_pop();
    if (!am_restored("Z23_CONTRIB_JOBS_FILE", jobs_set, jobs_prev) ||
        !am_restored("Z23_CONTRIB_VERDICTS_FILE", verd_set, verd_prev)) {
        printf("api contrib missions env restore... FAIL\n");
        failures++;
    }
    return failures;
}

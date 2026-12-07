/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public read-only volunteer-compute API routes. */
#include "test/api_test_fixtures.h"
#include "platform/directory_compat.h"

#include "../../../engine/controllers/src/api_controller_internal.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

bool api_contrib_env_push(void);
void api_contrib_env_pop(void);
int api_contrib_env_tests(void);
#ifndef _WIN32
#include <unistd.h>
#endif
static uint8_t ac_buf[65536];
static struct api_context ac_saved;
static char ac_dir[512];
static const char ac_key_a[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char ac_me_msg[] =
    "Use limit 1..100, a handle, and a 64-character lowercase hex key.";
static const char ac_job_msg[] =
    "Use area, tier_max 0..2, and limit 1..100.";
static const char ac_verdict[] =
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    "\"handle\":\"ada\",\"card_id\":\"card-1\",\"area\":\"crypto-tests\","
    "\"landed_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000000,\"attempt\":1,\"turnaround_s\":10,"
    "\"assertions_added\":4,\"defects_resolved\":1,\"commons_repros\":0}\n";
static const char ac_jobs_text[] =
    "{\"card_id\":\"card-s\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"tools/command/native_contrib_schema.c\"],"
    "\"test_group\":\"jobs_case\",\"offload_ok\":true,\"lease_ttl_s\":900,"
    "\"max_attempts\":1,\"est_tokens\":100,\"reserved_for\":\"\","
    "\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"card-m\",\"area\":\"codecs-parsers\",\"difficulty\":\"M\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"tools/command/native_contrib_schema.c\"],"
    "\"test_group\":\"jobs_case\",\"offload_ok\":true,\"lease_ttl_s\":900,"
    "\"max_attempts\":1,\"est_tokens\":10,\"reserved_for\":\"\","
    "\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"card-l\",\"area\":\"rest-api\",\"difficulty\":\"L\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"tools/command/native_contrib_schema.c\"],"
    "\"test_group\":\"jobs_case\",\"offload_ok\":true,\"lease_ttl_s\":900,"
    "\"max_attempts\":1,\"est_tokens\":1,\"reserved_for\":\"\","
    "\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"card-old\",\"area\":\"rest-api\",\"difficulty\":\"L\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"tools/command/native_contrib_schema.c\"],"
    "\"test_group\":\"jobs_case\",\"offload_ok\":true,\"lease_ttl_s\":900,"
    "\"max_attempts\":1,\"est_tokens\":1,\"reserved_for\":\"\","
    "\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":1}\n";
static const char ac_leaked_verdict[] =
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\","
    "\"handle\":\"leaked\",\"card_id\":\"card-x\",\"area\":\"crypto-tests\","
    "\"landed_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000000,\"attempt\":1,\"turnaround_s\":10,"
    "\"assertions_added\":1,\"defects_resolved\":0,\"commons_repros\":0}\n";
static const char ac_leaked_job[] =
    "{\"card_id\":\"leaked-job\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"tools/command/native_contrib_schema.c\"],"
    "\"test_group\":\"jobs_case\",\"offload_ok\":true,\"lease_ttl_s\":900,"
    "\"max_attempts\":1,\"est_tokens\":1,\"reserved_for\":\"\","
    "\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":2000000000}\n";
static bool ac_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n, got;
    if (!fp) return false;
    n = strlen(text);
    got = fwrite(text, 1, n, fp);
    return fclose(fp) == 0 && got == n;
}
static bool ac_subdir(void)
{
    char sub[576];
    int n = snprintf(sub, sizeof sub, "%s/contrib", ac_dir);
    if (n < 0 || (size_t)n >= sizeof sub) return false;
    return platform_directory_ensure(sub, 0700);
}
static bool ac_place(const char *leaf, const char *text)
{
    char file[576];
    int n;
    if (!ac_subdir()) return false;
    n = snprintf(file, sizeof file, "%s/contrib/%s", ac_dir, leaf);
    if (n < 0 || (size_t)n >= sizeof file) return false;
    return ac_write(file, text);
}
static const char *ac_call(const char *method, const char *path)
{
    size_t n = api_handle_request(method, path, NULL, 0, ac_buf, sizeof ac_buf);
    if (n == 0 || n >= sizeof ac_buf) return NULL;
    return api_test_body(ac_buf, n, sizeof ac_buf);
}
static bool ac_status(const char *method, const char *path, const char *code,
                      struct json_value *out)
{
    const char *body;
    char expect[40];
    json_free(out);
    json_init(out);
    body = ac_call(method, path);
    if (!body || snprintf(expect, sizeof expect, "HTTP/1.1 %s", code) < 0)
        return false;
    if (strncmp((char *)ac_buf, expect, strlen(expect)) != 0) return false;
    if (strstr(body, ac_dir) != NULL) return false;
    return json_read(out, body, strlen(body));
}

static bool ac_ok(const char *path, struct json_value *out)
{
    if (!ac_status("GET", path, "200", out)) return false;
    return strstr((char *)ac_buf, "Cache-Control: no-cache") != NULL;
}

static bool ac_etag(const struct json_value *out)
{
    const char *tag = json_get_str(json_get(out, "etag"));
    char needle[48];
    if (!tag || tag[0] != '"') return false;
    if (snprintf(needle, sizeof needle, "ETag: %s\r\n", tag) < 0) return false;
    return strstr((char *)ac_buf, needle) != NULL;
}

static const char *ac_card(const struct json_value *out, size_t i)
{
    return json_get_str(json_get(json_at(json_get(out, "jobs"), i), "card_id"));
}

static bool ac_begin(void)
{
    ac_saved = g_api_ctx;
    if (!api_contrib_env_push()) return false;
    if (!test_mkdtemp(ac_dir, sizeof ac_dir, "api_contrib")) {
        api_contrib_env_pop();
        return false;
    }
    api_set_state(ac_saved.main_state, ac_saved.mempool, ac_saved.coins_tip,
                  ac_saved.node_db, ac_dir);
    return true;
}

static void ac_end(void)
{
    api_contrib_env_pop();
    api_set_state(ac_saved.main_state, ac_saved.mempool, ac_saved.coins_tip,
                  ac_saved.node_db, ac_saved.datadir);
}

static int ac_case_empty(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST_CASE("public contrib reads are empty before a ledger exists") {
        ASSERT(ac_ok("/api/v1/contrib/leaderboard", &out));
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")),
                      "zcl.contrib_leaderboard_http.v1");
        ASSERT_EQ(json_get_int(json_get(&out, "total_contributors")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "total_landed_slices")), 0);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 0);
        ASSERT(ac_ok("/api/contrib/leaderboard", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_contributors")), 0);
        ASSERT(ac_ok("/api/v1/contrib/jobs", &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")),
                      "zcl.contrib_jobs_http.v1");
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 0);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "jobs")), 0);
        ASSERT(ac_etag(&out));
        ASSERT(ac_ok("/api/contrib/jobs", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 0);
    } TEST_END
    json_free(&out);
    return failures;
}

static int ac_case_board(void)
{
    int failures = 0;
    struct json_value out;
    const struct json_value *row;
    json_init(&out);
    TEST_CASE("public leaderboard reads one landed verdict") {
        ASSERT(ac_ok("/api/v1/contrib/leaderboard", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_contributors")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "total_landed_slices")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "total_assertions_added")), 4);
        ASSERT_EQ(json_get_int(json_get(&out, "total_defects_resolved")), 1);
        row = json_at(json_get(&out, "entries"), 0);
        ASSERT(row != NULL);
        ASSERT_EQ(json_get_int(json_get(row, "rank")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(row, "handle")), "ada");
        ASSERT_STR_EQ(json_get_str(json_get(row, "contributor_key")), ac_key_a);
        ASSERT_EQ(json_get_int(json_get(row, "landed_slices")), 1);
        ASSERT_EQ(json_get_int(json_get(row, "tier")), 0);
        ASSERT(ac_ok("/api/contrib/leaderboard?limit=1", &out));
        ASSERT_EQ((int64_t)json_size(json_get(&out, "entries")), 1);
    } TEST_END
    json_free(&out);
    return failures;
}

static int ac_case_me(void)
{
    int failures = 0;
    struct json_value out;
    char path[160];
    char key[65];
    const struct json_value *stats;
    const struct json_value *prog;
    json_init(&out);
    TEST_CASE("public self-rank checks the key and returns the row") {
        ASSERT(ac_status("GET", "/api/v1/contrib/me", "400", &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")), "zcl.rest_error.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "error")), ac_me_msg);
        ASSERT(ac_status("GET", "/api/v1/contrib/me?key=", "400", &out));
        memset(key, 'a', 63);
        key[63] = '\0';
        ASSERT(snprintf(path, sizeof path, "/api/v1/contrib/me?key=%s", key) > 0);
        ASSERT(ac_status("GET", path, "400", &out));
        memset(key, 'A', 64);
        key[64] = '\0';
        ASSERT(snprintf(path, sizeof path, "/api/contrib/me?key=%s", key) > 0);
        ASSERT(ac_status("GET", path, "400", &out));
        memset(key, 'g', 64);
        key[64] = '\0';
        ASSERT(snprintf(path, sizeof path, "/api/v1/contrib/me?key=%s", key) > 0);
        ASSERT(ac_status("GET", path, "400", &out));
        ASSERT(snprintf(path, sizeof path, "/api/v1/contrib/me?key=%s&limit=1",
                        ac_key_a) > 0);
        ASSERT(ac_status("GET", path, "400", &out));
        ASSERT(snprintf(path, sizeof path, "/api/v1/contrib/me?handle=ada&key=%s",
                        ac_key_a) > 0);
        ASSERT(ac_status("GET", path, "400", &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "error")), ac_me_msg);
        memset(key, 'b', 64);
        key[64] = '\0';
        ASSERT(snprintf(path, sizeof path, "/api/v1/contrib/me?key=%s", key) > 0);
        ASSERT(ac_ok(path, &out));
        ASSERT(strstr((char *)ac_buf, "\"known\":false") != NULL);
        ASSERT_EQ(json_get_int(json_get(&out, "rank")), 0);
        ASSERT(snprintf(path, sizeof path, "/api/v1/contrib/me?key=%s", ac_key_a) > 0);
        ASSERT(ac_ok(path, &out));
        ASSERT(json_get_bool(json_get(&out, "known")));
        ASSERT_EQ(json_get_int(json_get(&out, "rank")), 1);
        ASSERT_EQ(json_get_int(json_get(&out, "tier")), 0);
        stats = json_get(&out, "stats");
        ASSERT_STR_EQ(json_get_str(json_get(stats, "handle")), "ada");
        prog = json_get(&out, "tier_progress");
        ASSERT_EQ(json_get_int(json_get(prog, "next_tier")), 1);
        ASSERT_EQ(json_get_int(json_get(prog, "landed_need")), 3);
        ASSERT(snprintf(path, sizeof path, "/api/contrib/me?key=%s", ac_key_a) > 0);
        ASSERT(ac_ok(path, &out));
        ASSERT(json_get_bool(json_get(&out, "known")));
    } TEST_END
    json_free(&out);
    return failures;
}

static int ac_case_jobs(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST_CASE("public jobs honor area, tier, and limit") {
        ASSERT(ac_ok("/api/v1/contrib/jobs", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 3);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 3);
        ASSERT_STR_EQ(ac_card(&out, 0), "card-s");
        ASSERT_STR_EQ(ac_card(&out, 1), "card-m");
        ASSERT_STR_EQ(ac_card(&out, 2), "card-l");
        ASSERT(ac_etag(&out));
        ASSERT(ac_ok("/api/contrib/jobs?limit=1", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 3);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 1);
        ASSERT_STR_EQ(ac_card(&out, 0), "card-s");
        ASSERT(ac_ok("/api/v1/contrib/jobs?area=codecs-parsers", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 1);
        ASSERT_STR_EQ(ac_card(&out, 0), "card-m");
        ASSERT(ac_ok("/api/v1/contrib/jobs?tier_max=0", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 1);
        ASSERT_STR_EQ(ac_card(&out, 0), "card-s");
        ASSERT(ac_status("GET", "/api/v1/contrib/jobs?area=not-an-area", "400", &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "error")), ac_job_msg);
        ASSERT(ac_status("GET", "/api/v1/contrib/jobs?tier_max=3", "400", &out));
        ASSERT(ac_status("GET", "/api/contrib/jobs?limit=0", "400", &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "error")), ac_job_msg);
    } TEST_END
    json_free(&out);
    return failures;
}

static int ac_case_closed(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST_CASE("public contrib does not expose mutating routes") {
        ASSERT(ac_status("POST", "/api/v1/contrib/leaderboard", "405", &out));
        ASSERT(ac_status("POST", "/api/v1/contrib/submit", "405", &out));
        ASSERT(ac_status("GET", "/api/v1/contrib/submit", "404", &out));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "error")), "Unknown API endpoint");
    } TEST_END
    json_free(&out);
    return failures;
}
static bool ac_row(FILE *fp, const char *id, int tokens)
{
    return fprintf(fp,
        "{\"card_id\":\"%s\",\"area\":\"rest-api\",\"difficulty\":\"S\","
        "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
        "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
        "\"lease_ttl_s\":300,\"max_attempts\":1,\"est_tokens\":%d,"
        "\"reserved_for\":\"\",\"summary\":\"x\",\"focus_ranges\":[\"a.c:1\"],"
        "\"expires_at\":2000000000}\n", id, tokens) > 0;
}
static FILE *ac_jobs_fp(void)
{
    char file[576];
    int n = snprintf(file, sizeof file, "%s/contrib/jobs.jsonl", ac_dir);
    if (!ac_subdir() || n < 0 || (size_t)n >= sizeof file) return NULL;
    return fopen(file, "wb");
}
static int ac_case_tokens(void)
{
    int failures = 0;
    struct json_value out;
    FILE *fp;
    bool ok;
    json_init(&out);
    TEST_CASE("public jobs sort extreme est_tokens without overflow") {
        fp = ac_jobs_fp();
        ASSERT(fp != NULL);
        ok = ac_row(fp, "tok0", 0) && ac_row(fp, "tok1", 500000);
        ok = ac_row(fp, "tokx", INT_MAX) && ok;
        ASSERT(fclose(fp) == 0 && ok);
        ASSERT(ac_ok("/api/v1/contrib/jobs", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 2);
        ASSERT_STR_EQ(ac_card(&out, 0), "tok0");
        ASSERT_STR_EQ(ac_card(&out, 1), "tok1");
        ASSERT(strstr((char *)ac_buf, "tokx") == NULL);
    } TEST_END
    json_free(&out);
    return failures;
}
static int ac_case_cap(void)
{
    int failures = 0;
    struct json_value out;
    FILE *fp;
    int i;
    bool ok;
    char id[8];
    json_init(&out);
    TEST_CASE("public jobs keep 256 cards when the feed is longer") {
        fp = ac_jobs_fp();
        ASSERT(fp != NULL);
        ok = true;
        for (i = 0; ok && i < 257; i++)
            ok = snprintf(id, sizeof id, "j%03d", i) == 4 && ac_row(fp, id, i);
        ok = ok && ac_row(fp, "j000", 500000);
        ASSERT(fclose(fp) == 0 && ok);
        ASSERT(ac_ok("/api/v1/contrib/jobs?limit=1", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 256);
        ASSERT_STR_EQ(ac_card(&out, 0), "j001");
    } TEST_END
    json_free(&out);
    return failures;
}
#ifndef _WIN32
static bool ac_link(const char *leaf, const char *text)
{
    char realp[576];
    char linkp[576];
    int n;
    if (!ac_subdir()) return false;
    n = snprintf(realp, sizeof realp, "%s/real-%s", ac_dir, leaf);
    if (n < 0 || (size_t)n >= sizeof realp) return false;
    n = snprintf(linkp, sizeof linkp, "%s/contrib/%s", ac_dir, leaf);
    if (n < 0 || (size_t)n >= sizeof linkp) return false;
    if (!ac_write(realp, text)) return false;
    if (unlink(linkp) != 0) return false;
    return symlink(realp, linkp) == 0;
}
#endif
static int ac_case_symlink(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST_CASE("public contrib reads do not follow symlinks") {
#ifndef _WIN32
        ASSERT(ac_link("verdicts.jsonl", ac_leaked_verdict));
        ASSERT(ac_link("jobs.jsonl", ac_leaked_job));
        ASSERT(ac_ok("/api/v1/contrib/leaderboard", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_contributors")), 0);
        ASSERT(strstr((char *)ac_buf, "leaked") == NULL);
        ASSERT(ac_ok("/api/v1/contrib/jobs", &out));
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 0);
        ASSERT(strstr((char *)ac_buf, "leaked-job") == NULL);
#else
        ASSERT(true);
#endif
    } TEST_END
    json_free(&out);
    return failures;
}
int api_contrib_focused_tests(void)
{
    int failures = 0;
    if (!ac_begin()) {
        printf("api contrib fixture... FAIL\n");
        return 1;
    }
    failures += ac_case_empty();
    if (!ac_place("verdicts.jsonl", ac_verdict)) {
        printf("api contrib verdict fixture... FAIL\n");
        failures++;
    }
    failures += ac_case_board();
    failures += ac_case_me();
    if (!ac_place("jobs.jsonl", ac_jobs_text)) {
        printf("api contrib jobs fixture... FAIL\n");
        failures++;
    }
    failures += ac_case_jobs();
    failures += ac_case_tokens();
    failures += ac_case_cap();
    failures += ac_case_symlink();
    failures += ac_case_closed();
    failures += api_contrib_env_tests();
    ac_end();
    return failures;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Operator env overrides for the public contrib ledger reads. */
#include "test/api_test_fixtures.h"
#include "platform/directory_compat.h"

#include "../../../engine/controllers/src/api_controller_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif

static uint8_t g_buf[65536];
static struct api_context g_saved;
static char g_dir[512];
static int g_live;
static char g_jobs_prev[8192];
static char g_verd_prev[8192];
static int g_jobs_set;
static int g_verd_set;
static int g_pushed;

static const char k_key[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char k_jobs[] =
    "{\"card_id\":\"env-a\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":1,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n"
    "{\"card_id\":\"env-b\",\"area\":\"rest-api\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":2,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n";
static const char k_dir_job[] =
    "{\"card_id\":\"datadir-card\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":1,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n";
static const char k_verd[] =
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    "\"handle\":\"ada\",\"card_id\":\"card-1\",\"area\":\"crypto-tests\","
    "\"landed_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000000,\"attempt\":1,\"turnaround_s\":10,"
    "\"assertions_added\":4,\"defects_resolved\":1,\"commons_repros\":0}\n";
static const char k_leak_job[] =
    "{\"card_id\":\"leaked-job\",\"area\":\"crypto-tests\",\"difficulty\":\"S\","
    "\"base_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"owned_paths\":[\"a.c\"],\"test_group\":\"g\",\"offload_ok\":true,"
    "\"lease_ttl_s\":900,\"max_attempts\":1,\"est_tokens\":1,"
    "\"reserved_for\":\"\",\"summary\":\"Open volunteer job.\","
    "\"focus_ranges\":[\"a.c:1\"],\"expires_at\":2000000000}\n";
static const char k_leak_verd[] =
    "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\","
    "\"contributor_key\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\","
    "\"handle\":\"leaked\",\"card_id\":\"card-x\",\"area\":\"crypto-tests\","
    "\"landed_commit\":\"0123456789abcdef0123456789abcdef01234567\","
    "\"landed_at\":1700000000,\"attempt\":1,\"turnaround_s\":10,"
    "\"assertions_added\":1,\"defects_resolved\":0,\"commons_repros\":0}\n";

static int ac_env_apply(const char *name, const char *value)
{
#ifdef _WIN32
    return _putenv_s(name, value ? value : "") == 0;
#else
    if (!value) return unsetenv(name) == 0;
    return setenv(name, value, 1) == 0;
#endif
}

static bool ac_copy_env(char *dst, size_t cap, int *set, const char *name)
{
    const char *v = getenv(name);
    size_t n;
    *set = (v && v[0]) ? 1 : 0;
    dst[0] = '\0';
    if (!*set) return true;
    n = strlen(v);
    if (n >= cap) return false;
    memcpy(dst, v, n + 1);
    return true;
}

void api_contrib_env_pop(void)
{
    if (!g_pushed) return;
    (void)ac_env_apply("Z23_CONTRIB_JOBS_FILE",
                       g_jobs_set ? g_jobs_prev : NULL);
    (void)ac_env_apply("Z23_CONTRIB_VERDICTS_FILE",
                       g_verd_set ? g_verd_prev : NULL);
    g_jobs_set = 0;
    g_verd_set = 0;
    g_pushed = 0;
}

bool api_contrib_env_push(void)
{
    if (g_pushed) return true;
    if (!ac_copy_env(g_jobs_prev, sizeof g_jobs_prev, &g_jobs_set,
                     "Z23_CONTRIB_JOBS_FILE"))
        return false;
    if (!ac_copy_env(g_verd_prev, sizeof g_verd_prev, &g_verd_set,
                     "Z23_CONTRIB_VERDICTS_FILE"))
        return false;
    g_pushed = 1;
    if (!ac_env_apply("Z23_CONTRIB_JOBS_FILE", NULL)) {
        api_contrib_env_pop();
        return false;
    }
    if (!ac_env_apply("Z23_CONTRIB_VERDICTS_FILE", NULL)) {
        api_contrib_env_pop();
        return false;
    }
    return true;
}

static bool ac_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    size_t got;
    if (!fp) return false;
    n = strlen(text);
    got = fwrite(text, 1, n, fp);
    return fclose(fp) == 0 && got == n;
}

static bool ac_outside(char *dst, size_t cap, const char *leaf, const char *text)
{
    char dir[512];
    int n;
    if (!test_mkdtemp(dir, sizeof dir, "api_cenv")) return false;
    n = snprintf(dst, cap, "%s/%s", dir, leaf);
    if (n < 0 || (size_t)n >= cap) return false;
    return ac_write(dst, text);
}

static bool ac_begin(void)
{
    if (g_live) return false;
    g_saved = g_api_ctx;
    if (!test_mkdtemp(g_dir, sizeof g_dir, "api_cenvd")) return false;
    api_set_state(g_saved.main_state, g_saved.mempool, g_saved.coins_tip,
                  g_saved.node_db, g_dir);
    g_live = 1;
    return true;
}

static void ac_restore(void)
{
    if (!g_live) return;
    api_set_state(g_saved.main_state, g_saved.mempool, g_saved.coins_tip,
                  g_saved.node_db, g_saved.datadir);
    g_live = 0;
}

static bool ac_absent(const char *leaf)
{
    char file[640];
    FILE *fp;
    int n = snprintf(file, sizeof file, "%s/contrib/%s", g_dir, leaf);
    if (n < 0 || (size_t)n >= sizeof file) return false;
    fp = fopen(file, "rb");
    if (!fp) return true;
    fclose(fp);
    return false;
}

static bool ac_place(const char *leaf, const char *text)
{
    char sub[640];
    char file[640];
    int n = snprintf(sub, sizeof sub, "%s/contrib", g_dir);
    if (n < 0 || (size_t)n >= sizeof sub) return false;
    if (!platform_directory_ensure(sub, 0700)) return false;
    n = snprintf(file, sizeof file, "%s/%s", sub, leaf);
    if (n < 0 || (size_t)n >= sizeof file) return false;
    return ac_write(file, text);
}

static bool ac_ok(const char *path, struct json_value *out)
{
    size_t n = api_handle_request("GET", path, NULL, 0, g_buf, sizeof g_buf);
    const char *body;
    json_free(out);
    json_init(out);
    if (n == 0 || n >= sizeof g_buf) return false;
    g_buf[n] = '\0';
    if (strncmp((char *)g_buf, "HTTP/1.1 200", 12) != 0) return false;
    body = api_test_body(g_buf, n, sizeof g_buf);
    if (!body || strstr(body, g_dir) != NULL) return false;
    return json_read(out, body, strlen(body));
}

static bool ac_jobs_n(struct json_value *out, int count, const char *card)
{
    const struct json_value *job;
    const char *id;
    if (!ac_ok("/api/v1/contrib/jobs", out)) return false;
    if (json_get_int(json_get(out, "total_open")) != count) return false;
    if (count == 0) return true;
    job = json_at(json_get(out, "jobs"), 0);
    if (!job) return false;
    id = json_get_str(json_get(job, "card_id"));
    if (!id) return false;
    return strcmp(id, card) == 0;
}

static bool ac_board_n(struct json_value *out, int count, const char *handle)
{
    const struct json_value *row;
    const char *got;
    if (!ac_ok("/api/v1/contrib/leaderboard", out)) return false;
    if (json_get_int(json_get(out, "total_contributors")) != count) return false;
    if (count == 0) return true;
    row = json_at(json_get(out, "entries"), 0);
    if (!row) return false;
    got = json_get_str(json_get(row, "handle"));
    if (!got) return false;
    return strcmp(got, handle) == 0;
}

static bool ac_me(struct json_value *out, int known)
{
    char path[160];
    int n = snprintf(path, sizeof path, "/api/v1/contrib/me?key=%s", k_key);
    if (n < 0 || (size_t)n >= sizeof path) return false;
    if (!ac_ok(path, out)) return false;
    return json_get_bool(json_get(out, "known")) == (known != 0);
}

static void ac_clear(void)
{
    (void)ac_env_apply("Z23_CONTRIB_JOBS_FILE", NULL);
    (void)ac_env_apply("Z23_CONTRIB_VERDICTS_FILE", NULL);
}

static int ac_case_jobs(void)
{
    int failures = 0;
    struct json_value out;
    char path[640];
    json_init(&out);
    TEST_CASE("jobs env file is read outside datadir and unset stays hermetic") {
        ASSERT(ac_begin());
        ASSERT(ac_absent("jobs.jsonl"));
        ASSERT(ac_jobs_n(&out, 0, ""));
        ASSERT(ac_outside(path, sizeof path, "jobs.jsonl", k_jobs));
        ASSERT(ac_env_apply("Z23_CONTRIB_JOBS_FILE", path));
        ASSERT(ac_jobs_n(&out, 2, "env-a"));
        ASSERT(strstr((char *)g_buf, path) == NULL);
        ac_clear();
        ASSERT(ac_jobs_n(&out, 0, ""));
        ASSERT(ac_place("jobs.jsonl", k_dir_job));
        ASSERT(ac_jobs_n(&out, 1, "datadir-card"));
        ASSERT(ac_env_apply("Z23_CONTRIB_JOBS_FILE", path));
        ASSERT(ac_jobs_n(&out, 2, "env-a"));
        ac_clear();
        ASSERT(ac_jobs_n(&out, 1, "datadir-card"));
    } TEST_END
    ac_clear();
    ac_restore();
    json_free(&out);
    return failures;
}

static int ac_case_verd(void)
{
    int failures = 0;
    struct json_value out;
    char path[640];
    json_init(&out);
    TEST_CASE("verdict env file feeds leaderboard and me outside datadir") {
        ASSERT(ac_begin());
        ASSERT(ac_absent("verdicts.jsonl"));
        ASSERT(ac_board_n(&out, 0, ""));
        ASSERT(ac_me(&out, 0));
        ASSERT(ac_outside(path, sizeof path, "verdicts.jsonl", k_verd));
        ASSERT(ac_env_apply("Z23_CONTRIB_VERDICTS_FILE", path));
        ASSERT(ac_board_n(&out, 1, "ada"));
        ASSERT(ac_me(&out, 1));
        ASSERT(strstr((char *)g_buf, path) == NULL);
        ac_clear();
        ASSERT(ac_board_n(&out, 0, ""));
        ASSERT(ac_me(&out, 0));
        ASSERT(ac_place("verdicts.jsonl", k_verd));
        ASSERT(ac_board_n(&out, 1, "ada"));
        ASSERT(ac_me(&out, 1));
    } TEST_END
    ac_clear();
    ac_restore();
    json_free(&out);
    return failures;
}

#ifndef _WIN32
static bool ac_link(char *dst, size_t cap, const char *leaf, const char *text,
                    char *real_out, size_t real_cap)
{
    char dir[512];
    int n;
    if (!test_mkdtemp(dir, sizeof dir, "api_clnk")) return false;
    n = snprintf(real_out, real_cap, "%s/secret-target-%s", dir, leaf);
    if (n < 0 || (size_t)n >= real_cap) return false;
    n = snprintf(dst, cap, "%s/link-%s", dir, leaf);
    if (n < 0 || (size_t)n >= cap) return false;
    if (!ac_write(real_out, text)) return false;
    return symlink(real_out, dst) == 0;
}
#endif

static int ac_case_link(void)
{
    int failures = 0;
    struct json_value out;
    json_init(&out);
    TEST_CASE("contrib env files refuse symlinks") {
#ifndef _WIN32
        char linkp[640];
        char realp[640];
        ASSERT(ac_begin());
        ASSERT(ac_absent("jobs.jsonl"));
        ASSERT(ac_absent("verdicts.jsonl"));
        ASSERT(ac_link(linkp, sizeof linkp, "jobs.jsonl", k_leak_job,
                       realp, sizeof realp));
        ASSERT(ac_env_apply("Z23_CONTRIB_JOBS_FILE", linkp));
        ASSERT(ac_jobs_n(&out, 0, ""));
        ASSERT(strstr((char *)g_buf, "leaked-job") == NULL);
        ASSERT(strstr((char *)g_buf, "secret-target") == NULL);
        ac_clear();
        ASSERT(ac_link(linkp, sizeof linkp, "verdicts.jsonl", k_leak_verd,
                       realp, sizeof realp));
        ASSERT(ac_env_apply("Z23_CONTRIB_VERDICTS_FILE", linkp));
        ASSERT(ac_board_n(&out, 0, ""));
        ASSERT(ac_me(&out, 0));
        ASSERT(strstr((char *)g_buf, "leaked") == NULL);
        ASSERT(strstr((char *)g_buf, "secret-target") == NULL);
#else
        ASSERT(true);
#endif
    } TEST_END
    ac_clear();
    ac_restore();
    json_free(&out);
    return failures;
}

int api_contrib_env_tests(void)
{
    int failures = 0;
    failures += ac_case_jobs();
    failures += ac_case_verd();
    failures += ac_case_link();
    ac_clear();
    ac_restore();
    return failures;
}

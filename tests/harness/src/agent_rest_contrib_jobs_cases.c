/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Open contribution jobs route for Agent REST. */
#include "test/windows_compat.h"
#include "test/test_core.h"

#include "config/boot_agent_rest.h"
#include "platform/directory_compat.h"
#include "rpc/server.h"
#include "../../../engine/composition/src/boot_agent_rest_contrib_jobs_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static char cj_text[8192];

static const char cj_url[] = "/api/v1/contrib/jobs";
static const char cj_owned[] = "tools/command/native_contrib_schema.c";
static const char cj_base[] = "0123456789abcdef0123456789abcdef01234567";

static bool cj_call(const char *method, const char *query, const char *datadir,
                    const char *inm, struct json_value *out, int *status,
                    char *etag, size_t cap)
{
    struct rpc_http_rest_request req = {
        .method = method,
        .path = cj_url,
        .query = query ? query : "",
        .datadir = datadir,
        .principal = RPC_REST_PRINCIPAL_PUBLIC,
        .caps = RPC_REST_CAP_PUBLIC_READ,
        .if_none_match = inm,
    };
    struct rpc_http_rest_response resp = {0};
    bool handled = boot_agent_rest_handle(&req, &resp, NULL);
    size_t n = strlen(resp.etag);
    json_set_null(out);
    *status = handled ? resp.status_code : 0;
    if (n >= cap) n = cap - 1;
    memcpy(etag, resp.etag, n);
    etag[n] = '\0';
    if (resp.body && resp.body_len)
        handled = handled && json_read(out, resp.body, resp.body_len);
    else if (*status == 304)
        handled = handled && resp.body_len == 0;
    free(resp.body);
    return handled;
}

static bool cj_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n, got;
    if (!fp) return false;
    n = strlen(text);
    got = fwrite(text, 1, n, fp);
    if (fclose(fp) != 0) return false;
    return got == n;
}

static bool cj_add(char *text, size_t cap, const char *extra)
{
    size_t have = strlen(text);
    size_t add = strlen(extra);
    if (have + add >= cap) return false;
    memcpy(text + have, extra, add + 1);
    return true;
}

static bool cj_job(char *text, size_t cap, const char *id, const char *area,
                   const char *diff, int tokens, long long exp)
{
    char line[768];
    int n = snprintf(line, sizeof line,
        "{\"card_id\":\"%s\",\"area\":\"%s\",\"difficulty\":\"%s\","
        "\"base_commit\":\"%s\",\"owned_paths\":[\"%s\"],"
        "\"test_group\":\"jobs_case\",\"offload_ok\":true,\"lease_ttl_s\":900,"
        "\"max_attempts\":1,\"est_tokens\":%d,\"reserved_for\":\"\","
        "\"summary\":\"Open volunteer job.\","
        "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":%lld}\n",
        id, area, diff, cj_base, cj_owned, tokens, exp);
    if (n < 0 || (size_t)n >= sizeof line) return false;
    return cj_add(text, cap, line);
}

static bool cj_sample(char *text, size_t cap)
{
    text[0] = '\0';
    if (!cj_job(text, cap, "card-b", "codecs-parsers", "M", 50, 2000000000LL))
        return false;
    if (!cj_job(text, cap, "card-a", "codecs-parsers", "S", 100, 2000000000LL))
        return false;
    if (!cj_job(text, cap, "card-c", "crypto-tests", "S", 10, 2000000000LL))
        return false;
    if (!cj_job(text, cap, "card-b", "codecs-parsers", "S", 5, 2000000000LL))
        return false;
    if (!cj_job(text, cap, "card-old", "rest-api", "L", 1, 1)) return false;
    if (!cj_add(text, cap, "{not-json\n\n")) return false;
    if (!cj_job(text, cap, "card-m", "codecs-parsers", "M", 7, 2000000000LL))
        return false;
    return cj_job(text, cap, "card-z", "codecs-parsers", "L", 1, 2000000000LL);
}

static bool cj_place(char *dir, size_t cap, char *file, size_t fcap)
{
    char sub[576];
    int n;
    if (!test_mkdtemp(dir, cap, "contrib_jobs")) return false;
    n = snprintf(sub, sizeof sub, "%s/contrib", dir);
    if (n < 0 || (size_t)n >= sizeof sub) return false;
    if (!platform_directory_ensure(sub, 0700)) return false;
    n = snprintf(file, fcap, "%s/jobs.jsonl", sub);
    return n > 0 && (size_t)n < fcap;
}

static const struct json_value *cj_at(const struct json_value *out, size_t i)
{
    return json_at(json_get(out, "jobs"), i);
}

static const char *cj_id(const struct json_value *out, size_t i)
{
    return json_get_str(json_get(cj_at(out, i), "card_id"));
}

static const char *cj_err(const struct json_value *out)
{
    return json_get_str(json_get(json_get(out, "error"), "code"));
}

static int cj_missing(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char etag[48];
    int status = 0;
    json_init(&out);
    TEST_CASE("missing jobs file returns an empty open list") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_jobs_empty"));
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "schema")),
                      "zcl.contrib_jobs_http.v1");
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 0);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 0);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "jobs")), 0);
        ASSERT(etag[0] == '"');
        ASSERT_STR_EQ(json_get_str(json_get(&out, "etag")), etag);
    } TEST_END
    json_free(&out);
    return failures;
}

static int cj_filtered(const char *dir)
{
    int failures = 0;
    struct json_value out;
    const struct json_value *job;
    char etag[48];
    int status = 0;
    json_init(&out);
    TEST_CASE("area, tier, limit and duplicate card ids filter the open list") {
        ASSERT(cj_call("GET", "area=codecs-parsers", dir, NULL, &out, &status,
                       etag, sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 4);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 4);
        ASSERT_STR_EQ(cj_id(&out, 0), "card-b");
        ASSERT_STR_EQ(json_get_str(json_get(cj_at(&out, 0), "difficulty")), "S");
        ASSERT_EQ(json_get_int(json_get(cj_at(&out, 0), "est_tokens")), 5);
        ASSERT_STR_EQ(cj_id(&out, 1), "card-a");
        ASSERT_STR_EQ(cj_id(&out, 2), "card-m");
        ASSERT_STR_EQ(json_get_str(json_get(cj_at(&out, 2), "difficulty")), "M");
        ASSERT_STR_EQ(cj_id(&out, 3), "card-z");
        job = cj_at(&out, 0);
        ASSERT_STR_EQ(json_get_str(json_get(job, "area")), "codecs-parsers");
        ASSERT_STR_EQ(json_get_str(json_get(job, "base_commit")), cj_base);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(job, "owned_paths"), 0)), cj_owned);
        ASSERT(json_get_bool(json_get(job, "offload_ok")));
        ASSERT_STR_EQ(json_get_str(json_get(job, "test_group")), "jobs_case");
        ASSERT_STR_EQ(json_get_str(json_at(json_get(job, "focus_ranges"), 0)),
                      "schema.c:1-9");
        ASSERT_EQ(json_get_int(json_get(job, "expires_at")), 2000000000LL);
        ASSERT(cj_call("GET", "tier_max=0", dir, NULL, &out, &status, etag,
                       sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 3);
        ASSERT_STR_EQ(cj_id(&out, 0), "card-b");
        ASSERT_STR_EQ(cj_id(&out, 1), "card-c");
        ASSERT_STR_EQ(cj_id(&out, 2), "card-a");
        ASSERT_STR_EQ(json_get_str(json_get(cj_at(&out, 0), "difficulty")), "S");
        ASSERT_STR_EQ(json_get_str(json_get(cj_at(&out, 2), "difficulty")), "S");
        ASSERT(cj_call("GET", "limit=1", dir, NULL, &out, &status, etag,
                       sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 5);
        ASSERT_EQ(json_get_int(json_get(&out, "returned")), 1);
        ASSERT_EQ((int64_t)json_size(json_get(&out, "jobs")), 1);
        ASSERT_STR_EQ(cj_id(&out, 0), "card-b");
    } TEST_END
    json_free(&out);
    return failures;
}

static int cj_etag(const char *dir, const char *file)
{
    int failures = 0;
    struct json_value out;
    char etag[48];
    char again[48];
    char weak[64];
    int status = 0;
    json_init(&out);
    TEST_CASE("etag 304 hits until jobs.jsonl changes") {
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT(etag[0] == '"' && etag[17] == '"' && etag[18] == '\0');
        ASSERT_STR_EQ(json_get_str(json_get(&out, "etag")), etag);
        ASSERT(cj_call("GET", "", dir, etag, &out, &status, again, sizeof again));
        ASSERT_EQ(status, 304);
        ASSERT_STR_EQ(again, etag);
        ASSERT(snprintf(weak, sizeof weak, "W/%s", etag) > 0);
        ASSERT(cj_call("GET", "", dir, weak, &out, &status, again, sizeof again));
        ASSERT_EQ(status, 304);
        ASSERT_STR_EQ(again, etag);
        ASSERT(cj_job(cj_text, sizeof cj_text, "card-n", "docs-claims", "S", 3,
                      2000000000LL));
        ASSERT(cj_write(file, cj_text));
        ASSERT(cj_call("GET", "", dir, etag, &out, &status, again, sizeof again));
        ASSERT_EQ(status, 200);
        ASSERT(strcmp(again, etag) != 0);
        ASSERT_STR_EQ(json_get_str(json_get(&out, "etag")), again);
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 6);
    } TEST_END
    json_free(&out);
    return failures;
}

static int cj_reject(const char *dir)
{
    int failures = 0;
    struct json_value out;
    char etag[48];
    int status = 0;
    json_init(&out);
    TEST_CASE("unknown, duplicate and invalid queries and POST are refused") {
        ASSERT(cj_call("GET", "nope=1", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cj_err(&out), "INVALID_QUERY");
        ASSERT(cj_call("GET", "limit=1&limit=2", dir, NULL, &out, &status, etag,
                       sizeof etag));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cj_err(&out), "INVALID_QUERY");
        ASSERT(cj_call("GET", "area=not-an-area", dir, NULL, &out, &status, etag,
                       sizeof etag));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cj_err(&out), "INVALID_QUERY");
        ASSERT(cj_call("GET", "tier_max=3", dir, NULL, &out, &status, etag,
                       sizeof etag));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cj_err(&out), "INVALID_QUERY");
        ASSERT(cj_call("GET", "limit=0", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 400);
        ASSERT_STR_EQ(cj_err(&out), "INVALID_QUERY");
        ASSERT(cj_call("POST", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 405);
        ASSERT_STR_EQ(cj_err(&out), "METHOD_NOT_ALLOWED");
    } TEST_END
    json_free(&out);
    return failures;
}

static bool cj_nul(const char *path)
{
    char buf[32];
    FILE *fp;
    size_t n;
    memcpy(buf, "{\"a\":1}\n", 8);
    buf[3] = '\0';
    n = 8;
    fp = fopen(path, "wb");
    if (!fp) return false;
    if (fwrite(buf, 1, n, fp) != n) {
        fclose(fp);
        return false;
    }
    return fclose(fp) == 0;
}

static int cj_closed(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char file[640];
    char etag[48];
    int status = 0;
    json_init(&out);
    TEST_CASE("an embedded NUL in jobs.jsonl fails closed") {
        ASSERT(cj_place(dir, sizeof dir, file, sizeof file));
        ASSERT(cj_nul(file));
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT(status != 200);
        ASSERT_STR_EQ(cj_err(&out), "CONTRIB_JOBS_FAILED");
    } TEST_END
    json_free(&out);
    return failures;
}

#if !defined(_WIN32)
static int cj_closed_link(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512];
    char file[640];
    char real[640];
    char etag[48];
    int status = 0;
    json_init(&out);
    TEST_CASE("a directory or symlink at jobs.jsonl fails closed") {
        ASSERT(cj_place(dir, sizeof dir, file, sizeof file));
        ASSERT(platform_directory_ensure(file, 0700));
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT(status != 200);
        ASSERT_STR_EQ(cj_err(&out), "CONTRIB_JOBS_FAILED");
        ASSERT(cj_place(dir, sizeof dir, file, sizeof file));
        ASSERT(snprintf(real, sizeof real, "%s/real.jsonl", dir) > 0);
        ASSERT(cj_write(real, "{\"a\":1}\n"));
        ASSERT(symlink(real, file) == 0);
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT(status != 200);
        ASSERT_STR_EQ(cj_err(&out), "CONTRIB_JOBS_FAILED");
    } TEST_END
    json_free(&out);
    return failures;
}
#endif

static int cj_env(void)
{
    int failures = 0;
    struct json_value out;
    char dir[512], file[640], env_file[640], got[640], saved[4096], etag[48];
    const char *old;
    int status = 0;
    json_init(&out);
    old = getenv("Z23_CONTRIB_JOBS_FILE");
    saved[0] = '\0';
    if (old && old[0]) snprintf(saved, sizeof saved, "%s", old);
    TEST_CASE("Z23_CONTRIB_JOBS_FILE wins over an explicit datadir") {
        struct rpc_http_rest_request req = {0};
        ASSERT(cj_place(dir, sizeof dir, file, sizeof file));
        cj_text[0] = '\0';
        ASSERT(cj_job(cj_text, sizeof cj_text, "datadir-card", "rest-api", "S", 1,
                      2000000000LL));
        ASSERT(cj_write(file, cj_text));
        ASSERT(snprintf(env_file, sizeof env_file, "%s/env-jobs.jsonl", dir) > 0);
        cj_text[0] = '\0';
        ASSERT(cj_job(cj_text, sizeof cj_text, "env-a", "crypto-tests", "S", 1,
                      2000000000LL));
        ASSERT(cj_job(cj_text, sizeof cj_text, "env-b", "cli-ux", "S", 2,
                      2000000000LL));
        ASSERT(cj_write(env_file, cj_text));
        req.datadir = dir;
        ASSERT(setenv("Z23_CONTRIB_JOBS_FILE", env_file, 1) == 0);
        ASSERT(boot_agent_rest_contrib_jobs_path(&req, got, sizeof got));
        ASSERT_STR_EQ(got, env_file);
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 2);
        ASSERT_STR_EQ(cj_id(&out, 0), "env-a");
        ASSERT_STR_EQ(cj_id(&out, 1), "env-b");
        ASSERT(unsetenv("Z23_CONTRIB_JOBS_FILE") == 0);
        ASSERT(boot_agent_rest_contrib_jobs_path(&req, got, sizeof got));
        ASSERT_STR_EQ(got, file);
        ASSERT(cj_call("GET", "", dir, NULL, &out, &status, etag, sizeof etag));
        ASSERT_EQ(status, 200);
        ASSERT_EQ(json_get_int(json_get(&out, "total_open")), 1);
        ASSERT_STR_EQ(cj_id(&out, 0), "datadir-card");
    } TEST_END
    /* Restore even when a mid-case assertion jumped to the case end. */
    (void)unsetenv("Z23_CONTRIB_JOBS_FILE");
    if (saved[0]) (void)setenv("Z23_CONTRIB_JOBS_FILE", saved, 1);
    json_free(&out);
    return failures;
}

int agent_rest_contrib_jobs_cases(void)
{
    int failures;
    char dir[512];
    char file[640];
    set_rpc_warmup_finished();
    failures = cj_missing();
    if (!cj_place(dir, sizeof dir, file, sizeof file) ||
        !cj_sample(cj_text, sizeof cj_text) || !cj_write(file, cj_text))
        return failures + 1;
    failures += cj_filtered(dir);
    failures += cj_etag(dir, file);
    failures += cj_reject(dir);
    failures += cj_closed();
#if !defined(_WIN32)
    failures += cj_closed_link();
#endif
    failures += cj_env();
    set_rpc_warmup_finished();
    return failures;
}

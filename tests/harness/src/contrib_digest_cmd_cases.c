/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Command proofs for dev.fleet.contrib.digest. */
#include "test/test_core.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"

#include <dirent.h>
#include <stdio.h>
#include <string.h>
#if defined(_WIN32)
#include <direct.h>
#else
#include <unistd.h>
#endif

#define DC_NOW 1700000000LL
#define DC_OLD 1699395199LL
#define DC_A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define DC_B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define DC_S1 "0123456789abcdef0123456789abcdef01234567"
#define DC_S2 "1111111111111111111111111111111111111111"
#define DC_S3 "2222222222222222222222222222222222222222"
#define DC_BASE "0123456789abcdef0123456789abcdef01234567"

static int dc_add(char *dst, size_t cap, const char *line)
{
    size_t n = strlen(dst);
    size_t m = strlen(line);
    if (n + m + 1 > cap) return 0;
    memcpy(dst + n, line, m + 1);
    return 1;
}

static int dc_path(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n = snprintf(dst, cap, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < cap;
}

static int dc_write(const char *path, const char *text)
{
    FILE *fp = fopen(path, "wb");
    size_t n;
    size_t got;
    if (!fp) return 0;
    n = strlen(text);
    got = n ? fwrite(text, 1, n, fp) : 0;
    if (fclose(fp) != 0) return 0;
    return got == n;
}

static int dc_names(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *ent;
    int n = 0;
    if (!d) return -1;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') n++;
        else if (ent->d_name[1] != '\0' &&
                 !(ent->d_name[1] == '.' && ent->d_name[2] == '\0'))
            n++;
    }
    closedir(d);
    return n;
}

static void dc_rmdir(const char *dir)
{
#if defined(_WIN32)
    (void)_rmdir(dir);
#else
    (void)rmdir(dir);
#endif
}

static int dc_call(struct zcl_command_reply *reply, const char *verd,
                   const char *jobs, const char *state, int days, int use_days,
                   int64_t now, int use_now)
{
    struct json_value in;
    struct zcl_command_request req;
    zcl_command_reply_init(reply, "zcl.contrib_digest_cmd.v1");
    json_init(&in);
    json_set_object(&in);
    if (verd) (void)json_push_kv_str(&in, "verdicts_file", verd);
    if (jobs) (void)json_push_kv_str(&in, "jobs_file", jobs);
    if (state) (void)json_push_kv_str(&in, "state_dir", state);
    if (use_days) (void)json_push_kv_int(&in, "days", days);
    if (use_now) (void)json_push_kv_int(&in, "now_unix", now);
    memset(&req, 0, sizeof req);
    req.input = &in;
    zcl_native_handle_dev_fleet_contrib_digest(&req, reply);
    json_free(&in);
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static int dc_verdict(char *dst, size_t cap, const char *key, const char *handle,
                      const char *sha, long long at)
{
    char line[700];
    int n = snprintf(line, sizeof line,
                     "{\"schema\":\"zcl.contrib_verdict.v1\",\"status\":\"landed\",\"contributor_key\":\"%s\",\"handle\":\"%s\",\"card_id\":\"card-%s\",\"area\":\"cli-ux\",\"landed_commit\":\"%s\",\"landed_at\":%lld,\"attempt\":1,\"turnaround_s\":1,\"assertions_added\":1,\"defects_resolved\":0,\"commons_repros\":0}\n",
                     key, handle, handle, sha, at);
    if (n < 0 || (size_t)n >= sizeof line) return 0;
    return dc_add(dst, cap, line);
}

static int dc_job(char *dst, size_t cap, const char *id, const char *area,
                  long long exp)
{
    char line[700];
    int n = snprintf(line, sizeof line,
                     "{\"card_id\":\"%s\",\"area\":\"%s\",\"difficulty\":\"S\",\"base_commit\":\"" DC_BASE "\",\"owned_paths\":[\"tools/command/native_dev_contrib_digest_cmd.c\"],\"test_group\":\"contrib_digest\",\"offload_ok\":true,\"lease_ttl_s\":3600,\"max_attempts\":3,\"est_tokens\":100,\"reserved_for\":\"\",\"summary\":\"Recruit helpers.\",\"focus_ranges\":[\"digest.c:1-9\"],\"expires_at\":%lld}\n",
                     id, area, exp);
    if (n < 0 || (size_t)n >= sizeof line) return 0;
    return dc_add(dst, cap, line);
}

static int t_alias(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec;
    const struct zcl_command_spec *full;
    TEST_CASE("contrib.digest aliases the read-only digest leaf") {
        spec = zcl_command_registry_find(zcl_command_catalog(), "contrib.digest", NULL);
        full = zcl_command_registry_find(zcl_command_catalog(),
                                         "dev.fleet.contrib.digest", NULL);
        ASSERT(spec && spec == full);
        ASSERT(spec->effect == ZCL_COMMAND_EFFECT_READ);
        ASSERT(spec->handler == zcl_native_handle_dev_fleet_contrib_digest);
        ASSERT((spec->traits & ZCL_COMMAND_TRAIT_IDEMPOTENT) != 0);
        ASSERT((spec->required_capabilities & ZCL_COMMAND_CAP_DEV_STATE_READ) != 0);
    } TEST_END
    return failures;
}

static int t_empty(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    struct zcl_command_reply reply;
    const char *digest;
    TEST_CASE("absent files and zero flags write nothing") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "dgempty"));
        ASSERT(dc_names(dir) == 0);
        ASSERT(dc_call(&reply, NULL, NULL, NULL, 0, 0, 0, 0));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), (int64_t)0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "days")), (int64_t)7);
        digest = json_get_str(json_get(&reply.data, "digest"));
        ASSERT(digest && strstr(digest, "Landed: 0 slices"));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.contrib_digest_cmd.v1");
        zcl_command_reply_free(&reply);
        ASSERT(dc_call(&reply, NULL, NULL, dir, 7, 1, DC_NOW, 1));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), (int64_t)0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "active_contributors")), (int64_t)0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "new_contributors")), (int64_t)0);
        ASSERT(dc_names(dir) == 0);
        zcl_command_reply_free(&reply);
        dc_rmdir(dir);
    } TEST_END
    return failures;
}

static int t_filled(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char verd[PATH_MAX];
    char jobs[PATH_MAX];
    char vbuf[2400];
    char jbuf[2400];
    struct zcl_command_reply reply;
    const char *digest;
    TEST_CASE("populated logs report lands, a new contributor, and areas") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "dgfill"));
        ASSERT(dc_path(verd, sizeof verd, dir, "contrib-verdicts.jsonl"));
        ASSERT(dc_path(jobs, sizeof jobs, dir, "jobs.jsonl"));
        vbuf[0] = '\0';
        jbuf[0] = '\0';
        ASSERT(dc_verdict(vbuf, sizeof vbuf, DC_A, "ada", DC_S1, DC_OLD));
        ASSERT(dc_verdict(vbuf, sizeof vbuf, DC_A, "ada", DC_S2, DC_NOW));
        ASSERT(dc_verdict(vbuf, sizeof vbuf, DC_B, "bev", DC_S3, DC_NOW));
        ASSERT(dc_job(jbuf, sizeof jbuf, "job-cli-1", "cli-ux", 2000000000LL));
        ASSERT(dc_job(jbuf, sizeof jbuf, "job-cli-2", "cli-ux", 2000000000LL));
        ASSERT(dc_job(jbuf, sizeof jbuf, "job-docs", "docs-claims", 2000000000LL));
        ASSERT(dc_job(jbuf, sizeof jbuf, "job-old", "review-audit", 1));
        ASSERT(dc_write(verd, vbuf));
        ASSERT(dc_write(jobs, jbuf));
        ASSERT(dc_call(&reply, verd, jobs, NULL, 7, 1, DC_NOW, 1));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "active_contributors")), (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "new_contributors")), (int64_t)1);
        digest = json_get_str(json_get(&reply.data, "digest"));
        ASSERT(digest && strstr(digest, "[NEW]"));
        ASSERT(strstr(digest, "z23 contrib init --areas=cli-ux"));
        ASSERT(strstr(digest, "z23 contrib init --areas=docs-claims"));
        ASSERT(strstr(digest, "review-audit") == NULL);
        zcl_command_reply_free(&reply);
        ASSERT(dc_call(&reply, NULL, NULL, dir, 7, 1, DC_NOW, 1));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "landed_slices")), (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "new_contributors")), (int64_t)1);
        zcl_command_reply_free(&reply);
        remove(verd);
        remove(jobs);
        dc_rmdir(dir);
    } TEST_END
    return failures;
}

static int t_bad_input(void)
{
    int failures = 0;
    char dir[PATH_MAX];
#if !defined(_WIN32)
    char realp[PATH_MAX];
    char linkp[PATH_MAX];
#endif
    struct zcl_command_reply reply;
    TEST_CASE("bad days, traversal, and symlinks fail closed") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "dgbad"));
        ASSERT(!dc_call(&reply, NULL, NULL, NULL, 0, 1, DC_NOW, 1));
        ASSERT_STR_EQ(reply.error.code, "INVALID_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(!dc_call(&reply, NULL, NULL, NULL, 91, 1, DC_NOW, 1));
        ASSERT_STR_EQ(reply.error.code, "INVALID_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(!dc_call(&reply, "../x", NULL, NULL, 7, 1, DC_NOW, 1));
        ASSERT_STR_EQ(reply.error.code, "INVALID_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(!dc_call(&reply, NULL, "a/../../x", NULL, 7, 1, DC_NOW, 1));
        ASSERT_STR_EQ(reply.error.code, "INVALID_INPUT");
        zcl_command_reply_free(&reply);
#if !defined(_WIN32)
        ASSERT(dc_path(realp, sizeof realp, dir, "real.txt"));
        ASSERT(dc_path(linkp, sizeof linkp, dir, "link.jsonl"));
        ASSERT(dc_write(realp, "x\n"));
        ASSERT(symlink(realp, linkp) == 0);
        ASSERT(!dc_call(&reply, linkp, NULL, NULL, 7, 1, DC_NOW, 1));
        ASSERT_STR_EQ(reply.error.code, "DIGEST_UNREADABLE");
        zcl_command_reply_free(&reply);
        ASSERT(!dc_call(&reply, NULL, linkp, NULL, 7, 1, DC_NOW, 1));
        ASSERT_STR_EQ(reply.error.code, "DIGEST_UNREADABLE");
        ASSERT(dc_names(dir) == 2);
        zcl_command_reply_free(&reply);
        remove(linkp);
        remove(realp);
#endif
        dc_rmdir(dir);
    } TEST_END
    return failures;
}

int contrib_digest_cmd_cases(void)
{
    return t_alias() + t_empty() + t_filled() + t_bad_input();
}

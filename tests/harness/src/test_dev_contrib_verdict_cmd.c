/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: proofs for dev.fleet.contrib.verdict. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_contrib_schema.h"
#include "command/native_contrib_stats.h"
#include "config/command_catalog.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

#define VC_KEY "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define VC_SHA "0123456789abcdef0123456789abcdef01234567"

static int vc_join(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n = snprintf(dst, cap, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < cap;
}

static void vc_put(struct json_value *in, const char *k, const char *v)
{
    if (v) (void)json_push_kv_str(in, k, v);
}

static void vc_base(struct json_value *in, const char *path, const char *sha)
{
    json_set_object(in);
    vc_put(in, "verdicts_file", path);
    vc_put(in, "card_id", "card-1");
    vc_put(in, "area", "cli-ux");
    vc_put(in, "contributor_key", VC_KEY);
    vc_put(in, "handle", "vol.one");
    vc_put(in, "landed_commit", sha);
    (void)json_push_kv_int(in, "land_seq", 4);
    (void)json_push_kv_int(in, "attempt", 2);
    (void)json_push_kv_int(in, "turnaround_s", 9);
    (void)json_push_kv_int(in, "assertions_added", 3);
    (void)json_push_kv_int(in, "defects_resolved", 2);
    (void)json_push_kv_int(in, "commons_repros", 1);
    (void)json_push_kv_int(in, "warnings_delta", -4);
    vc_put(in, "reviewer_model", "gemini-4-hydrogen-medium");
    vc_put(in, "driver", "grok-4.7");
    (void)json_push_kv_int(in, "decided_at_unix", 1700000000);
}

static int vc_call(struct zcl_command_reply *reply, struct json_value *in)
{
    struct zcl_command_request req;
    zcl_command_reply_init(reply, "zcl.contrib_verdict_cmd.v1");
    memset(&req, 0, sizeof req);
    req.input = in;
    zcl_native_handle_dev_fleet_contrib_verdict(&req, reply);
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static int vc_lines(const char *path)
{
    FILE *fp = fopen(path, "rb");
    int c;
    int n = 0;
    if (!fp) return -1;
    while ((c = fgetc(fp)) != EOF)
        if (c == '\n') n++;
    if (fclose(fp) != 0) return -1;
    return n;
}

static int vc_absent(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 1;
    (void)fclose(fp);
    return 0;
}

static void vc_rmdir(const char *dir)
{
#if defined(_WIN32)
    (void)_rmdir(dir);
#else
    (void)rmdir(dir);
#endif
}

static int t_alias(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec;
    const struct zcl_command_spec *full;
    TEST_CASE("contrib.verdict aliases the mutating verdict leaf") {
        spec = zcl_command_registry_find(zcl_command_catalog(), "contrib.verdict", NULL);
        full = zcl_command_registry_find(zcl_command_catalog(),
                                         "dev.fleet.contrib.verdict", NULL);
        ASSERT(spec && spec == full);
        ASSERT(spec->effect == ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT(spec->risk == ZCL_COMMAND_RISK_DEV_MUTATION);
        ASSERT(spec->handler == zcl_native_handle_dev_fleet_contrib_verdict);
        ASSERT((spec->required_capabilities & ZCL_COMMAND_CAP_DEV_STATE_WRITE) != 0);
    } TEST_END
    return failures;
}

static int t_dry(void)
{
    int failures = 0;
    char dir[512];
    char path[576];
    struct json_value in;
    struct zcl_command_reply reply;
    const struct json_value *verdict;
    const char *trailers;
    TEST_CASE("dry_run writes nothing and returns verdict plus trailers") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "vc-dry"));
        ASSERT(vc_join(path, sizeof path, dir, "verdicts.jsonl"));
        json_init(&in);
        vc_base(&in, path, VC_SHA);
        (void)json_push_kv_bool(&in, "dry_run", true);
        ASSERT(vc_call(&reply, &in));
        ASSERT(json_get_bool(json_get(&reply.data, "ok")));
        ASSERT(!json_get_bool(json_get(&reply.data, "written")));
        ASSERT(!json_get_bool(json_get(&reply.data, "duplicate")));
        ASSERT(json_get_bool(json_get(&reply.data, "dry_run")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.contrib_verdict_cmd.v1");
        verdict = json_get(&reply.data, "verdict");
        ASSERT(verdict && verdict->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(verdict, "schema")),
                      "zcl.contrib_verdict.v1");
        ASSERT_STR_EQ(json_get_str(json_get(verdict, "handle")), "vol.one");
        ASSERT_STR_EQ(json_get_str(json_get(verdict, "status")), "landed");
        trailers = json_get_str(json_get(&reply.data, "trailers"));
        ASSERT(trailers && strstr(trailers, "Z23-Card: card-1\n"));
        ASSERT(strstr(trailers, "Z23-Contrib-Key: aaaaaaaaaaaaaaaa\n"));
        ASSERT(vc_absent(path));
        zcl_command_reply_free(&reply);
        json_free(&in);
        vc_rmdir(dir);
    } TEST_END
    return failures;
}

static int vc_stats(const char *buf, size_t n)
{
    struct zcl_contrib_stats_ledger led;
    zcl_contrib_stats_ledger_reset(&led);
    if (!zcl_contrib_stats_ingest_jsonl(&led, buf, n)) return 1;
    if (!zcl_contrib_stats_finalize(&led)) return 1;
    if (led.total_landed != 1 || led.event_count != 1) return 1;
    if (led.row_count != 1 || led.rows[0].landed_slices != 1) return 1;
    if (strcmp(led.rows[0].handle, "vol.one") != 0) return 1;
    if (led.rows[0].assertions_added != 3) return 1;
    if (led.rows[0].defects_resolved != 2) return 1;
    if (strcmp(led.events[0].area, "cli-ux") != 0) return 1;
    if (strcmp(led.events[0].driver, "grok-4.7") != 0) return 1;
    return 0;
}

static int vc_parsed(const char *buf, size_t n)
{
    struct json_value doc;
    struct zcl_contrib_verdict back;
    char err[64];
    int bad;
    json_init(&doc);
    bad = n == 0 || buf[n - 1] != '\n';
    if (!bad) bad = !json_read(&doc, buf, n - 1);
    if (!bad) bad = !zcl_contrib_verdict_parse(&doc, &back, err, sizeof err);
    json_free(&doc);
    return bad;
}

static int vc_ledger(const char *path)
{
    FILE *fp = fopen(path, "rb");
    char buf[8192];
    size_t n;
    if (!fp) return 1;
    n = fread(buf, 1, sizeof buf - 1, fp);
    if (fclose(fp) != 0) return 1;
    buf[n] = '\0';
    if (vc_stats(buf, n) != 0) return 1;
    return vc_parsed(buf, n);
}

static int t_append(void)
{
    int failures = 0;
    char dir[512];
    char path[576];
    struct json_value in;
    struct zcl_command_reply reply;
    TEST_CASE("append writes one private row that the stats ledger accepts") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "vc-add"));
        ASSERT(vc_join(path, sizeof path, dir, "verdicts.jsonl"));
        json_init(&in);
        vc_base(&in, path, VC_SHA);
        ASSERT(vc_call(&reply, &in));
        ASSERT(json_get_bool(json_get(&reply.data, "written")));
        ASSERT(!json_get_bool(json_get(&reply.data, "duplicate")));
        ASSERT_EQ(vc_lines(path), 1);
        ASSERT(vc_ledger(path) == 0);
#if !defined(_WIN32)
        {
            struct stat st;
            ASSERT(stat(path, &st) == 0);
            ASSERT((st.st_mode & 0777) == 0600);
        }
#endif
        zcl_command_reply_free(&reply);
        ASSERT(vc_call(&reply, &in));
        ASSERT(json_get_bool(json_get(&reply.data, "ok")));
        ASSERT(!json_get_bool(json_get(&reply.data, "written")));
        ASSERT(json_get_bool(json_get(&reply.data, "duplicate")));
        ASSERT_EQ(vc_lines(path), 1);
        zcl_command_reply_free(&reply);
        json_free(&in);
        (void)remove(path);
        vc_rmdir(dir);
    } TEST_END
    return failures;
}

static int vc_bad(struct json_value *in)
{
    struct zcl_command_reply reply;
    int passed = vc_call(&reply, in);
    zcl_command_reply_free(&reply);
    return passed ? 1 : 0;
}

static int t_reject(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    char path[PATH_MAX];
    char link[PATH_MAX];
    struct json_value in;
    TEST_CASE("bad key, area, symlink, traversal, commit, and attempt fail") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "vc-bad"));
        ASSERT(vc_join(path, sizeof path, dir, "verdicts.jsonl"));
        json_init(&in);
        json_set_object(&in);
        vc_put(&in, "verdicts_file", path);
        vc_put(&in, "card_id", "card-1");
        vc_put(&in, "area", "cli-ux");
        vc_put(&in, "contributor_key", "zzzz");
        vc_put(&in, "landed_commit", VC_SHA);
        (void)json_push_kv_int(&in, "land_seq", 4);
        ASSERT(vc_bad(&in) == 0);
        json_free(&in);
        json_init(&in);
        json_set_object(&in);
        vc_put(&in, "verdicts_file", path);
        vc_put(&in, "card_id", "card-1");
        vc_put(&in, "area", "wallet");
        vc_put(&in, "contributor_key", VC_KEY);
        vc_put(&in, "landed_commit", VC_SHA);
        (void)json_push_kv_int(&in, "land_seq", 4);
        ASSERT(vc_bad(&in) == 0);
        json_free(&in);
        json_init(&in);
        vc_base(&in, path, NULL);
        ASSERT(vc_bad(&in) == 0);
        json_free(&in);
        json_init(&in);
        json_set_object(&in);
        vc_put(&in, "verdicts_file", path);
        vc_put(&in, "card_id", "card-1");
        vc_put(&in, "area", "cli-ux");
        vc_put(&in, "contributor_key", VC_KEY);
        vc_put(&in, "landed_commit", VC_SHA);
        (void)json_push_kv_int(&in, "land_seq", 4);
        (void)json_push_kv_int(&in, "attempt", 0);
        ASSERT(vc_bad(&in) == 0);
        json_free(&in);
        json_init(&in);
        json_set_object(&in);
        vc_put(&in, "verdicts_file", path);
        vc_put(&in, "card_id", "card-1");
        vc_put(&in, "area", "cli-ux");
        vc_put(&in, "contributor_key", VC_KEY);
        vc_put(&in, "landed_commit", VC_SHA);
        (void)json_push_kv_int(&in, "land_seq", 4);
        (void)json_push_kv_int(&in, "attempt", 6);
        ASSERT(vc_bad(&in) == 0);
        json_free(&in);
        ASSERT(vc_join(link, sizeof link, dir, "../nope.jsonl"));
        json_init(&in);
        vc_base(&in, link, VC_SHA);
        ASSERT(vc_bad(&in) == 0);
        json_free(&in);
#if !defined(_WIN32)
        {
            FILE *fp = fopen(path, "wb");
            ASSERT(fp != NULL);
            ASSERT(fclose(fp) == 0);
            ASSERT(vc_join(link, sizeof link, dir, "link.jsonl"));
            ASSERT(symlink(path, link) == 0);
            json_init(&in);
            vc_base(&in, link, VC_SHA);
            ASSERT(vc_bad(&in) == 0);
            json_free(&in);
            ASSERT_EQ(vc_lines(path), 0);
            (void)unlink(link);
        }
#endif
        (void)remove(path);
        vc_rmdir(dir);
    } TEST_END
    return failures;
}

int test_dev_contrib_verdict_cmd(void)
{
    int failures = t_alias() + t_dry() + t_append() + t_reject();
    if (failures == 0)
        printf("test_dev_contrib_verdict_cmd: all passed\n");
    else
        printf("test_dev_contrib_verdict_cmd: %d FAILED\n", failures);
    return failures;
}

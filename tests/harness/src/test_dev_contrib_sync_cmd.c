/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: proofs for dev.fleet.contrib.sync. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_contrib_schema.h"
#include "command/native_contrib_stats.h"
#include "command/native_dev_contrib_verdict.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "util/spawn.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#define SX_KEY "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define SX_SUB "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static int sx_join(char *dst, size_t cap, const char *dir, const char *leaf)
{
    int n = snprintf(dst, cap, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < cap;
}

static int sx_git(const char *const *argv)
{
    char buf[512];
    return zcl_spawn_capture(argv, buf, sizeof buf, 30000) == 0;
}

static int sx_init(const char *dir)
{
    const char *argv[] = { "git", "init", "-q", "-b", "main", dir, NULL };
    return sx_git(argv);
}

static int sx_note(const char *path, const char *card, const char *area)
{
    struct zcl_contrib_verdict v;
    char trail[512];
    char body[1200];
    FILE *fp;
    int n;
    memset(&v, 0, sizeof v);
    memcpy(v.card_id, card, strlen(card) + 1);
    memcpy(v.claimant_pubkey, SX_KEY, 65);
    memcpy(v.submission_sha256, SX_SUB, 65);
    memcpy(v.reviewer_model, "grok-4.7", 9);
    v.status = ZCL_CONTRIB_STATUS_LANDED;
    if (!zcl_dev_contrib_format_commit_trailers(&v, "grok-4.7", trail, sizeof trail))
        return 0;
    n = snprintf(body, sizeof body,
                 "land volunteer slice\n\n%s"
                 "Z23-Contrib-Key: %s\n"
                 "Z23-Area: %s\n"
                 "Z23-Attempt: 1\n"
                 "Z23-Turnaround-S: 12\n"
                 "Z23-Assertions: 3\n"
                 "Z23-Defects: 2\n"
                 "Z23-Repros: 1\n"
                 "Z23-Handle: vol.one\n",
                 trail, SX_KEY, area);
    if (n < 1 || (size_t)n >= sizeof body) return 0;
    fp = fopen(path, "wb");
    if (!fp) return 0;
    if (fwrite(body, 1, (size_t)n, fp) != (size_t)n) {
        (void)fclose(fp);
        return 0;
    }
    return fclose(fp) == 0;
}

static int sx_plain(const char *path)
{
    FILE *fp = fopen(path, "wb");
    const char *text = "ordinary note\n";
    size_t n = strlen(text);
    if (!fp) return 0;
    if (fwrite(text, 1, n, fp) != n) {
        (void)fclose(fp);
        return 0;
    }
    return fclose(fp) == 0;
}

static int sx_commit(const char *dir, const char *msg)
{
    const char *argv[] = {
        "git", "-C", dir,
        "-c", "user.name=fixture",
        "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false",
        "commit", "-q", "-F", msg, "--allow-empty", NULL
    };
    return sx_git(argv);
}

static int sx_repo(const char *dir)
{
    char msg[576];
    if (!sx_init(dir)) return 0;
    if (!sx_join(msg, sizeof msg, dir, "plain.txt")) return 0;
    if (!sx_plain(msg) || !sx_commit(dir, msg)) return 0;
    if (!sx_note(msg, "card-one", "cli-ux") || !sx_commit(dir, msg)) return 0;
    if (!sx_note(msg, "card-two", "crypto-tests") || !sx_commit(dir, msg)) return 0;
    return 1;
}

static void sx_call(struct zcl_command_reply *reply, struct json_value *in)
{
    struct zcl_command_request req;
    zcl_command_reply_free(reply);
    zcl_command_reply_init(reply, "zcl.contrib_sync_cmd.v1");
    memset(&req, 0, sizeof req);
    req.input = in;
    zcl_native_handle_dev_fleet_contrib_sync(&req, reply);
}

static int sx_absent(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return 1;
    (void)fclose(fp);
    return 0;
}

static int sx_lines_ok(const char *path, int *lines)
{
    FILE *fp = fopen(path, "rb");
    char buf[16384];
    size_t n;
    size_t i = 0;
    struct zcl_contrib_stats_ledger led;
    *lines = 0;
    if (!fp) return 0;
    n = fread(buf, 1, sizeof buf - 1, fp);
    if (fclose(fp) != 0) return 0;
    buf[n] = '\0';
    zcl_contrib_stats_ledger_reset(&led);
    if (!zcl_contrib_stats_ingest_jsonl(&led, buf, n)) return 0;
    if (!zcl_contrib_stats_finalize(&led)) return 0;
    if (led.row_count != 1 || led.rows[0].landed_slices != 2) return 0;
    while (i < n) {
        struct json_value doc;
        struct zcl_contrib_verdict back;
        char err[64];
        size_t nl = i;
        while (nl < n && buf[nl] != '\n') nl++;
        if (nl == i || nl >= n) return 0;
        json_init(&doc);
        if (!json_read(&doc, buf + i, nl - i) ||
            !zcl_contrib_verdict_parse(&doc, &back, err, sizeof err)) {
            json_free(&doc);
            return 0;
        }
        json_free(&doc);
        *lines += 1;
        i = nl + 1;
    }
    return *lines == 2;
}

static int t_alias(void)
{
    int failures = 0;
    const struct zcl_command_spec *spec;
    const struct zcl_command_spec *full;
    TEST_CASE("contrib.sync aliases the mutating sync leaf") {
        spec = zcl_command_registry_find(zcl_command_catalog(), "contrib.sync", NULL);
        full = zcl_command_registry_find(zcl_command_catalog(),
                                         "dev.fleet.contrib.sync", NULL);
        ASSERT(spec && spec == full);
        ASSERT(spec->effect == ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT(spec->risk == ZCL_COMMAND_RISK_DEV_MUTATION);
        ASSERT(spec->handler == zcl_native_handle_dev_fleet_contrib_sync);
    } TEST_END
    return failures;
}

static void sx_base(struct json_value *in, const char *root, const char *path)
{
    json_free(in);
    json_init(in);
    json_set_object(in);
    (void)json_push_kv_str(in, "repo_root", root);
    (void)json_push_kv_str(in, "ref", "HEAD");
    if (path) (void)json_push_kv_str(in, "verdicts_file", path);
}

static int t_flow(void)
{
    int failures = 0;
    char dir[512];
    char path[576];
    struct json_value in;
    struct zcl_command_reply reply;
    int lines = 0;
    dir[0] = '\0';
    json_init(&in);
    zcl_command_reply_init(&reply, "zcl.contrib_sync_cmd.v1");
    TEST_CASE("dry_run counts two volunteer commits and writes nothing") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "sx-flow"));
        ASSERT(sx_repo(dir));
        ASSERT(sx_join(path, sizeof path, dir, "verdicts.jsonl"));
        sx_base(&in, dir, path);
        (void)json_push_kv_bool(&in, "dry_run", true);
        sx_call(&reply, &in);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&reply.data, "ok")));
        ASSERT_EQ(json_get_int(json_get(&reply.data, "scanned_commits")), 3);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "matched_commits")), 2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "appended")), 0);
        ASSERT(json_get_bool(json_get(&reply.data, "dry_run")));
        ASSERT(sx_absent(path));
        sx_base(&in, dir, path);
        sx_call(&reply, &in);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "appended")), 2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "matched_commits")), 2);
        ASSERT(json_get_bool(json_get(&reply.data, "dry_run")) == false);
        ASSERT(sx_lines_ok(path, &lines));
        ASSERT_EQ(lines, 2);
        sx_base(&in, dir, path);
        sx_call(&reply, &in);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "appended")), 0);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "skipped_duplicate")), 2);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "matched_commits")), 2);
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    if (dir[0] != '\0') (void)test_rm_rf_recursive(dir);
    return failures;
}

static int t_refuse(void)
{
    int failures = 0;
    char dir[512];
    char path[576];
    char bad[640];
    struct json_value in;
    struct zcl_command_reply reply;
    dir[0] = '\0';
    json_init(&in);
    zcl_command_reply_init(&reply, "zcl.contrib_sync_cmd.v1");
    TEST_CASE("refuses a dash ref, dot-dot, and a symlink verdicts file") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "sx-bad"));
        ASSERT(sx_repo(dir));
        ASSERT(sx_join(path, sizeof path, dir, "verdicts.jsonl"));
        sx_base(&in, dir, path);
        json_free(&in);
        json_init(&in);
        json_set_object(&in);
        (void)json_push_kv_str(&in, "repo_root", dir);
        (void)json_push_kv_str(&in, "ref", "-n");
        (void)json_push_kv_str(&in, "verdicts_file", path);
        sx_call(&reply, &in);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT(sx_absent(path));
        ASSERT(sx_join(bad, sizeof bad, dir, "nest/../../escape.jsonl"));
        sx_base(&in, dir, bad);
        sx_call(&reply, &in);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT(sx_join(bad, sizeof bad, dir, "../escape.jsonl"));
        ASSERT(sx_absent(bad));
#if !defined(_WIN32)
        {
            FILE *fp = fopen(path, "wb");
            char link[576];
            struct stat st;
            ASSERT(fp != NULL);
            ASSERT(fclose(fp) == 0);
            ASSERT(sx_join(link, sizeof link, dir, "link.jsonl"));
            ASSERT(symlink(path, link) == 0);
            sx_base(&in, dir, link);
            sx_call(&reply, &in);
            ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED);
            ASSERT(stat(path, &st) == 0);
            ASSERT_EQ(st.st_size, (off_t)0);
            (void)unlink(link);
            (void)remove(path);
        }
#endif
    } TEST_END
    json_free(&in);
    zcl_command_reply_free(&reply);
    if (dir[0] != '\0') (void)test_rm_rf_recursive(dir);
    return failures;
}

int test_dev_contrib_sync_cmd(void)
{
    int failures = t_alias() + t_flow() + t_refuse();
    if (failures == 0)
        printf("test_dev_contrib_sync_cmd: all passed\n");
    else
        printf("test_dev_contrib_sync_cmd: %d FAILED\n", failures);
    return failures;
}

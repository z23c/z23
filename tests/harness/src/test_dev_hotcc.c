/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "command/native_command.h"
#include "base/hex.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "sha3/sha3.h"
#include "util/file_tree_ops.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#define HC_SOURCE "examples/live/flight_rules.c"
#define HC_BACKUP "examples/live/.flight_rules.c.last-valid.c"
#define HC_FAILED "examples/live/.flight_rules.c.last-failed.c"
#define HC_OLD "int lift = 4;\nint drag = 8;"
#define HC_NEW "int lift = 5;\n"
#define HC_HEX "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define HC_POINTER "flight_rules-gen42.so\n" HC_HEX "\n42\n"

struct hc_call {
    const struct zcl_command_spec *spec;
    struct json_value input;
    struct zcl_command_reply reply;
};

static void hc_begin(struct hc_call *call, const char *leaf, const char *root)
{
    call->spec = zcl_command_registry_find(zcl_command_catalog(), leaf, NULL);
    json_init(&call->input);
    json_set_object(&call->input);
    if (root) (void)json_push_kv_str(&call->input, "root", root);
    zcl_command_reply_init(&call->reply, call->spec ? call->spec->output_schema : "");
}

static void hc_end(struct hc_call *call)
{
    zcl_command_reply_free(&call->reply);
    json_free(&call->input);
}

static bool hc_validate(const struct hc_call *call)
{
    char why[192];
    return call->spec && zcl_command_registry_input_validate(
        call->spec, &call->input, why, sizeof(why));
}
static zcl_command_handler_fn hc_handler(const char *path)
{
    if (!strcmp(path, "dev.hotcc.inspect")) return zcl_native_handle_dev_hotcc_inspect;
    if (!strcmp(path, "dev.hotcc.submit")) return zcl_native_handle_dev_hotcc_submit;
    if (!strcmp(path, "dev.hotcc.observe")) return zcl_native_handle_dev_hotcc_observe;
    if (!strcmp(path, "dev.hotcc.revert")) return zcl_native_handle_dev_hotcc_revert;
    return NULL;
}
static bool hc_run(struct hc_call *call, bool validate)
{
    if (!call->spec || !hc_handler(call->spec->path) || (validate && !hc_validate(call)))
        return false;
    struct zcl_command_request request = {.spec = call->spec, .input = &call->input};
    hc_handler(call->spec->path)(&request, &call->reply);
    return true;
}
static bool hc_pass(struct hc_call *call, bool validate)
{
    if (!hc_run(call, validate)) return false;
    if (call->reply.status == ZCL_COMMAND_STATUS_PASSED) return true;
    printf("[%s: %s] ", call->reply.error.code, call->reply.error.message);
    return false;
}
static bool hc_error(struct hc_call *call, bool validate, const char *code)
{
    return hc_run(call, validate) && call->reply.status != ZCL_COMMAND_STATUS_PASSED &&
        strcmp(call->reply.error.code, code) == 0;
}
static bool hc_string(const struct hc_call *call, const char *key, const char *expected)
{
    const struct json_value *value = json_get(&call->reply.data, key);
    return value && value->type == JSON_STR &&
        strcmp(json_get_str(value), expected) == 0;
}
static bool hc_number(const struct hc_call *call, const char *key, int64_t expected)
{
    const struct json_value *value = json_get(&call->reply.data, key);
    return value && value->type == JSON_INT && json_get_int(value) == expected;
}
static bool hc_flag(const struct hc_call *call, const char *key, bool expected)
{
    const struct json_value *value = json_get(&call->reply.data, key);
    return value && value->type == JSON_BOOL && json_get_bool(value) == expected;
}
static void hc_hash(const void *bytes, size_t length, char hex[65])
{
    unsigned char digest[32];
    zcl_sha3_256(bytes, length, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
}
static FILE *hc_open(const char *root, const char *relative, const char *mode)
{
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/%s", root, relative);
    if (n <= 0 || (size_t)n >= sizeof(path)) return NULL;
    return fopen(path, mode);
}
static bool hc_write(const char *root, const char *relative, const void *bytes, size_t n)
{
    FILE *fp = hc_open(root, relative, "wb");
    if (!fp) return false;
    bool ok = fwrite(bytes, 1, n, fp) == n;
    return fclose(fp) == 0 && ok;
}
static bool hc_text(const char *root, const char *relative, const char *text)
{
    return hc_write(root, relative, text, strlen(text));
}
static bool hc_disk_matches(const char *root, const char *relative, const char *text)
{
    char bytes[256];
    FILE *fp = hc_open(root, relative, "rb");
    if (!fp) return false;
    size_t n = fread(bytes, 1, sizeof(bytes), fp);
    bool ok = !ferror(fp) && n == strlen(text) && memcmp(bytes, text, n) == 0;
    return fclose(fp) == 0 && ok;
}
static int hc_catalog(void)
{
    int failures = 0;
    struct hc_call inspect, submit;
    hc_begin(&inspect, "dev.hotcc.inspect", NULL);
    hc_begin(&submit, "dev.hotcc.submit", NULL);
    TEST_CASE("hotcc catalog refuses unknown fields and submit without required input") {
        ASSERT(hc_validate(&inspect));
        ASSERT(json_push_kv_bool(&inspect.input, "unexpected", true));
        ASSERT(!hc_validate(&inspect));
        ASSERT(submit.spec && hc_handler(submit.spec->path));
        ASSERT(!hc_run(&submit, true) || submit.reply.status != ZCL_COMMAND_STATUS_PASSED);
    } TEST_END;
    hc_end(&inspect);
    hc_end(&submit);
    return failures;
}
static int hc_inspect(const char *root)
{
    int failures = 0;
    struct hc_call call;
    char digest[65];
    hc_hash(HC_OLD, sizeof(HC_OLD) - 1, digest);
    hc_begin(&call, "dev.hotcc.inspect", root);
    TEST_CASE("hotcc inspect reads the default source and counts the unterminated line") {
        ASSERT(hc_pass(&call, true));
        ASSERT_STR_EQ(call.reply.data_schema, "zcl.dev_hotcc_inspect.v1");
        ASSERT(hc_string(&call, "source", HC_SOURCE));
        ASSERT(hc_flag(&call, "exists", true));
        ASSERT(hc_number(&call, "bytes", sizeof(HC_OLD) - 1));
        ASSERT(hc_number(&call, "lines", 2));
        ASSERT(hc_string(&call, "sha3_256", digest));
        ASSERT(hc_flag(&call, "has_backup", false));
        ASSERT(hc_string(&call, "backup_sha3_256", ""));
        ASSERT(hc_string(&call, "content", HC_OLD));
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_refused(const char *root, const char *source, int64_t limit)
{
    int failures = 0;
    struct hc_call call;
    hc_begin(&call, "dev.hotcc.inspect", root);
    TEST_CASE("hotcc inspect refuses an invalid source or size limit") {
        if (source) ASSERT(json_push_kv_str(&call.input, "source", source));
        if (limit) ASSERT(json_push_kv_int(&call.input, "max_bytes", limit));
        ASSERT(hc_run(&call, false) && call.reply.status != ZCL_COMMAND_STATUS_PASSED);
    } TEST_END;
    hc_end(&call);
    return failures;
}

static void hc_begin_submit(struct hc_call *call, const char *root, const char *digest)
{
    hc_begin(call, "dev.hotcc.submit", root);
    (void)json_push_kv_str(&call->input, "source", HC_SOURCE);
    (void)json_push_kv_str(&call->input, "content", HC_NEW);
    (void)json_push_kv_str(&call->input, "expected_sha3", digest);
}

static int hc_conflict(const char *root)
{
    int failures = 0;
    struct hc_call call;
    hc_begin_submit(&call, root, HC_HEX);
    TEST_CASE("hotcc rejects a stale digest and keeps the original bytes") {
        ASSERT(hc_error(&call, true, "HOTCC_SOURCE_CONFLICT"));
        ASSERT(hc_disk_matches(root, HC_SOURCE, HC_OLD));
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_submit(const char *root)
{
    int failures = 0;
    struct hc_call call;
    char original[65], edited[65];
    hc_hash(HC_OLD, sizeof(HC_OLD) - 1, original);
    hc_hash(HC_NEW, sizeof(HC_NEW) - 1, edited);
    hc_begin_submit(&call, root, original);
    TEST_CASE("hotcc writes edited source and saves the previous bytes by default") {
        ASSERT(hc_pass(&call, true));
        ASSERT_STR_EQ(call.reply.data_schema, "zcl.dev_hotcc_submit.v1");
        ASSERT(hc_number(&call, "bytes", sizeof(HC_NEW) - 1));
        ASSERT(hc_number(&call, "lines", 1));
        ASSERT(hc_string(&call, "sha3_256", edited));
        ASSERT(hc_string(&call, "previous_sha3_256", original));
        ASSERT(hc_flag(&call, "backup_saved", true));
        ASSERT(hc_string(&call, "backup_sha3_256", original));
        ASSERT(hc_disk_matches(root, HC_SOURCE, HC_NEW));
        ASSERT(hc_disk_matches(root, HC_BACKUP, HC_OLD));
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_revert_source(const char *root)
{
    int failures = 0;
    struct hc_call call;
    hc_begin(&call, "dev.hotcc.revert", root);
    TEST_CASE("hotcc restores backup bytes and retains failed source") {
        ASSERT(json_push_kv_str(&call.input, "source", HC_SOURCE));
        ASSERT(hc_pass(&call, true));
        ASSERT(hc_disk_matches(root, HC_SOURCE, HC_OLD));
        ASSERT(hc_disk_matches(root, HC_FAILED, HC_NEW));
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_missing_backup(const char *root)
{
    int failures = 0;
    struct hc_call call;
    hc_begin(&call, "dev.hotcc.revert", root);
    TEST_CASE("hotcc refuses source reversion when the backup is missing") {
        ASSERT(json_push_kv_str(&call.input, "source", HC_SOURCE));
        ASSERT(hc_error(&call, true, "HOTCC_BACKUP_MISSING"));
        ASSERT(hc_disk_matches(root, HC_SOURCE, HC_OLD));
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_observe(const char *root, const char *pointer, const char *error)
{
    int failures = 0;
    struct hc_call call;
    hc_begin(&call, "dev.hotcc.observe", NULL);
    TEST_CASE("hotcc observe validates the complete three-line pointer") {
        ASSERT(json_push_kv_str(&call.input, "publish_dir", root));
        if (pointer)
            ASSERT(hc_text(root, "flight_rules.live", pointer));
        if (error) {
            ASSERT(hc_error(&call, true, error));
        } else {
            ASSERT(hc_pass(&call, true));
            ASSERT_STR_EQ(call.reply.data_schema, "zcl.dev_hotcc_observe.v1");
            ASSERT(hc_flag(&call, "live_present", pointer != NULL));
            ASSERT(hc_flag(&call, "live_status_present", pointer != NULL));
            if (pointer) {
                ASSERT(hc_string(&call, "published_path", "flight_rules-gen42.so"));
                ASSERT(hc_number(&call, "generation", 42));
                ASSERT(hc_string(&call, "image_sha3", HC_HEX));
                const struct json_value *status = json_get(&call.reply.data, "live_status");
                ASSERT_EQ(json_get_int(json_get(status, "frame_ms")), 12);
            }
        }
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_repoint(const char *root, bool exists)
{
    int failures = 0;
    struct hc_call call;
    const unsigned char artifact[] = {0, 42, 255};
    char digest[65], pointer[256];
    hc_hash(artifact, sizeof(artifact), digest);
    (void)snprintf(pointer, sizeof(pointer), "flight_rules_gen7_a1b2c3d4.dll\n%s\n7\n", digest);
    hc_begin(&call, "dev.hotcc.revert", root);
    TEST_CASE("hotcc repoints to an existing generation using the artifact digest") {
        ASSERT(json_push_kv_str(&call.input, "source", HC_SOURCE));
        ASSERT(json_push_kv_str(&call.input, "publish_dir", root));
        ASSERT(json_push_kv_str(&call.input, "module", "flight_rules"));
        ASSERT(json_push_kv_int(&call.input, "target_generation", 7));
        if (exists) {
            ASSERT(hc_write(root, "flight_rules_gen7_a1b2c3d4.dll", artifact, sizeof(artifact)));
            ASSERT(hc_pass(&call, true));
            ASSERT(hc_disk_matches(root, "flight_rules.live", pointer));
            ASSERT(hc_write(root, "flight_rules_gen7_11223344.dll", artifact, sizeof(artifact)));
            hc_end(&call);
            hc_begin(&call, "dev.hotcc.revert", root);
            ASSERT(json_push_kv_str(&call.input, "source", HC_SOURCE));
            ASSERT(json_push_kv_str(&call.input, "publish_dir", root));
            ASSERT(json_push_kv_str(&call.input, "module", "flight_rules"));
            ASSERT(json_push_kv_int(&call.input, "target_generation", 7));
            ASSERT(hc_error(&call, true, "HOTCC_GENERATION_AMBIGUOUS"));
        } else {
            ASSERT(hc_error(&call, true, "HOTCC_GENERATION_MISSING"));
            ASSERT(hc_disk_matches(root, "flight_rules.live", HC_POINTER));
        }
        ASSERT(hc_disk_matches(root, HC_SOURCE, HC_OLD));
    } TEST_END;
    hc_end(&call);
    return failures;
}

static int hc_source_cases(const char *root)
{
    int failures = 0;
    const char *invalid[] = {
        "tools/flight_rules.c", "examples/live/../live/flight_rules.c",
        "examples/live/flight_rules.txt", "examples/live/flight\\rules.c",
        "examples/live/flight\nrules.c", "examples/live/binary.h",
    };
    const char binary[] = { 'a', 0, 'b' };
    if (!hc_write(root, "examples/live/binary.h", binary, sizeof(binary))) return 1;
#if !defined(_WIN32)
    char link[768];
    (void)snprintf(link, sizeof(link), "%s/examples/live/alias.c", root);
    if (symlink("flight_rules.c", link) != 0) return 1;
    failures += hc_refused(root, "examples/live/alias.c", 0);
#endif
    failures += hc_inspect(root);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        failures += hc_refused(root, invalid[i], 0);
    failures += hc_refused(root, NULL, 1);
    failures += hc_refused(root, NULL, 32769);
    failures += hc_conflict(root);
    failures += hc_missing_backup(root);
    failures += hc_submit(root);
    failures += hc_revert_source(root);
    return failures;
}

static int hc_pointer_cases(const char *root)
{
    const char *invalid[] = {
        "flight_rules-gen42.so\n" HC_HEX "\n42",
        "flight_rules-gen42.so\n" HC_HEX "\n42\n\n",
        "flight_rules-gen42.so\n" HC_HEX "\n042\n",
        "flight_rules-gen42.so\n" HC_HEX "\n0\n",
        "flight_rules-gen42.so\n" HC_HEX "\n18446744073709551616\n",
        "flight_rules-gen42.so\nBAD\n42\n",
    };
    int failures = hc_observe(root, NULL, NULL);
    if (!hc_text(root, "flight_rules.status.json", "{\"frame_ms\":12}"))
        return failures + 1;
    failures += hc_observe(root, "flight_rules-gen42.so\r\n" HC_HEX "\r\n42\r\n", NULL);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i)
        failures += hc_observe(root, invalid[i], "HOTCC_LIVE_POINTER_INVALID");
    if (!hc_text(root, "flight_rules.live", HC_POINTER)) return failures + 1;
    failures += hc_repoint(root, false);
    return failures + hc_repoint(root, true);
}

int test_dev_hotcc(void);
int test_dev_hotcc(void)
{
    char root[512], path[768];
    test_make_tmpdir(root, sizeof(root), "dev_hotcc", "fixtures");
    (void)snprintf(path, sizeof(path), "%s/examples/live", root);
    bool ok = zcl_mkdir_p(path, 0700).ok && hc_text(root, HC_SOURCE, HC_OLD);
    int failures = hc_catalog();
    if (ok) {
        failures += hc_pointer_cases(root);
        failures += hc_source_cases(root);
    } else {
        printf("hotcc fixture creation failed\n");
        failures++;
    }
    return failures + (test_rm_rf_recursive(root) != 0);
}

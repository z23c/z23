/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: proofs for dev.fleet.contrib.qualify command handler and catalog entry. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_dev_contrib_qualify_cmd.h"
#include "config/command_catalog.h"
#include "json/json.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

static int qc_test_write(const char *path, const char *body)
{
    FILE *fp = fopen(path, "wb");
    if (!fp) return 0;
    size_t n = strlen(body);
    int ok = (n == 0 || fwrite(body, 1, n, fp) == n) && fclose(fp) == 0;
    return ok;
}

static int qc_test_call(const char *diff_file, const char *owned_paths,
                        int64_t max_added, const char *extra_key,
                        struct zcl_command_reply *reply)
{
    struct json_value in;
    struct zcl_command_request req;
    zcl_command_reply_init(reply, "zcl.contrib_qual_check.v1");
    json_init(&in);
    json_set_object(&in);
    if (diff_file && !json_push_kv_str(&in, "diff_file", diff_file)) {
        json_free(&in);
        return 0;
    }
    if (owned_paths && !json_push_kv_str(&in, "owned_paths", owned_paths)) {
        json_free(&in);
        return 0;
    }
    if (max_added != 0 && !json_push_kv_int(&in, "max_added_lines", max_added)) {
        json_free(&in);
        return 0;
    }
    if (extra_key && !json_push_kv_str(&in, extra_key, "x")) {
        json_free(&in);
        return 0;
    }
    memset(&req, 0, sizeof req);
    req.input = &in;
    zcl_native_handle_dev_fleet_contrib_qualify(&req, reply);
    json_free(&in);
    return 1;
}

static int qc_case_catalog_and_valid_diff(const char *dir)
{
    int failures = 0;
    TEST("dev.fleet.contrib.qualify: catalog registered and valid scoped diff passes with SHA3") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(
            zcl_command_catalog(), "contrib.qualify", NULL);
        const struct zcl_command_spec *full = zcl_command_registry_find(
            zcl_command_catalog(), "dev.fleet.contrib.qualify", NULL);
        ASSERT(spec && spec == full);
        ASSERT(spec->handler == zcl_native_handle_dev_fleet_contrib_qualify);
        char path[512];
        ASSERT(snprintf(path, sizeof path, "%s/valid.diff", dir) > 0);
        static const char diff[] =
            "diff --git a/tools/demo.c b/tools/demo.c\n"
            "index 1111111..2222222 100644\n"
            "--- a/tools/demo.c\n"
            "+++ b/tools/demo.c\n"
            "@@ -1,2 +1,3 @@\n"
            " int x = 1;\n"
            "+int y = x + 2;\n";
        ASSERT(qc_test_write(path, diff));
        struct zcl_command_reply reply;
        ASSERT(qc_test_call(path, "tools/demo.c, tests/harness/src/test_demo.c",
                            0, NULL, &reply));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *v_ok = json_get(&reply.data, "ok");
        const struct json_value *v_sha = json_get(&reply.data, "diff_sha3_256");
        const struct json_value *v_files = json_get(&reply.data, "files_changed");
        const struct json_value *v_added = json_get(&reply.data, "lines_added");
        const struct json_value *v_owned = json_get(&reply.data, "owned_paths_count");
        ASSERT(v_ok && v_ok->type == JSON_BOOL && v_ok->val.b);
        ASSERT(v_sha && v_sha->type == JSON_STR && strlen(json_get_str(v_sha)) == 64);
        ASSERT(v_files && v_files->type == JSON_INT && v_files->val.i == 1);
        ASSERT(v_added && v_added->type == JSON_INT && v_added->val.i == 1);
        ASSERT(v_owned && v_owned->type == JSON_INT && v_owned->val.i == 2);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int qc_case_policy_refusals(const char *dir)
{
    int failures = 0;
    TEST("dev.fleet.contrib.qualify: reports OUT_OF_SCOPE_PATH, RESTRICTED_PATH_FORBIDDEN, PYTHON_FORBIDDEN, and DIFF_TOO_LARGE") {
        char p_scope[512], p_core[512], p_py[512];
        ASSERT(snprintf(p_scope, sizeof p_scope, "%s/scope.diff", dir) > 0);
        ASSERT(snprintf(p_core, sizeof p_core, "%s/core.diff", dir) > 0);
        ASSERT(snprintf(p_py, sizeof p_py, "%s/py.diff", dir) > 0);
        static const char d_scope[] =
            "diff --git a/tools/other.c b/tools/other.c\n"
            "--- a/tools/other.c\n+++ b/tools/other.c\n@@ -1 +1,2 @@\n+int a = 1;\n+int b = 2;\n";
        static const char d_core[] =
            "diff --git a/core/consensus/src/x.c b/core/consensus/src/x.c\n"
            "--- a/core/consensus/src/x.c\n+++ b/core/consensus/src/x.c\n@@ -1 +1 @@\n+int z = 1;\n";
        static const char d_py[] =
            "diff --git a/tools/helper.py b/tools/helper.py\n"
            "--- a/tools/helper.py\n+++ b/tools/helper.py\n@@ -1 +1 @@\n+print(1)\n";
        ASSERT(qc_test_write(p_scope, d_scope));
        ASSERT(qc_test_write(p_core, d_core));
        ASSERT(qc_test_write(p_py, d_py));

        struct zcl_command_reply r1, r2, r3, r4;
        ASSERT(qc_test_call(p_scope, "tools/demo.c", 0, NULL, &r1));
        ASSERT(r1.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strcmp(json_get_str(json_get(&r1.data, "refusal_code")), "OUT_OF_SCOPE_PATH") == 0);
        zcl_command_reply_free(&r1);

        ASSERT(qc_test_call(p_core, "core/**", 0, NULL, &r2));
        ASSERT(r2.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strcmp(json_get_str(json_get(&r2.data, "refusal_code")), "RESTRICTED_PATH_FORBIDDEN") == 0);
        zcl_command_reply_free(&r2);

        ASSERT(qc_test_call(p_py, "tools/**", 0, NULL, &r3));
        ASSERT(r3.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strcmp(json_get_str(json_get(&r3.data, "refusal_code")), "PYTHON_FORBIDDEN") == 0);
        zcl_command_reply_free(&r3);

        ASSERT(qc_test_call(p_scope, "tools/other.c", 1, NULL, &r4));
        ASSERT(r4.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(strcmp(json_get_str(json_get(&r4.data, "refusal_code")), "DIFF_TOO_LARGE") == 0);
        zcl_command_reply_free(&r4);
        PASS();
    } _test_next:;
    return failures;
}

static int qc_case_input_and_symlink_refusals(const char *dir)
{
    int failures = 0;
    TEST("dev.fleet.contrib.qualify: rejects unknown keys, dot-dot paths, missing files, and symlinks") {
        char p_valid[512], p_missing[512], p_trav[512];
        ASSERT(snprintf(p_valid, sizeof p_valid, "%s/valid.diff", dir) > 0);
        ASSERT(snprintf(p_missing, sizeof p_missing, "%s/absent.diff", dir) > 0);
        ASSERT(snprintf(p_trav, sizeof p_trav, "%s/../valid.diff", dir) > 0);

        struct zcl_command_reply r_unk, r_trav, r_miss, r_no_own;
        ASSERT(qc_test_call(p_valid, "tools/demo.c", 0, "bogus", &r_unk));
        ASSERT(r_unk.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strcmp(r_unk.error.code, "INVALID_INPUT") == 0);
        zcl_command_reply_free(&r_unk);

        ASSERT(qc_test_call(p_trav, "tools/demo.c", 0, NULL, &r_trav));
        ASSERT(r_trav.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strcmp(r_trav.error.code, "INVALID_INPUT") == 0);
        zcl_command_reply_free(&r_trav);

        ASSERT(qc_test_call(p_valid, NULL, 0, NULL, &r_no_own));
        ASSERT(r_no_own.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strcmp(r_no_own.error.code, "INVALID_INPUT") == 0);
        zcl_command_reply_free(&r_no_own);

        ASSERT(qc_test_call(p_missing, "tools/demo.c", 0, NULL, &r_miss));
        ASSERT(r_miss.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strcmp(r_miss.error.code, "DIFF_UNREADABLE") == 0);
        zcl_command_reply_free(&r_miss);

#if !defined(_WIN32)
        char p_link[512];
        ASSERT(snprintf(p_link, sizeof p_link, "%s/link.diff", dir) > 0);
        ASSERT(symlink(p_valid, p_link) == 0);
        struct zcl_command_reply r_link;
        ASSERT(qc_test_call(p_link, "tools/demo.c", 0, NULL, &r_link));
        ASSERT(r_link.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT(strcmp(r_link.error.code, "DIFF_UNREADABLE") == 0);
        zcl_command_reply_free(&r_link);
#endif
        PASS();
    } _test_next:;
    return failures;
}

int test_dev_contrib_qualify_cmd(void)
{
    char dir[256];
    int failures = 0;
    if (!test_mkdtemp(dir, sizeof dir, "dev_contrib_qual_cmd"))
        return 1;
    failures += qc_case_catalog_and_valid_diff(dir);
    failures += qc_case_policy_refusals(dir);
    failures += qc_case_input_and_symlink_refusals(dir);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

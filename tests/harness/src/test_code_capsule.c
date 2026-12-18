/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * code.capsule contract (WF4 4B/4D): the composed symbol capsule —
 * identity (linkage-aware id, def/decl site, signature, group/shape), direct
 * callers/callees, in-tree includes, the dispatch-index commands[] join, and
 * the code.tests route — plus the budget-aware self-shrinking that fits it
 * within ZCL_COMMAND_RESULT_BUDGET.
 *
 * Coverage:
 *   1. golden capsule       — a stable real symbol (sovereignty_guard_allow):
 *                             identity/def/callers non-empty, callers
 *                             deterministically ordered (ref_file, ref_line).
 *   2. dispatch join        — capsule(zcl_native_handle_code_sym) reports a
 *                             non-empty commands[] containing "code.sym", via
 *                             config/command_handler_index.h joined against
 *                             the code index's symbol table for that file.
 *   3. budget-shrink        — a purpose-built high-fan-in fixture (mirrors
 *                             test_codeindex.c's CG_FIX pattern) forces the
 *                             droppable sections (includes -> callees ->
 *                             callers) to shrink; the reply still fits the
 *                             budget and `dropped_sections` names what was
 *                             cut, in the fixed documented order, while
 *                             identity/def/route are never dropped. */

#include "test/test_core.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "codeindex/codeindex.h"
#include "config/command_catalog.h"
#include "config/command_handler_index.h"
#include "command/native_command.h"
#include "kernel/command_registry.h"
#include "json/json.h"
#include "dev_link_inputs.h"
#include "platform/positioned_file.h"
#include "platform/time_compat.h"

#include <errno.h>
#include <stddef.h>
#include <sqlite3.h>
#include <string.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <unistd.h>
#endif

/* ── budget-shrink fixture ──────────────────────────────────────────────
 * A dedicated on-disk fixture (mirrors test_codeindex.c's mk_write/CG_FIX
 * pattern) so this test is deterministic and independent of the real repo's
 * ever-changing call graph. `cap_hot` is called by 10 long-named functions
 * in 10 separate long-named files, itself calls 10 long-named external
 * callees, and its def file's depfile lists 10 long-named padding headers —
 * long enough that even after each list is capped at 10 entries, the
 * serialized JSON overflows the reply budget and the self-shrink loop must
 * fire. */
#define CAP_BUDGET_FIX "test-tmp/cap_budget_fix"

static bool cap_budget_mk_write(const char *dir, const char *rel,
                                const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    for (char *p = full + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(full, 0755); *p = '/'; }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    if (content && content[0]) fwrite(content, 1, strlen(content), f);
    fclose(f);
    return true;
}

static bool write_cap_budget_fixture(void)
{
    bool ok = true;

    /* cap_hot.c: the target symbol, calling 10 long-named external callees. */
    char hot[8192];
    size_t n = 0;
    n += (size_t)snprintf(hot + n, sizeof(hot) - n,
                          "/* core/modules/net/src/cap_hot.c — budget-shrink fixture. */\n"
                          "#include \"net/cap_hot.h\"\n\nvoid cap_hot(void)\n{\n");
    for (int i = 0; i < 10; i++)
        n += (size_t)snprintf(hot + n, sizeof(hot) - n,
            "    callee_target_function_with_a_long_name_for_padding_number_%02d(0);\n",
            i);
    n += (size_t)snprintf(hot + n, sizeof(hot) - n, "}\n");
    ok = ok && cap_budget_mk_write(CAP_BUDGET_FIX, "core/modules/net/src/cap_hot.c", hot);

    char hoth[8192];
    n = 0;
    n += (size_t)snprintf(hoth + n, sizeof(hoth) - n,
        "#ifndef NET_CAP_HOT_H\n#define NET_CAP_HOT_H\nvoid cap_hot(void);\n");
    for (int i = 0; i < 10; i++)
        n += (size_t)snprintf(hoth + n, sizeof(hoth) - n,
            "int callee_target_function_with_a_long_name_for_padding_number_%02d(int x);\n",
            i);
    n += (size_t)snprintf(hoth + n, sizeof(hoth) - n, "#endif\n");
    ok = ok && cap_budget_mk_write(CAP_BUDGET_FIX,
                                   "core/modules/net/include/net/cap_hot.h", hoth);

    /* 10 long-named padding headers, all included by cap_hot.c via depfile. */
    char depfile[4096];
    n = 0;
    n += (size_t)snprintf(depfile + n, sizeof(depfile) - n,
        "build/obj/cap_hot.o: core/modules/net/src/cap_hot.c "
        "core/modules/net/include/net/cap_hot.h");
    for (int i = 0; i < 10; i++) {
        char hdr_rel[256];
        snprintf(hdr_rel, sizeof(hdr_rel),
            "core/modules/net/include/net/padding_header_number_%02d_with_a_very_long_"
            "filename_for_the_budget_shrink_fixture_test.h", i);
        ok = ok && cap_budget_mk_write(CAP_BUDGET_FIX, hdr_rel, "#pragma once\n");
        n += (size_t)snprintf(depfile + n, sizeof(depfile) - n, " %s", hdr_rel);
    }
    n += (size_t)snprintf(depfile + n, sizeof(depfile) - n, "\n");
    ok = ok && cap_budget_mk_write(CAP_BUDGET_FIX, "build/obj/cap_hot.d", depfile);

    /* 10 caller files, each with a long-named function calling cap_hot(). */
    for (int i = 0; i < 10; i++) {
        char rel[256];
        snprintf(rel, sizeof(rel),
            "core/modules/net/src/caller_module_for_budget_shrink_fixture_number_%02d_"
            "with_padding.c", i);
        char c[1024];
        snprintf(c, sizeof(c),
            "#include \"net/cap_hot.h\"\n"
            "void caller_function_with_a_reasonably_long_name_number_%02d(void)\n"
            "{\n    cap_hot();\n}\n", i);
        ok = ok && cap_budget_mk_write(CAP_BUDGET_FIX, rel, c);
    }
    return ok;
}

/* ── 1: golden capsule — identity/def/callers, deterministic ordering ── */
static int test_code_capsule_golden_symbol(void)
{
    int failures = 0;
    TEST("code_capsule: golden capsule (sovereignty_guard_allow) — identity, "
         "def, deterministically ordered callers") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name", "sovereignty_guard_allow");
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.capsule",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
        zcl_native_handle_code_capsule(&request, &reply);

        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "name")),
                     "sovereignty_guard_allow");

        const char *id = json_get_str(json_get(&reply.data, "id"));
        ASSERT(id && id[0] && strncmp(id, "fn:", 3) == 0);

        const char *def_path = json_get_str(json_get(&reply.data, "def_path"));
        ASSERT(def_path && def_path[0]);
        ASSERT(json_get_int(json_get(&reply.data, "def_line")) > 0);
        ASSERT_EQ(reply.next_count, 2);
        ASSERT_STR_EQ(reply.next[0].command, "code.body");
        ASSERT_STR_EQ(reply.next[0].input_json, "{\"name\":\"sovereignty_guard_allow\"}");
        ASSERT_STR_EQ(reply.next[1].command, "code.guide");
        ASSERT(strstr(reply.next[1].input_json, "{\"paths\":[\"") == reply.next[1].input_json);
        ASSERT(strstr(reply.next[1].input_json, def_path) != NULL);

        const char *sig = json_get_str(json_get(&reply.data, "signature"));
        ASSERT(sig && sig[0]);

        const struct json_value *callers = json_get(&reply.data, "callers");
        ASSERT(callers && callers->type == JSON_ARR && callers->num_children > 0);
        ASSERT(json_get_int(json_get(&reply.data, "caller_count")) ==
              (int64_t)callers->num_children);

        /* deterministic ordering: (ref_file, ref_line) non-decreasing. */
        bool ordered = true;
        for (size_t i = 1; i < callers->num_children; i++) {
            const char *f0 = json_get_str(json_get(&callers->children[i - 1], "file"));
            const char *f1 = json_get_str(json_get(&callers->children[i], "file"));
            int cmp = strcmp(f0, f1);
            if (cmp > 0) { ordered = false; break; }
            if (cmp == 0) {
                int64_t l0 = json_get_int(json_get(&callers->children[i - 1], "line"));
                int64_t l1 = json_get_int(json_get(&callers->children[i], "line"));
                if (l0 >= l1) { ordered = false; break; }
            }
        }
        ASSERT(ordered);

        const char *route = json_get_str(json_get(&reply.data, "route"));
        ASSERT(route && route[0]);

        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 2: dispatch join — commands[] for a symbol behind a native handler ── */
static int test_code_capsule_commands_join(void)
{
    int failures = 0;
    TEST("code_capsule: commands[] joins the dispatch index "
         "(zcl_native_handle_code_sym -> code.sym)") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name", "zcl_native_handle_code_sym");
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.capsule",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
        zcl_native_handle_code_capsule(&request, &reply);

        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        const struct json_value *cmds = json_get(&reply.data, "commands");
        ASSERT(cmds && cmds->type == JSON_ARR && cmds->num_children == 1);
        ASSERT(json_get_int(json_get(&reply.data, "command_count")) ==
              (int64_t)cmds->num_children);

        bool has_sym = false;
        for (size_t i = 0; i < cmds->num_children; i++)
            if (strcmp(json_get_str(&cmds->children[i]), "code.sym") == 0)
                has_sym = true;
        ASSERT(has_sym);
        const struct json_value *evidence = json_get(&reply.data, "evidence");
        ASSERT_STR_EQ(json_get_str(json_get(evidence, "registry")),
                      "exact_def_handler_name");
        ASSERT_STR_EQ(json_get_str(json_get(evidence, "includes")),
                      "exact_compiler_depfile_edges");
        const struct json_value *unknowns = json_get(&reply.data, "unknowns");
        ASSERT(unknowns && unknowns->type == JSON_ARR &&
               unknowns->num_children > 0);

        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 3: stable static identity — exact lookup and file-scoped graph ───── */
static int test_code_capsule_static_id_is_exact(void)
{
    int failures = 0;
    TEST("code_capsule: stable id selects one same-named static definition "
         "and scopes its call graph to that file") {
        const char *id =
            "fn:static:engine/modules/storage/src/wallet_projection.c:ensure_schema";
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name", id);
        struct zcl_command_request request = {
            .input = &input, .view = "normal", .invoked_name = "code.capsule",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
        zcl_native_handle_code_capsule(&request, &reply);

        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "query")), id);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "id")), id);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "resolution")),
                      "exact_stable_id");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "def_path")),
                      "engine/modules/storage/src/wallet_projection.c");
        ASSERT_EQ(reply.next_count, 0);

        const struct json_value *callers = json_get(&reply.data, "callers");
        ASSERT(callers && callers->type == JSON_ARR);
        for (size_t i = 0; i < callers->num_children; i++)
            ASSERT_STR_EQ(json_get_str(
                json_get(&callers->children[i], "file")),
                "engine/modules/storage/src/wallet_projection.c");
        const struct json_value *callees = json_get(&reply.data, "callees");
        ASSERT(callees && callees->type == JSON_ARR);
        for (size_t i = 0; i < callees->num_children; i++)
            ASSERT_STR_EQ(json_get_str(
                json_get(&callees->children[i], "file")),
                "engine/modules/storage/src/wallet_projection.c");

        const struct json_value *others =
            json_get(&reply.data, "other_defs");
        ASSERT(others && others->type == JSON_ARR &&
               others->num_children > 0);
        for (size_t i = 0; i < others->num_children; i++) {
            const char *other_id = json_get_str(
                json_get(&others->children[i], "id"));
            ASSERT(other_id && strncmp(other_id, "fn:static:", 10) == 0);
            ASSERT(strcmp(other_id, id) != 0);
        }

        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_change_plan_symbol(void)
{
    int failures = 0;
    TEST("code_change_plan: exact stable symbol yields bounded read/edit/test plan") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name",
            "fn:static:engine/modules/storage/src/wallet_projection.c:ensure_schema");
        struct zcl_command_request request = {
            .input = &input, .view = "normal",
            .invoked_name = "code.change-plan",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&request, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "resolution")),
                      "exact_stable_id");
        ASSERT(json_get_bool(json_get(&reply.data, "symbol_found")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "symbol_id")),
            "fn:static:engine/modules/storage/src/wallet_projection.c:ensure_schema");
        const struct json_value *read = json_get(&reply.data, "read");
        ASSERT(read && read->type == JSON_ARR && read->num_children > 0);
        ASSERT_STR_EQ(json_get_str(json_get(&read->children[0], "path")),
                      "engine/modules/storage/src/wallet_projection.c");
        const struct json_value *tests = json_get(&reply.data, "test_groups");
        ASSERT(tests && tests->type == JSON_ARR && tests->num_children > 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;

    return failures;
}

static int test_code_change_plan_patch(void)
{
    int failures = 0;
    TEST("code_change_plan: unified patch extracts exact bounded paths") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "patch",
            "diff --git a/platform/modules/json/src/json.c b/platform/modules/json/src/json.c\n"
            "--- a/platform/modules/json/src/json.c\n+++ b/platform/modules/json/src/json.c\n@@ -1 +1 @@\n");
        struct zcl_command_request request = {
            .input = &input, .view = "normal",
            .invoked_name = "code.change-plan",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&request, &reply);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "resolution")),
                      "exact_patch_paths");
        const struct json_value *edit = json_get(&reply.data, "edit");
        ASSERT(edit && edit->type == JSON_ARR && edit->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&edit->children[0], "path")),
                      "platform/modules/json/src/json.c");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_change_plan_deleted_paths(void)
{
    int failures = 0;
    const char *root = "test-tmp/change_plan_deletions";
    TEST("code_change_plan: deleted headers retain source and route evidence") {
        test_rm_rf_recursive(root);
        ASSERT(cap_budget_mk_write(root, "src/fixture.c", "int fixture;\n"));
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "patch",
            "diff --git a/tools/command/native_dev_proof_remote_command.h b/tools/command/native_dev_proof_remote_command.h\n"
            "--- a/tools/command/native_dev_proof_remote_command.h\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"
            "diff --git a/docs/guide.md b/docs/guide.md\n--- a/docs/guide.md\n+++ b/docs/guide.md\n@@ -2,2 +2,2 @@\n--- a/core/fake_body.c\n-old\n+++ /dev/null\n+++ b/core/fake_add.c\n"
            "--- a/core/modules/net/src/old.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-old\n"
            "diff --git a/src/new.c b/src/new.c\n--- /dev/null\n+++ b/src/new.c\n@@ -0,0 +1 @@\n+new\n"
            "+++ b/docs/only.md\n"
            "diff --git a/docs/truncated.md b/docs/truncated.md\n"
            "--- a/docs/truncated.md\n+++ b/docs/truncated.md\n@@ -3,3 +3,3 @@\n context\n"
            "diff --git a/docs/deleted.md b/docs/deleted.md\n"
            "--- a/docs/deleted.md\n+++ /dev/null\n"
            "diff --git a/core/modules/net/src/old.c b/core/modules/net/src/old.c\n"
            "--- a/core/modules/net/src/old.c\n+++ /dev/null\n"));
        struct zcl_command_context ctx = { .source_root = root };
        struct zcl_command_request request = { .input = &input, .context = &ctx,
            .view = "normal", .invoked_name = "code.change-plan" };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&request, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        const struct json_value *edit = json_get(&reply.data, "edit");
        const struct json_value *read = json_get(&reply.data, "read");
        ASSERT(edit && edit->num_children == 7);
        ASSERT(read && read->num_children == 7);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 0), "path")), "tools/command/native_dev_proof_remote_command.h");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 1), "path")), "docs/guide.md");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 2), "path")), "core/modules/net/src/old.c");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 3), "path")), "src/new.c");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 4), "path")), "docs/only.md");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 5), "path")), "docs/truncated.md");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 6), "path")), "docs/deleted.md");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(read, 0), "reason")), "inspect deleted file in patch or base revision");
        ASSERT(json_get_bool(json_get(&reply.data, "consensus_risk")));
        const struct json_value *groups = json_get(&reply.data, "test_groups");
        ASSERT(groups && groups->num_children > 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(root);
    return failures;
}

static int test_code_change_plan_patch_without_index(void)
{
    int failures = 0;
    const char *root = "test-tmp/change_plan_patch_noindex";
    const char *index_path = "test-tmp/change_plan_patch_noindex/.codeindex";
    TEST("code_change_plan: patch uses headers without opening an index") {
        test_rm_rf_recursive(root);
        ASSERT(cap_budget_mk_write(root, "src/fixture.c", "int plan_fixture_symbol(void) { return 1; }\n"));
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "patch", "--- a/src/fixture.c\n+++ b/src/fixture.c\n"));
        ASSERT(json_push_kv_str(&input, "symbol", "plan_fixture_symbol"));
        ASSERT(json_push_kv_str(&input, "intent", "plan_fixture_symbol"));
        struct zcl_command_context ctx = { .source_root = root };
        struct zcl_command_request request = {
            .input = &input, .context = &ctx, .view = "normal",
            .invoked_name = "code.change-plan",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&request, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "resolution")), "exact_patch_paths");
        ASSERT(!json_get_bool(json_get(&reply.data, "symbol_found")));
        const struct json_value *edit = json_get(&reply.data, "edit");
        ASSERT(edit && edit->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(edit, 0), "path")), "src/fixture.c");
        struct stat st;
        ASSERT(stat(index_path, &st) != 0 && errno == ENOENT);
        zcl_command_reply_free(&reply);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "symbol", "plan_fixture_symbol"));
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&request, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&reply.data, "symbol_found")));
        ASSERT(stat(index_path, &st) == 0);
        zcl_command_reply_free(&reply);
        ASSERT(cap_budget_mk_write(root, "src/fixture.c",
                                   "int plan_refreshed_symbol(void) { return 2; }\n"));
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "intent", "plan_refreshed_symbol"));
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&request, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "resolution")), "heuristic_intent_symbol");
        ASSERT(json_get_bool(json_get(&reply.data, "symbol_found")));
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(root);
    return failures;
}

/* ── 4: budget-shrink — a high-fan-in symbol still fits, reports drops ── */
static int test_code_capsule_budget_shrink(void)
{
    int failures = 0;
    TEST("code_capsule: high-fan-in fixture symbol still fits the budget "
         "and reports dropped_sections in the fixed order") {
 TEST_DISCARD(system("rm -rf " CAP_BUDGET_FIX));
        ASSERT(write_cap_budget_fixture());

        struct zcl_command_context ctx = { .source_root = CAP_BUDGET_FIX };
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name", "cap_hot");
        struct zcl_command_request request = {
            .input = &input, .context = &ctx, .view = "normal",
            .invoked_name = "code.capsule",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
        zcl_native_handle_code_capsule(&request, &reply);

        ASSERT(json_get_bool(json_get(&reply.data, "found")));

        /* identity/def/route are NEVER dropped, even under shrink. */
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "name")), "cap_hot");
        const char *id = json_get_str(json_get(&reply.data, "id"));
        ASSERT(id && id[0]);
        const char *def_path = json_get_str(json_get(&reply.data, "def_path"));
        ASSERT(def_path && def_path[0]);
        const char *route = json_get_str(json_get(&reply.data, "route"));
        ASSERT(route && route[0]);

        const struct json_value *dropped =
            json_get(&reply.data, "dropped_sections");
        ASSERT(dropped && dropped->type == JSON_ARR && dropped->num_children > 0);
        /* fixed documented order: includes is always the first casualty. */
        ASSERT_STR_EQ(json_get_str(&dropped->children[0]), "includes");

        /* the reply itself still fits the kernel's per-leaf result budget. */
        char buf[8192];
        size_t n = json_write(&reply.data, buf, sizeof(buf));
        ASSERT(n > 0 && n < sizeof(buf) && n <= ZCL_COMMAND_RESULT_BUDGET);

        const char *summary = json_get_str(json_get(&reply.data, "summary"));
        ASSERT(summary && strstr(summary, "shrunk to fit budget") != NULL);

        zcl_command_reply_free(&reply);
        json_free(&input);
 TEST_DISCARD(system("rm -rf " CAP_BUDGET_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static bool relation_present(const struct json_value *relations,
                             const char *predicate, const char *object)
{
    if (!relations || relations->type != JSON_ARR) return false;
    for (size_t i = 0; i < relations->num_children; i++) {
        const struct json_value *item = &relations->children[i];
        const char *got_predicate = json_get_str(json_get(item, "predicate"));
        const char *got_object = json_get_str(json_get(item, "object"));
        if (got_predicate && got_object &&
            strcmp(got_predicate, predicate) == 0 &&
            strcmp(got_object, object) == 0)
            return true;
    }
    return false;
}

static bool string_present(const struct json_value *array, const char *value)
{
    if (!array || array->type != JSON_ARR) return false;
    for (size_t i = 0; i < array->num_children; i++) {
        const char *item = json_get_str(&array->children[i]);
        if (item && strcmp(item, value) == 0) return true;
    }
    return false;
}

static bool relation_subject_present(const struct json_value *relations,
                                     const char *predicate,
                                     const char *subject_type,
                                     const char *subject)
{
    if (!relations || relations->type != JSON_ARR) return false;
    for (size_t i = 0; i < relations->num_children; i++) {
        const struct json_value *item = &relations->children[i];
        const char *p = json_get_str(json_get(item, "predicate"));
        const char *t = json_get_str(json_get(item, "subject_type"));
        const char *s = json_get_str(json_get(item, "subject"));
        if (p && t && s && strcmp(p, predicate) == 0 &&
            strcmp(t, subject_type) == 0 && strcmp(s, subject) == 0)
            return true;
    }
    return false;
}

static int test_code_relations_command_locus(void)
{
    int failures = 0;
    TEST("code_relations: handler has typed isa, exact command locus, and "
         "honest unobserved proof gaps") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name",
                               "zcl_native_handle_code_sym");
        struct zcl_command_request request = {
            .input = &input, .view = "normal",
            .invoked_name = "code.provenance.relations",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_relations.v1");
        zcl_native_handle_code_relations(&request, &reply);

        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")),
                      "INCOMPLETE");
        ASSERT(!json_get_bool(json_get(&reply.data, "complete")));
        const struct json_value *relations =
            json_get(&reply.data, "relations");
        ASSERT(relation_present(relations, "isa", "c23.function"));
        ASSERT(relation_present(relations, "declared_handler_for_command",
                                "code.sym"));
        ASSERT(relation_present(relations, "declares_scope", "local"));
        ASSERT(relation_subject_present(relations, "declares_scope",
                                        "command", "code.sym"));
        ASSERT(relation_present(relations, "declares_authority", "public"));
        ASSERT(relation_present(relations, "declares_transport", "native"));
        ASSERT(relation_present(relations,
                                "routes_path_change_to_test_group",
                                "code_capsule"));
        const char *source_root = json_get_str(json_get(
            &reply.data, "codeindex_source_root_sha3"));
        const char *registry_digest = json_get_str(json_get(
            &reply.data, "registry_digest"));
        const char *relation_root = json_get_str(json_get(
            &reply.data, "relation_set_root"));
        ASSERT(source_root && strlen(source_root) == 64);
        ASSERT(registry_digest && strncmp(registry_digest, "sha256:", 7) == 0);
        ASSERT(relation_root && strlen(relation_root) == 64);
        const struct json_value *contexts = json_get(&reply.data, "contexts");
        ASSERT(contexts && contexts->type == JSON_OBJ);
        ASSERT(json_get(contexts, "source") != NULL);
        ASSERT(json_get(contexts, "registry") != NULL);
        ASSERT(json_get(contexts, "impact") != NULL);
        const struct json_value *missing =
            json_get(&reply.data, "missing_dimensions");
        ASSERT(missing && missing->type == JSON_ARR &&
               missing->num_children >= 2);
        ASSERT_STR_EQ(json_get_str(&missing->children[0]),
                      "runtime_process_observation");
        ASSERT_STR_EQ(json_get_str(&missing->children[1]),
                      "accepted_receipt_join");
        ASSERT(string_present(missing, "source_registry_generation_join"));
        ASSERT(string_present(missing, "active_handler_override_join"));

        char encoded[ZCL_COMMAND_LIST_BUDGET + 1];
        size_t encoded_size = json_write(&reply.data, encoded, sizeof(encoded));
        ASSERT(encoded_size > 0 && encoded_size <= 7168);

        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_relations_refuses_false_absence(void)
{
    int failures = 0;
    TEST("code_relations: a scanner miss is UNKNOWN and INCOMPLETE") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name",
                               "definitely_not_a_z23_symbol_6f7834");
        struct zcl_command_request request = {
            .input = &input, .view = "normal",
            .invoked_name = "code.provenance.relations",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_relations.v1");
        zcl_native_handle_code_relations(&request, &reply);
        ASSERT(!json_get_bool(json_get(&reply.data, "found")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")),
                      "UNKNOWN");
        ASSERT(!json_get_bool(json_get(&reply.data, "complete")));
        ASSERT(string_present(json_get(&reply.data, "missing_dimensions"),
                              "closed_world_declaration_coverage"));
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_relations_static_not_command_handler(void)
{
    int failures = 0;
    TEST("code_relations: same-named static identity cannot inherit a command") {
        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "name",
            "fn:static:engine/modules/storage/src/wallet_projection.c:ensure_schema");
        struct zcl_command_request request = {
            .input = &input, .view = "normal",
            .invoked_name = "code.provenance.relations",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_relations.v1");
        zcl_native_handle_code_relations(&request, &reply);
        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        ASSERT(json_get_int(json_get(&reply.data, "command_total")) == 0);
        ASSERT(!relation_present(json_get(&reply.data, "relations"),
                                 "declared_handler_for_command", "code.sym"));
        const char *static_root = json_get_str(json_get(
            &reply.data, "relation_set_root"));
        ASSERT(static_root && strlen(static_root) == 64);

        struct json_value command_input;
        json_init(&command_input); json_set_object(&command_input);
        (void)json_push_kv_str(&command_input, "name",
                               "zcl_native_handle_code_sym");
        struct zcl_command_request command_request = {
            .input = &command_input, .view = "normal",
            .invoked_name = "code.provenance.relations",
        };
        struct zcl_command_reply command_reply;
        zcl_command_reply_init(&command_reply, "zcl.code_relations.v1");
        zcl_native_handle_code_relations(&command_request, &command_reply);
        const char *command_root = json_get_str(json_get(
            &command_reply.data, "relation_set_root"));
        ASSERT(command_root && strcmp(static_root, command_root) != 0);
        zcl_command_reply_free(&command_reply);
        json_free(&command_input);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* ── code.body: one function's source, bounded ─────────────────────────── */
static const struct zcl_command_spec *code_body_spec(void)
{
    return zcl_command_registry_find(zcl_command_catalog(), "code.body", NULL);
}

static void code_body_run(const char *name, struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input); json_set_object(&input);
    (void)json_push_kv_str(&input, "name", name);
    struct zcl_command_request request = {
        .input = &input, .view = "normal", .invoked_name = "code.body",
    };
    zcl_command_reply_init(reply, "zcl.code_body.v1");
    const struct zcl_command_spec *spec = code_body_spec();
    if (spec && spec->handler)
        spec->handler(&request, reply);
    json_free(&input);
}

static int test_code_body_small_function(void)
{
    int failures = 0;
    TEST("code_body: a small function's text starts at its signature and "
         "ends at its closing brace") {
        struct zcl_command_reply reply;
        code_body_run("code_limit", &reply);

        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "name")), "code_limit");
        const char *text = json_get_str(json_get(&reply.data, "text"));
        ASSERT(text && strncmp(text, "static int code_limit(", 22) == 0);
        size_t tl = text ? strlen(text) : 0;
        ASSERT(tl > 0 && text[tl - 1] == '}');
        ASSERT(!json_get_bool(json_get(&reply.data, "truncated")));
        ASSERT(json_get_int(json_get(&reply.data, "end_line")) >=
               json_get_int(json_get(&reply.data, "start_line")));
        ASSERT((size_t)json_get_int(json_get(&reply.data, "bytes")) == tl);

        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_body_stable_id(const char *id, const char *name,
                                     const char *path)
{
    int failures = 0;
    TEST("code_body: stable id selects the qualified function definition") {
        struct zcl_command_reply reply;
        code_body_run(id, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "name")), name);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "file")), path);
        const char *text = json_get_str(json_get(&reply.data, "text"));
        ASSERT(text && strstr(text, name));
        ASSERT(!json_get_bool(json_get(&reply.data, "truncated")));
        ASSERT(strlen(text) <= 16384);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_body_stable_refusal(const char *id, const char *code)
{
    int failures = 0;
    TEST("code_body: invalid or nonfunction stable id refuses without source") {
        struct zcl_command_reply reply;
        code_body_run(id, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, code);
        ASSERT(json_get(&reply.data, "text") == NULL);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_body_unknown_name(void)
{
    int failures = 0;
    TEST("code_body: an unknown symbol refuses with the typed SYMBOL_NOT_FOUND "
         "error") {
        struct zcl_command_reply reply;
        code_body_run("zz_code_body_no_such_symbol", &reply);

        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "SYMBOL_NOT_FOUND");
        ASSERT(json_get(&reply.data, "text") == NULL);

        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_body_long_function_truncates(void)
{
    int failures = 0;
    TEST("code_body: a function past the 400-line cap returns a line-bounded "
         "prefix with truncated=true") {
        struct zcl_command_reply reply;
        /* The mainnet chain parameter table: about 430 lines of data
         * initialisation, so it stays past the cap (the script interpreter
         * that used to serve here was split under the complexity cap). */
        code_body_run("fn:static:core/chainparams/src/chainparams.c:init_main_params",
                      &reply);

        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(json_get_bool(json_get(&reply.data, "truncated")));
        int64_t lines = json_get_int(json_get(&reply.data, "end_line")) -
                        json_get_int(json_get(&reply.data, "start_line")) + 1;
        ASSERT(lines > 0 && lines <= 400);
        const char *text = json_get_str(json_get(&reply.data, "text"));
        ASSERT(text && strlen(text) <= 16384);
        ASSERT((size_t)json_get_int(json_get(&reply.data, "bytes")) ==
               strlen(text));

        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static bool cap_generation_reply(const char *name, bool found,
                                  char source_hex[65], char dep_hex[65])
{
    uint8_t source[32], dep[32];
    struct codeindex *ci = codeindex_open(CAP_BUDGET_FIX);
    if (!ci)
        return false;
    bool ok = codeindex_source_root_sha3(ci, source) &&
              codeindex_dep_root_sha3(ci, dep);
    codeindex_close(ci);
    if (!ok)
        return false;
    zcl_hex_encode(source, sizeof source, source_hex);
    zcl_hex_encode(dep, sizeof dep, dep_hex);
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    (void)json_push_kv_str(&input, "name", name);
    struct zcl_command_context ctx = { .source_root = CAP_BUDGET_FIX };
    struct zcl_command_request request = {
        .input = &input, .context = &ctx, .view = "normal",
        .invoked_name = "code.capsule",
    };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
    zcl_native_handle_code_capsule(&request, &reply);
    const char *got_source = json_get_str(json_get(&reply.data,
                                                   "source_root_sha3"));
    const char *got_dep = json_get_str(json_get(&reply.data, "dep_root_sha3"));
    char serialized[ZCL_COMMAND_RESULT_BUDGET + 1];
    size_t bytes = json_write(&reply.data, serialized, sizeof serialized);
    ok = got_source && got_dep &&
         strcmp(got_source, source_hex) == 0 && strcmp(got_dep, dep_hex) == 0 &&
         json_get_bool(json_get(&reply.data, "found")) == found &&
         (found || reply.next_count == 0) &&
         bytes > 0 && bytes <= ZCL_COMMAND_RESULT_BUDGET;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int test_code_capsule_generation(void)
{
    int failures = 0;
    TEST("code_capsule: exact index roots cover found, missing and mutated inputs") {
        test_rm_rf_recursive(CAP_BUDGET_FIX);
        ASSERT(write_cap_budget_fixture());
        char source[65], dep[65], missing_source[65], missing_dep[65];
        ASSERT(cap_generation_reply("cap_hot", true, source, dep));
        ASSERT(cap_generation_reply("cap_missing_symbol", false,
                                      missing_source, missing_dep));
        ASSERT_STR_EQ(source, missing_source);
        ASSERT_STR_EQ(dep, missing_dep);
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX,
                   "core/modules/net/src/cap_hot.c",
                   "void cap_hot(void) { int changed = 1; (void)changed; }\n"));
        char changed_source[65], source_dep[65];
        ASSERT(cap_generation_reply("cap_hot", true, changed_source, source_dep));
        ASSERT(strcmp(source, changed_source) != 0);
        ASSERT_STR_EQ(dep, source_dep);
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX, "build/obj/cap_hot.d",
                   "build/obj/cap_hot.o: core/modules/net/src/cap_hot.c\n"));
        char dep_source[65], changed_dep[65];
        ASSERT(cap_generation_reply("cap_hot", true, dep_source, changed_dep));
        ASSERT_STR_EQ(changed_source, dep_source);
        ASSERT(strcmp(source_dep, changed_dep) != 0);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(CAP_BUDGET_FIX);
    return failures;
}

#define CAP_EXACT_FIX "test-tmp/cap_exact_fix"

#define BODY_SELECT_FILE "core/modules/net/src/conditional.c"

static bool code_body_fixture_run(const char *args, struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    bool ok = json_read(&input, args, strlen(args));
    struct zcl_command_context ctx = {.source_root = CAP_EXACT_FIX};
    struct zcl_command_request request = {.input = &input, .context = &ctx};
    zcl_command_reply_init(reply, "zcl.code_body.v1");
    if (ok) zcl_native_handle_code_body(&request, reply);
    json_free(&input);
    return ok;
}

static bool code_body_common_fixture(void)
{
    for (int i = 0; i < 70; i++) {
        char path[128];
        snprintf(path, sizeof(path), "core/modules/net/src/common_%02d.c", i);
        if (!cap_budget_mk_write(CAP_EXACT_FIX, path,
                "static int cap_platform(void) { return 0; }\n")) return false;
    }
    return true;
}

static int test_code_body_exact_definition(void)
{
    int failures = 0;
    TEST("code_body: exact selectors distinguish conditional definitions in one file") {
        test_rm_rf_recursive(CAP_EXACT_FIX);
        ASSERT(code_body_common_fixture());
        ASSERT(cap_budget_mk_write(CAP_EXACT_FIX, BODY_SELECT_FILE,
            "#if defined(_WIN32)\n"
            "static int cap_platform(void) { return 11; }\n"
            "#else\n"
            "static int cap_platform(void) { return 22; }\n"
            "#endif\n"));
        static const char *const names[] = {"cap_platform",
            "fn:static:" BODY_SELECT_FILE ":cap_platform"};
        for (int i = 0; i < 3; i++) {
            char args[512];
            int line = i ? 4 : 2;
            snprintf(args, sizeof(args), "{\"name\":\"%s\",\"file\":\"%s\",\"line\":%d}",
                names[i == 2], BODY_SELECT_FILE, line);
            struct zcl_command_reply reply;
            ASSERT(code_body_fixture_run(args, &reply));
            ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
            ASSERT_EQ(json_get_int(json_get(&reply.data, "start_line")), line);
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "file")), BODY_SELECT_FILE);
            ASSERT(strstr(json_get_str(json_get(&reply.data, "text")), i ? "return 22" : "return 11"));
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    test_rm_rf_recursive(CAP_EXACT_FIX);
    return failures;
}

static int test_code_body_selector_refusals(void)
{
    int failures = 0;
    TEST("code_body: partial, malformed and mismatching selectors never fall back") {
        ASSERT(cap_budget_mk_write(CAP_EXACT_FIX, BODY_SELECT_FILE,
            "static int cap_platform(void) { return 1; }\n"));
        static const char *const cases[] = {
            "{\"name\":\"cap_platform\",\"file\":\"" BODY_SELECT_FILE "\"}",
            "{\"name\":\"cap_platform\",\"line\":1}",
            "{\"name\":\"cap_platform\",\"file\":\"" BODY_SELECT_FILE "\",\"line\":0}",
            "{\"name\":\"cap_platform\",\"file\":\"" BODY_SELECT_FILE "\",\"line\":\"1\"}",
            "{\"name\":\"cap_platform\",\"file\":\"wrong.c\",\"line\":1}",
            "{\"name\":\"cap_platform\",\"file\":\"" BODY_SELECT_FILE "\",\"line\":2}",
            "{\"name\":\"fn:static:wrong.c:cap_platform\",\"file\":\"" BODY_SELECT_FILE "\",\"line\":1}"};
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct zcl_command_reply reply;
            ASSERT(code_body_fixture_run(cases[i], &reply));
            ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(reply.error.code, i < 4 ? "BAD_DEFINITION_SELECTOR" : "DEFINITION_NOT_FOUND");
            ASSERT(json_get(&reply.data, "text") == NULL);
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    test_rm_rf_recursive(CAP_EXACT_FIX);
    return failures;
}

static bool write_cap_exact_fixture(void)
{
    for (int i = 0; i < 8; i++) {
        char path[128], source[128];
        snprintf(path, sizeof path, "core/modules/net/src/exact_%02d.c", i);
        snprintf(source, sizeof source,
                 "static int cap_exact(void) { return %d; }\n", i);
        if (!cap_budget_mk_write(CAP_EXACT_FIX, path, source)) return false;
    }
    return cap_budget_mk_write(CAP_EXACT_FIX,
               "core/modules/net/include/exact.h", "int cap_exact(void);\n") &&
           cap_budget_mk_write(CAP_EXACT_FIX,
               "core/modules/net/src/distractors.c",
               "int cap_exact_tail(void) { return 1; }\n"
               "int prefix_cap_exact(void) { return 2; }\n"
               "int Cap_exact(void) { return 3; }\n"
               "int capXexact(void) { return 4; }\n");
}

static int test_code_capsule_exact_enumeration(void)
{
    int failures = 0;
    struct codeindex *ci = NULL;
    TEST("code_capsule: exact enumeration preserves duplicates, order and cap") {
        test_rm_rf_recursive(CAP_EXACT_FIX);
        ASSERT(write_cap_exact_fixture());
        ci = codeindex_open(CAP_EXACT_FIX);
        ASSERT(ci != NULL);
        struct ci_symbol hits[16], capped[3];
        int n = codeindex_find_exact(ci, "cap_exact", hits, 16);
        ASSERT(n >= 8);
        ASSERT(codeindex_find_exact(ci, "cap_exact", capped, 3) == 3);
        for (int i = 0; i < n; i++) ASSERT_STR_EQ(hits[i].name, "cap_exact");
        for (int i = 0; i < 8; i++) {
            char path[128];
            snprintf(path, sizeof path, "core/modules/net/src/exact_%02d.c", i);
            ASSERT_STR_EQ(hits[i].def_path, path);
        }
        for (int i = 0; i < 3; i++)
            ASSERT_STR_EQ(capped[i].def_path, hits[i].def_path);
        ASSERT(codeindex_find_exact(ci, "cap_exact%", hits, 16) == 0);
        ASSERT(codeindex_find_exact(ci, "cap_exact_", hits, 16) == 0);
        ASSERT(codeindex_find_exact(ci, "CAP_EXACT", hits, 16) == 0);
        /* A full page of exact hits must retain definition order. A larger
         * page must include every LIKE prefix before the substring match. */
        ASSERT_EQ(codeindex_find(ci, "cap_exact", capped, 3), 3);
        for (int i = 0; i < 3; i++)
            ASSERT_STR_EQ(capped[i].def_path, hits[i].def_path);
        ASSERT_EQ(codeindex_find(ci, "cap_exact", hits, 16), n + 4);
        for (int i = 0; i < n; i++) ASSERT_STR_EQ(hits[i].name, "cap_exact");
        ASSERT_STR_EQ(hits[n].name, "Cap_exact");
        ASSERT_STR_EQ(hits[n + 1].name, "capXexact");
        ASSERT_STR_EQ(hits[n + 2].name, "cap_exact_tail");
        ASSERT_STR_EQ(hits[n + 3].name, "prefix_cap_exact");
        /* Compare the bounded result with a page that needs the full scan.
         * Uppercase, lowercase, internal and leading wildcards all matter. */
        const char *queries[] = {"CAP_EXACT", "cap%exact", "_ap_exact", "%exact"};
        for (size_t j = 0; j < sizeof(queries) / sizeof(queries[0]); j++) {
            ASSERT_EQ(codeindex_find(ci, queries[j], hits, 16), n + 4);
            ASSERT_EQ(codeindex_find(ci, queries[j], capped, 3), 3);
            for (int i = 0; i < 3; i++) {
                ASSERT_STR_EQ(capped[i].name, hits[i].name);
                ASSERT_STR_EQ(capped[i].def_path, hits[i].def_path);
            }
        }
        ASSERT_EQ(codeindex_find(ci, "exact_tail", capped, 3), 1);
        ASSERT_STR_EQ(capped[0].name, "cap_exact_tail");
        PASS();
    } _test_next:;
    if (ci) codeindex_close(ci);
    test_rm_rf_recursive(CAP_EXACT_FIX);
    return failures;
}

static int test_code_capsule_exact_other_defs(void)
{
    int failures = 0;
    struct json_value input;
    json_init(&input); json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
    TEST("code_capsule: exact other definitions exclude primary and cap at five") {
        test_rm_rf_recursive(CAP_EXACT_FIX);
        ASSERT(write_cap_exact_fixture());
        (void)json_push_kv_str(&input, "name",
            "fn:static:core/modules/net/src/exact_00.c:cap_exact");
        struct zcl_command_context ctx = { .source_root = CAP_EXACT_FIX };
        struct zcl_command_request request = {
            .input = &input, .context = &ctx, .view = "normal",
            .invoked_name = "code.capsule",
        };
        zcl_native_handle_code_capsule(&request, &reply);
        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        const struct json_value *others = json_get(&reply.data, "other_defs");
        ASSERT(others && others->type == JSON_ARR && others->num_children == 5);
        for (size_t i = 0; i < others->num_children; i++) {
            char path[128];
            snprintf(path, sizeof path, "core/modules/net/src/exact_%02d.c",
                     (int)i + 1);
            ASSERT_STR_EQ(json_get_str(json_get(&others->children[i], "def_path")),
                          path);
        }
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    json_free(&input);
    test_rm_rf_recursive(CAP_EXACT_FIX);
    return failures;
}

/* Observe the real caller query and deny the immediately following refs
 * read during callee preparation. The index is warmed before arming this
 * connection-local authorizer, and the auto-extension is always removed. */
static bool cap_fault_caller_seen, cap_fault_denied;
static int cap_fault_trace(unsigned type, void *context, void *stmt, void *detail)
{
    (void)context; (void)stmt; const char *sql = detail;
    if (type == SQLITE_TRACE_STMT && sql && strstr(sql, "FROM refs WHERE callee_name=?"))
        cap_fault_caller_seen = true;
    return 0;
}
static int cap_fault_authorize(void *context, int action, const char *one,
    const char *two, const char *database, const char *trigger)
{
    (void)context; (void)two; (void)database; (void)trigger;
    if (cap_fault_caller_seen && !cap_fault_denied && action == SQLITE_READ && one && !strcmp(one, "refs")) {
        cap_fault_denied = true; return SQLITE_DENY;
    }
    return SQLITE_OK;
}
static int cap_fault_extension(sqlite3 *db, char **error, const sqlite3_api_routines *api)
{
    (void)error; (void)api;
    int rc = sqlite3_trace_v2(db, SQLITE_TRACE_STMT, cap_fault_trace, NULL);
    return rc == SQLITE_OK ? sqlite3_set_authorizer(db, cap_fault_authorize, NULL) : rc;
}
static int test_code_capsule_callee_refusal(void)
{
    int failures = 0; char source[65], dep[65];
    struct json_value input; json_init(&input); json_set_object(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.code_capsule.v1");
    bool warmed = false, armed = false, removed = false;
    TEST("code_capsule refuses a failed callee query instead of reporting none") {
        test_rm_rf_recursive(CAP_BUDGET_FIX);
        warmed = write_cap_budget_fixture() && cap_generation_reply("cap_hot", true, source, dep);
        ASSERT(warmed && json_push_kv_str(&input, "name", "cap_hot"));
        struct zcl_command_context ctx = {.source_root = CAP_BUDGET_FIX};
        struct zcl_command_request request = {.input = &input, .context = &ctx,
            .view = "normal", .invoked_name = "code.capsule"};
        cap_fault_caller_seen = cap_fault_denied = false;
        void (*extension)(void) = (void (*)(void))cap_fault_extension;
        armed = sqlite3_auto_extension(extension) == SQLITE_OK;
        if (armed) zcl_native_handle_code_capsule(&request, &reply);
        if (armed) removed = sqlite3_cancel_auto_extension(extension) != 0;
        printf("  capsule callee fault: warmed=%d armed=%d caller=%d denied=%d removed=%d status=%d code=%s\n",
            warmed, armed, cap_fault_caller_seen, cap_fault_denied, removed, reply.status, reply.error.code);
        ASSERT(armed && removed && cap_fault_caller_seen && cap_fault_denied);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !strcmp(reply.error.code, "CODEINDEX_QUERY"));
        ASSERT(!json_get(&reply.data, "callees") && !json_get(&reply.data, "callee_count"));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input);
    test_rm_rf_recursive(CAP_BUDGET_FIX); return failures;
}

static bool cap_plan_fallback(const struct zcl_command_request *req,
                              const char *label, unsigned nth, const char *expected)
{
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
    zcl_alloc_fault_fail_nth(label, nth);
    zcl_native_handle_code_change_plan(req, &reply);
    bool fired = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    char data[ZCL_COMMAND_LIST_BUDGET];
    bool ok = fired && reply.status == ZCL_COMMAND_STATUS_PASSED &&
              json_write(&reply.data, data, sizeof(data)) < sizeof(data) &&
              strcmp(data, expected) == 0;
    zcl_command_reply_free(&reply);
    return ok;
}

static int test_code_change_plan_batch(void)
{
    int failures = 0;
    struct json_value input;
    json_init(&input); json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
    TEST("code_change_plan: mixed patch reads referrers once and matches scalar fallback") {
        test_rm_rf_recursive(CAP_BUDGET_FIX);
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX, "tests/harness/src/test_dev_job.c",
                                   "const char *s = \"fixtures/zplan_data.tsv\";\n"));
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX, "tests/harness/src/test_code_impact.c",
                                   "const char *s = \"zplan_probe\";\n"));
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX, "tools/lint/lintc/empty.c", "int x;\n"));
        ASSERT(json_push_kv_str(&input, "patch",
            "+++ b/fixtures/zplan_data.tsv\n+++ b/tools/zplan_probe.c\n"
            "+++ b/fixtures/zplan_data.tsv\n--- a/core/old.c\n+++ /dev/null\n"));
        struct zcl_command_context ctx = {.source_root = CAP_BUDGET_FIX};
        struct zcl_command_request req = {.input = &input, .context = &ctx,
            .view = "normal", .invoked_name = "code.change-plan"};
        /* Two eligible paths, three referrers. A second pass would hit four. */
        zcl_alloc_fault_fail_nth("zcl_read_whole_file_text", 4);
        zcl_native_handle_code_change_plan(&req, &reply);
        bool once = zcl_alloc_fault_armed_label() != NULL;
        zcl_alloc_fault_clear();
        ASSERT(once && reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_size(json_get(&reply.data, "edit")), 3);
        ASSERT(json_get_bool(json_get(&reply.data, "consensus_risk")));
        const struct json_value *groups = json_get(&reply.data, "test_groups");
        ASSERT(string_present(groups, "dev_job"));
        ASSERT(string_present(groups, "code_impact"));
        char data[ZCL_COMMAND_LIST_BUDGET];
        ASSERT(json_write(&reply.data, data, sizeof(data)) < sizeof(data));
        ASSERT(cap_plan_fallback(&req, "code_plan_routes", 1, data));
        ASSERT(cap_plan_fallback(&req, "agent_impact_batch", 1, data));
        ASSERT(cap_plan_fallback(&req, "zcl_read_whole_file_text", 3, data));
        struct stat st;
        ASSERT(stat(CAP_BUDGET_FIX "/.codeindex", &st) != 0 && errno == ENOENT);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    json_free(&input);
    test_rm_rf_recursive(CAP_BUDGET_FIX);
    return failures;
}

static int test_code_plan_relations_root(void)
{
    int failures = 0;
    TEST("code plan and relations route from the selected root") {
        test_rm_rf_recursive(CAP_BUDGET_FIX);
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX, "tools/command/zkrouted_" "beacon_1109.c",
                                   "int zkrouted_" "beacon_1109(void) { return 1; }\n"));
        ASSERT(cap_budget_mk_write(CAP_BUDGET_FIX, "tests/harness/src/test_dev_job.c",
                                   "const char *s = \"zkrouted_" "beacon_1109\";\n"));
        struct codeindex *ci = codeindex_open(CAP_BUDGET_FIX);
        ASSERT(ci);
        codeindex_close(ci);
        struct zcl_command_context ctx = {.source_root = CAP_BUDGET_FIX};
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "symbol", "zkrouted_" "beacon_1109"));
        struct zcl_command_request req = {.input = &input, .context = &ctx};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_change_plan.v1");
        zcl_native_handle_code_change_plan(&req, &reply);
        ASSERT(string_present(json_get(&reply.data, "test_groups"), "dev_job"));
        zcl_command_reply_free(&reply); json_free(&input);
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", "zkrouted_" "beacon_1109"));
        zcl_command_reply_init(&reply, "zcl.code_relations.v1");
        zcl_native_handle_code_relations(&req, &reply);
        ASSERT(relation_present(json_get(&reply.data, "relations"),
                                "routes_path_change_to_test_group", "dev_job"));
        zcl_command_reply_free(&reply); json_free(&input);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(CAP_BUDGET_FIX);
    return failures;
}

#define LINK_FIX "test-tmp/link_input_fix"
#define LINK_HEX "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static bool cap_link_fixture(void)
{
    return cap_budget_mk_write(LINK_FIX, "build/session",
        "schema=zcl.build_epoch_session.v1\ncomplete=1\nsource_id=" LINK_HEX
        "\nmutation=" LINK_HEX "\ncompiler_id=" LINK_HEX "\nepoch=" LINK_HEX
        "\nprofile=fixture-dev\nflags_sha256=" LINK_HEX "\n") &&
        cap_budget_mk_write(LINK_FIX, "tools/dev/dev_proof_history.c", "int history;\n") &&
        cap_budget_mk_write(LINK_FIX, "tools/dev/devloop_cli.c", "int devonly;\n") &&
        cap_budget_mk_write(LINK_FIX, "build/inputs.rsp",
            "build/objects/tools/dev/dev_proof_history.o\nunsupported.a\n") &&
        cap_budget_mk_write(LINK_FIX, "Makefile", "$(error navigation must never evaluate Make)\n");
}

static bool cap_link_capture(const char *role, const char *target, const char *extra)
{
    const char *extras[] = {extra};
    char why[256], pending[128];
    snprintf(pending, sizeof(pending), "build/%s.pending", role);
    struct zcl_link_inputs_capture capture = {.root = LINK_FIX, .pending = pending,
        .session = "build/session", .object_root = "build/objects",
        .response_file = "build/inputs.rsp", .temporary_output = "build/tmp",
        .target = target, .role = role, .source_id = LINK_HEX, .mutation = LINK_HEX,
        .extra_objects = extras, .extra_count = extra ? 1 : 0};
    return cap_budget_mk_write(LINK_FIX, "build/tmp", "linked bytes") &&
        zcl_link_inputs_prepare(&capture, why, sizeof(why)) &&
        cap_budget_mk_write(LINK_FIX, target, "linked bytes") &&
        zcl_link_inputs_finalize(LINK_FIX, pending, why, sizeof(why));
}

static size_t cap_link_consumers(const char *source, struct zcl_command_reply *reply)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    (void)json_push_kv_str(&input, "path", source);
    struct zcl_command_context context = {.source_root = LINK_FIX};
    struct zcl_command_request request = {.input = &input, .context = &context};
    const struct zcl_command_spec *spec = zcl_command_registry_find(
        zcl_command_catalog(), "code.link-inputs", NULL);
    zcl_command_reply_init(reply, "zcl.code_link_inputs.v1");
    if (spec && spec->handler) spec->handler(&request, reply);
    json_free(&input);
    const struct json_value *items = json_get(&reply->data, "consumers");
    return items && items->type == JSON_ARR ? items->num_children : 0;
}

#ifndef _WIN32
static bool cap_link_snapshot(const char *rel,
                              struct platform_positioned_file_snapshot *out)
{
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open_beneath(&file, LINK_FIX, rel))
        return false;
    bool ok = platform_positioned_file_snapshot(&file, out);
    platform_positioned_file_close(&file);
    return ok;
}

static bool cap_link_with_fresh_ctime(const char *rel, const char *alias_rel)
{
    struct platform_positioned_file_snapshot before, after;
    if (!cap_link_snapshot(rel, &before))
        return false;
    char src[256], dst[256];
    int n1 = snprintf(src, sizeof(src), "%s/%s", LINK_FIX, rel);
    int n2 = snprintf(dst, sizeof(dst), "%s/%s", LINK_FIX, alias_rel);
    if (n1 <= 0 || (size_t)n1 >= sizeof(src) || n2 <= 0 ||
        (size_t)n2 >= sizeof(dst))
        return false;
    for (int attempt = 0; attempt < 25; attempt++) {
        if (link(src, dst) != 0)
            return false;
        if (cap_link_snapshot(rel, &after) &&
            (after.changed_seconds != before.changed_seconds ||
             after.changed_nanoseconds != before.changed_nanoseconds))
            return true;
        (void)unlink(dst);
        platform_sleep_ms(5); /* real-clock: wait for coarse kernel ctime tick */
    }
    return false;
}
#endif

static int test_code_link_inputs(void)
{
    int failures = 0;
    TEST("code link-inputs: observed roles, unknown coverage, stale and invalid refusals") {
        test_rm_rf_recursive(LINK_FIX);
        ASSERT(cap_link_fixture());
        ASSERT(cap_link_capture("release", "build/release", NULL));
        ASSERT(cap_link_capture("wiki", "build/wiki", NULL));
        ASSERT(cap_link_capture("dev", "build/dev", "build/objects/tools/dev/devloop_cli.o"));
        struct zcl_command_reply reply;
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 3);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT(!json_get_bool(json_get(&reply.data, "coverage_complete")));
        ASSERT(json_write(&reply.data, NULL, 0) < ZCL_COMMAND_LIST_BUDGET);
        zcl_command_reply_free(&reply);
        ASSERT(cap_link_consumers("tools/dev/devloop_cli.c", &reply) == 1);
        zcl_command_reply_free(&reply);
        ASSERT(cap_budget_mk_write(LINK_FIX, "build/release", "different output"));
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 2);
        ASSERT(json_get_int(json_get(&reply.data, "unusable_observations")) == 1);
        zcl_command_reply_free(&reply);
        ASSERT(cap_budget_mk_write(LINK_FIX, "build/link-inputs/wiki.json", "{}"));
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 1);
        zcl_command_reply_free(&reply);
        ASSERT(cap_link_consumers("../escape.c", &reply) == 0);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        zcl_command_reply_free(&reply);
        char why[256];
#ifndef _WIN32
        ASSERT(cap_link_with_fresh_ctime("build/dev", "build/dev-alias"));
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 0);
        zcl_command_reply_free(&reply);
        ASSERT(zcl_link_inputs_finalize(LINK_FIX, "build/dev.pending", why, sizeof(why)));
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 1);
        zcl_command_reply_free(&reply);
#endif
        ASSERT(cap_budget_mk_write(LINK_FIX, "build/link-inputs/wiki.json", "{broken"));
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 1);
        ASSERT(json_get_int(json_get(&reply.data, "malformed_observations")) == 1);
        zcl_command_reply_free(&reply);
        ASSERT(cap_budget_mk_write(LINK_FIX, "build/dev", "other! bytes"));
        ASSERT(!zcl_link_inputs_finalize(LINK_FIX, "build/dev.pending", why, sizeof(why)));
        ASSERT(cap_link_consumers("tools/dev/dev_proof_history.c", &reply) == 0);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")), "unknown");
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    test_rm_rf_recursive(LINK_FIX);
    return failures;
}

int test_code_capsule(void)
{
    int failures = 0;
    failures += test_code_link_inputs();
    failures += test_code_body_small_function();
    failures += test_code_body_exact_definition();
    failures += test_code_body_selector_refusals();
    failures += test_code_body_stable_id(
        "fn:static:tools/command/native_code_structure.c:code_limit", "code_limit",
        "tools/command/native_code_structure.c");
    failures += test_code_body_stable_id(
        "fn:static:engine/modules/storage/src/wallet_projection.c:ensure_schema",
        "ensure_schema", "engine/modules/storage/src/wallet_projection.c");
    failures += test_code_body_stable_refusal(
        "fn:static:tools/command/native_code_structure.c:zz_no_such_symbol",
        "SYMBOL_NOT_FOUND");
    failures += test_code_body_stable_refusal("fn:static:malformed", "SYMBOL_NOT_FOUND");
    failures += test_code_body_stable_refusal(
        "fn:static:tools/mcp/mcp_serve.c:zcl_mcp_serve_main", "SYMBOL_NOT_FOUND");
    failures += test_code_body_stable_refusal("macro:CODE_BODY_TEXT_MAX", "NOT_A_FUNCTION");
    failures += test_code_body_unknown_name();
    failures += test_code_body_long_function_truncates();
    failures += test_code_capsule_golden_symbol();
    failures += test_code_capsule_commands_join();
    failures += test_code_capsule_static_id_is_exact();
    failures += test_code_plan_relations_root();
    failures += test_code_change_plan_symbol();
    failures += test_code_change_plan_patch();
    failures += test_code_change_plan_batch();
    failures += test_code_change_plan_deleted_paths();
    failures += test_code_change_plan_patch_without_index();
    failures += test_code_capsule_budget_shrink();
    failures += test_code_capsule_generation();
    failures += test_code_capsule_exact_enumeration();
    failures += test_code_capsule_exact_other_defs();
    failures += test_code_capsule_callee_refusal();
    failures += test_code_relations_command_locus();
    failures += test_code_relations_refuses_false_absence();
    failures += test_code_relations_static_not_command_handler();
    return failures;
}

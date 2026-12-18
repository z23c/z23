/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * code.impact contract: the blast-radius leaf — the reverse-dependency
 * closure of one changed file (codeindex_impact_closure), the downstream
 * focused test groups via the SAME agent_impact_apply_shared_rules()
 * resolver code.tests/devloop_plan.c use, and the two quick depth-1 fan-out
 * numbers (direct_includes, direct_callers).
 *
 * Coverage:
 *   1. hub fixture   — a file with three direct callers plus one
 *                      second-level (transitive) caller: impacted_files ==
 *                      {itself, the three direct callers, the transitive
 *                      caller} sorted, count == 5, not truncated,
 *                      direct_callers == 3, direct_includes == 1 (its own
 *                      header, from the depfile), route/test_groups wired
 *                      through the shared resolver.
 *   2. leaf fixture  — a file nothing calls: impacted_files == {itself}
 *                      only, count == 1, truncated == false,
 *                      direct_callers == 0.
 *   3. missing path input — MISSING_PATH error body, never a bare failure.
 *   4. unknown file        — not found is never an error (mirrors
 *                      codeindex_impact_closure's own contract): closure of
 *                      a path absent from the index is itself only.
 *   5. room route ownership — repeated code.room summaries retain the exact
 *                      structured route after command lookup uses the stack.
 *   6. command feature room — one exact command root joins catalog leaves,
 *                      handler definitions, proof routes, and mixed-file
 *                      coupling without a second feature manifest.
 *   7. generated context map — the real tree has ten contexts, every
 *                      production file is classified, violations are explicit,
 *                      and compiler-depfile coupling is measured.
 *   8. budget           — the hub reply fits ZCL_COMMAND_LIST_BUDGET.
 *
 * All scratch work happens under ./test-tmp/ (project no-/tmp convention). */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "codeindex/codeindex.h"
#include "codeindex/codeindex_merkle.h"
#include "controllers/agent_impact_rules.h"
#include "controllers/agent_impact_harness.h"
#include "platform/glob_match.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "kernel/command_registry.h"
#include "json/json.h"
#include "test_group_catalog.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <utime.h>
#include <unistd.h>

#define CI_IMPACT_FIX "test-tmp/code_impact_fix"
#define CI_CONTEXT_PAGE_EDGES 257
#define CI_CONTEXT_WARM_FIX "test-tmp/code_context_warm_fix"

static bool ci_impact_mk_write(const char *dir, const char *rel,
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

/* ── fixture: ci_hub.c (3 direct callers + 1 transitive caller) plus
 * ci_leaf.c (nothing calls it) ── */
static bool write_ci_impact_fixture(void)
{
    bool ok = true;

    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX,
        "core/modules/net/include/net/ci_hub.h",
        "#ifndef NET_CI_HUB_H\n#define NET_CI_HUB_H\n"
        "int ci_hub_fn(int x);\n#endif\n");

    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_hub.c",
        "/* core/modules/net/src/ci_hub.c — impact fixture hub. */\n"
        "#include \"net/ci_hub.h\"\n"
        "int ci_hub_fn(int x)\n{\n    return x + 1;\n}\n");
    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "build/obj/ci_hub.d",
        "build/obj/ci_hub.o: core/modules/net/src/ci_hub.c "
        "core/modules/net/include/net/ci_hub.h\n");

    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_caller_a.c",
        "#include \"net/ci_hub.h\"\n"
        "int ci_call_a(void)\n{\n    return ci_hub_fn(1);\n}\n");
    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_caller_b.c",
        "#include \"net/ci_hub.h\"\n"
        "int ci_call_b(void)\n{\n    return ci_hub_fn(2);\n}\n");
    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_caller_c.c",
        "#include \"net/ci_hub.h\"\n"
        "int ci_call_c(void)\n{\n    return ci_hub_fn(3);\n}\n");

    /* Second-level caller: calls ci_call_a() (defined in ci_caller_a.c), not
     * ci_hub_fn directly — proves the closure recurses past depth 1. */
    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX,
        "core/modules/net/include/net/ci_caller_a.h",
        "#ifndef NET_CI_CALLER_A_H\n#define NET_CI_CALLER_A_H\n"
        "int ci_call_a(void);\n#endif\n");
    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_caller_d.c",
        "#include \"net/ci_caller_a.h\"\n"
        "int ci_call_d(void)\n{\n    return ci_call_a();\n}\n");

    /* A file nothing calls: closure(it) == itself only. */
    ok = ok && ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_leaf.c",
        "/* core/modules/net/src/ci_leaf.c — impact fixture leaf (no callers). */\n"
        "int ci_leaf_fn(void)\n{\n    return 42;\n}\n");

    return ok;
}

static bool write_shape_overflow_fixture(void)
{
    for (int i = 0; i <= 48; i++) {
        char path[128];
        int n = snprintf(path, sizeof(path),
                         "contexts/wallet/extra_shape_%02d/src/item.c", i);
        if (n <= 0 || (size_t)n >= sizeof(path) ||
            !ci_impact_mk_write(CI_IMPACT_FIX, path,
                                "int context_shape_item(void) { return 1; }\n"))
            return false;
    }
    return true;
}

static bool write_context_paging_fixture(void)
{
    static const size_t depfile_cap = 32768;
    char *depfile = zcl_calloc(depfile_cap, 1,
                               "code_impact.context_paging_depfile");
    if (!depfile) return false;
    int wrote = snprintf(depfile, depfile_cap,
                         "build/obj/context_page.o: "
                         "contexts/commons/modules/vcs/src/context_page.c");
    if (wrote <= 0 || (size_t)wrote >= depfile_cap) {
        free(depfile);
        return false;
    }
    size_t used = (size_t)wrote;
    bool ok = true;
    for (int i = 0; i < CI_CONTEXT_PAGE_EDGES; i++) {
        char header[96];
        int header_len = snprintf(header, sizeof(header),
                                  "core/modules/net/include/net/page_%03d.h", i);
        if (header_len <= 0 || (size_t)header_len >= sizeof(header) ||
            !ci_impact_mk_write(CI_IMPACT_FIX, header, "/* paging edge */\n")) {
            ok = false;
            break;
        }
        wrote = snprintf(depfile + used, depfile_cap - used,
                         " core/modules/net/include/net/page_%03d.h", i);
        if (wrote <= 0 || (size_t)wrote >= depfile_cap - used) {
            ok = false;
            break;
        }
        used += (size_t)wrote;
    }
    if (ok && used + 2 <= depfile_cap) {
        depfile[used++] = '\n';
        depfile[used] = '\0';
        ok = ci_impact_mk_write(
                 CI_IMPACT_FIX,
                 "contexts/commons/modules/vcs/src/context_page.c",
                 "int context_page_fixture(void) { return 1; }\n") &&
             ci_impact_mk_write(CI_IMPACT_FIX,
                                "build/obj/context_page.d", depfile);
    } else {
        ok = false;
    }
    free(depfile);
    return ok;
}

static void ci_impact_call(const char *path, const char *source_root,
                           struct zcl_command_reply *reply)
{
    struct zcl_command_context ctx = { .source_root = source_root };
    struct json_value input;
    json_init(&input); json_set_object(&input);
    if (path) (void)json_push_kv_str(&input, "path", path);
    struct zcl_command_request request = {
        .input = &input, .context = source_root ? &ctx : NULL,
        .view = "normal", .invoked_name = "code.impact",
    };
    zcl_command_reply_init(reply, "zcl.code_impact.v1");
    zcl_native_handle_code_impact(&request, reply);
    json_free(&input);
}

static void ci_room_call(const char *path, const char *source_root,
                         struct zcl_command_reply *reply)
{
    struct zcl_command_context ctx = { .source_root = source_root };
    struct json_value input;
    json_init(&input); json_set_object(&input);
    (void)json_push_kv_str(&input, "path", path);
    struct zcl_command_request request = {
        .input = &input, .context = &ctx,
        .view = "normal", .invoked_name = "code.room",
    };
    zcl_command_reply_init(reply, "zcl.code_room.v1");
    zcl_native_handle_code_room(&request, reply);
    json_free(&input);
}

static void ci_context_map_call(const char *source_root,
                                struct zcl_command_reply *reply)
{
    struct zcl_command_context ctx = { .source_root = source_root };
    struct json_value input;
    json_init(&input); json_set_object(&input);
    struct zcl_command_request request = {
        .input = &input, .context = &ctx,
        .view = "normal", .invoked_name = "code.context-map",
    };
    zcl_command_reply_init(reply, "zcl.code_context_map.v1");
    zcl_native_handle_code_context_map(&request, reply);
    json_free(&input);
}

static bool json_array_has_string(const struct json_value *array,
                                  const char *wanted);

static bool ci_file_call(const char *path, int dag, struct zcl_command_reply *reply)
{
    struct zcl_command_context ctx = {.source_root = CI_IMPACT_FIX};
    struct json_value input;
    json_init(&input); json_set_object(&input);
    (void)json_push_kv_str(&input, "path", path);
    if (dag >= 0) (void)json_push_kv_bool(&input, "dag", dag != 0);
    struct zcl_command_request req = {
        .input = &input, .context = &ctx, .view = "normal", .invoked_name = "code.file",
    };
    zcl_command_reply_init(reply, "zcl.code_file.v1");
    const struct zcl_command_spec *spec =
        zcl_command_registry_find(zcl_command_catalog(), "code.file", NULL);
    bool valid = spec && zcl_command_registry_input_validate(spec, &input, NULL, 0);
    if (valid) zcl_native_handle_code_file(&req, reply);
    json_free(&input);
    return valid;
}

static int test_code_file_dag(void)
{
    int failures = 0;
    TEST("code.file: optional DAG preserves legacy bytes and counts transitive callers") {
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());
        const char *path = "core/modules/net/src/ci_hub.c";
        ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, path,
            "/* Copyright 2026\n * Purpose:  Route fixture calls.  */\n"
            "#include \"net/ci_hub.h\"\nint ci_hub_fn(int x)\n{\n    return x + 1;\n}\n"));
        struct zcl_command_reply reply;
        char legacy[4096], disabled[4096];
        ASSERT(ci_file_call(path, -1, &reply));
        ASSERT(!json_get(&reply.data, "file_dag"));
        size_t n = json_write(&reply.data, legacy, sizeof(legacy));
        ASSERT(n > 0 && n < sizeof(legacy));
        zcl_command_reply_free(&reply);
        ASSERT(ci_file_call(path, 0, &reply));
        ASSERT(json_write(&reply.data, disabled, sizeof(disabled)) == n);
        ASSERT(memcmp(legacy, disabled, n) == 0);
        zcl_command_reply_free(&reply);

        struct ci_merkle_cost cost = {0};
        struct ci_merkle *tree = ci_merkle_build_cold(CI_IMPACT_FIX, &cost);
        struct ci_merkle_leaf leaf;
        bool found = false;
        ASSERT(tree && ci_merkle_leaf(tree, path, &leaf, &found) && found);
        char hex[65];
        ci_merkle_hex(&leaf.digest, hex);
        ci_merkle_free(tree);
        ASSERT(ci_file_call(path, 1, &reply));
        const struct json_value *card = json_get(&reply.data, "file_dag");
        ASSERT(card && card->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(card, "purpose")), "Route fixture calls.");
        ASSERT_STR_EQ(json_get_str(json_get(card, "sha3_leaf")), hex);
        ASSERT_STR_EQ(json_get_str(json_get(card, "dag_tier")), "module");
        ASSERT(json_get_int(json_get(card, "fan_out")) == 1);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(card, "upstream_files"), 0)),
                      "core/modules/net/include/net/ci_hub.h");
        ASSERT(json_get_int(json_get(card, "fan_in")) == 4);
        const struct json_value *down = json_get(card, "downstream_files");
        ASSERT(down && down->num_children == 4);
        for (int i = 0; i < 4; i++) {
            char want[80];
            snprintf(want, sizeof(want), "core/modules/net/src/ci_caller_%c.c", 'a' + i);
            ASSERT_STR_EQ(json_get_str(json_at(down, (size_t)i)), want);
        }
        ASSERT(!json_get_bool(json_get(card, "downstream_truncated")));
        const struct json_value *blast = json_get(card, "blast_radius");
        ASSERT(json_get_int(json_get(blast, "downstream_files")) == 4);
        ASSERT(json_get_int(json_get(blast, "test_groups")) ==
               json_get_int(json_get(&reply.data, "test_groups_retained_count")));
        zcl_command_reply_free(&reply);
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_file_tiers(void)
{
    int failures = 0;
    TEST("code.file: leaf, absent file and hub with capped downstream list") {
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());
        struct zcl_command_reply reply;
        ASSERT(ci_file_call("core/modules/net/src/ci_leaf.c", 1, &reply));
        const struct json_value *card = json_get(&reply.data, "file_dag");
        ASSERT(card && json_get_int(json_get(card, "fan_in")) == 0);
        ASSERT_STR_EQ(json_get_str(json_get(card, "dag_tier")), "leaf");
        ASSERT_STR_EQ(json_get_str(json_get(card, "purpose")), "");
        zcl_command_reply_free(&reply);
        ASSERT(ci_file_call("missing.c", 1, &reply));
        card = json_get(&reply.data, "file_dag");
        ASSERT_STR_EQ(json_get_str(json_get(card, "sha3_leaf")), "");
        zcl_command_reply_free(&reply);

        char callee[32] = "ci_leaf_fn";
        for (int i = 0; i < 17; i++) {
            char file[80], body[128];
            snprintf(file, sizeof(file), "core/modules/net/src/user_%02d.c", i);
            snprintf(body, sizeof(body), "int user_%02d(void)\n{\n    return %s();\n}\n", i, callee);
            ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, file, body));
            snprintf(callee, sizeof(callee), "user_%02d", i);
        }
        ASSERT(ci_file_call("core/modules/net/src/user_07.c", 1, &reply));
        card = json_get(&reply.data, "file_dag");
        ASSERT(json_get_int(json_get(card, "fan_in")) == 9);
        ASSERT_STR_EQ(json_get_str(json_get(card, "dag_tier")), "module");
        zcl_command_reply_free(&reply);
        ASSERT(ci_file_call("core/modules/net/src/user_06.c", 1, &reply));
        card = json_get(&reply.data, "file_dag");
        ASSERT(json_get_int(json_get(card, "fan_in")) == 10);
        ASSERT_STR_EQ(json_get_str(json_get(card, "dag_tier")), "hub");
        zcl_command_reply_free(&reply);
        ASSERT(ci_file_call("core/modules/net/src/ci_leaf.c", 1, &reply));
        card = json_get(&reply.data, "file_dag");
        ASSERT(json_get_int(json_get(card, "fan_in")) == 17);
        ASSERT(json_get_bool(json_get(card, "fan_in_complete")));
        ASSERT_STR_EQ(json_get_str(json_get(card, "dag_tier")), "hub");
        const struct json_value *down = json_get(card, "downstream_files");
        ASSERT(down && down->num_children == 16);
        ASSERT(json_get_bool(json_get(card, "downstream_truncated")));
        ASSERT(json_get_int(json_get(json_get(card, "blast_radius"), "downstream_files")) == 17);
        zcl_command_reply_free(&reply);
        ASSERT(write_context_paging_fixture());
        ASSERT(ci_file_call("contexts/commons/modules/vcs/src/context_page.c", 1, &reply));
        card = json_get(&reply.data, "file_dag");
        ASSERT(json_get_int(json_get(card, "fan_out")) == CI_CONTEXT_PAGE_EDGES);
        const struct json_value *up = json_get(card, "upstream_files");
        ASSERT(up && up->num_children == 16);
        ASSERT(json_get_bool(json_get(&reply.data, "includes_truncated")));
        zcl_command_reply_free(&reply);
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

/* ── 1: hub fixture — 3 direct callers + 1 transitive, sorted, capped ── */
static int test_code_impact_hub(void)
{
    int failures = 0;
    TEST("code_impact: hub file closure = {itself, 3 direct callers, 1 "
         "transitive caller}, sorted, untruncated, direct_callers == 3") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());

        struct zcl_command_reply reply;
        ci_impact_call("core/modules/net/src/ci_hub.c", CI_IMPACT_FIX, &reply);

        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "path")),
                     "core/modules/net/src/ci_hub.c");

        const struct json_value *arr = json_get(&reply.data, "impacted_files");
        ASSERT(arr && arr->type == JSON_ARR);
        ASSERT(json_get_int(json_get(&reply.data, "count")) == 5);
        ASSERT(arr->num_children == 5);
        ASSERT(!json_get_bool(json_get(&reply.data, "truncated")));

        /* deterministic, sorted, unique — every fixture file present once. */
        static const char *const want[] = {
            "core/modules/net/src/ci_caller_a.c", "core/modules/net/src/ci_caller_b.c",
            "core/modules/net/src/ci_caller_c.c", "core/modules/net/src/ci_caller_d.c",
            "core/modules/net/src/ci_hub.c",
        };
        bool sorted_and_complete = true;
        for (size_t i = 0; i < 5; i++) {
            if (strcmp(json_get_str(&arr->children[i]), want[i]) != 0) {
                sorted_and_complete = false;
                break;
            }
        }
        ASSERT(sorted_and_complete);

        /* direct fan-out: exactly the 3 call sites into ci_hub_fn itself
         * (ci_caller_d.c calls ci_call_a(), not ci_hub_fn, so it is NOT a
         * direct caller — only reachable via the full closure walk). */
        ASSERT(json_get_int(json_get(&reply.data, "direct_callers")) == 3);

        /* direct_includes: ci_hub.c's own depfile lists one in-tree header. */
        ASSERT(json_get_int(json_get(&reply.data, "direct_includes")) == 1);

        /* The shared-rule resolver ran (same one code.tests/code.room use).
         * This core fixture is conservatively routed through consensus parity. */
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")),
                     "consensus_parity");
        ASSERT(json_get_bool(json_get(&reply.data, "consensus_risk")));
        const struct json_value *groups = json_get(&reply.data, "test_groups");
        ASSERT(groups && groups->type == JSON_ARR);

        const char *summary = json_get_str(json_get(&reply.data, "summary"));
        ASSERT(summary && summary[0]);

        /* the reply fits the leaf's declared list budget. */
        char buf[8192];
        size_t n = json_write(&reply.data, buf, sizeof(buf));
        ASSERT(n > 0 && n < sizeof(buf) && n <= ZCL_COMMAND_LIST_BUDGET);

        zcl_command_reply_free(&reply);
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

/* ── 2: leaf fixture — nothing calls it, closure is itself only ── */
static int test_code_impact_leaf(void)
{
    int failures = 0;
    TEST("code_impact: leaf file with no callers closes over itself only") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());

        struct zcl_command_reply reply;
        ci_impact_call("core/modules/net/src/ci_leaf.c", CI_IMPACT_FIX, &reply);

        ASSERT(json_get_int(json_get(&reply.data, "count")) == 1);
        ASSERT(!json_get_bool(json_get(&reply.data, "truncated")));
        const struct json_value *arr = json_get(&reply.data, "impacted_files");
        ASSERT(arr && arr->num_children == 1);
        ASSERT_STR_EQ(json_get_str(&arr->children[0]), "core/modules/net/src/ci_leaf.c");
        ASSERT(json_get_int(json_get(&reply.data, "direct_callers")) == 0);
        ASSERT(json_get_int(json_get(&reply.data, "direct_includes")) == 0);

        zcl_command_reply_free(&reply);
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_impact_tag_callers(void)
{
    int failures = 0;
    TEST("code_impact: tag names do not count unrelated calls") {
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/include/net/ci_tags.h",
                                  "struct stat;\nunion ci_union;\nenum ci_enum;\n"));
        ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_tags_user.c",
                                  "#include \"net/ci_tags.h\"\nstruct stat *ci_tag_value;\n"));
        ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, "build/obj/ci_tags_user.d",
                                  "build/obj/ci_tags_user.o: core/modules/net/src/ci_tags_user.c "
                                  "core/modules/net/include/net/ci_tags.h\n"));
        ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, "core/modules/net/src/ci_tags_other.c",
                                  "int ci_other(void) { return stat() + ci_union() + ci_enum(); }\n"));
        struct zcl_command_reply reply;
        ci_impact_call("core/modules/net/include/net/ci_tags.h", CI_IMPACT_FIX, &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(json_get_int(json_get(&reply.data, "direct_callers")) == 0);
        ASSERT(json_array_has_string(json_get(&reply.data, "include_dependents"),
                                     "core/modules/net/src/ci_tags_user.c"));
        zcl_command_reply_free(&reply);
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

/* ── 3: missing path input — a typed error body, never a bare failure ── */
static int test_code_impact_missing_path(void)
{
    int failures = 0;
    TEST("code_impact: missing path input sets a typed MISSING_PATH error") {
        struct zcl_command_reply reply;
        ci_impact_call(NULL, NULL, &reply);

        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "MISSING_PATH");
        ASSERT(reply.error.message[0]);

        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

/* ── 4: unknown path — not found is never an error (closure of {itself}) ── */
static int test_code_impact_unknown_path(void)
{
    int failures = 0;
    TEST("code_impact: a path absent from the index is not an error — "
         "closure is itself only, mirroring codeindex_impact_closure") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());

        struct zcl_command_reply reply;
        ci_impact_call("core/modules/net/src/ci_does_not_exist.c", CI_IMPACT_FIX,
                       &reply);

        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "include_unsafe_cause")),
                      "query_input_regular_file_unverified core/modules/net/src/ci_does_not_exist.c");
        ASSERT(json_get_int(json_get(&reply.data, "count")) == 1);
        const struct json_value *arr = json_get(&reply.data, "impacted_files");
        ASSERT(arr && arr->num_children == 1);
        ASSERT_STR_EQ(json_get_str(&arr->children[0]),
                     "core/modules/net/src/ci_does_not_exist.c");

        zcl_command_reply_free(&reply);
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_room_route_storage(void)
{
    int failures = 0;
    TEST("code_room: summary retains its caller-owned route after command lookup") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());

        for (int i = 0; i < 16; i++) {
            struct zcl_command_reply reply;
            ci_room_call("core/modules/net/src/ci_hub.c", CI_IMPACT_FIX, &reply);
            const char *route = json_get_str(json_get(&reply.data, "route"));
            const char *summary =
                json_get_str(json_get(&reply.data, "summary"));
            char expected[96];
            ASSERT(route && route[0] && summary);
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "context")),
                          "core");
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "shape")),
                          "modules");
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data,
                                                 "context_basis")),
                          "path_authority+module_manifest");
            ASSERT(!json_get_bool(json_get(&reply.data, "context_orphan")));
            ASSERT(!json_get_bool(json_get(&reply.data, "context_overlap")));
            int n = snprintf(expected, sizeof(expected), "tests→`%s`", route);
            ASSERT(n > 0 && (size_t)n < sizeof(expected));
            ASSERT(strstr(summary, expected) != NULL);
            zcl_command_reply_free(&reply);
        }

 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_context_map(void)
{
    int failures = 0;
    TEST("code_context_map: real production tree is fully classified and "
         "reports exact violations and observed coupling") {
        struct zcl_command_reply reply;
        ci_context_map_call(".", &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);

        const struct json_value *taxonomy =
            json_get(&reply.data, "taxonomy");
        ASSERT(taxonomy && taxonomy->type == JSON_ARR &&
               taxonomy->num_children == 12);
        ASSERT(json_array_has_string(taxonomy, "apps"));
        ASSERT(json_array_has_string(taxonomy, "wallet"));
        ASSERT(json_array_has_string(taxonomy, "explorer"));
        ASSERT(json_array_has_string(taxonomy, "naming"));
        ASSERT(json_array_has_string(taxonomy, "messaging"));
        ASSERT(json_array_has_string(taxonomy, "clips"));
        ASSERT(json_array_has_string(taxonomy, "market"));
        ASSERT(json_array_has_string(taxonomy, "commons"));
        ASSERT(json_array_has_string(taxonomy, "cognition"));
        ASSERT(json_array_has_string(taxonomy, "engine"));
        ASSERT(json_array_has_string(taxonomy, "core"));
        ASSERT(json_array_has_string(taxonomy, "platform"));

        int production =
            json_get_int(json_get(&reply.data, "production_files"));
        ASSERT(production > 0);
        ASSERT(json_get_int(json_get(&reply.data, "classified_files")) ==
               production);
        ASSERT(json_get_int(json_get(&reply.data, "orphan_count")) == 0);
        const struct json_value *contexts =
            json_get(&reply.data, "contexts");
        const struct json_value *shapes = json_get(&reply.data, "shapes");
        ASSERT(contexts && contexts->type == JSON_ARR);
        ASSERT(shapes && shapes->type == JSON_ARR);
        int context_sum = 0, shape_sum = 0;
        for (size_t i = 0; i < contexts->num_children; i++)
            context_sum += json_get_int(json_get(&contexts->children[i],
                                                 "file_count"));
        for (size_t i = 0; i < shapes->num_children; i++)
            shape_sum += json_get_int(json_get(&shapes->children[i],
                                               "file_count"));
        ASSERT(context_sum == production);
        ASSERT(shape_sum == production);
        ASSERT(json_get_int(json_get(&reply.data, "overlap_count")) == 0);
        ASSERT(json_get_bool(json_get(&reply.data, "coupling_available")));
        ASSERT(!json_get_bool(json_get(&reply.data,
                                       "coupling_input_truncated")));
        ASSERT(json_get_int(json_get(&reply.data,
                                     "coupling_pair_count")) > 0);
        ASSERT(json_get_int(json_get(&reply.data,
                                     "observed_include_edges")) > 0);
        ASSERT(json_get_int(json_get(&reply.data,
                                     "cross_context_include_edges")) > 0);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "coupling_scope")),
                      "observed compiler-depfile include edges");
        const char *map_sha3 =
            json_get_str(json_get(&reply.data, "map_sha3"));
        ASSERT(map_sha3 && strlen(map_sha3) == 64);

        char buf[ZCL_COMMAND_LIST_BUDGET + 1];
        size_t n = json_write(&reply.data, buf, sizeof(buf));
        ASSERT(n > 0 && n <= ZCL_COMMAND_LIST_BUDGET);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_context_map_complete_pages(void)
{
    int failures = 0;
    TEST("code_context_map: coupling crosses the 256-edge page boundary and "
         "proves an exact short-page end") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_context_paging_fixture());

        struct codeindex *index = codeindex_open(CI_IMPACT_FIX);
        ASSERT(index != NULL);
        static char page[256][256];
        int first = codeindex_includes_of_file_page(
            index, "contexts/commons/modules/vcs/src/context_page.c",
            0, page, 256);
        ASSERT(first == 256);
        ASSERT_STR_EQ(page[0], "core/modules/net/include/net/page_000.h");
        ASSERT_STR_EQ(page[255], "core/modules/net/include/net/page_255.h");
        int second = codeindex_includes_of_file_page(
            index, "contexts/commons/modules/vcs/src/context_page.c",
            256, page, 256);
        ASSERT(second == 1);
        ASSERT_STR_EQ(page[0], "core/modules/net/include/net/page_256.h");
        int end = codeindex_includes_of_file_page(
            index, "contexts/commons/modules/vcs/src/context_page.c",
            257, page, 256);
        ASSERT(end == 0);
        codeindex_close(index);

        struct zcl_command_reply reply;
        ci_context_map_call(CI_IMPACT_FIX, &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(json_get_bool(json_get(&reply.data, "coupling_available")));
        ASSERT(!json_get_bool(json_get(&reply.data,
                                       "coupling_input_truncated")));
        ASSERT(json_get_int(json_get(&reply.data,
                                     "observed_include_edges")) ==
               CI_CONTEXT_PAGE_EDGES);
        ASSERT(json_get_int(json_get(&reply.data,
                                     "cross_context_include_edges")) ==
               CI_CONTEXT_PAGE_EDGES);
        const struct json_value *couplings =
            json_get(&reply.data, "top_couplings");
        ASSERT(couplings && couplings->type == JSON_ARR &&
               couplings->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&couplings->children[0], "from")),
                      "commons");
        ASSERT_STR_EQ(json_get_str(json_get(&couplings->children[0], "to")),
                      "core");
        ASSERT(json_get_int(json_get(&couplings->children[0],
                                     "edge_count")) ==
               CI_CONTEXT_PAGE_EDGES);
        zcl_command_reply_free(&reply);
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_context_map_shape_overflow(void)
{
    int failures = 0;
    TEST("code_context_map: shape overflow fails typed instead of claiming completeness") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_shape_overflow_fixture());
        struct zcl_command_reply reply;
        ci_context_map_call(CI_IMPACT_FIX, &reply);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(reply.error.code, "SHAPE_TAXONOMY_OVERFLOW");
        ASSERT(reply.error.message[0]);
        zcl_command_reply_free(&reply);
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static int ci_context_count(const struct zcl_command_reply *reply,
                            const char *context)
{
    const struct json_value *rows = json_get(&reply->data, "contexts");
    if (!rows || rows->type != JSON_ARR) return -1;
    for (size_t i = 0; i < rows->num_children; i++) {
        const char *name =
            json_get_str(json_get(&rows->children[i], "context"));
        if (name && strcmp(name, context) == 0)
            return (int)json_get_int(json_get(&rows->children[i],
                                              "file_count"));
    }
    return -1;
}

/* The warm map is derived data. A second dispatch may reuse it only while
 * the index generation it was derived from is the one just opened: a
 * depfile-only edit (same sources, same file count) or a rename across
 * contexts (same file count) republishes the index, and the map must follow
 * that generation rather than the file count. */
static int test_code_context_map_warm_follows_generation(void)
{
    int failures = 0;
    TEST("code_context_map: a warm map follows a depfile-only edit and a "
         "same-count rename instead of serving the previous generation") {
 TEST_DISCARD(system("rm -rf " CI_CONTEXT_WARM_FIX));
        ASSERT(ci_impact_mk_write(CI_CONTEXT_WARM_FIX,
            "contexts/commons/modules/vcs/src/warm_a.c",
            "int warm_a(void) { return 1; }\n"));
        ASSERT(ci_impact_mk_write(CI_CONTEXT_WARM_FIX,
            "core/modules/net/include/net/warm_b.h",
            "int warm_b(void);\n"));
        ASSERT(ci_impact_mk_write(CI_CONTEXT_WARM_FIX, "build/obj/warm_a.d",
            "build/obj/warm_a.o: contexts/commons/modules/vcs/src/warm_a.c\n"));

        struct zcl_command_reply reply;
        ci_context_map_call(CI_CONTEXT_WARM_FIX, &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(json_get_int(json_get(&reply.data,
                                     "cross_context_include_edges")) == 0);
        int files = (int)json_get_int(json_get(&reply.data,
                                               "indexed_files"));
        ASSERT(files > 0);
        zcl_command_reply_free(&reply);
        uint8_t source_before[32], dep_before[32];
        struct codeindex *index = codeindex_open(CI_CONTEXT_WARM_FIX);
        ASSERT(index != NULL);
        ASSERT(codeindex_source_root_sha3(index, source_before));
        ASSERT(codeindex_dep_root_sha3(index, dep_before));
        codeindex_close(index);

        /* Depfile-only: the compiler now reports the core header. */
        ASSERT(ci_impact_mk_write(CI_CONTEXT_WARM_FIX, "build/obj/warm_a.d",
            "build/obj/warm_a.o: contexts/commons/modules/vcs/src/warm_a.c "
            "core/modules/net/include/net/warm_b.h\n"));
        ci_context_map_call(CI_CONTEXT_WARM_FIX, &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(json_get_int(json_get(&reply.data, "indexed_files")) == files);
        ASSERT(json_get_int(json_get(&reply.data,
                                     "cross_context_include_edges")) == 1);
        zcl_command_reply_free(&reply);
        uint8_t source_after[32], dep_after[32];
        index = codeindex_open(CI_CONTEXT_WARM_FIX);
        ASSERT(index != NULL);
        ASSERT(codeindex_source_root_sha3(index, source_after));
        ASSERT(codeindex_dep_root_sha3(index, dep_after));
        codeindex_close(index);
        ASSERT(memcmp(source_before, source_after, 32) == 0);
        ASSERT(memcmp(dep_before, dep_after, 32) != 0);

        /* Same-count rename across contexts: commons -> wallet. */
        ASSERT(ci_impact_mk_write(CI_CONTEXT_WARM_FIX,
            "contexts/wallet/modules/wallet/src/warm_a.c",
            "int warm_a(void) { return 1; }\n"));
        ASSERT(remove(CI_CONTEXT_WARM_FIX
                      "/contexts/commons/modules/vcs/src/warm_a.c") == 0);
        ASSERT(ci_impact_mk_write(CI_CONTEXT_WARM_FIX, "build/obj/warm_a.d",
            "build/obj/warm_a.o: contexts/wallet/modules/wallet/src/warm_a.c "
            "core/modules/net/include/net/warm_b.h\n"));
        ci_context_map_call(CI_CONTEXT_WARM_FIX, &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(json_get_int(json_get(&reply.data, "indexed_files")) == files);
        ASSERT(ci_context_count(&reply, "wallet") == 1);
        ASSERT(ci_context_count(&reply, "commons") == 0);
        zcl_command_reply_free(&reply);

        /* Unchanged generation: the warm answer is the same answer. */
        ci_context_map_call(CI_CONTEXT_WARM_FIX, &reply);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(ci_context_count(&reply, "wallet") == 1);
        ASSERT(json_get_int(json_get(&reply.data,
                                     "cross_context_include_edges")) == 1);
        zcl_command_reply_free(&reply);
 TEST_DISCARD(system("rm -rf " CI_CONTEXT_WARM_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static bool json_array_has_string(const struct json_value *array,
                                  const char *wanted)
{
    if (!array || array->type != JSON_ARR || !wanted) return false;
    for (size_t i = 0; i < array->num_children; i++) {
        const char *value = json_get_str(&array->children[i]);
        if (value && strcmp(value, wanted) == 0) return true;
    }
    return false;
}

static int test_code_room_command_feature(void)
{
    int failures = 0;
    TEST("code_room: command feature root joins exact handlers and proof surface") {
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());
        struct zcl_command_reply incomplete;
        ci_room_call("app.messaging", CI_IMPACT_FIX, &incomplete);
        ASSERT(json_get_int(json_get(&incomplete.data,
                                     "handler_unindexed")) > 0);
        ASSERT(!json_get_bool(json_get(
            &incomplete.data, "shared_handler_file_command_count_complete")));
        zcl_command_reply_free(&incomplete);
 TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));

        static const char *const roots[] = {
            "core.wallet", "app.names", "app.market", "app.messaging",
            "zcode.commons", "zcode.package.dev",
        };
        for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
            struct zcl_command_reply root_reply;
            ci_room_call(roots[i], ".", &root_reply);
            ASSERT(root_reply.status != ZCL_COMMAND_STATUS_FAILED);
            ASSERT(json_get_bool(json_get(&root_reply.data, "found")));
            ASSERT_STR_EQ(json_get_str(json_get(&root_reply.data, "room_kind")),
                          "command_feature");
            ASSERT(json_get_int(json_get(&root_reply.data, "command_count")) >
                   1);
            char root_buf[ZCL_COMMAND_LIST_BUDGET + 1];
            size_t root_n = json_write(&root_reply.data, root_buf,
                                       sizeof(root_buf));
            ASSERT(root_n > 0 && root_n <= ZCL_COMMAND_LIST_BUDGET);
            zcl_command_reply_free(&root_reply);
        }

        struct zcl_command_reply reply;
        ci_room_call("app.messaging", ".", &reply);

        ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
        ASSERT(json_get_bool(json_get(&reply.data, "found")));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "room_kind")),
                      "command_feature");
        ASSERT(json_get_int(json_get(&reply.data, "command_count")) == 5);
        ASSERT(json_array_has_string(json_get(&reply.data, "commands"),
                                     "app.messaging.send"));
        ASSERT(json_array_has_string(json_get(&reply.data, "commands"),
                                     "app.messaging.send-named"));
        ASSERT(json_array_has_string(
            json_get(&reply.data, "handler_symbols"),
            "zcl_native_handle_message_send"));
        ASSERT(json_array_has_string(
            json_get(&reply.data, "implementation_files"),
            "engine/controllers/src/app_write_native_handlers.c"));
        ASSERT(json_array_has_string(
            json_get(&reply.data, "implementation_groups"),
            "engine/controllers"));
        ASSERT(json_get_bool(json_get(&reply.data,
                                      "implementation_complete")));
        ASSERT(json_get_int(json_get(
            &reply.data, "shared_handler_file_command_count")) > 0);
        ASSERT(json_get(&reply.data, "test_groups") != NULL);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "implementation_scope")),
                      "UNKNOWN") != NULL);

        char buf[ZCL_COMMAND_LIST_BUDGET + 1];
        size_t n = json_write(&reply.data, buf, sizeof(buf));
        ASSERT(n > 0 && n <= ZCL_COMMAND_LIST_BUDGET);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

/* Run code.guide over one paths string rooted at root; the caller frees reply. */
static void cg_guide_paths(const char *root, const char *paths,
                           struct zcl_command_reply *reply)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    (void)json_push_kv_str(&input, "paths", paths);
    struct zcl_command_context ctx = { .source_root = root };
    struct zcl_command_request request = { .input = &input, .context = &ctx };
    zcl_command_reply_init(reply, "zcl.test.code_guide.v1");
    zcl_native_handle_code_guide(&request, reply);
    json_free(&input);
}

static int test_code_guide_route_parity(void)
{
    int failures = 0;
    TEST("batched guide routes preserve single-path groups and risk") {
        const char *paths[] = {
            "tools/command/native_code_brief.c",
            "tools/command/native_code_command.c",
            "tests/harness/src/test_code_impact.c",
            "core/params/include/params/params.h",
            "zz_no_impact_fixture.c",
            "platform/modules/platform/tests/windows_acceptance.mk"
        };
        enum { N = sizeof(paths) / sizeof(paths[0]) };
        struct agent_impact_acc *many = calloc(N, sizeof(*many));
        struct agent_impact_acc *one = calloc(1, sizeof(*one));
        const char *routes[N];
        bool risks[N];
        ASSERT(many && one);
        ASSERT(zcl_native_code_routes_many(paths, N, many, routes, risks));
        for (size_t i = 0; i < N; i++) {
            bool risk = false;
            const char *route = zcl_native_code_route_for_path(paths[i], one, &risk);
            ASSERT_STR_EQ(routes[i], route);
            ASSERT_EQ(risks[i], risk);
            ASSERT_EQ(many[i].groups_len, one->groups_len);
            ASSERT_EQ(many[i].groups_lost, one->groups_lost);
            ASSERT_EQ(many[i].shared_rule_hits, one->shared_rule_hits);
            for (size_t j = 0; j < one->groups_len; j++)
                ASSERT_STR_EQ(many[i].groups[j], one->groups[j]);
        }
        free(one);
        free(many);
        PASS();
    } _test_next:;
    return failures;
}

static bool ci_batch_offsets(const char *dir, const char *const *paths,
                             struct agent_impact_acc *many, size_t count)
{
    /* Move the same literals across all four word alignments. */
    const char *source =
        "   \"long_reference\" \"x_dash_alias_suffix\" \"a_bc\" \"tools/home.c\" "
        "\"data\" \"/plain.txt\" \"only_basename.tsv\" \"data/abc.bin\" "
        "\"tools/home.c_suffix\" ignored_reference";
    for (size_t offset = 0; offset < 4; offset++) {
        memset(many, 0, count * sizeof(*many));
        if (!ci_impact_mk_write(dir, "tests/harness/src/test_code_impact.c",
                                source + offset) ||
            !agent_impact_name_routes_many_at(dir, paths, many, count))
            return false;
        for (size_t i = 0; i < count; i++) {
            struct agent_impact_acc one = {0};
            (void)agent_impact_name_routes_at(dir, paths[i], &one);
            if (one.groups_len != (size_t)(i < 7) ||
                many[i].groups_len != one.groups_len ||
                many[i].shared_rule_hits != one.shared_rule_hits ||
                (one.groups_len && strcmp(one.groups[0], many[i].groups[0])))
                return false;
        }
    }
    return true;
}

static int test_code_impact_batch_offsets(void)
{
    int failures = 0;
    const char *paths[] = {
        "tools/long_reference.c", "tools/dash-alias.c", "tools/a_bc.c",
        "tools/home.c", "data/plain.txt", "other/only_basename.tsv", "data/abc.bin",
        "tools/ignored_reference.c", "tools/other/home.c", "other/plain.txt",
        "tools/absent_one.c", "tools/absent_two.c", "tools/absent_three.c",
        "tools/absent_four.c", "tools/absent_five.c", "tools/absent_six.c",
        "tools/absent_seven.c", "tools/absent_eight.c", "platform/ineligible.c"
    };
    enum { N = sizeof(paths) / sizeof(paths[0]) };
    struct agent_impact_acc *many = calloc(N, sizeof(*many));
    TEST("large referrer batches preserve literal, alias and data matches at every offset") {
        test_rm_rf_recursive(CI_IMPACT_FIX);
        ASSERT(many);
        ASSERT(ci_impact_mk_write(CI_IMPACT_FIX, "tools/lint/lintc/dummy.c", ""));
        ASSERT(ci_batch_offsets(CI_IMPACT_FIX, paths, many, N));
        PASS();
    } _test_next:;
    free(many);
    test_rm_rf_recursive(CI_IMPACT_FIX);
    return failures;
}

static bool ci_batch_fallback(const char *dir, const char *label)
{
    const char *paths = "tools/command/unique_probe.c,tools/command/other_probe.c,core/unknown.c";
    struct zcl_command_reply normal, fallback;
    char a[4096], b[4096];
    cg_guide_paths(dir, paths, &normal);
    zcl_alloc_fault_fail_nth(label, 1);
    cg_guide_paths(dir, paths, &fallback);
    bool attempted = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    bool ok = attempted && normal.exit_code == ZCL_COMMAND_EXIT_OK &&
              fallback.exit_code == ZCL_COMMAND_EXIT_OK &&
              json_write(json_get(&normal.data, "tests"), a, sizeof(a)) < sizeof(a) &&
              json_write(json_get(&fallback.data, "tests"), b, sizeof(b)) < sizeof(b) &&
              strcmp(a, b) == 0 &&
              json_get_bool(json_get(&normal.data, "tests_unmapped")) ==
              json_get_bool(json_get(&fallback.data, "tests_unmapped"));
    zcl_command_reply_free(&normal);
    zcl_command_reply_free(&fallback);
    return ok;
}

static bool ci_check_batch_routes(const char *dir, struct agent_impact_acc *accs)
{
    const char *paths[] = { "tools/command/unique_probe.c",
                            "tools/command/other_probe.c", "core/unknown.c" };
    const char *routes[3];
    bool risks[3];
    zcl_alloc_fault_fail_nth("zcl_read_whole_file_text", 3);
    bool routed = zcl_native_code_routes_many(paths, 3, accs, routes, risks);
    bool once = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    size_t before = accs[0].shared_rule_hits;
    return routed && once &&
           ci_impact_mk_write(".", "tests/harness/src/test_code_impact.c",
                              "const char *s = \"unique_probe\";\n") &&
           zcl_native_code_routes_many(paths, 3, accs, routes, risks) &&
           accs[0].shared_rule_hits > before && risks[2] &&
           ci_batch_fallback(dir, "agent_impact_batch") &&
           ci_batch_fallback(dir, "zcl_read_whole_file_text");
}

static bool ci_batch_source_changes(void)
{
    char cwd[4096], dir[4096];
    if (!getcwd(cwd, sizeof cwd) || !test_mkdtemp(dir, sizeof dir, "batch_routes"))
        return false;
    struct agent_impact_acc *accs = calloc(3, sizeof(*accs));
    bool ok = accs &&
              ci_impact_mk_write(dir, "tests/harness/src/test_code_impact.c", "int x;\n") &&
              ci_impact_mk_write(dir, "tools/lint/lintc/placeholder.c", "int x;\n") &&
              chdir(dir) == 0;
    if (ok) {
        ok = ci_check_batch_routes(dir, accs);
        if (chdir(cwd) != 0)
            ok = false;
    }
    free(accs);
    bool cleaned = test_rm_rf_recursive(dir) == 0;
    return ok && cleaned;
}

static int test_code_guide_source_changes(void)
{
    int failures = 0;
    TEST("batched routes observe source edits on the next request") {
        ASSERT(ci_batch_source_changes());
        PASS();
    } _test_next:;
    return failures;
}

static bool cg_owner_cut(const struct zcl_command_reply *reply)
{
    const struct json_value *cut = json_get(&reply->data, "cut");
    for (size_t i = 0; i < json_size(cut); i++)
        if (strcmp(json_get_str(json_at(cut, i)), "owner_rules") == 0)
            return true;
    return false;
}

static int test_code_guide_owner_cuts(void)
{
    int failures = 0;
    TEST("guide marks omitted and incomplete owner rules") {
        char root[512];
        ASSERT(test_mkdtemp(root, sizeof root, "guide_owner_cuts"));
        const char *rules[] = {
            "Rules:\n- One.\n- Two.\n- Three.\n- Four.\n",
            "Rules:\n- One.\n- Two.\n- Three.\n- Four.\n- Five.\n",
            "Rules:\n- A wrapped rule\n  continues here.\n- Two.\n",
            "Rules:\n- A deliberately long rule with a stable prefix and enough content to exceed the bounded owner rule buffer, preserving the need to read the complete original instruction and its conditions before acting on it, including this extra text.\n",
            "Rules:\n- A wrapped rule\ncontinues without indentation.\n",
            "Rules:\n- A wrapped rule\n\n  continues after a blank.\n",
            "Rules:\n- One.\n- Two.\n- Three.\n- Four.\n\n## Notes\nIndependent prose.\n",
            "Rules:\n- One.\n##not-a-heading\n",
            "Rules:\n- One.\n#\nIndependent prose.\n"
        };
        const size_t counts[] = {4, 4, 2, 1, 1, 1, 4, 1, 1};
        const char *first[] = {"One.", "One.", "A wrapped rule", "A deliberately long rule",
                               "A wrapped rule", "A wrapped rule", "One.", "One.", "One."};
        for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
            ASSERT(ci_impact_mk_write(root, "AGENTS.md", rules[i]));
            struct zcl_command_reply reply;
            cg_guide_paths(root, "fixture.c", &reply);
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            ASSERT_EQ(cg_owner_cut(&reply), i != 0 && i != 6 && i != 8);
            const struct json_value *owners = json_get(&reply.data, "owners");
            ASSERT_STR_EQ(json_get_str(json_get(json_at(owners, 0), "file")), "AGENTS.md");
            const struct json_value *shown = json_get(json_at(owners, 0), "rules");
            ASSERT_EQ(json_size(shown), counts[i]);
            const char *first_rule = json_get_str(json_at(shown, 0));
            ASSERT(first_rule && strstr(first_rule, first[i]) == first_rule);
            if (i == 3) {
                const char *rule = json_get_str(json_at(shown, 0));
                ASSERT(rule && strstr(rule, "...") != NULL);
            }
            zcl_command_reply_free(&reply);
        }
        ASSERT_EQ(test_rm_rf_recursive(root), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_next_commands(void)
{
    int failures = 0;
    TEST("guide next commands avoid duplicate lint and retain mapped tests") {
        char cwd[512];
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        char unmapped[96];
        snprintf(unmapped, sizeof unmapped, "other/%s.%s", "zz_unmapped_fixture", "def");
        const char *paths[] = {"tools/command/native_code_brief.c",
                               "tests/harness/src/test_code_impact.c",
                               "zz_no_impact_rule_fixture.c",
                               unmapped};
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct zcl_command_reply reply;
            cg_guide_paths(cwd, paths[i], &reply);
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            const struct json_value *next = json_get(&reply.data, "next");
            ASSERT(next && next->type == JSON_ARR);
            bool verify = false, preflight = false, union_gate = false;
            for (size_t j = 0; j < json_size(next); j++) {
                const char *cmd = json_get_str(json_at(next, j));
                ASSERT(cmd != NULL);
                verify |= strstr(cmd, "t-fast-exact ONLY=") != NULL &&
                          strstr(cmd, " # first mapped group") != NULL;
                preflight |= strstr(cmd, " lint-preflight") != NULL;
                union_gate |= strstr(cmd, " lint-fast-preflight") != NULL;
                if (i < 2) ASSERT(strcmp(cmd, "make lint-fast") != 0);
            }
            if (i < 2) {
                ASSERT(verify);
                ASSERT(json_size(json_get(&reply.data, "tests")) > 0);
                ASSERT(!preflight);
                ASSERT_EQ(union_gate, i == 0);
            } else {
                ASSERT(!verify && !preflight);
                ASSERT_EQ(union_gate, i == 3);
                if (i == 2) ASSERT_STR_EQ(json_get_str(json_at(next, 1)), "make lint-fast");
            }
            zcl_command_reply_free(&reply);
        }
        PASS();
    } _test_next:;
    return failures;
}

struct cg_expected_family { const char *command; size_t count; };

static bool cg_expected_family_member(const char *id, void *context)
{
    struct cg_expected_family *expected = context;
    const char *at = strstr(expected->command, "ONLY=");
    expected->count++;
    if (!at) return false;
    at += strlen("ONLY=");
    size_t len = strlen(id);
    while (*at && *at != ' ') {
        if (!strncmp(at, id, len) && (at[len] == ',' || at[len] == ' ' || !at[len]))
            return true;
        at = strchr(at, ',');
        if (!at) break;
        at++;
    }
    return false;
}

static int test_code_guide_handoff_family(void)
{
    int failures = 0;
    TEST("code.guide selects the full lint family for the handoff") {
        char cwd[512];
        struct zcl_command_reply reply;
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        cg_guide_paths(cwd, "docs/agent/HANDOFF.md", &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *next = json_get(&reply.data, "next");
        const char *cmd = json_get_str(json_at(next, 0));
        ASSERT(cmd && strstr(cmd, "t-fast-exact ONLY="));
        ASSERT(strstr(cmd, "test_make_lint_gates_shard_04"));
        struct cg_expected_family family = {cmd, 0};
        ASSERT(zcl_test_group_family_expand("make_lint_gates", cg_expected_family_member, &family));
        ASSERT(family.count > 1);
        size_t emitted = 1;
        const char *ids = strstr(cmd, "ONLY=") + strlen("ONLY=");
        for (; *ids && *ids != ' '; ids++)
            if (*ids == ',') emitted++;
        ASSERT_EQ(emitted, family.count);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_revision_and_failures(void)
{
    int failures = 0;
    TEST("guide pins HEAD and reports only routed revision-unbound failures") {
        char cwd[512];
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        struct zcl_command_reply reply;
        cg_guide_paths(cwd, "tools/command/native_code_brief.c", &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *revision = json_get_str(json_get(&reply.data, "source_revision"));
        ASSERT(revision && strlen(revision) == 40);
        ASSERT(json_get(&reply.data, "previous_failure") != NULL);
        zcl_command_reply_free(&reply);

        char root[512];
        ASSERT(test_mkdtemp(root, sizeof root, "guide_revision_failure"));
        ASSERT(ci_impact_mk_write(root, "AGENTS.md", "Rules:\n- Keep fixture evidence exact.\n"));
        ASSERT(ci_impact_mk_write(root, ".cache/test-timing/last-run.json",
            "{\"groups\":[{\"name\":\"code_impact\",\"rc\":1},"
            "{\"name\":\"unrelated_group\",\"rc\":1}]}"));
        cg_guide_paths(root, "tools/command/native_code_brief.c", &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_bool(json_get(&reply.data, "source_revision_unavailable")), true);
        const struct json_value *failure = json_get(&reply.data, "previous_failure");
        ASSERT(failure && failure->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(failure, "status")), "recorded");
        ASSERT_STR_EQ(json_get_str(json_get(failure, "revision_binding")), "unbound_last_run");
        const struct json_value *groups = json_get(failure, "failed_groups");
        ASSERT(groups && groups->type == JSON_ARR);
        ASSERT_EQ(json_size(groups), 1u);
        ASSERT_STR_EQ(json_get_str(json_at(groups, 0)), "code_impact");
        zcl_command_reply_free(&reply);
        ASSERT_EQ(test_rm_rf_recursive(root), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_long_cost(void)
{
    int failures = 0;
    TEST("guide cost command preserves a long path with spaces and a quote") {
        char cwd[512], stem[181], path[256], command[1100];
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        memset(stem, 'a', sizeof(stem) - 1);
        stem[sizeof(stem) - 1] = '\0';
        ASSERT(snprintf(path, sizeof path, "notes/%s report's notes.txt", stem) > 0);
        ASSERT(snprintf(command, sizeof command, "build/bin/z23 code cost 'notes/%s report'\\''s notes.txt'", stem) > 0);
        struct zcl_command_reply guide;
        cg_guide_paths(cwd, path, &guide);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *next = json_get(&guide.data, "next");
        ASSERT_STR_EQ(json_get_str(json_at(next, 0)), command);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path", path));
        struct zcl_command_context ctx = {.source_root = cwd};
        struct zcl_command_request request = {.input = &input, .context = &ctx};
        struct zcl_command_reply cost;
        zcl_command_reply_init(&cost, "zcl.test.code_cost.v1");
        zcl_native_handle_code_cost(&request, &cost);
        ASSERT_EQ(cost.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&cost.data, "path")), path);
        zcl_command_reply_free(&cost);
        json_free(&input);
        zcl_command_reply_free(&guide);
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths", path));
        ASSERT(json_push_kv_int(&input, "budget", 256));
        zcl_command_reply_init(&guide, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &guide);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_write(&guide.data, NULL, 0) <= 256);
        next = json_get(&guide.data, "next");
        if (json_size(next))
            ASSERT_STR_EQ(json_get_str(json_at(next, 0)), command);
        else {
            const struct json_value *cut = json_get(&guide.data, "cut");
            bool cut_next = false;
            for (size_t i = 0; i < json_size(cut); i++)
                if (strcmp(json_get_str(json_at(cut, i)), "next") == 0)
                    cut_next = true;
            ASSERT(cut_next);
        }
        zcl_command_reply_free(&guide);
        json_free(&input);
        cg_guide_paths(cwd, "--notes.txt", &guide);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&guide.data, "next"), 0)),
                      "build/bin/z23 code cost --path=--notes.txt");
        zcl_command_reply_free(&guide);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_raw_free_next(void)
{
    int failures = 0;
    TEST("guide names the raw frees a handler file still pins") {
        char dir[4096];
        struct zcl_command_reply guide;
        static const char *const cases[][2] = {
            { "tools/command/pinned.c",
              "git grep -n -E '(^|[^A-Za-z0-9_.])free[[:space:]]*\\(' -- tools/command/pinned.c"
              "  # 3 raw frees pinned (check-hardening-ratchet raw-free: shrink only)" },
            { "tools/command/clean.c", NULL },
            { "tools/command/unpinned.c", NULL },
            { "tools/lint/lintc/gate_hardening_ratchet.c", NULL },
            { "engine/modules/kernel/src/command_registry.c", NULL },
        };
        ASSERT(test_mkdtemp(dir, sizeof dir, "guide_raw_free"));
        ASSERT(ci_impact_mk_write(dir, "tools/lint/hardening_ratchet_baseline.txt",
                                  "# generated\nraw-free tools/command/pinned.c 3\n"
                                  "raw-free tools/command/clean.c 0\n"));
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            cg_guide_paths(dir, cases[i][0], &guide);
            ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
            const struct json_value *next = json_get(&guide.data, "next");
            bool found = false;
            for (size_t j = 0; j < json_size(next); j++) {
                const char *cmd = json_get_str(json_at(next, j));
                if (strncmp(cmd, "git grep -n -E", 14) != 0) continue;
                found = true;
                if (cases[i][1]) ASSERT_STR_EQ(cmd, cases[i][1]);
            }
            ASSERT(found == (cases[i][1] != NULL));
            zcl_command_reply_free(&guide);
        }
        ASSERT_EQ(test_rm_rf_recursive(dir), 0);
        PASS();
    } _test_next:;
    return failures;
}

void zcl_code_brief_test_render_fault(const char *label, unsigned nth, unsigned after);

static int test_code_guide_render_fault(void)
{
    int failures = 0;
    TEST("guide refuses an allocation failure while building the brief") {
        char cwd[512];
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        struct zcl_command_reply reply;
        zcl_code_brief_test_render_fault("json_children", 1, 0);
        cg_guide_paths(cwd, "tests/harness/src/test_code_impact.c", &reply);
        bool fired = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(fired);
        ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(reply.error.code, "CODE_GUIDE_ALLOC");
        ASSERT(json_is_null(&reply.data));
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static bool ci_guide_render_fault(const char *root, const char *label,
                                  unsigned after, int budget)
{
    size_t live = json_test_live_blocks();
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "paths", "unknown_fixture.c") &&
              json_push_kv_int(&input, "budget", budget);
    struct zcl_command_context ctx = {.source_root = root};
    struct zcl_command_request request = {.input = &input, .context = &ctx};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.code_guide.v1");
    if (ok) {
        zcl_code_brief_test_render_fault(label, 1, after);
        zcl_native_handle_code_guide(&request, &reply);
        bool fired = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ok = fired && reply.exit_code != ZCL_COMMAND_EXIT_OK &&
             strcmp(reply.error.code, "CODE_GUIDE_ALLOC") == 0 &&
             json_is_null(&reply.data);
    }
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok && json_test_live_blocks() == live;
}

static int test_code_guide_render_sweep(void)
{
    int failures = 0;
    TEST("guide retires partial JSON for nested, next and reduction faults") {
        const char *labels[] = {"json_children", "json_keys", "json_copy_children",
                                "json_copy_keys", "json_copy_str", "json_set_str",
                                "json_push_kv_key"};
        char root[512];
        ASSERT(test_mkdtemp(root, sizeof root, "guide_render_fault"));
        ASSERT(ci_impact_mk_write(root, "AGENTS.md",
            "# Fixture\n\nRules:\n"
            "- A long first rule for the bounded guide fixture; it names an ordinary editing instruction and its intended owner.\n"
            "- A long second rule for the bounded guide fixture; it describes another ordinary editing instruction for the owner.\n"
            "- A long third rule for the bounded guide fixture; it describes the checks and evidence normally provided to the owner.\n"));
        for (size_t k = 0; k < sizeof(labels) / sizeof(labels[0]); k++)
            ASSERT(ci_guide_render_fault(root, labels[k], 0, 8192));
        ASSERT(ci_guide_render_fault(root, "json_copy_children", 2, 8192));
        ASSERT(ci_guide_render_fault(root, "json_children", 1, 256));
        ASSERT_EQ(test_rm_rf_recursive(root), 0);
        PASS();
    } _test_next:;
    return failures;
}

bool zcl_code_brief_test_collect_lessons(const struct json_value *entries,
                                          const char *prior_error, int64_t now,
                                          struct json_value *data);

static int test_code_guide_lesson_provenance(void)
{
    int failures = 0;
    TEST("guide retains valid lesson provenance when a later copy fails") {
        const char *text = "["
            "{\"slug\":\"first\",\"author_role\":true,\"updated\":\"3\",\"summary\":\"First lesson\",\"matched\":[\"summary\"]},"
            "{\"slug\":\"second\",\"author_role\":true,\"updated\":\"2\",\"summary\":\"Second lesson\",\"matched\":[\"rule\"]},"
            "{\"slug\":\"third\",\"author_role\":true,\"updated\":\"1\",\"summary\":\"Third lesson\"}]";
        struct json_value entries;
        json_init(&entries);
        ASSERT(json_read(&entries, text, strlen(text)));
        {
            struct json_value data;
            size_t live = json_test_live_blocks();
            json_init(&data);
            json_set_object(&data);
            ASSERT(zcl_code_brief_test_collect_lessons(&entries, NULL, 0, &data));
            const struct json_value *normal = json_get(&data, "lessons");
            ASSERT_EQ(json_size(normal), 3u);
            ASSERT_STR_EQ(json_get_str(json_at(json_get(json_at(normal, 0), "matched"), 0)), "summary");
            ASSERT_EQ(json_size(json_get(json_at(normal, 2), "matched")), 0u);
            ASSERT(json_get(&data, "lessons_unavailable") == NULL);
            json_free(&data);
            ASSERT_EQ(json_test_live_blocks(), live);
            json_init(&data);
            json_set_object(&data);
            zcl_alloc_fault_fail_nth("json_copy_children", 2);
            bool ok = zcl_code_brief_test_collect_lessons(&entries, NULL, 0, &data);
            bool fired = zcl_alloc_fault_armed_label() == NULL;
            zcl_alloc_fault_clear();
            ASSERT(ok && fired);
            const struct json_value *lessons = json_get(&data, "lessons");
            ASSERT_EQ(json_size(lessons), 1u);
            ASSERT_STR_EQ(json_get_str(json_get(json_at(lessons, 0), "slug")), "first");
            ASSERT_STR_EQ(json_get_str(json_at(json_get(json_at(lessons, 0), "matched"), 0)), "summary");
            ASSERT_STR_EQ(json_get_str(json_get(&data, "lessons_unavailable")), "WIKI_UNAVAILABLE");
            json_free(&data);
            ASSERT_EQ(json_test_live_blocks(), live);
        }
        struct json_value partial;
        json_init(&partial);
        json_set_object(&partial);
        ASSERT(zcl_code_brief_test_collect_lessons(&entries, "WIKI_DEADLINE", 0, &partial));
        ASSERT_EQ(json_size(json_get(&partial, "lessons")), 3u);
        ASSERT_STR_EQ(json_get_str(json_get(&partial, "lessons_unavailable")), "WIKI_DEADLINE");
        json_free(&partial);
        json_init(&partial);
        json_set_object(&partial);
        zcl_alloc_fault_fail_nth("json_copy_children", 2);
        bool partial_ok = zcl_code_brief_test_collect_lessons(&entries, "WIKI_DEADLINE", 0, &partial);
        bool partial_fired = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(partial_ok && partial_fired);
        ASSERT_EQ(json_size(json_get(&partial, "lessons")), 1u);
        ASSERT_STR_EQ(json_get_str(json_get(&partial, "lessons_unavailable")), "WIKI_DEADLINE");
        json_free(&partial);
        json_free(&entries);
        PASS();
    } _test_next:;
    return failures;
}

int cgl_run_cases(void);

static int test_code_guide_lesson_cap(void)
{
    int failures = 0;
    TEST("lesson collection keeps dedupe and cap behavior") {
        const char *text = "["
            "{\"slug\":\"a\",\"author_role\":true,\"summary\":\"A\"},"
            "{\"slug\":\"a\",\"author_role\":true,\"summary\":\"duplicate\"},"
            "{\"slug\":\"\",\"author_role\":true,\"summary\":\"invalid\"},"
            "{\"slug\":\"b\",\"author_role\":true,\"summary\":\"B\"},"
            "{\"slug\":\"c\",\"author_role\":true,\"summary\":\"C\"},"
            "{\"slug\":\"d\",\"author_role\":true,\"summary\":\"D\"},"
            "{\"slug\":\"e\",\"author_role\":true,\"summary\":\"E\"},"
            "{\"slug\":\"f\",\"author_role\":true,\"summary\":\"F\"}]";
        struct json_value entries;
        json_init(&entries);
        ASSERT(json_read(&entries, text, strlen(text)));
        {
            struct json_value data;
            json_init(&data);
            json_set_object(&data);
            ASSERT(zcl_code_brief_test_collect_lessons(&entries, NULL, 0, &data));
            ASSERT_EQ(json_size(json_get(&data, "lessons")), 3u);
            ASSERT(json_get_bool(json_get(&data, "lessons_capped")));
            ASSERT(json_get(&data, "lessons_unavailable") == NULL);
            json_free(&data);
        }
        json_free(&entries);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide(void)
{
    int failures = 0;
    TEST("code.guide names the inner loop and refuses extra input") {
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        struct zcl_command_request request;
        memset(&request, 0, sizeof(request));
        request.input = &input;
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "start_command")),
                      "z23 code impact <file.c>") == 0);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "lint_command")),
                      "make lint-fast") == 0);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "push_command")),
                      "build/bin/z23-dev dev land submit --worktree=$PWD --note=STABLE_TRAIN_NAME") == 0);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "push_note")),
                      "unique train name; reuse it across retries") != NULL);
        ASSERT(strcmp(json_get_str(json_get(&reply.data,
                                             "legacy_parity_command")),
                      "make pre-push-ci") == 0);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "never")),
                      "test_zcl") != NULL);
        zcl_command_reply_free(&reply);
        json_free(&input);

        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path", "x.c"));
        memset(&request, 0, sizeof(request));
        request.input = &input;
        zcl_command_reply_init(&reply, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "BAD_CODE_GUIDE_INPUT");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_paths(void)
{
    int failures = 0;
    TEST("code.guide accepts trailing slashes and under-root absolute paths only") {
        char cwd[512], abs[512];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        int n = snprintf(abs, sizeof(abs), "%s/tools/command/native_code_brief.c", cwd);
        ASSERT(n > 0 && (size_t)n < sizeof(abs));
        struct zcl_command_reply reply;

        cg_guide_paths(cwd, "apps/skycombat/", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        const struct json_value *local = json_get(&reply.data, "owners");
        ASSERT(local && json_size(local) == 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(local, 0), "file")),
                      "apps/skycombat/AGENTS.md");
        zcl_command_reply_free(&reply);

        cg_guide_paths(cwd, "tests/harness/src/", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);

        cg_guide_paths(cwd, abs, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        const struct json_value *owners = json_get(&reply.data, "owners");
        ASSERT(owners && json_size(owners) > 0);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(owners, 0), "file")),
                      "tools/AGENTS.md");
        zcl_command_reply_free(&reply);

        char rootslash[520];
        n = snprintf(rootslash, sizeof(rootslash), "%s/", cwd);
        ASSERT(n > 0 && (size_t)n < sizeof(rootslash));
        cg_guide_paths(rootslash, abs, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        zcl_command_reply_free(&reply);

        cg_guide_paths(cwd, "/etc/passwd", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.message, "paths must be under the source root");
        zcl_command_reply_free(&reply);

        cg_guide_paths(cwd, "a/../b", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.message, "paths must not contain .. segments");
        zcl_command_reply_free(&reply);

        cg_guide_paths(cwd, "a//b", &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_INVALID);
        zcl_command_reply_free(&reply);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_route_completeness(void)
{
    int failures = 0;
    TEST("code.tests distinguishes capped groups from a complete small or empty route") {
        const char *paths[] = {"tools/command/native_devagent.c",
                              "tests/harness/src/test_zcode_policy.c",
                              "zz_no_impact_rule_fixture.c"};
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct agent_impact_acc acc = {0};
            bool consensus = false;
            const char *route = zcl_native_code_route_for_path(paths[i], &acc, &consensus);
            struct json_value input;
            json_init(&input);
            json_set_object(&input);
            ASSERT(json_push_kv_str(&input, "path", paths[i]));
            struct zcl_command_request request = {0};
            request.input = &input;
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.code_tests.v1");
            zcl_native_handle_code_tests(&request, &reply);
            ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
            const struct json_value *count = json_get(&reply.data, "test_groups_retained_count");
            const struct json_value *lost = json_get(&reply.data, "test_groups_lost");
            const struct json_value *truncated = json_get(&reply.data, "test_groups_truncated");
            ASSERT(count && count->type == JSON_INT);
            ASSERT(lost && lost->type == JSON_BOOL);
            ASSERT(truncated && truncated->type == JSON_BOOL);
            ASSERT_EQ(json_get_int(count), (int64_t)acc.groups_len);
            ASSERT_EQ(json_get_bool(lost), acc.groups_lost);
            const struct json_value *groups = json_get(&reply.data, "test_groups");
            ASSERT_EQ(json_size(groups), acc.groups_len < 12 ? acc.groups_len : 12);
            ASSERT_EQ(json_get_bool(truncated), acc.groups_len > 12 || acc.groups_lost);
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "route")), route);
            ASSERT_EQ(json_get_bool(json_get(&reply.data, "consensus_risk")), consensus);
            for (size_t g = 0; g < json_size(groups); g++)
                ASSERT_STR_EQ(json_get_str(json_at(groups, g)), acc.groups[g]);
            ASSERT(json_write(&reply.data, NULL, 0) <= ZCL_COMMAND_RESULT_BUDGET);
            if (i == 0)
                ASSERT(acc.groups_len > 12);
            if (i == 2)
                ASSERT_EQ(acc.groups_len, 0u);
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_route_consumer_bounds(void)
{
    int failures = 0;
    TEST("all five shared route consumers retain completeness metadata within reply bounds") {
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        ASSERT(write_ci_impact_fixture());
        const struct {
            void (*handle)(const struct zcl_command_request *, struct zcl_command_reply *);
            const char *key, *value;
        } cases[] = {
            {zcl_native_handle_code_tests, "path", "core/modules/net/src/ci_hub.c"},
            {zcl_native_handle_code_file, "path", "core/modules/net/src/ci_hub.c"},
            {zcl_native_handle_code_impact, "path", "core/modules/net/src/ci_hub.c"},
            {zcl_native_handle_code_room, "path", "core/modules/net/src/ci_hub.c"},
            {zcl_native_handle_code_capsule, "name", "ci_hub_fn"}
        };
        struct zcl_command_context context = {.source_root = CI_IMPACT_FIX};
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct json_value input;
            json_init(&input); json_set_object(&input);
            ASSERT(json_push_kv_str(&input, cases[i].key, cases[i].value));
            struct zcl_command_request request = {.input = &input, .context = &context, .view = "normal"};
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.test.route.v1");
            cases[i].handle(&request, &reply);
            ASSERT(reply.status != ZCL_COMMAND_STATUS_FAILED);
            const struct json_value *count = json_get(&reply.data, "test_groups_retained_count");
            const struct json_value *lost = json_get(&reply.data, "test_groups_lost");
            const struct json_value *truncated = json_get(&reply.data, "test_groups_truncated");
            ASSERT(count && count->type == JSON_INT);
            ASSERT(lost && lost->type == JSON_BOOL);
            ASSERT(truncated && truncated->type == JSON_BOOL);
            ASSERT(!json_get_bool(lost));
            ASSERT(!json_get_bool(truncated));
            ASSERT_EQ(json_get_int(count), (int64_t)json_size(json_get(&reply.data, "test_groups")));
            ASSERT(json_write(&reply.data, NULL, 0) <= ZCL_COMMAND_RESULT_BUDGET);
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        TEST_DISCARD(system("rm -rf " CI_IMPACT_FIX));
        PASS();
    } _test_next:;
    return failures;
}

static bool impact_has_group(const struct agent_impact_acc *acc, const char *group)
{
    for (size_t i = 0; i < acc->groups_len; i++)
        if (strcmp(acc->groups[i], group) == 0)
            return true;
    return false;
}

static int test_registration_gate_impact(void)
{
    int failures = 0;
    TEST("test-registration gate source selects the test runner proofs") {
        struct agent_impact_acc acc = {0};
        ASSERT(agent_impact_apply_shared_rules("tools/lint/lintc/gate_test_registration.c", &acc));
        ASSERT(impact_has_group(&acc, "test_group_selector"));
        ASSERT(impact_has_group(&acc, "test_test_group_selector"));
        ASSERT(impact_has_group(&acc, "boot_shutdown_marker"));
        ASSERT(impact_has_group(&acc, "make_lint_gates"));
        ASSERT(!acc.groups_lost);
        PASS();
    } _test_next:;
    return failures;
}

/* test_mcp_serve asserts the code.guide brief over the wire; the brief is
 * composed by these units, so each must select the MCP group. Land rows 3279
 * and 3284 failed in test_mcp_serve because the commit that reworded the
 * brief changed only these files and the proof never selected the group. */
static int test_code_brief_selects_mcp_serve(void)
{
    static const char *const brief_units[] = {
        "tools/command/native_code_brief.c",
        "tools/command/native_code_brief.h",
        "tools/command/native_code_guide_command.c",
    };
    int failures = 0;
    TEST("code.guide brief sources select the MCP serve proof") {
        for (size_t i = 0; i < sizeof(brief_units) / sizeof(brief_units[0]); i++) {
            struct agent_impact_acc acc = {0};
            ASSERT(agent_impact_apply_shared_rules(brief_units[i], &acc));
            ASSERT(impact_has_group(&acc, "mcp_serve"));
            ASSERT(impact_has_group(&acc, "code_impact"));
            ASSERT(!acc.groups_lost);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* The lander writes an objectives snapshot checked against the catalog tables
 * (test_dev_land_merge_replay), so those tables select the dev_land proof. */
static int test_objectives_catalog_selects_dev_land(void)
{
    static const char *const catalog_units[] = {
        "engine/composition/objectives.def",
        "engine/composition/objective_work.def",
        "tools/command/native_fleet_objectives_read.c",
    };
    int failures = 0;
    TEST("objectives catalog sources select the dev_land proof") {
        for (size_t i = 0; i < sizeof(catalog_units) / sizeof(catalog_units[0]); i++) {
            struct agent_impact_acc acc = {0};
            ASSERT(agent_impact_apply_shared_rules(catalog_units[i], &acc));
            ASSERT(impact_has_group(&acc, "dev_land"));
            ASSERT(!acc.groups_lost);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Every command table (every .def under engine/composition/commands, including the
 * telemetry subtree) declares command inputs that test_command_input_bounds
 * pins, so any table change selects that group with the registry catalog. */
static int test_command_table_selects_input_bounds(void)
{
    static const char *const table_units[] = {
        "engine/composition/commands/dev.def",
        "engine/composition/commands/telemetry/root.def",
    };
    int failures = 0;
    TEST("command table sources select the input-bounds proof") {
        for (size_t i = 0; i < sizeof(table_units) / sizeof(table_units[0]); i++) {
            struct agent_impact_acc acc = {0};
            ASSERT(agent_impact_apply_shared_rules(table_units[i], &acc));
            ASSERT(impact_has_group(&acc, "command_input_bounds"));
            ASSERT(impact_has_group(&acc, "command_registry_catalog"));
            ASSERT(!acc.groups_lost);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_devagent_routes(void)
{
    int failures = 0;
    TEST("code routes prioritize devagent leaf proofs while retaining the complete shared-rule union") {
        static const struct { const char *file, *group, *extra; } cases[] = {
            {"native_devagent.c", "devagent_surface", "command_input_bounds"},
            {"native_devagent_situation.c", "devagent_situation", "command_input_bounds"},
            {"native_devagent_usage.c", "devagent_outcomes", ""},
            {"native_devagent_reviewscore.c", "devagent_reviewscore", ""},
            {"native_devagent_rules.c", "devagent_rules", "command_input_bounds"},
            {"native_devagent_start.c", "devagent_start", "command_input_bounds"},
            {"native_devagent_claim.c", "devagent_claim", "command_input_bounds"},
            {"native_devagent_done.c", "devagent_done", "command_input_bounds"},
            {"native_devagent_triage.c", "devagent_triage", "command_input_bounds"},
            {"native_devagent_ceiling.c", "devagent_ceiling", "command_input_bounds"},
            {"native_devagent_pace.c", "devagent_pace", "command_input_bounds"},
            {"native_devagent_ticketkey.c", "devagent_ticketkey", "command_input_bounds"}
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char path[160];
            snprintf(path, sizeof(path), "tools/command/%s", cases[i].file);
            struct agent_impact_acc actual = {0}, shared = {0}, expected = {0};
            bool consensus = false;
            const char *route = zcl_native_code_route_for_path(path, &actual, &consensus);
            ASSERT(!consensus);
            ASSERT_STR_EQ(route, cases[i].group);
            agent_impact_add_group_list(&expected, "make_lint_gates command_input_bounds command_registry_catalog native_api_contract command_handler_snapshot hotswap_module dev_platform");
            agent_impact_add_group(&expected, cases[i].group);
            agent_impact_add_group_list(&expected, cases[i].extra);
            ASSERT(agent_impact_apply_shared_rules(path, &shared));
            ASSERT_EQ(shared.groups_len, expected.groups_len);
            ASSERT(!shared.groups_lost);
            ASSERT(!actual.groups_lost);
            /* Name-reference routes may add groups; the authoritative shared
             * rule union is exact and every member must survive routing. */
            for (size_t g = 0; g < expected.groups_len; g++) {
                ASSERT(impact_has_group(&shared, expected.groups[g]));
                ASSERT(impact_has_group(&actual, expected.groups[g]));
            }
        }
        struct agent_impact_acc acc;
        bool consensus = false;
        ASSERT_STR_EQ(zcl_native_code_route_for_path("tests/harness/src/test_devagent_claim.c", &acc, &consensus), "devagent_claim");
        ASSERT_STR_EQ(zcl_native_code_route_for_path("tools/command/native_command.c", &acc, &consensus), "make_lint_gates");
        ASSERT_STR_EQ(zcl_native_code_route_for_path("core/modules/crypto/src/sha256.c", &acc, &consensus), "consensus_parity");
        ASSERT(consensus);
        PASS();
    } _test_next:;
    return failures;
}

/* Test each bounded alternative independently of the lookup index. The
 * literal presentation excludes even globs matching the input verbatim. */
static bool ci_reference_pattern(const char *path, const char *patterns,
                                 bool literal_only)
{
    if (!path || !path[0]) return false;
    for (const char *p = patterns; *p;) {
        const char *bar = strchr(p, '|');
        size_t len = bar ? (size_t)(bar - p) : strlen(p);
        char pattern[256];
        if (len && len < sizeof(pattern)) {
            memcpy(pattern, p, len);
            pattern[len] = 0;
            if (literal_only) {
                if (!strpbrk(pattern, "*?[\\") && !strcmp(pattern, path))
                    return true;
            } else if (platform_glob_match(pattern, path, false)) {
                return true;
            }
        }
        if (!bar) break;
        p = bar + 1;
    }
    return false;
}

static bool ci_reference_rules(const char *path, struct agent_impact_acc *acc,
                               bool literal_only)
{
    bool matched = false;
#define AGENT_IMPACT_RULE(patterns, groups) \
    do { \
        if (ci_reference_pattern(path, (patterns), literal_only)) { \
            if (!acc) return true; \
            agent_impact_add_group_list(acc, (groups)); \
            if (!literal_only) acc->shared_rule_hits++; \
            matched = true; \
        } \
    } while (0);
#include "controllers/agent_impact_rules.def"
#undef AGENT_IMPACT_RULE
    return matched;
}

static bool ci_rule_fold_parity(const char *path, bool literal_only,
                                size_t prefill)
{
    struct agent_impact_acc expected = {0}, actual = {0};
    if (prefill) {
        if (prefill == ZCL_AGENT_IMPACT_MAX_GROUPS - 1)
            expected.shared_rule_hits = actual.shared_rule_hits = 7;
        char group[32];
        for (size_t i = 0; i < prefill; i++) {
            (void)snprintf(group, sizeof(group), "parity_%zu", i);
            agent_impact_add_group(&expected, group);
            agent_impact_add_group(&actual, group);
        }
    }
    bool a = ci_reference_rules(path, &expected, literal_only);
    if (literal_only) {
        agent_impact_collect_literal_groups(path, &actual);
        agent_impact_collect_literal_groups(path, NULL);
    } else if (a != agent_impact_apply_shared_rules(path, &actual) ||
               ci_reference_rules(path, NULL, false) !=
               agent_impact_apply_shared_rules(path, NULL)) {
        return false;
    }
    if (actual.shared_rule_hits != expected.shared_rule_hits ||
        actual.groups_len != expected.groups_len ||
        actual.groups_lost != expected.groups_lost) return false;
    for (size_t i = 0; i < actual.groups_len; i++)
        if (strcmp(actual.groups[i], expected.groups[i])) return false;
    return true;
}

static int test_code_rule_prefix_parity(void)
{
    int failures = 0;
    TEST("code impact: shared and literal rules preserve ordered reference folds") {
        const char *paths[] = {NULL, "", "t", "tools", "tools/", "Tools/command/native_devagent_claim.c",
            "zz_no_rule.c", "tools/command/native_devagent_claim.c",
            /* One rule matches twice. Other files have several literal and
             * glob owners with overlapping groups in different orders. */
            "engine/controllers/src/api_controller_internal.h",
            "cognition/modules/codeindex/src/codeindex_build.c",
            "engine/modules/chainlog/src/*.c",
            "tools/command/native_devagent_claim.c.extra", "tools/command/native_code_command.c",
            "tests/harness/src/test_devagent_claim.c", "tests/harness/src/test_zcode_policy.c",
            "engine/composition/src/boot_services.c", "engine/modules/chainlog/src/nested/fixture.c",
            "cognition/controllers/src/agent_impact_rules.c", "platform/modules/fdt/nested/file.c",
            "tests/fixtures/lab/rev_cases.json", "core/modules/validation/src/fixture.c",
            "docs/README.md", "tools/command/native_fleet_triggers_extra.c"};
        for (size_t i = 0; i < sizeof(paths)/sizeof(paths[0]); i++) {
            const size_t cap = ZCL_AGENT_IMPACT_MAX_GROUPS;
            ASSERT(ci_rule_fold_parity(paths[i], false, 0));
            ASSERT(ci_rule_fold_parity(paths[i], false, cap - 1));
            ASSERT(ci_rule_fold_parity(paths[i], false, cap));
            ASSERT(ci_rule_fold_parity(paths[i], true, 0));
            ASSERT(ci_rule_fold_parity(paths[i], true, cap - 1));
            ASSERT(ci_rule_fold_parity(paths[i], true, cap));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_impact_rule_predicate(void)
{
    int failures = 0;
    TEST("code_impact: owner predicate preserves all accumulated proof groups") {
        static const struct {
            const char *path;
            size_t hits;
            size_t group_count;
            const char *groups[9];
        } cases[] = {
            {"tests/harness/include/test/plugin_host_node_fixture.h", 1, 3,
             {"plugin_package", "plugin_run_hostcall", "make_lint_gates"}},
            {"engine/composition/goals.def", 1, 2,
             {"fleet_goals", "make_lint_gates"}},
            {"tests/fixtures/lab/rev_cases.json", 1, 9,
             {"lab", "lab_case_members", "lab_diff_context", "lab_promote", "lab_live",
              "plugin_journey", "command_registry_catalog", "native_api_contract",
              "lab_check"}},
            {"tests/fixtures/z23wallet/rpc/node_blocks/_script.tsv", 1, 4,
             {"z23wallet", "z23wallet_send", "z23wallet_activity", "make_lint_gates"}},
            {"platform/adapters/outbound/persistence/src/hodl_history_sqlite.c", 1, 2,
             {"hodl_history_port", "make_lint_gates"}},
            {"tests/harness/src/test_zcode_policy.c", 1, 1,
             {"zcode_policy"}},
            {"engine/modules/chainlog/src/chainlog.c", 2, 3,
             {"chainlog", "dev_platform", "make_lint_gates"}},
            {"engine/modules/chainlog/src/nested/fixture.c", 2, 3,
             {"chainlog", "dev_platform", "make_lint_gates"}},
            {"tests/harness/src/test_muse_session.c", 1, 4,
             {"devagent_muse_run", "muse_session", "devagent_worker", "make_lint_gates"}},
            {"tests/harness/src/test_mesh_terminal_hub.c", 1, 2,
             {"mesh_terminal_hub", "make_lint_gates"}},
            {"cognition/modules/session/src/mesh_terminal_hub_server.c", 1, 2,
             {"mesh_terminal_hub", "make_lint_gates"}},
            {"zz_no_impact_rule_fixture.c", 0, 0, {NULL}},
            {"tests/harness/src/test_zcode_policy.c.extra", 0, 0, {NULL}},
            {"tests/harness/src/test_ZCODE_policy.c", 0, 0, {NULL}},
            {"", 0, 0, {NULL}},
            {NULL, 0, 0, {NULL}},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct agent_impact_acc acc = {0};
            bool matched = agent_impact_apply_shared_rules(cases[i].path, &acc);
            ASSERT(matched == (cases[i].hits > 0));
            ASSERT(agent_impact_apply_shared_rules(cases[i].path, NULL) == matched);
            ASSERT_EQ(acc.shared_rule_hits, cases[i].hits);
            ASSERT_EQ(acc.groups_len, cases[i].group_count);
            for (size_t g = 0; g < acc.groups_len; g++)
                ASSERT_STR_EQ(acc.groups[g], cases[i].groups[g]);
        }
        /* A cursor-model change must re-prove the condition that refuses
         * legacy state and names the explicit operator recovery. */
        struct agent_impact_acc oprindex = {0};
        ASSERT(agent_impact_apply_shared_rules(
            "engine/models/src/op_return_index.c", &oprindex));
        ASSERT(!oprindex.groups_lost);
        bool legacy_state_selected = false;
        for (size_t g = 0; g < oprindex.groups_len; g++)
            legacy_state_selected = legacy_state_selected ||
                strcmp(oprindex.groups[g], "op_return_index_legacy_state") == 0;
        ASSERT(legacy_state_selected);
        PASS();
    } _test_next:;
    return failures;
}

/* A depfile that is incomplete, stale, or missing a prerequisite must not
 * be answered as a complete narrow impact. An in-tree quoted include it omits
 * is an added edge instead. The clean control stays complete, and the three
 * compile-scope refusals still fire. */
#define CI_NARROW_FIX "test-tmp/code_impact_narrow"

static bool ci_narrow_dim(const char *root, const char *path,
                          char *dim, size_t cap, long long *count)
{
    struct zcl_command_reply reply;
    ci_impact_call(path, root, &reply);
    const char *got = json_get_str(json_get(&reply.data, "include_dimension"));
    snprintf(dim, cap, "%s", got ? got : "");
    *count = json_get_int(json_get(&reply.data, "include_dependent_count"));
    bool ok = reply.exit_code == ZCL_COMMAND_EXIT_OK;
    zcl_command_reply_free(&reply);
    return ok;
}

static bool ci_narrow_base(const char *dir, const char *src, const char *dep)
{
    return ci_impact_mk_write(dir, "core/modules/net/include/net/real.h",
                              "int ci_narrow_real(void);\n") &&
           ci_impact_mk_write(dir, "core/modules/net/src/narrow.c", src) &&
           ci_impact_mk_write(dir, "build/obj/narrow.d", dep);
}

static void ci_narrow_touch_rel(const char *dir, const char *rel, int delta)
{
    char dep[512], path[512];
    struct stat st;
    snprintf(dep, sizeof dep, "%s/build/obj/narrow.d", dir);
    snprintf(path, sizeof path, "%s/%s", dir, rel);
    if (stat(dep, &st) != 0)
        return;
    struct utimbuf times;
    times.actime = st.st_mtime + delta;
    times.modtime = st.st_mtime + delta;
    (void)utime(path, &times);
}

static int ci_narrow_one(const char *name, const char *src, const char *dep,
                         const char *query, bool expect_complete)
{
    int failures = 0;
    char dir[256];
    snprintf(dir, sizeof dir, CI_NARROW_FIX "/%s", name);
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    bool ready = true;
    if (strcmp(name, "quoted") == 0)
        ready = ci_impact_mk_write(dir, "core/modules/net/include/net/extra.h",
                                   "int ci_narrow_extra(void);\n");
    ready = ready && ci_narrow_base(dir, src, dep);
    if (strcmp(name, "changed") == 0)
        ready = ready && ci_impact_mk_write(
            dir, "core/modules/net/include/net/extra.h",
            "int ci_narrow_extra(void);\n");
    if (strcmp(name, "stale") == 0)
        ci_narrow_touch_rel(dir, "core/modules/net/src/narrow.c", 5);
    if (strcmp(name, "stale-header") == 0)
        ci_narrow_touch_rel(dir, "core/modules/net/include/net/real.h", 5);
    char dim[64] = "";
    long long count = -1;
    bool ok = ready && ci_narrow_dim(dir, query, dim, sizeof dim, &count);
    printf("invariant=unsafe_narrow_include_dimension case=%s "
           "include_dimension=%s include_dependent_count=%lld ok=%d\n",
           name, dim, count, ok ? 1 : 0);
    TEST("code_impact: depfile evidence cannot yield an unsafe narrow impact") {
        ASSERT(ok);
        if (expect_complete)
            ASSERT(strcmp(dim, "complete") == 0 && count >= 1);
        else
            ASSERT(strcmp(dim, "complete") != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_impact_unsafe_narrow(void)
{
    static const char *const src_plain =
        "/* narrow */\n#include \"net/real.h\"\nint ci_narrow(void){return 1;}\n";
    static const char *const dep_clean =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h\n";
    static const char *const dep_missing =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h "
        "core/modules/net/include/net/missing.h\n";
    static const char *const dep_incomplete =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h";
    static const char *const src_changed =
        "/* narrow */\n#include \"net/real.h\"\n"
        "#include \"core/modules/net/include/net/extra.h\"\n"
        "int ci_narrow(void){return 1;}\n";
    static const char *const src_quoted =
        "/* narrow */\n#include \"net/real.h\"\n"
        "#include \"net/extra.h\"\n"
        "int ci_narrow(void){return 1;}\n";
    int failures = 0;
    failures += ci_narrow_one("clean", src_plain, dep_clean,
                              "core/modules/net/include/net/real.h", true);
    failures += ci_narrow_one("missing", src_plain, dep_missing,
                              "core/modules/net/include/net/missing.h", false);
    failures += ci_narrow_one("incomplete", src_plain, dep_incomplete,
                              "core/modules/net/include/net/real.h", false);
    failures += ci_narrow_one("stale", src_plain, dep_clean,
                              "core/modules/net/include/net/real.h", false);
    failures += ci_narrow_one("changed", src_changed, dep_clean,
                              "core/modules/net/include/net/extra.h", true);
    failures += ci_narrow_one("quoted", src_quoted, dep_clean,
                              "core/modules/net/include/net/real.h", true);
    failures += ci_narrow_one("stale-header", src_plain, dep_clean,
                              "core/modules/net/include/net/real.h", false);
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    return failures;
}

/* A narrow-unsafe include graph names WHICH rule made it unsafe and on WHICH
 * file, so a closure-truncated refusal is diagnosed from evidence. The first
 * cause in the sorted scan is kept; a clean graph names none. */
/* A failed candidate that added a translation unit can leave its object and
 * depfile behind in a shared build epoch. `foreign` is such a depfile, written
 * beside the live one: its unit is absent from this tree, so it is not part
 * of this tree's include graph and must name no cause of its own. */
#define CI_FOREIGN_DEP "build/obj/a/tools/dev/verify_attest.d"

static int ci_unsafe_cause_run(const char *name, const char *dep,
                               const char *touch, const char *foreign,
                               const char *want)
{
    static const char *const src =
        "/* narrow */\n#include \"net/real.h\"\nint ci_narrow(void){return 1;}\n";
    int failures = 0;
    char dir[256];
    snprintf(dir, sizeof dir, CI_NARROW_FIX "/cause_%s", name);
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    bool ready = ci_narrow_base(dir, src, dep);
    if (ready && foreign)
        ready = ci_impact_mk_write(dir, CI_FOREIGN_DEP, foreign);
    if (ready && touch)
        ci_narrow_touch_rel(dir, touch, 5);
    char cause[CODEINDEX_INCLUDE_UNSAFE_CAUSE_MAX] = "unset";
    bool unsafe = false;
    struct codeindex *index = ready ? codeindex_open(dir) : NULL;
    if (index) {
        unsafe = codeindex_include_unsafe_cause(index, cause, sizeof cause);
        codeindex_close(index);
    }
    struct zcl_command_reply reply;
    ci_impact_call("core/modules/net/include/net/real.h", dir, &reply);
    const char *reported = json_get_str(json_get(&reply.data, "include_unsafe_cause"));
    printf("invariant=include_unsafe_cause case=%s unsafe=%d cause=\"%s\" "
           "ok=%d\n", name, unsafe ? 1 : 0, cause, index ? 1 : 0);
    TEST("code_impact: a narrow-unsafe include graph names its first rule and file") {
        ASSERT(index != NULL);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(unsafe == (want[0] != '\0'));
        ASSERT_STR_EQ(cause, want);
        ASSERT(json_get(&reply.data, "include_unsafe_cause") != NULL);
        ASSERT(json_get(&reply.data, "include_unsafe_cause")->type == JSON_STR);
        ASSERT(reported != NULL);
        ASSERT_STR_EQ(reported, want);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    return failures;
}

static int ci_unsafe_cause_one(const char *name, const char *dep,
                               const char *touch, const char *want)
{
    return ci_unsafe_cause_run(name, dep, touch, NULL, want);
}

static int test_code_impact_unsafe_cause(void)
{
    static const char *const dep_clean =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h\n";
    static const char *const dep_missing =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h "
        "core/modules/net/include/net/missing.h\n";
    static const char *const dep_incomplete =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h";
    int failures = 0;
    failures += ci_unsafe_cause_one("clean", dep_clean, NULL, "");
    failures += ci_unsafe_cause_one(
        "missing", dep_missing, NULL,
        "prereq_not_regular build/obj/narrow.d -> "
        "core/modules/net/include/net/missing.h");
    failures += ci_unsafe_cause_one(
        "incomplete", dep_incomplete, NULL,
        "depfile_incomplete build/obj/narrow.d");
    failures += ci_unsafe_cause_one(
        "stale", dep_clean, "core/modules/net/src/narrow.c",
        "prereq_newer_than_depfile build/obj/narrow.d -> "
        "core/modules/net/src/narrow.c");
    /* The foreign unit and a header it listed are both absent. Neither is
     * this tree's evidence, so the clean graph stays clean ... */
    static const char *const dep_foreign =
        "build/obj/a/tools/dev/verify_attest.o: tools/dev/verify_attest.c "
        "core/modules/net/include/net/real.h tools/dev/verify_attest.h\n"
        "tools/dev/verify_attest.h:\n";
    failures += ci_unsafe_cause_run("foreign", dep_clean, NULL, dep_foreign,
                                    "");
    /* ... and a live unit's missing header still refuses, even when the
     * foreign depfile sorts first. */
    failures += ci_unsafe_cause_run(
        "foreign-missing", dep_missing, NULL, dep_foreign,
        "prereq_not_regular build/obj/narrow.d -> "
        "core/modules/net/include/net/missing.h");
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    return failures;
}

/* Two build profiles each leave a depfile for the same unit. A stale one is
 * superseded when the other is fresh; with no fresh partner it still refuses,
 * and its edges are kept either way (the union is never smaller). */
static void ci_prof_mtime(const char *dir, const char *rel, long delta)
{
    char path[512];
    struct utimbuf times;
    snprintf(path, sizeof path, "%s/%s", dir, rel);
    times.actime = 1700000000L + delta;
    times.modtime = 1700000000L + delta;
    (void)utime(path, &times);
}

/* a_dep/b_dep NULL: that profile has no depfile. Deltas are against the
 * source and header mtime; a negative delta makes that depfile stale. */
static int ci_prof_case(const char *name, const char *a_path,
                        const char *a_dep, long a_delta, const char *b_path,
                        const char *b_dep, long b_delta, const char *want,
                        const char *query)
{
    static const char *const src =
        "/* narrow */\n#include \"net/real.h\"\nint ci_narrow(void){return 1;}\n";
    int failures = 0;
    char dir[256];
    snprintf(dir, sizeof dir, CI_NARROW_FIX "/prof_%s", name);
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    bool ready = ci_impact_mk_write(dir, "core/modules/net/include/net/extra.h",
                                    "int ci_narrow_extra(void);\n") &&
                 ci_impact_mk_write(dir, "core/modules/net/include/net/real.h",
                                    "int ci_narrow_real(void);\n") &&
                 ci_impact_mk_write(dir, "core/modules/net/src/narrow.c", src) &&
                 ci_impact_mk_write(dir, a_path, a_dep);
    if (ready && b_dep)
        ready = ci_impact_mk_write(dir, b_path, b_dep);
    ci_prof_mtime(dir, "core/modules/net/src/narrow.c", 0);
    ci_prof_mtime(dir, "core/modules/net/include/net/real.h", 0);
    ci_prof_mtime(dir, "core/modules/net/include/net/extra.h", 0);
    ci_prof_mtime(dir, a_path, a_delta);
    if (b_dep)
        ci_prof_mtime(dir, b_path, b_delta);
    char cause[CODEINDEX_INCLUDE_UNSAFE_CAUSE_MAX] = "unset";
    bool unsafe = false;
    struct codeindex *index = ready ? codeindex_open(dir) : NULL;
    if (index) {
        unsafe = codeindex_include_unsafe_cause(index, cause, sizeof cause);
        codeindex_close(index);
    }
    char dim[64] = "";
    long long count = -1;
    bool dim_ok = !query || (ready &&
        ci_narrow_dim(dir, query, dim, sizeof dim, &count));
    printf("invariant=stale_depfile_superseded case=%s unsafe=%d "
           "cause=\"%s\" include_dimension=%s count=%lld\n",
           name, unsafe ? 1 : 0, cause, dim, count);
    TEST("code_impact: a stale depfile is superseded only by a fresh one") {
        ASSERT(index != NULL);
        ASSERT(dim_ok);
        ASSERT(unsafe == (want[0] != '\0'));
        ASSERT_STR_EQ(cause, want);
        if (query && !want[0])
            ASSERT(strcmp(dim, "complete") == 0 && count >= 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_impact_stale_profile_depfile(void)
{
    static const char *const dep =
        "build/x/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h\n";
    static const char *const dep_extra =
        "build/x/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h "
        "core/modules/net/include/net/extra.h\n";
    static const char *const refuse =
        "prereq_newer_than_depfile build/obj/narrow.d -> "
        "core/modules/net/src/narrow.c";
    static const char *const real = "core/modules/net/include/net/real.h";
    static const char *const extra = "core/modules/net/include/net/extra.h";
    int failures = 0;
    /* the fresh depfile sorts before the stale one, then after it */
    failures += ci_prof_case("fresh_first", "build/obj/narrow.d", dep, -5,
                             "build/fuzz-obj/narrow.d", dep, 5, "", real);
    failures += ci_prof_case("fresh_last", "build/obj/narrow.d", dep, -5,
                             "build/zz-obj/narrow.d", dep, 5, "", real);
    failures += ci_prof_case("stale_only", "build/obj/narrow.d", dep, -5,
                             NULL, NULL, 0, refuse, real);
    failures += ci_prof_case("both_stale", "build/obj/narrow.d", dep, -5,
                             "build/zz-obj/narrow.d", dep, -3, refuse, real);
    /* the stale depfile alone names extra.h: its edge still counts */
    failures += ci_prof_case("stale_edge", "build/obj/narrow.d", dep_extra,
                             -5, "build/zz-obj/narrow.d", dep, 5, "", extra);
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    return failures;
}

/* HOT_FORK caches depfiles for deleted .resident unity wrappers. They are
 * not the ordinary compiler graph and must not poison a live unit's impact. */
static int test_code_impact_hotfork_cache_scope(void)
{
    int failures = 0;
    const char *dir = CI_NARROW_FIX "/hotfork_cache";
    static const char src[] =
        "#include \"net/real.h\"\nint ci_narrow(void){return 1;}\n";
    static const char dep[] =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h\n";
    static const char stale[] =
        "build/hotswap-fast/x.o: build/hotswap-fast/.resident-gone.c "
        "core/modules/net/include/net/real.h\n";
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    bool ready = ci_narrow_base(dir, src, dep) &&
        ci_impact_mk_write(dir, "build/hotswap-fast/x.hotfork.d", stale) &&
        ci_impact_mk_write(dir, "build/hotswap-fast/y.c.d", stale);
    char dim[64] = "";
    long long count = -1;
    bool ok = ready && ci_narrow_dim(dir,
        "core/modules/net/include/net/real.h", dim, sizeof dim, &count);
    char sibling[64] = "";
    long long sibling_count = -1;
    bool sibling_ok = ok && ci_impact_mk_write(
        dir, "build/hotswap-fast-sibling/live.d", stale) &&
        ci_narrow_dim(dir, "core/modules/net/include/net/real.h",
                      sibling, sizeof sibling, &sibling_count);
    printf("invariant=hotfork_cache_scope include_dimension=%s "
           "dependent_count=%lld sibling=%s/%lld ok=%d\n", dim, count,
           sibling, sibling_count, sibling_ok ? 1 : 0);
    TEST("code_impact: stale HOT_FORK cache does not poison a live depfile") {
        ASSERT(sibling_ok);
        ASSERT(strcmp(dim, "complete") == 0 && count == 1);
        ASSERT(strcmp(sibling, "complete") != 0);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    return failures;
}

/* An inactive quoted include is not listed by the compiler depfile. If its
 * input disappears, the new graph cannot prove that no unit read it. */
static int test_code_impact_deleted_unlisted_input_ext(const char *extension)
{
    int failures = 0;
    static const char dep[] =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h\n";
    char dir[256], header[128], src[256], full[512];
    int a = snprintf(dir, sizeof dir, CI_NARROW_FIX "/deleted_%s", extension);
    int b = snprintf(header, sizeof header,
                     "core/modules/net/include/net/optional.%s", extension);
    int c = snprintf(src, sizeof src,
                     "#include \"net/real.h\"\n#if 0\n"
                     "#include \"net/optional.%s\"\n#endif\n"
                     "int ci_narrow(void){return 1;}\n", extension);
    bool ready = a > 0 && (size_t)a < sizeof dir &&
                 b > 0 && (size_t)b < sizeof header &&
                 c > 0 && (size_t)c < sizeof src &&
                 ci_impact_mk_write(dir, header, "int ci_optional(void);\n") &&
                 ci_narrow_base(dir, src, dep);
    char before[64] = "", after[64] = "";
    long long before_count = -1, after_count = -1;
    bool ok = ready && ci_narrow_dim(dir, header, before, sizeof before,
                                     &before_count);
    int n = snprintf(full, sizeof full, "%s/%s", dir, header);
    ok = ok && n > 0 && (size_t)n < sizeof full && remove(full) == 0 &&
         ci_narrow_dim(dir, header, after, sizeof after, &after_count);
    printf("invariant=deleted_unlisted_header ext=%s before=%s/%lld "
           "after=%s/%lld ok=%d\n", extension, before,
           before_count, after, after_count, ok ? 1 : 0);
    TEST("code_impact: deleted unlisted input cannot claim complete zero readers") {
        ASSERT(ok);
        ASSERT(strcmp(before, "complete") == 0 && before_count == 1);
        ASSERT(strcmp(after, "complete") != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_impact_deleted_unlisted_input(void)
{
    int failures = 0;
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    failures += test_code_impact_deleted_unlisted_input_ext("h");
    failures += test_code_impact_deleted_unlisted_input_ext("def");
    failures += test_code_impact_deleted_unlisted_input_ext("inc");
    failures += test_code_impact_deleted_unlisted_input_ext("txt");
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    return failures;
}

static int test_code_impact_incremental_include(void)
{
    int failures = 0;
    const char *dir = CI_NARROW_FIX "/incremental";
    static const char *const dep =
        "build/obj/narrow.o: core/modules/net/src/narrow.c "
        "core/modules/net/include/net/real.h\n";
    static const char *const src0 =
        "/* narrow */\n#include \"net/real.h\"\nint ci_narrow(void){return 1;}\n";
    static const char *const src1 =
        "/* narrow */\n#include \"net/real.h\"\n#include \"net/extra.h\"\n"
        "int ci_narrow(void){return 2;}\n";
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    bool ready = ci_impact_mk_write(dir, "core/modules/net/include/net/extra.h",
                                    "int ci_narrow_extra(void);\n") &&
                 ci_narrow_base(dir, src0, dep);
    char first[64] = "";
    char second[64] = "";
    long long count = -1;
    bool ok = ready && ci_narrow_dim(dir, "core/modules/net/include/net/real.h",
                                     first, sizeof first, &count);
    ok = ok && ci_impact_mk_write(dir, "core/modules/net/src/narrow.c", src1);
    ci_narrow_touch_rel(dir, "core/modules/net/src/narrow.c", -5);
    ci_narrow_touch_rel(dir, "core/modules/net/include/net/extra.h", -5);
    ok = ok && ci_narrow_dim(dir, "core/modules/net/include/net/real.h",
                             second, sizeof second, &count);
    char added[64] = "";
    long long added_count = -1;
    ok = ok && ci_narrow_dim(dir, "core/modules/net/include/net/extra.h",
                             added, sizeof added, &added_count);
    printf("invariant=unsafe_narrow_include_dimension case=incremental "
           "include_dimension=%s then %s added=%s/%lld ok=%d\n",
           first, second, added, added_count, ok ? 1 : 0);
    TEST("code_impact: a later include change is rebuilt into a complete narrow impact") {
        ASSERT(ok);
        ASSERT(strcmp(first, "complete") == 0);
        ASSERT(strcmp(second, "complete") == 0);
        ASSERT(strcmp(added, "complete") == 0 && added_count >= 1);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_NARROW_FIX));
    return failures;
}

static int test_code_impact_scope_refusals(void)
{
    int failures = 0;
    TEST("code_impact: conflict, incomplete closure, and missing receipt still refuse") {
        char buf[1024];
        size_t used = 0;
        FILE *pipe = popen("tools/agent_fast_ci.sh compile-scope-selftest", "r");
        ASSERT(pipe != NULL);
        buf[0] = '\0';
        while (pipe && used + 1 < sizeof buf) {
            size_t got = fread(buf + used, 1, sizeof buf - used - 1, pipe);
            if (got == 0)
                break;
            used += got;
        }
        buf[used] = '\0';
        printf("%s\n", buf);
        int closed = pipe ? pclose(pipe) : 1;
        ASSERT(closed == 0);
        ASSERT(strstr(buf, "proof_observation_conflict") != NULL);
        ASSERT(strstr(buf, "closure_incomplete") != NULL);
        ASSERT(strstr(buf, "missing_receipt") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* A quoted include the depfile omits — here one inside an inactive
 * preprocessor conditional — names an in-tree file this configuration never
 * read. It is kept as an extra include edge from the translation unit, so the
 * graph holds a superset of the true edges and stays trusted. What the added
 * file includes is reached the same way. Every depfile hazard still refuses a
 * complete answer with such an include present, and the incremental index
 * rebuilds once a source edit adds an edge its stored rows lack. */
#define CI_COND_FIX "test-tmp/code_impact_conditional"
#define CI_COND_UNIT "core/modules/net/src/narrow.c"
#define CI_COND_INC "core/modules/net/src/narrow_win.inc"
#define CI_COND_DEF "core/modules/net/include/net/win_only.def"
#define CI_COND_REAL "core/modules/net/include/net/real.h"

static const char *const ci_cond_src =
    "/* narrow */\n#include \"net/real.h\"\n#ifdef _WIN32\n"
    "#include \"narrow_win.inc\"\n#endif\nint ci_narrow(void){return 1;}\n";
static const char *const ci_cond_dep =
    "build/obj/narrow.o: " CI_COND_UNIT " " CI_COND_REAL "\n";

static bool ci_cond_fixture(const char *dir, const char *dep)
{
    return ci_impact_mk_write(dir, CI_COND_INC,
                              "#include \"narrow_win.inc\"\n"
                              "#include \"net/win_only.def\"\n"
                              "static int ci_narrow_win;\n") &&
           ci_impact_mk_write(dir, CI_COND_DEF, "WIN_ROW(1)\n") &&
           ci_narrow_base(dir, ci_cond_src, dep);
}

/* Query `path`; report its include dimension and whether `want` is one of
 * its listed include dependents. */
static bool ci_cond_query(const char *root, const char *path,
                          const char *want, char *dim, size_t cap, bool *has)
{
    struct zcl_command_reply reply;
    ci_impact_call(path, root, &reply);
    const char *got = json_get_str(json_get(&reply.data, "include_dimension"));
    snprintf(dim, cap, "%s", got ? got : "");
    const struct json_value *arr = json_get(&reply.data, "include_dependents");
    *has = false;
    for (size_t i = 0; arr && arr->type == JSON_ARR && i < arr->num_children;
         i++) {
        const char *item = json_get_str(&arr->children[i]);
        if (item && strcmp(item, want) == 0)
            *has = true;
    }
    bool ok = reply.exit_code == ZCL_COMMAND_EXIT_OK;
    zcl_command_reply_free(&reply);
    return ok;
}

static int test_code_impact_conditional_include_edge(void)
{
    int failures = 0;
    const char *dir = CI_COND_FIX "/edge";
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    bool ready = ci_cond_fixture(dir, ci_cond_dep);
    char inc_dim[64] = "", def_dim[64] = "", real_dim[64] = "";
    bool inc_has = false, def_has = false, real_has = false;
    bool ok = ready &&
              ci_cond_query(dir, CI_COND_INC, CI_COND_UNIT, inc_dim,
                            sizeof inc_dim, &inc_has) &&
              ci_cond_query(dir, CI_COND_DEF, CI_COND_UNIT, def_dim,
                            sizeof def_dim, &def_has) &&
              ci_cond_query(dir, CI_COND_REAL, CI_COND_UNIT, real_dim,
                            sizeof real_dim, &real_has);
    printf("invariant=conditional_include_edge inc=%s/%d def=%s/%d "
           "real=%s/%d ok=%d\n", inc_dim, inc_has ? 1 : 0, def_dim,
           def_has ? 1 : 0, real_dim, real_has ? 1 : 0, ok ? 1 : 0);
    TEST("code_impact: a conditional include the depfile omits is an edge that reaches what it includes") {
        ASSERT(ok);
        ASSERT(strcmp(inc_dim, "complete") == 0);
        ASSERT(inc_has);
        ASSERT(strcmp(def_dim, "complete") == 0);
        ASSERT(def_has);
        ASSERT(strcmp(real_dim, "complete") == 0);
        ASSERT(real_has);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    return failures;
}

static int ci_cond_hazard(const char *name, const char *dep,
                          const char *touch, int delta)
{
    int failures = 0;
    char dir[256];
    snprintf(dir, sizeof dir, CI_COND_FIX "/%s", name);
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    bool ready = ci_cond_fixture(dir, dep);
    if (ready && touch)
        ci_narrow_touch_rel(dir, touch, delta);
    char dim[64] = "";
    bool has = false;
    bool ok = ready && ci_cond_query(dir, CI_COND_INC, CI_COND_UNIT, dim,
                                     sizeof dim, &has);
    printf("invariant=conditional_include_hazard case=%s "
           "include_dimension=%s ok=%d\n", name, dim, ok ? 1 : 0);
    TEST("code_impact: a conditional include edge never masks a depfile hazard") {
        ASSERT(ok);
        ASSERT(strcmp(dim, "complete") != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_impact_conditional_hazards(void)
{
    static const char *const dep_missing =
        "build/obj/narrow.o: " CI_COND_UNIT " " CI_COND_REAL " "
        "core/modules/net/include/net/missing.h\n";
    static const char *const dep_incomplete =
        "build/obj/narrow.o: " CI_COND_UNIT " " CI_COND_REAL;
    int failures = 0;
    failures += ci_cond_hazard("missing", dep_missing, NULL, 0);
    failures += ci_cond_hazard("incomplete", dep_incomplete, NULL, 0);
    failures += ci_cond_hazard("stale", ci_cond_dep, CI_COND_UNIT, 5);
    failures += ci_cond_hazard("stale-header", ci_cond_dep, CI_COND_REAL, 5);
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    return failures;
}

/* A fixed-size text scan must not certify a complete include closure when a
 * quoted include sits beyond its first input buffer. */
static int ci_long_include_line_case(size_t padding, bool over_bound)
{
    const char *dir = CI_COND_FIX "/long-line";
    char src[8500];
    static const char prefix[] = "#if 0\n";
    memcpy(src, prefix, sizeof(prefix) - 1);
    /* Put the directive across the 1023-byte or 8191-byte bound. */
    memset(src + sizeof(prefix) - 1, ' ', padding);
    size_t offset = sizeof(prefix) - 1 + padding;
    int wrote = snprintf(src + offset, sizeof(src) - offset,
                         "#include \"narrow_win.inc\"\n#endif\n"
                         "#include \"net/real.h\"\n");
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    bool ready = wrote > 0 && (size_t)wrote < sizeof(src) - offset &&
                 ci_cond_fixture(dir, ci_cond_dep) &&
                 ci_impact_mk_write(dir, CI_COND_UNIT, src) &&
                 ci_impact_mk_write(dir, "build/obj/narrow.d", ci_cond_dep);
    if (ready) ci_narrow_touch_rel(dir, CI_COND_UNIT, -5);
    char dim[64] = "";
    bool has = false;
    const char *query = over_bound ? CI_COND_REAL : CI_COND_INC;
    bool ok = ready && ci_cond_query(dir, query, CI_COND_UNIT, dim,
                                     sizeof dim, &has);
    printf("invariant=long_include_line padding=%zu include_dimension=%s "
           "dependent=%d ok=%d\n", padding, dim, has ? 1 : 0, ok ? 1 : 0);
    int failures = 0;
    TEST("code_impact: long source lines cannot silently lose include edges") {
        ASSERT(ok);
        if (over_bound)
            ASSERT(strcmp(dim, "closure-truncated") == 0);
        else
            ASSERT(strcmp(dim, "complete") == 0 && has);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    return failures;
}

static int test_code_impact_long_include_line(void)
{
    int failures = ci_long_include_line_case(1018, false);
    failures += ci_long_include_line_case(8186, true);
    return failures;
}

/* The incremental index reuses the stored include rows. A body-only edit
 * keeps the added edge and the complete answer; an edit that adds an include
 * the stored rows lack is rebuilt from a fresh scan, which records it. */
static int test_code_impact_conditional_incremental(void)
{
    int failures = 0;
    const char *dir = CI_COND_FIX "/incremental";
    static const char *const src_body =
        "/* narrow */\n#include \"net/real.h\"\n#ifdef _WIN32\n"
        "#include \"narrow_win.inc\"\n#endif\nint ci_narrow(void){return 2;}\n";
    static const char *const src_more =
        "/* narrow */\n#include \"net/real.h\"\n#ifdef _WIN32\n"
        "#include \"narrow_win.inc\"\n#include \"net/extra.h\"\n#endif\n"
        "int ci_narrow(void){return 3;}\n";
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    bool ready = ci_impact_mk_write(dir, "core/modules/net/include/net/extra.h",
                                    "int ci_narrow_extra(void);\n") &&
                 ci_cond_fixture(dir, ci_cond_dep);
    char first[64] = "", second[64] = "", third[64] = "";
    bool has_first = false, has_second = false, has_third = false;
    bool ok = ready && ci_cond_query(dir, CI_COND_INC, CI_COND_UNIT, first,
                                     sizeof first, &has_first);
    ok = ok && ci_impact_mk_write(dir, CI_COND_UNIT, src_body);
    ci_narrow_touch_rel(dir, CI_COND_UNIT, -5);
    ok = ok && ci_cond_query(dir, CI_COND_INC, CI_COND_UNIT, second,
                             sizeof second, &has_second);
    ok = ok && ci_impact_mk_write(dir, CI_COND_UNIT, src_more);
    ci_narrow_touch_rel(dir, CI_COND_UNIT, -5);
    ci_narrow_touch_rel(dir, "core/modules/net/include/net/extra.h", -5);
    ok = ok && ci_cond_query(dir, "core/modules/net/include/net/extra.h",
                             CI_COND_UNIT, third,
                             sizeof third, &has_third);
    printf("invariant=conditional_include_incremental "
           "include_dimension=%s then %s then %s ok=%d\n",
           first, second, third, ok ? 1 : 0);
    TEST("code_impact: an incremental index keeps a stored conditional edge and rebuilds for one it never stored") {
        ASSERT(ok);
        ASSERT(strcmp(first, "complete") == 0 && has_first);
        ASSERT(strcmp(second, "complete") == 0 && has_second);
        ASSERT(strcmp(third, "complete") == 0 && has_third);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    return failures;
}

/* The compiler spells a prerequisite the way the source named it, so a
 * registry included as "../../engine/..." appears in the depfile with its
 * ".." segments. The edge names the file by its checkout path, and a
 * conditional include that climbs out of its directory is followed the same
 * way; a query by the checkout path lists the includer. */
#define CI_DOT_REG "engine/composition/dot_reg.def"
#define CI_DOT_WIN "core/modules/net/include/net/dot_win.h"

static int test_code_impact_dotdot_include_edge(void)
{
    int failures = 0;
    const char *dir = CI_COND_FIX "/dotdot";
    static const char *const src =
        "/* narrow */\n#include \"net/real.h\"\n"
        "#include \"../../../../" CI_DOT_REG "\"\n#ifdef _WIN32\n"
        "#include \"../include/net/dot_win.h\"\n#endif\n"
        "int ci_narrow(void){return 1;}\n";
    static const char *const dep =
        "build/obj/narrow.o: " CI_COND_UNIT " " CI_COND_REAL " "
        "core/modules/net/src/../../../../" CI_DOT_REG "\n";
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    bool ready = ci_impact_mk_write(dir, CI_DOT_REG, "DOT_ROW(1)\n") &&
                 ci_impact_mk_write(dir, CI_DOT_WIN, "int ci_dot_win;\n") &&
                 ci_narrow_base(dir, src, dep);
    char reg_dim[64] = "", win_dim[64] = "";
    bool reg_has = false, win_has = false;
    bool ok = ready &&
              ci_cond_query(dir, CI_DOT_REG, CI_COND_UNIT, reg_dim,
                            sizeof reg_dim, &reg_has) &&
              ci_cond_query(dir, CI_DOT_WIN, CI_COND_UNIT, win_dim,
                            sizeof win_dim, &win_has);
    printf("invariant=dotdot_include_edge reg=%s/%d win=%s/%d ok=%d\n",
           reg_dim, reg_has ? 1 : 0, win_dim, win_has ? 1 : 0, ok ? 1 : 0);
    TEST("code_impact: a dot-dot include names its file by the checkout path") {
        ASSERT(ok);
        ASSERT(strcmp(reg_dim, "complete") == 0);
        ASSERT(reg_has);
        ASSERT(strcmp(win_dim, "complete") == 0);
        ASSERT(win_has);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    return failures;
}

/* An index written before include edges carried an edge root is rebuilt on
 * the next update: the answer is complete and lists the conditional includer. */
static bool ci_cond_drop_edge_root(const char *dir)
{
    char path[512];
    sqlite3 *db = NULL;
    int n = snprintf(path, sizeof path, "%s/.codeindex/index.kv.spare", dir);
    if (n <= 0 || (size_t)n >= sizeof path)
        return false;
    (void)remove(path);
    path[n - 6] = '\0';
    bool ok = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) ==
                  SQLITE_OK &&
              sqlite3_exec(db, /* raw-sql-ok:test-fixture */
                           "DELETE FROM meta WHERE k='include_edge_root_sha3'",
                           NULL, NULL, NULL) == SQLITE_OK &&
              sqlite3_changes(db) == 1;
    if (db)
        sqlite3_close(db);
    return ok;
}

static int test_code_impact_rootless_index_rebuilds(void)
{
    int failures = 0;
    const char *dir = CI_COND_FIX "/rootless";
    static const char *const src_body =
        "/* narrow */\n#include \"net/real.h\"\n#ifdef _WIN32\n"
        "#include \"narrow_win.inc\"\n#endif\nint ci_narrow(void){return 2;}\n";
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    bool ready = ci_cond_fixture(dir, ci_cond_dep);
    char first[64] = "", second[64] = "";
    bool has_first = false, has_second = false;
    bool ok = ready && ci_cond_query(dir, CI_COND_INC, CI_COND_UNIT, first,
                                     sizeof first, &has_first);
    bool dropped = ok && ci_cond_drop_edge_root(dir);
    ok = dropped && ci_impact_mk_write(dir, CI_COND_UNIT, src_body);
    ci_narrow_touch_rel(dir, CI_COND_UNIT, -5);
    ok = ok && ci_cond_query(dir, CI_COND_INC, CI_COND_UNIT, second,
                             sizeof second, &has_second);
    printf("invariant=rootless_index_rebuilds include_dimension=%s then %s "
           "dropped=%d ok=%d\n", first, second, dropped ? 1 : 0, ok ? 1 : 0);
    TEST("code_impact: an index without an include edge root is rebuilt, not refused") {
        ASSERT(ok);
        ASSERT(strcmp(first, "complete") == 0 && has_first);
        ASSERT(strcmp(second, "complete") == 0 && has_second);
        PASS();
    } _test_next:;
 TEST_DISCARD(system("rm -rf " CI_COND_FIX));
    return failures;
}

static bool ci_merge_group_loss(void)
{
    struct agent_impact_acc empty_loss = {0}, source = {0}, dst = {0}, full = {0};
    char too_long[ZCL_AGENT_IMPACT_GROUP_MAX + 1];
    memset(too_long, 'x', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = '\0';
    agent_impact_add_group(&empty_loss, too_long);
    agent_impact_merge_groups(&dst, &empty_loss);
    if (!dst.groups_lost || dst.groups_len != 0) return false;
    memset(&dst, 0, sizeof(dst));
    agent_impact_add_group(&source, "alpha");
    agent_impact_add_group(&source, "beta");
    agent_impact_add_group(&source, too_long);
    source.shared_rule_hits = 9;
    agent_impact_add_group(&dst, "alpha");
    agent_impact_merge_groups(&dst, &source);
    if (!dst.groups_lost || dst.groups_len != 2 || dst.shared_rule_hits != 0 ||
        strcmp(dst.groups[0], "alpha") || strcmp(dst.groups[1], "beta")) return false;
    char name[32];
    for (size_t i = 0; i < ZCL_AGENT_IMPACT_MAX_GROUPS; ++i) {
        (void)snprintf(name, sizeof(name), "fixture_%zu", i);
        agent_impact_add_group(&full, name);
    }
    agent_impact_merge_groups(&full, &source);
    return full.groups_lost && full.groups_len == ZCL_AGENT_IMPACT_MAX_GROUPS;
}

static int test_code_group_merge_loss(void)
{
    int failures = 0;
    TEST("code impact: group merge preserves source and destination loss") {
        ASSERT(ci_merge_group_loss());
        PASS();
    } _test_next:;
    return failures;
}

static int test_boot_services_rule_capacity(void)
{
    int failures = 0;
    TEST("code impact: boot services retains every mapped proof group") {
        struct agent_impact_acc acc = {0};
        ASSERT(agent_impact_apply_shared_rules("engine/composition/src/boot_services.c", &acc));
        ASSERT(!acc.groups_lost);
        ASSERT(acc.groups_len > 32);
        bool rom_fetch = false, installed_state = false;
        for (size_t i = 0; i < acc.groups_len; i++) {
            if (strcmp(acc.groups[i], "rom_fetch") == 0)
                rom_fetch = true;
            if (strcmp(acc.groups[i], "consensus_state_install_runtime") == 0)
                installed_state = true;
        }
        ASSERT(rom_fetch);
        ASSERT(installed_state);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_literal_candidate_scan(void)
{
    int failures = 0;
    TEST("code impact: literal candidate scan preserves overlap and boundaries") {
        ASSERT(agent_impact_string_literal_contains("\"aaab\"", "aab"));
        ASSERT(agent_impact_string_literal_contains("\"needle tail\"", "needle"));
        ASSERT(agent_impact_string_literal_contains("\"tail needle\"", "needle"));
        ASSERT(agent_impact_string_literal_contains("\"\x80z\"", "\x80z"));
        ASSERT(!agent_impact_string_literal_contains("\"abc\"", ""));
        ASSERT(!agent_impact_string_literal_contains("\"abc\"", "abcd"));
        ASSERT(!agent_impact_string_literal_contains("\"aaaa\"", "aaab"));
        ASSERT(agent_impact_string_literal_contains_whole_token(
            "\"domain_main.cpp main.cpp main.c\"", "main.c"));
        ASSERT(agent_impact_string_literal_contains_whole_token("\"main.c\"", "main.c"));
        ASSERT(!agent_impact_string_literal_contains_whole_token("\"main.cpp\"", "main.c"));
        ASSERT(!agent_impact_string_literal_contains_whole_token("\"main.c\"", ""));
        ASSERT(!agent_impact_string_literal_contains_whole_token("\"main.c\"", "main.cpp"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_literal_raw_rejection_contract(void)
{
    int failures = 0;
    TEST("code impact: raw rejection preserves the existing literal scanner") {
        const char escaped_quote[] = {'"', '\\', '"', 'n', 'e', 'e', 'd', 'l', 'e', '"', 0};
        const char escaped_slash[] = {'"', '\\', '\\', '"', 'n', 'e', 'e', 'd', 'l', 'e', 0};
        ASSERT(!agent_impact_string_literal_contains(NULL, "needle"));
        ASSERT(!agent_impact_string_literal_contains("\"needle\"", NULL));
        ASSERT(!agent_impact_string_literal_contains("needle; \"other\"", "needle"));
        ASSERT(agent_impact_string_literal_contains("/* \"needle\" */", "needle"));
        ASSERT(agent_impact_string_literal_contains(escaped_quote, "needle"));
        ASSERT(!agent_impact_string_literal_contains(escaped_slash, "needle"));
        ASSERT(!agent_impact_string_literal_contains("\"nee\" \"dle\"", "needle"));
        ASSERT(agent_impact_string_literal_contains("\"needle", "needle"));
        ASSERT(agent_impact_string_literal_contains("\"needle\\", "needle"));
        ASSERT(!agent_impact_string_literal_contains("\"other\"\0\"needle\"", "needle"));
        ASSERT(agent_impact_string_literal_contains_whole_token(
            "\"main.cpp domain_main.c /main.c\"", "main.c"));
        ASSERT(!agent_impact_string_literal_contains_whole_token(
            "main.c; \"main.cpp\"", "main.c"));
        PASS();
    } _test_next:;
    return failures;
}

static bool ci_name_route_files(const char *dir)
{
    bool ok = ci_impact_mk_write(dir, "tests/harness/src/test_fleet_parity.c",
                                 "const char *s = \"unique_probe\";\n") &&
              ci_impact_mk_write(dir, "tests/harness/src/test_dev_job.c",
                                 "const char *s = \"unique_probe\";\n") &&
              ci_impact_mk_write(dir, "tests/harness/src/test_os_proc.txt",
                                 "const char *s = \"unique_probe\";\n");
#if !defined(_WIN32)
    char link[4096];
    int n = snprintf(link, sizeof link, "%s/tests/harness/src/test_code_impact.c", dir);
    ok = ok && n > 0 && (size_t)n < sizeof link && symlink("test_dev_job.c", link) == 0;
#endif
    return ok;
}

static bool ci_name_route_fixture(void)
{
    char cwd[4096], dir[4096];
    if (!getcwd(cwd, sizeof cwd) || !test_mkdtemp(dir, sizeof dir, "impact_names"))
        return false;
    bool ok = ci_name_route_files(dir);
    struct agent_impact_acc acc = {0};
    if (ok && chdir(dir) == 0) {
        ok = agent_impact_apply_name_reference_routes("tools/command/unique_probe.c", &acc);
        ok = chdir(cwd) == 0 && ok;
    } else ok = false;
#if !defined(_WIN32)
    ok = ok && acc.groups_len == 3 && strcmp(acc.groups[0], "code_impact") == 0 &&
         strcmp(acc.groups[1], "dev_job") == 0 && strcmp(acc.groups[2], "fleet_parity") == 0;
#else
    ok = ok && acc.groups_len == 2 && strcmp(acc.groups[0], "dev_job") == 0 &&
         strcmp(acc.groups[1], "fleet_parity") == 0;
#endif
    test_cleanup_tmpdir(dir);
    return ok;
}

static bool ci_name_route_unreadable(void)
{
#if !defined(_WIN32)
    char cwd[4096], dir[4096], link[4096];
    if (!getcwd(cwd, sizeof cwd) || !test_mkdtemp(dir, sizeof dir, "impact_unreadable"))
        return false;
    bool ok = ci_name_route_files(dir);
    int n = snprintf(link, sizeof link, "%s/tests/harness/src/test_missing.c", dir);
    ok = ok && n > 0 && (size_t)n < sizeof link && symlink("absent.c", link) == 0;
    struct json_value input;
    struct zcl_command_reply reply;
    json_init(&input); json_set_object(&input);
    ok = ok && json_push_kv_str(&input, "path", "tools/command/unique_probe.c");
    struct zcl_command_request req = {.input = &input, .view = "normal", .invoked_name = "code.tests"};
    zcl_command_reply_init(&reply, "zcl.code_tests.v1");
    if (ok && chdir(dir) == 0) {
        zcl_native_handle_code_tests(&req, &reply);
        ok = json_get_bool(json_get(&reply.data, "test_evidence_unavailable"));
        struct zcl_command_reply guide;
        cg_guide_paths(".", "tools/command/unique_probe.c,tools/command/other_probe.c", &guide);
        ok = ok && json_get_bool(json_get(&guide.data, "test_evidence_unavailable"));
        zcl_command_reply_free(&guide);
        ok &= unlink("tests/harness/src/test_missing.c") == 0;
        ok &= unlink("tests/harness/src/test_code_impact.c") == 0;
        ok &= unlink("tests/harness/src/test_dev_job.c") == 0;
        ok &= unlink("tests/harness/src/test_fleet_parity.c") == 0;
        ok &= unlink("tests/harness/src/test_os_proc.txt") == 0;
        ok &= rmdir("tests/harness/src") == 0;
        ok &= rmdir("tests/harness") == 0;
        ok &= rmdir("tests") == 0;
        ok = chdir(cwd) == 0 && ok;
    } else ok = false;
    zcl_command_reply_free(&reply); json_free(&input);
    test_cleanup_tmpdir(dir);
    return ok;
#else
    return true;
#endif
}

static int test_code_name_route_order(void)
{
    int failures = 0;
    TEST("code impact: reference names use byte order including symlinks") {
        ASSERT(ci_name_route_fixture());
        ASSERT(ci_name_route_unreadable());
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_navigation_selected_root(void)
{
    int failures = 0;
    char dir[4096] = {0};
    TEST("code navigation: routes use the selected source root") {
        ASSERT(test_mkdtemp(dir, sizeof dir, "navigation_root"));
        ASSERT(ci_impact_mk_write(dir, "tests/harness/src/test_dev_job.c",
                   "const char *s = \"zkprobe_" "beacon_1109\";\n"));
        ASSERT(ci_impact_mk_write(dir, "tools/lint/lintc/empty.c", "int empty;\n"));
        const char *path = "tools/command/zkprobe_" "beacon_1109.c";
        struct zcl_command_context ctx = {.source_root = dir};
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "path", path));
        struct zcl_command_request req = {.input = &input, .context = &ctx};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_tests.v1");
        zcl_native_handle_code_tests(&req, &reply);
        ASSERT(json_array_has_string(json_get(&reply.data, "test_groups"), "dev_job"));
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.code_cost.v1");
        zcl_native_handle_code_cost(&req, &reply);
        ASSERT(json_array_has_string(json_get(&reply.data, "test_groups"), "dev_job"));
        zcl_command_reply_free(&reply);
        json_free(&input); json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths", path));
        zcl_command_reply_init(&reply, "zcl.code_guide.v1");
        zcl_native_handle_code_guide(&req, &reply);
        ASSERT(json_array_has_string(json_get(&reply.data, "tests"), "dev_job"));
        zcl_command_reply_free(&reply);
        json_free(&input); json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths", "tools/command/zkprobe_" "beacon_1109.c,docs/notes.md"));
        zcl_command_reply_init(&reply, "zcl.code_guide.v1");
        zcl_native_handle_code_guide(&req, &reply);
        ASSERT(json_array_has_string(json_get(&reply.data, "tests"), "dev_job"));
        zcl_command_reply_free(&reply);
        zcl_alloc_fault_fail_next("agent_impact_batch");
        zcl_command_reply_init(&reply, "zcl.code_guide.v1");
        zcl_native_handle_code_guide(&req, &reply);
        bool fault_consumed = zcl_alloc_fault_armed_label() == NULL;
        zcl_alloc_fault_clear();
        ASSERT(fault_consumed);
        ASSERT(json_array_has_string(json_get(&reply.data, "tests"), "dev_job"));
        zcl_command_reply_free(&reply); json_free(&input);
        PASS();
    } _test_next:;
    if (dir[0]) test_rm_rf_recursive(dir);
    return failures;
}

static bool ci_groups_have(const struct json_value *groups, const char *name)
{
    for (size_t i = 0; i < json_size(groups); i++) {
        const char *group = json_get_str(json_get(json_at(groups, i), "group"));
        if (group && strcmp(group, name) == 0) return true;
    }
    return false;
}

static int test_code_territory_selected_root(void)
{
    int failures = 0;
    char root[4096] = {0};
    TEST("code territory and general route the selected root") {
        ASSERT(test_mkdtemp(root, sizeof root, "territory_root"));
        ASSERT(ci_impact_mk_write(root, "tools/command/native_code_" "terrbeacon1109.c",
                                 "int terrbeacon1109(void) { return 0; }\n"));
        ASSERT(ci_impact_mk_write(root, "tests/harness/src/test_fleet_parity.c",
                                 "const char *s = \"native_code_" "terrbeacon1109\";\n"));
        struct zcl_command_context ctx = {.source_root = root};
        struct json_value input;
        json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "name", "tools"));
        struct zcl_command_request req = {.input = &input, .context = &ctx};
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.code_territory.v1");
        zcl_native_handle_code_territory(&req, &reply);
        ASSERT(ci_groups_have(json_get(&reply.data, "routed_groups"), "fleet_parity"));
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.general_brief.v1");
        zcl_native_handle_general(&req, &reply);
        ASSERT(ci_groups_have(json_get(json_get(&reply.data, "proves"), "groups"), "fleet_parity"));
        zcl_command_reply_free(&reply); json_free(&input);
        PASS();
    } _test_next:;
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}

/* The brief names the orientation facts whose anchor is a line of the paths,
 * so an editor learns which lines a gate re-proves before moving one. */
static int test_code_guide_facts(void)
{
    int failures = 0;
    TEST("guide names the orientation facts pinned to a file") {
        char cwd[512];
        struct zcl_command_reply guide;
        const struct json_value *facts, *fact = NULL;
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        cg_guide_paths(cwd, "tools/command/native_devagent_queue.c", &guide);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        facts = json_get(&guide.data, "facts");
        ASSERT(facts && facts->type == JSON_ARR && json_size(facts) > 0);
        for (size_t i = 0; i < json_size(facts); i++) {
            const struct json_value *f = json_at(facts, i);
            if (strcmp(json_get_str(json_get(f, "key")), "agentq_requeue_cap") == 0)
                fact = f;
        }
        ASSERT(fact != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(fact, "topic")), "landing.queue");
        ASSERT_STR_EQ(json_get_str(json_get(fact, "anchor")),
                      "dvq_rate_limited(runtext) && r->attempt < 3");
        ASSERT(strncmp(json_get_str(json_get(fact, "claim")),
                       "dev.agent.queue requeues", 23) == 0);
        ASSERT(json_get(&guide.data, "facts_total") == NULL);
        zcl_command_reply_free(&guide);
        PASS();
    }
    TEST("guide names no fact for a file none pins") {
        char cwd[512];
        struct zcl_command_reply guide;
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        cg_guide_paths(cwd, "zz_no_impact_fixture.c", &guide);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get(&guide.data, "facts") == NULL);
        ASSERT(json_get(&guide.data, "facts_total") == NULL);
        zcl_command_reply_free(&guide);
        PASS();
    }
    TEST("guide caps a directory's facts at sixteen and counts the rest") {
        char cwd[512];
        struct zcl_command_reply guide;
        struct json_value input;
        const struct json_value *facts, *total;
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths", "tools/command"));
        ASSERT(json_push_kv_int(&input, "budget", 8192));
        struct zcl_command_context ctx = {.source_root = cwd};
        struct zcl_command_request request = {.input = &input, .context = &ctx};
        zcl_command_reply_init(&guide, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &guide);
        json_free(&input);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        /* More than sixteen facts name files under tools/command; the count
         * says how many, and it is not itself cut. */
        facts = json_get(&guide.data, "facts");
        total = json_get(&guide.data, "facts_total");
        ASSERT(facts && json_size(facts) >= 1 && json_size(facts) <= 16);
        ASSERT(total && json_get_int(total) > 16);
        ASSERT(json_get_int(total) > (int64_t)json_size(facts));
        zcl_command_reply_free(&guide);
        PASS();
    }
    TEST("a tight budget cuts facts and still counts them") {
        char cwd[512];
        struct zcl_command_reply guide;
        struct json_value input;
        const struct json_value *facts, *cut, *total;
        bool cut_facts = false;
        ASSERT(getcwd(cwd, sizeof cwd) != NULL);
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths", "tools/command/native_devagent_queue.c"));
        ASSERT(json_push_kv_int(&input, "budget", 256));
        struct zcl_command_context ctx = {.source_root = cwd};
        struct zcl_command_request request = {.input = &input, .context = &ctx};
        zcl_command_reply_init(&guide, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &guide);
        json_free(&input);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        /* Whatever rows the budget keeps, the count of lines a gate re-proves
         * is whole, the cut is named, and the data object honors the budget. */
        facts = json_get(&guide.data, "facts");
        total = json_get(&guide.data, "facts_total");
        ASSERT(total && json_get_int(total) == 5);
        ASSERT(!facts || json_size(facts) < 5);
        cut = json_get(&guide.data, "cut");
        for (size_t i = 0; i < json_size(cut); i++)
            if (strcmp(json_get_str(json_at(cut, i)), "facts") == 0)
                cut_facts = true;
        ASSERT(cut_facts);
        ASSERT(json_write(&guide.data, NULL, 0) <= 256);
        zcl_command_reply_free(&guide);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_code_guide_capabilities(void)
{
    int failures = 0;
    char cwd[1024];
    char root[256] = {0};
    TEST("code.guide surfaces declared capabilities from both sidecar .capabilities.def and module_capabilities.def") {
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        struct json_value input;
        struct zcl_command_reply guide;
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths",
            "platform/modules/platform/src/host_admit.c,"
            "tools/command/native_code_packet_src.c"));
        struct zcl_command_context ctx = {.source_root = cwd};
        struct zcl_command_request request = {.input = &input, .context = &ctx};
        zcl_command_reply_init(&guide, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &guide);
        json_free(&input);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *caps = json_get(&guide.data, "capabilities");
        ASSERT(caps && caps->type == JSON_ARR && json_size(caps) == 2);
        const struct json_value *c0 = json_at(caps, 0);
        const struct json_value *c1 = json_at(caps, 1);
        ASSERT(strcmp(json_get_str(json_get(c0, "path")),
                      "platform/modules/platform/src/host_admit.c") == 0);
        ASSERT(strcmp(json_get_str(json_get(c0, "caps")),
                      "CAP_CLOCK|CAP_PRIVILEGE|CAP_PROCESS") == 0);
        ASSERT(strcmp(json_get_str(json_get(c0, "source")),
                      "platform/modules/platform/src/host_admit.c.capabilities.def") == 0);
        ASSERT(json_get_int(json_get(c0, "line")) > 0);
        ASSERT(strcmp(json_get_str(json_get(c1, "path")),
                      "tools/command/native_code_packet_src.c") == 0);
        ASSERT(strcmp(json_get_str(json_get(c1, "caps")), "CAP_NONE") == 0);
        ASSERT(strcmp(json_get_str(json_get(c1, "source")),
                      "engine/composition/module_capabilities.def") == 0);
        ASSERT(json_get_int(json_get(c1, "line")) > 0);
        ASSERT(json_get(c0, "missing") == NULL);
        zcl_command_reply_free(&guide);

        /* Governed .c file without a capability row surfaces missing:true and
         * adds lint-fast-preflight to next commands. */
        ASSERT(test_mkdtemp(root, sizeof(root), "cg_cap_miss"));
        ASSERT(ci_impact_mk_write(root, "cognition/modules/x/src/undeclared.c",
                                  "int zcl_undeclared_fn(void) { return 1; }\n"));
        struct json_value in2;
        json_init(&in2);
        json_set_object(&in2);
        ASSERT(json_push_kv_str(&in2, "paths",
                                "cognition/modules/x/src/undeclared.c"));
        struct zcl_command_context ctx2 = {.source_root = root};
        struct zcl_command_request req2 = {.input = &in2, .context = &ctx2};
        zcl_command_reply_init(&guide, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&req2, &guide);
        json_free(&in2);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *mcaps = json_get(&guide.data, "capabilities");
        ASSERT(mcaps && mcaps->type == JSON_ARR && json_size(mcaps) == 1);
        const struct json_value *m0 = json_at(mcaps, 0);
        ASSERT(strcmp(json_get_str(json_get(m0, "path")),
                      "cognition/modules/x/src/undeclared.c") == 0);
        ASSERT(json_get_bool(json_get(m0, "missing")));
        const struct json_value *mnext = json_get(&guide.data, "next");
        ASSERT(mnext && mnext->type == JSON_ARR);
        bool saw_preflight = false;
        for (size_t j = 0; j < json_size(mnext); j++) {
            const char *cmd = json_get_str(json_at(mnext, j));
            if (cmd && strstr(cmd, "lint-fast-preflight") != NULL)
                saw_preflight = true;
        }
        ASSERT(saw_preflight);
        zcl_command_reply_free(&guide);
        PASS();
    }
_test_next:;
    if (root[0])
        test_rm_rf_recursive(root);
    return failures;
}

static int test_code_guide_file_budgets(void)
{
    int failures = 0;
    char cwd[1024];
    struct zcl_command_reply guide;
    zcl_command_reply_init(&guide, "zcl.test.code_guide.v1");
    TEST("code.guide surfaces file_budgets for legacy and >=800-line governed files and omits small or non-governed paths") {
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "paths",
            "engine/composition/src/boot.c,"
            "contexts/wallet/services/src/wallet_backup_service.c,"
            "platform/modules/platform/src/host_admit.c,"
            "tools/command/native_code_brief.c"));
        struct zcl_command_context ctx = {.source_root = cwd};
        struct zcl_command_request request = {.input = &input, .context = &ctx};
        zcl_native_handle_code_guide(&request, &guide);
        json_free(&input);
        ASSERT_EQ(guide.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *fb = json_get(&guide.data, "file_budgets");
        ASSERT(fb && fb->type == JSON_ARR && json_size(fb) == 2);
        const struct json_value *b0 = json_at(fb, 0);
        const struct json_value *b1 = json_at(fb, 1);
        ASSERT(strcmp(json_get_str(json_get(b0, "path")),
                      "engine/composition/src/boot.c") == 0);
        ASSERT(json_get_bool(json_get(b0, "legacy")));
        int64_t l0 = json_get_int(json_get(b0, "lines"));
        int64_t m0 = json_get_int(json_get(b0, "limit"));
        int64_t h0 = json_get_int(json_get(b0, "headroom"));
        ASSERT(l0 > 1500 && m0 > 1500 && l0 <= m0 && h0 == m0 - l0);
        ASSERT(strcmp(json_get_str(json_get(b1, "path")),
                      "contexts/wallet/services/src/wallet_backup_service.c") == 0);
        ASSERT(!json_get_bool(json_get(b1, "legacy")));
        int64_t l1 = json_get_int(json_get(b1, "lines"));
        int64_t m1 = json_get_int(json_get(b1, "limit"));
        int64_t h1 = json_get_int(json_get(b1, "headroom"));
        ASSERT(l1 >= 800 && m1 == 1500 && h1 == m1 - l1);
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&guide);
    return failures;
}

static int test_code_guide_hot_functions(void)
{
    int failures = 0;
    char root[256] = {0};
    struct zcl_command_reply hot_reply, cool_reply;
    zcl_command_reply_init(&hot_reply, "zcl.test.code_guide.v1");
    zcl_command_reply_init(&cool_reply, "zcl.test.code_guide.v1");
    TEST("code.guide surfaces near-cap hot_functions (M >= 12) sorted descending and omits cool files") {
        ASSERT(test_mkdtemp(root, sizeof(root), "cg_hot"));
        static const char k_hot_src[] =
            "int simple_fn(int x) { return x > 0 ? 1 : 0; }\n"
            "int warm_fn(int x) {\n"
            "    if (x==1||x==2||x==3||x==4||x==5||x==6||x==7||x==8||x==9||x==10||x==11) return 1;\n"
            "    return 0;\n"
            "}\n"
            "int hottest_fn(int x) {\n"
            "    if (x==1||x==2||x==3||x==4||x==5||x==6||x==7||x==8||x==9||x==10||x==11||x==12||x==13) return 1;\n"
            "    return 0;\n"
            "}\n";
        static const char k_cool_src[] =
            "int cool_fn(int x) { return x > 0 ? 1 : 0; }\n";
        ASSERT(ci_impact_mk_write(root, "engine/src/hot.c", k_hot_src));
        ASSERT(ci_impact_mk_write(root, "engine/src/cool.c", k_cool_src));
        ASSERT(ci_impact_mk_write(root, "docs/note.md", "# not C\n"));

        struct json_value in1;
        json_init(&in1);
        json_set_object(&in1);
        ASSERT(json_push_kv_str(&in1, "paths", "engine/src/hot.c,docs/note.md"));
        struct zcl_command_context ctx = {.source_root = root};
        struct zcl_command_request req1 = {.input = &in1, .context = &ctx};
        zcl_native_handle_code_guide(&req1, &hot_reply);
        json_free(&in1);
        ASSERT_EQ(hot_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *hf = json_get(&hot_reply.data, "hot_functions");
        ASSERT(hf && hf->type == JSON_ARR && json_size(hf) == 2);
        const struct json_value *h0 = json_at(hf, 0);
        const struct json_value *h1 = json_at(hf, 1);
        ASSERT(strcmp(json_get_str(json_get(h0, "function")), "hottest_fn") == 0);
        ASSERT_EQ(json_get_int(json_get(h0, "m")), 14);
        ASSERT_EQ(json_get_int(json_get(h0, "cap")), 15);
        ASSERT_EQ(json_get_int(json_get(h0, "headroom")), 1);
        ASSERT(strcmp(json_get_str(json_get(h1, "function")), "warm_fn") == 0);
        ASSERT_EQ(json_get_int(json_get(h1, "m")), 12);
        ASSERT_EQ(json_get_int(json_get(h1, "headroom")), 3);

        struct json_value in2;
        json_init(&in2);
        json_set_object(&in2);
        ASSERT(json_push_kv_str(&in2, "paths", "engine/src/cool.c"));
        struct zcl_command_request req2 = {.input = &in2, .context = &ctx};
        zcl_native_handle_code_guide(&req2, &cool_reply);
        json_free(&in2);
        ASSERT_EQ(cool_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get(&cool_reply.data, "hot_functions") == NULL);
        PASS();
    }
_test_next:;
    zcl_command_reply_free(&hot_reply);
    zcl_command_reply_free(&cool_reply);
    if (root[0])
        test_rm_rf_recursive(root);
    return failures;
}

static bool ci_write_200_caller_fixture(const char *root)
{
    if (!ci_impact_mk_write(root, "core/modules/net/src/ci_cap_seed.c",
                            "int ci_cap_seed_fn(int x) { return x + 1; }\n"))
        return false;
    for (int i = 0; i < 200; i++) {
        char path1[128], body1[256], path2[128], body2[256];
        snprintf(path1, sizeof(path1),
                 "core/modules/net/src/ci_cap_d1_%03d.c", i);
        snprintf(body1, sizeof(body1),
                 "int ci_cap_seed_fn(int x);\n"
                 "int ci_cap_d1_fn_%03d(void) { return ci_cap_seed_fn(%d); }\n",
                 i, i);
        snprintf(path2, sizeof(path2),
                 "core/modules/net/src/ci_cap_d2_%03d.c", i);
        snprintf(body2, sizeof(body2),
                 "int ci_cap_d1_fn_%03d(void);\n"
                 "int ci_cap_d2_fn_%03d(void) { return ci_cap_d1_fn_%03d(); }\n",
                 i, i, i);
        if (!ci_impact_mk_write(root, path1, body1) ||
            !ci_impact_mk_write(root, path2, body2))
            return false;
    }
    return true;
}

static bool ci_json_arr_strictly_sorted(const struct json_value *arr)
{
    if (!arr || arr->type != JSON_ARR)
        return false;
    for (size_t i = 1; i < arr->num_children; i++) {
        const char *prev = json_get_str(&arr->children[i - 1]);
        const char *curr = json_get_str(&arr->children[i]);
        if (!prev || !curr || strcmp(prev, curr) >= 0)
            return false;
    }
    return true;
}

static int test_code_impact_stop_past_cap(void)
{
    int failures = 0;
    char root[256] = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.code_impact.v1");
    TEST("code_impact: stops at cap+1 on 200-caller fixture without expanding depth-2 callers") {
        ASSERT(test_mkdtemp(root, sizeof(root), "ci_cap200"));
        ASSERT(ci_write_200_caller_fixture(root));
        (void)codeindex_test_take_impact_expansions();
        ci_impact_call("core/modules/net/src/ci_cap_seed.c", root, &reply);
        unsigned expansions = codeindex_test_take_impact_expansions();
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "count")), 120);
        ASSERT(json_get_bool(json_get(&reply.data, "truncated")));
        const struct json_value *arr = json_get(&reply.data, "impacted_files");
        ASSERT(arr && arr->num_children == 120);
        ASSERT(ci_json_arr_strictly_sorted(arr));
        /* Only the 1 seed symbol is expanded; none of the 200 depth-1 callers
         * or 200 depth-2 callers are traversed. */
        ASSERT_EQ(expansions, 1);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    if (root[0])
        test_rm_rf_recursive(root);
    return failures;
}

int test_code_impact(void)
{
    int failures = 0;
    failures += test_code_group_merge_loss();
    failures += test_code_guide_capabilities();
    failures += test_code_guide_file_budgets();
    failures += test_code_guide_hot_functions();
    failures += test_code_name_route_order();
    failures += test_code_navigation_selected_root();
    failures += test_code_territory_selected_root();
    failures += test_code_literal_candidate_scan();
    failures += test_code_literal_raw_rejection_contract();
    failures += test_code_impact_rule_predicate();
    failures += test_code_rule_prefix_parity();
    failures += test_code_devagent_routes();
    failures += test_registration_gate_impact();
    failures += test_code_brief_selects_mcp_serve();
    failures += test_code_guide_facts();
    failures += test_objectives_catalog_selects_dev_land();
    failures += test_command_table_selects_input_bounds();
    failures += test_code_route_completeness();
    failures += test_code_route_consumer_bounds();
    failures += test_code_impact_unsafe_narrow();
    failures += test_code_impact_unsafe_cause();
    failures += test_code_impact_stale_profile_depfile();
    failures += test_code_impact_hotfork_cache_scope();
    failures += test_code_impact_deleted_unlisted_input();
    failures += test_code_impact_incremental_include();
    failures += test_code_impact_scope_refusals();
    failures += test_code_impact_hub();
    failures += test_code_file_dag();
    failures += test_code_file_tiers();
    failures += test_code_impact_stop_past_cap();
    failures += test_code_impact_leaf();
    failures += test_code_impact_tag_callers();
    failures += test_code_impact_missing_path();
    failures += test_code_impact_unknown_path();
    failures += test_code_room_route_storage();
    failures += test_code_room_command_feature();
    failures += test_code_context_map();
    failures += test_code_context_map_complete_pages();
    failures += test_code_context_map_shape_overflow();
    failures += test_boot_services_rule_capacity();
    failures += test_code_context_map_warm_follows_generation();
    failures += test_code_guide_source_changes();
    failures += test_code_guide_owner_cuts();
    failures += test_code_guide_next_commands();
    failures += test_code_guide_handoff_family();
    failures += test_code_guide_revision_and_failures();
    failures += test_code_guide_long_cost();
    failures += test_code_guide_raw_free_next();
    failures += test_code_guide_render_fault();
    failures += test_code_guide_render_sweep();
    failures += test_code_guide_lesson_provenance();
    failures += test_code_guide_lesson_cap();
    failures += cgl_run_cases();
    failures += test_code_guide_route_parity();
    failures += test_code_impact_batch_offsets();
    failures += test_code_guide();
    failures += test_code_guide_paths();
    failures += test_code_impact_conditional_include_edge();
    failures += test_code_impact_conditional_hazards();
    failures += test_code_impact_long_include_line();
    failures += test_code_impact_conditional_incremental();
    failures += test_code_impact_dotdot_include_edge();
    failures += test_code_impact_rootless_index_rebuilds();
    return failures;
}

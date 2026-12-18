/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Golden contract tests for the native command registry catalog
 * (docs/dev/NATIVE_COMMAND_INTERFACE.md §20). Proves the composition-root catalog
 * is well-formed, shallow, budgeted, fail-closed for planned leaves, and that
 * every READY leaf has a live binding — without contacting a node.
 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"

#include "config/command_catalog.h"
#include "config/command_handler_index.h"
#include "kernel/command_registry.h"
#include "kernel/command_schema_desc.h"
#include "command/app_build_make.h"
#include "command/cli_render.h"
#include "command/lab_exec.h"
#include "command/native_command.h"
#include "command/native_code_brief.h"
#include "json/json.h"
#include "controllers/agent_impact_rules.h"
#include "controllers/diagnostics_internal.h"
#include "controllers/app_native_handlers.h"
#include "controllers/chain_native_handlers.h"
#include "controllers/rpc_client.h"
#include "controllers/wallet_native_handlers.h"
#include "controllers/wallet_controller_internal.h"
#include "sapling/params_init.h"
#include "sapling/sapling_prover.h"
#include "util/clientversion.h"
#include "util/safe_alloc.h"
#include "util/boot_status.h"
#include "util/boot_phase.h"
#include "util/supervisor.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "test_group_catalog.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#if defined(__linux__)
#include <wordexp.h>
#endif
#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

void zcl_native_fleet_board_test_set_bootstrap(void (*fn)(void));

static const char governed_source_roots[] =
#define SOURCE_ROOT(name_) " " name_
#include "codeindex/source_roots.def"
#undef SOURCE_ROOT
;

static const struct zcl_command_spec *find_spec(
    const struct zcl_command_registry *reg, const char *path)
{
    for (size_t i = 0; i < reg->count; i++)
        if (strcmp(reg->commands[i].path, path) == 0)
            return &reg->commands[i];
    return NULL;
}

static bool bridge_has_exact_binding(const char *path)
{
    return (zcl_native_bridge_body_for_path(path) != NULL) !=
           (zcl_native_bridge_rpc_for_path(path) != NULL);
}

static bool exec_leaf(const struct zcl_command_registry *reg,
                      const struct zcl_command_spec *spec,
                      char *out, size_t out_size,
                      enum zcl_command_exit *exit_code)
{
    struct zcl_command_context ctx = {
        .registry = reg,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input,
                                                 false, spec->path, "normal", 0,
                                                 0, NULL,
                                                 out, out_size, exit_code);
    json_free(&input);
    return n > 0;
}

static int test_app_sync_unknown_topic_guidance(void)
{
    int failures = 0;
    char root[PATH_MAX] = "", path[PATH_MAX] = "";
    const char *dirs[] = { "contexts", "contexts/commons",
                          "contexts/commons/apps", "contexts/commons/apps/social" };
    size_t made = 0;
    bool file_created = false;
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply = {0};
    TEST("dev.app.sync identifies the App and repairs an undeclared topic") {
        ASSERT(test_mkdtemp(root, sizeof(root), "app_sync_topic") != NULL);
        for (; made < sizeof(dirs) / sizeof(dirs[0]); made++) {
            ASSERT((size_t)snprintf(path, sizeof(path), "%s/%s", root,
                                    dirs[made]) < sizeof(path));
            ASSERT(mkdir(path, 0700) == 0);
        }
        ASSERT((size_t)snprintf(path, sizeof(path), "%s/%s/app.def", root,
                                dirs[3]) < sizeof(path));
        FILE *file = fopen(path, "wb");
        ASSERT(file != NULL);
        file_created = true;
        int wrote = fputs("ZCL_APP(\"social\", \"Fixture\", \"1.0.0\")\n"
                          "ZCL_APP_CAPABILITY(SIGNED_EVENTS)\n"
                          "ZCL_APP_CAPABILITY(P2P_TOPICS)\n"
                          "ZCL_APP_TOPIC(\"private.fixture.v1\", 1, 1024)\n", file);
        int closed = fclose(file);
        ASSERT(wrote >= 0 && closed == 0);
        ASSERT(json_push_kv_str(&input, "app_id", "social"));
        ASSERT(json_push_kv_str(&input, "topic", "not.declared"));
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *spec = find_spec(reg, "dev.app.sync");
        struct zcl_command_context ctx = { .registry = reg, .source_root = root };
        struct zcl_command_request request = {
            .spec = spec, .context = &ctx, .input = &input,
        };
        char why[192];
        ASSERT(spec != NULL && spec->handler == zcl_native_handle_dev_app_sync);
        ASSERT(zcl_command_registry_input_validate(spec, &input, why, sizeof(why)));
        spec->handler(&request, &reply);
        ASSERT_STR_EQ(reply.error.code, "UNKNOWN_TOPIC");
        ASSERT_EQ(reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.evidence, "app_id=social topic=not.declared");
        ASSERT_STR_EQ(reply.error.next_action,
                      "Inspect the App's declared topics with dev.app.describe");
        ASSERT_EQ(reply.next_count, 1);
        ASSERT_STR_EQ(reply.next[0].command, "dev.app.describe");
        ASSERT_STR_EQ(reply.next[0].input_json, "{\"app_id\":\"social\"}");
        ASSERT(strstr(reply.error.message, "private.fixture.v1") == NULL);
        ASSERT(json_size(&reply.data) == 0 && !reply.error.mutated);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    json_free(&input);
    if (file_created && unlink(path) != 0) failures++;
    while (made > 0) {
        (void)snprintf(path, sizeof(path), "%s/%s", root, dirs[--made]);
        if (rmdir(path) != 0) failures++;
    }
    if (root[0] && rmdir(root) != 0) failures++;
    return failures;
}

static int test_code_corpus_roots_follow_registry(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("code.corpus reports the governed source roots without a private list") {
        const struct zcl_command_spec *spec = find_spec(reg, "code.corpus");
        char out[ZCL_COMMAND_RESULT_BUDGET + 1];
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(spec != NULL);
        ASSERT(exec_leaf(reg, spec, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        struct json_value envelope;
        ASSERT(json_read(&envelope, out, strlen(out)));
        const struct json_value *data = json_get(&envelope, "data");
        const struct json_value *scope = data ? json_get(data, "scope") : NULL;
        const char *roots = scope ? json_get_str(json_get(scope, "roots")) : NULL;
        ASSERT(roots != NULL);
        ASSERT_STR_EQ(roots, governed_source_roots + 1);
        json_free(&envelope);
        PASS();
    } _test_next:;
    return failures;
}

#ifndef _WIN32
static bool write_corpus_inventory(const char *path, const char *evidence)
{
    FILE *file = fopen(path, "wb");
    if (!file)
        return false;
    int wrote = fprintf(file,
        "{\"record\":\"inventory\",\"files_scanned\":0,\"production_files\":0,\"test_files\":0}\n"
        "{\"record\":\"capability\",\"symbols\":[{\"test_evidence\":\"%s\"}]}%*s\n",
        evidence, (int)(40 - strlen(evidence)), "");
    const struct timespec stamp[2] = {{1700000000, 0}, {1700000000, 0}};
    return fclose(file) == 0 && wrote > 0 && utimensat(AT_FDCWD, path, stamp, 0) == 0;
}

static int64_t corpus_fixture_score(const char *root)
{
    struct zcl_command_context ctx = {.source_root = root};
    struct zcl_command_request req = {.context = &ctx};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.corpus.v1");
    zcl_native_handle_code_corpus(&req, &reply);
    const struct json_value *score = json_get(json_get(&reply.data, "proof"), "proven_permille");
    int64_t result = score && score->type == JSON_INT ? json_get_int(score) : -2;
    zcl_command_reply_free(&reply);
    return result;
}

static int test_corpus_inventory_replacement(void)
{
    int failures = 0;
    char root[256] = "", path[512], next[512];
    TEST("code.corpus notices an equal-size equal-mtime inventory replacement") {
        ASSERT(test_mkdtemp(root, sizeof(root), "corpus_replace") != NULL);
        snprintf(path, sizeof(path), "%s/build", root);
        ASSERT(mkdir(path, 0700) == 0);
        snprintf(path, sizeof(path), "%s/build/gen", root);
        ASSERT(mkdir(path, 0700) == 0);
        snprintf(path, sizeof(path), "%s/build/gen/CAPABILITY_INVENTORY.jsonl", root);
        snprintf(next, sizeof(next), "%s/replacement", root);
        ASSERT(write_corpus_inventory(path, "registered_test_reachable"));
        ASSERT(write_corpus_inventory(next, "none_UNPROVEN"));
        ASSERT_EQ(corpus_fixture_score(root), 1000);
        ASSERT(rename(next, path) == 0);
        ASSERT_EQ(corpus_fixture_score(root), 0);
        PASS();
    } _test_next:;
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}
#endif

static int test_code_map_governed_count_matches_corpus(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("code.map separates indexed fixtures from the governed C23 corpus") {
        const struct zcl_command_spec *corpus = find_spec(reg, "code.corpus");
        const struct zcl_command_spec *map = find_spec(reg, "code.map");
        char corpus_out[ZCL_COMMAND_RESULT_BUDGET + 1];
        char map_out[ZCL_COMMAND_RESULT_BUDGET + 1];
        enum zcl_command_exit corpus_code = ZCL_COMMAND_EXIT_INTERNAL;
        enum zcl_command_exit map_code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(corpus != NULL && map != NULL);
        ASSERT(exec_leaf(reg, corpus, corpus_out, sizeof(corpus_out),
                         &corpus_code));
        ASSERT(exec_leaf(reg, map, map_out, sizeof(map_out), &map_code));
        ASSERT_EQ(corpus_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(map_code, ZCL_COMMAND_EXIT_OK);

        struct json_value corpus_envelope, map_envelope;
        ASSERT(json_read(&corpus_envelope, corpus_out, strlen(corpus_out)));
        ASSERT(json_read(&map_envelope, map_out, strlen(map_out)));
        const struct json_value *corpus_data =
            json_get(&corpus_envelope, "data");
        const struct json_value *map_data = json_get(&map_envelope, "data");
        ASSERT(corpus_data != NULL && map_data != NULL);
        const int64_t governed = json_get_int(
            json_get(map_data, "governed_c23_files"));
        const int64_t fixtures = json_get_int(
            json_get(map_data, "indexed_fixture_c23_files"));
        const int64_t indexed = json_get_int(
            json_get(map_data, "indexed_c23_files"));
        ASSERT(governed > 0);
        ASSERT_EQ(governed, json_get_int(json_get(corpus_data, "files")));
        ASSERT(fixtures > 0);
        ASSERT_EQ(governed + fixtures, indexed);
        json_free(&map_envelope);
        json_free(&corpus_envelope);
        PASS();
    } _test_next:;
    return failures;
}

static int test_catalog_wellformed(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("catalog validates and is non-trivial") {
        char why[128] = { 0 };
        ASSERT(reg != NULL);
        ASSERT(reg->count > 40);
        ASSERT(zcl_command_registry_validate(reg, why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

/* Count registry entries (branches + leaves) rooted at or under `root`
 * (either path == root, or path starts with "root."). This is the
 * "how big is the native surface, per domain" contract.
 * Floors are set with headroom below the live count so routine additions
 * don't require bumping this file every commit (unlike the old
 * EXPECTED_TOTAL, which pinned an exact number). */
static size_t count_domain(const struct zcl_command_registry *reg,
                           const char *root)
{
    size_t n = 0;
    size_t len = strlen(root);
    for (size_t i = 0; i < reg->count; i++) {
        const char *p = reg->commands[i].path;
        if (strcmp(p, root) == 0) {
            n++;
            continue;
        }
        if (strncmp(p, root, len) == 0 && p[len] == '.')
            n++;
    }
    return n;
}

static int test_domain_leaf_counts(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("native registry per-domain counts meet the catalog floor") {
        ASSERT(reg->count >= 120);
        ASSERT(count_domain(reg, "core") >= 60);
        ASSERT(count_domain(reg, "dev") >= 35);
        ASSERT(count_domain(reg, "ops") >= 15);
        ASSERT(count_domain(reg, "app") >= 3);
        ASSERT(count_domain(reg, "code") >= 5);
        ASSERT(count_domain(reg, "discover") >= 4);
        ASSERT(count_domain(reg, "status") >= 1);
        ASSERT(count_domain(reg, "vault") >= 8);
        PASS();
    } _test_next:;
    return failures;
}

static int test_seventeen_roots(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("root exposes exactly seventeen choices") {
        size_t roots = 0;
        for (size_t i = 0; i < reg->count; i++) {
            const char *p = reg->commands[i].parent;
            if (!p || !p[0])
                roots++;
        }
        ASSERT_EQ(roots, (size_t)17);
        ASSERT(find_spec(reg, "status") != NULL);
        ASSERT(find_spec(reg, "core") != NULL);
        ASSERT(find_spec(reg, "app") != NULL);
        ASSERT(find_spec(reg, "dev") != NULL);
        ASSERT(find_spec(reg, "ops") != NULL);
        ASSERT(find_spec(reg, "discover") != NULL);
        ASSERT(find_spec(reg, "code") != NULL);
        ASSERT(find_spec(reg, "vault") != NULL);
        ASSERT(find_spec(reg, "zcode") != NULL);
        ASSERT(find_spec(reg, "metaverse") != NULL);
        ASSERT(find_spec(reg, "yardsale") != NULL);
        ASSERT(find_spec(reg, "zses") != NULL);
        ASSERT(find_spec(reg, "story") != NULL);
        ASSERT(find_spec(reg, "work") != NULL);
        ASSERT(find_spec(reg, "lab") != NULL);
        ASSERT(find_spec(reg, "fleet") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_yardsale_guide(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("yardsale.guide is a public local read that names the min-relay fee") {
        const struct zcl_command_spec *s = find_spec(reg, "yardsale.guide");
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ(s->authority, ZCL_COMMAND_AUTH_PUBLIC);
        ASSERT_EQ(s->scope, ZCL_COMMAND_SCOPE_LOCAL);
        ASSERT(s->handler == zcl_native_handle_yardsale_guide);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        struct zcl_command_request request;
        memset(&request, 0, sizeof(request));
        request.spec = s;
        request.input = &input;
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.yardsale_guide.v1");
        zcl_native_handle_yardsale_guide(&request, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "start_command")),
                      "z23 vault list") == 0);
        ASSERT(json_get_int(json_get(&reply.data, "fee_zat")) == 100);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "fee_zcl")),
                      "0.00000100") == 0);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "nft_create")),
                      "supply\":\"1\"") != NULL);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "confirm_rule")),
                      "confirm:true") != NULL);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "docs")),
                      "docs/node/SELL.md") == 0);
        const struct json_value *layers = json_get(&reply.data, "layers");
        ASSERT(layers != NULL && layers->type == JSON_ARR);
        ASSERT(layers->num_children == 6);
        ASSERT(strcmp(json_get_str(json_get(json_at(layers, 0), "id")),
                      "pay_zcl") == 0);
        ASSERT(strcmp(json_get_str(json_get(json_at(layers, 1), "id")),
                      "sapling") == 0);
        ASSERT(strcmp(json_get_str(json_get(json_at(layers, 5), "id")),
                      "zcode_package") == 0);
        ASSERT(strstr(json_get_str(json_get(json_at(layers, 0), "user_story")),
                      "ZCL") != NULL);
        ASSERT(strcmp(json_get_str(json_get(json_at(layers, 4), "test_group")),
                      "test_file_market") == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_network_records_leaf_input(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("zcode.network.records takes pointer selectors and a bool evidence"
         " flag") {
        const struct zcl_command_spec *s =
            find_spec(reg, "zcode.network.records");
        ASSERT(s != NULL);
        char why[160];
        /* The leaf's own documented example: a POINTER selector addressed
         * by semantic_root. The CLI transport must pass it — a selector
         * the daemon would accept is useless if the CLI drops it. */
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "kind", "pointer");
        json_push_kv_str(&input, "namespace", "science.study");
        json_push_kv_str(&input, "semantic_root",
                         "c228c203b1e621b6c1145b42cba36f5dc7641821"
                         "32a6e9822ed450af8a3f5d70");
        ASSERT(zcl_command_registry_input_validate(s, &input, why,
                                                   sizeof(why)));
        json_free(&input);
        /* The signed-wire opt-in is a JSON bool. */
        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "kind", "provider");
        json_push_kv_str(&input, "namespace", "zclassic23.package");
        json_push_kv_str(&input, "transport_root",
                         "fa4a94cdd0a6f491d1998255f15cbc98e45e5176"
                         "0faddda570689901aeca1bf7");
        json_push_kv_bool(&input, "include_evidence_wires", true);
        ASSERT(zcl_command_registry_input_validate(s, &input, why,
                                                   sizeof(why)));
        json_free(&input);
        /* A bool is a bool: the string spelling is refused, same as every
         * other bool key in the contract. */
        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "kind", "provider");
        json_push_kv_str(&input, "namespace", "zclassic23.package");
        json_push_kv_str(&input, "transport_root",
                         "fa4a94cdd0a6f491d1998255f15cbc98e45e5176"
                         "0faddda570689901aeca1bf7");
        json_push_kv_str(&input, "include_evidence_wires", "true");
        ASSERT(!zcl_command_registry_input_validate(s, &input, why,
                                                    sizeof(why)));
        ASSERT(strstr(why, "include_evidence_wires") != NULL);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_producer_session_retire_rpc_port_input(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("producer-session retire accepts an explicit integer RPC port") {
        const struct zcl_command_spec *spec =
            find_spec(reg, "core.consensus.producer-session.retire");
        ASSERT(spec != NULL);
        char why[160];
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "datadir", "/tmp/stopped-node");
        json_push_kv_int(&input, "rpc_port", 18260);
        ASSERT(zcl_command_registry_input_validate(spec, &input, why,
                                                   sizeof(why)));
        json_free(&input);

        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "datadir", "/tmp/stopped-node");
        json_push_kv_str(&input, "rpc_port", "18260");
        ASSERT(!zcl_command_registry_input_validate(spec, &input, why,
                                                    sizeof(why)));
        ASSERT(strstr(why, "rpc_port") != NULL);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_retrieval_experiment_profile_input(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("retrieval experiment exposes only the immutable profile input") {
        const struct zcl_command_spec *spec =
            find_spec(reg, "dev.retrieval.experiment");
        ASSERT(spec != NULL);
        ASSERT(strcmp(spec->output_schema,
                      "zcl.dev_retrieval_experiment.v3") == 0);
        char why[160];
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        json_push_kv_str(&input, "profile_hex", "profile-wire");
        ASSERT(zcl_command_registry_input_validate(spec, &input, why,
                                                   sizeof(why)));
        json_free(&input);

        json_init(&input);
        json_set_object(&input);
        json_push_kv_int(&input, "bm25_prefix", 3);
        ASSERT(!zcl_command_registry_input_validate(spec, &input, why,
                                                    sizeof(why)));
        ASSERT(strstr(why, "bm25_prefix") != NULL);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_leaf(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("code.guide is a public local read that names lint-fast") {
        const struct zcl_command_spec *s = find_spec(reg, "code.guide");
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ(s->authority, ZCL_COMMAND_AUTH_PUBLIC);
        ASSERT_EQ(s->scope, ZCL_COMMAND_SCOPE_LOCAL);
        ASSERT(s->handler == zcl_native_handle_code_guide);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        struct zcl_command_request request;
        memset(&request, 0, sizeof(request));
        request.spec = s;
        request.input = &input;
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.code_guide.v1");
        zcl_native_handle_code_guide(&request, &reply);
        ASSERT(reply.exit_code == ZCL_COMMAND_EXIT_OK);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "start_command")),
                      "z23 code impact <file.c>") == 0);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "lint_command")),
                      "make lint-fast") == 0);
#if defined(__APPLE__)
        const char *expected_proof = "make -j2 agent-verify ONLY=@changed";
#else
        const char *expected_proof = "make -j8 agent-verify ONLY=@changed";
#endif
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "proof_command")),
                      expected_proof);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "push_command")),
                      "build/bin/z23-dev dev land submit --worktree=$PWD --note=STABLE_TRAIN_NAME") == 0);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "push_note")),
                      "unique train name; reuse it across retries") != NULL);
        ASSERT(strcmp(json_get_str(json_get(&reply.data,
                                             "receipt_status_command")),
                      "build/bin/z23-dev dev proof status") == 0);
        ASSERT(strstr(json_get_str(json_get(&reply.data, "never")),
                      "test_zcl") != NULL);
        ASSERT(strcmp(json_get_str(json_get(&reply.data, "docs")),
                      "docs/dev/DEVELOPING.md") == 0);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* code.guide task brief: input in, bounded zcl.code_guide_brief.v1 out. */

static bool brief_write(const char *root, const char *rel, const char *text)
{
    char path[PATH_MAX];
    FILE *f;
    if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, rel) >= sizeof(path))
        return false;
    f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fputs(text, f) >= 0;
    return fclose(f) == 0 && ok;
}

static void brief_no_bootstrap(void)
{
}

/* Validate then run code.guide on `input_text` against the fixture root. The
 * RPC client points at the fixture, which holds no node cookie, and the real
 * endpoint bootstrap is replaced, so no run can reach a live node. */
static bool brief_run(const char *root, const char *input_text,
                      struct zcl_command_reply *reply, char *why, size_t why_size)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = find_spec(reg, "code.guide");
    struct json_value input;
    struct zcl_command_context ctx = { .registry = reg, .source_root = root,
                                       .authority_ceiling = ZCL_COMMAND_AUTH_OWNER };
    struct zcl_command_request request = {
        .spec = spec, .context = &ctx, .input = &input,
    };
    char *saved_dir = strdup(node_rpc_client_datadir());
    int saved_port = node_rpc_test_client_port();
    bool ok;
    json_init(&input);
    ok = spec && json_read(&input, input_text, strlen(input_text)) &&
         zcl_command_registry_input_validate(spec, &input, why, why_size);
    zcl_command_reply_init(reply, "zcl.test.code_guide_brief.v1");
    node_rpc_client_init(root, 1);
    zcl_native_fleet_board_test_set_bootstrap(brief_no_bootstrap);
    if (ok)
        spec->handler(&request, reply);
    zcl_native_fleet_board_test_set_bootstrap(NULL);
    node_rpc_client_init(saved_dir ? saved_dir : "", saved_port);
    free(saved_dir);
    json_free(&input);
    return ok;
}

static bool brief_array_has(const struct json_value *arr, const char *want)
{
    for (size_t i = 0; arr && i < json_size(arr); i++)
        if (strcmp(json_get_str(json_at(arr, i)), want) == 0)
            return true;
    return false;
}

static bool brief_fixture(char *root, size_t root_size)
{
    char long_rule[320] = "- ";
    char path[PATH_MAX];
    for (int i = 0; i < 120; i++)
        strcat(long_rule, "\xC3\xA9");
    strcat(long_rule, "\n");
    if (!test_mkdtemp(root, root_size, "code_guide_brief"))
        return false;
    snprintf(path, sizeof(path), "%s/tools", root);
    if (mkdir(path, 0700) != 0)
        return false;
    char tools_guide[1024];
    snprintf(tools_guide, sizeof(tools_guide),
             "# tools/\n\nRules:\n- Fixture rule one.\n%s%s- Fixture rule three.\n"
             "- Fixture rule four.\n\nTests: none.\n",
             long_rule, long_rule);
    return brief_write(root, "AGENTS.md", "# Root\n\nRoot fixture line.\n") &&
           brief_write(root, "tools/AGENTS.md", tools_guide);
}

#if defined(__linux__)
static bool brief_epoch_checkout(const struct json_value *next, const char *root)
{
    for (size_t i = 0; i < json_size(next); ++i) {
        const char *command = json_get_str(json_at(next, i));
        if (!command || strncmp(command, "z23 ops host gc --checkout=", 27) != 0)
            continue;
        wordexp_t words = {0};
        if (wordexp(command, &words, WRDE_NOCMD) != 0) return false;
        bool matches = words.we_wordc == 6 &&
            strncmp(words.we_wordv[4], "--checkout=", 11) == 0 &&
            strcmp(words.we_wordv[4] + 11, root) == 0 &&
            strcmp(words.we_wordv[5], "--epoch_keep=1") == 0;
        wordfree(&words);
        return matches;
    }
    return false;
}
#endif

static int test_code_guide_brief(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192];
    struct zcl_command_reply reply;
    TEST("code.guide brief names the AGENTS.md owner, routed tests and next commands") {
        ASSERT(brief_fixture(root, sizeof(root)));
        ASSERT(brief_run(root, "{\"paths\":[\"tools/command/native_command.c\"]}",
                         &reply, why, sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "schema")),
                      "zcl.code_guide_brief.v1");
        const struct json_value *owner = json_at(json_get(&reply.data, "owners"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(owner, "file")), "tools/AGENTS.md");
        ASSERT_STR_EQ(json_get_str(json_at(json_get(owner, "rules"), 0)),
                      "Fixture rule one.");
        struct agent_impact_acc acc;
        bool crisk = false;
        const char *route = zcl_native_code_route_for_path(
            "tools/command/native_command.c", &acc, &crisk);
        ASSERT(acc.groups_len > 0);
        ASSERT(brief_array_has(json_get(&reply.data, "tests"), route));
        ASSERT(json_get(&reply.data, "tests_unmapped") == NULL);
        const char *proof = json_get_str(json_at(json_get(&reply.data, "next"), 0));
        char full[1024], expected[1200];
        ASSERT(zcl_test_group_family_csv(json_get_str(json_at(json_get(&reply.data, "tests"), 0)), full, sizeof(full)));
        ASSERT(snprintf(expected, sizeof(expected), "make -j8 t-fast-exact ONLY=%s # first mapped group", full) < (int)sizeof(expected));
        ASSERT_STR_EQ(proof, expected);
        ASSERT(strstr(proof, "make_lint_gates") == NULL);
        const struct json_value *next = json_get(&reply.data, "next");
        ASSERT_STR_EQ(json_get_str(json_at(next, json_size(next) - 1)),
                      "z23 ops host gc --apply=false");
        ASSERT(json_write(&reply.data, NULL, 0) <= 2048);
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root, "{\"paths\":[\"tools/dev/build-epoch-session.sh\"]}",
                         &reply, why, sizeof(why)));
        next = json_get(&reply.data, "next");
#if defined(__linux__)
        ASSERT(brief_epoch_checkout(next, root));
#else
        for (size_t i = 0; i < json_size(next); ++i) {
            const char *command = json_get_str(json_at(next, i));
            ASSERT(command && !strstr(command, "--epoch_keep="));
            ASSERT(!strstr(command, "z23 ops host gc --checkout="));
        }
#endif
        ASSERT(brief_array_has(next, "z23 ops host gc --apply=false"));
        zcl_command_reply_free(&reply);
#if defined(__linux__)
        ASSERT(brief_run(".", "{\"paths\":[\"tools/dev/build-epoch-session.sh\"]}",
                         &reply, why, sizeof(why)));
        char *canonical = realpath(".", NULL);
        ASSERT(canonical != NULL);
        bool matches = brief_epoch_checkout(json_get(&reply.data, "next"), canonical);
        free(canonical);
        ASSERT(matches);
        zcl_command_reply_free(&reply);
        char quoted[PATH_MAX + 20];
        snprintf(quoted, sizeof(quoted), "%s friend's", root);
        ASSERT_EQ(rename(root, quoted), 0);
        ASSERT(brief_run(quoted, "{\"paths\":[\"tools/dev/build-epoch-session.sh\"]}",
                         &reply, why, sizeof(why)));
        canonical = realpath(quoted, NULL);
        ASSERT(canonical != NULL);
        matches = brief_epoch_checkout(json_get(&reply.data, "next"), canonical);
        free(canonical);
        zcl_command_reply_free(&reply);
        ASSERT_EQ(rename(quoted, root), 0);
        ASSERT(matches);
        snprintf(quoted, sizeof(quoted), "%s/missing", root);
        ASSERT(brief_run(quoted, "{\"paths\":[\"tools/dev/build-epoch-session.sh\"]}",
                         &reply, why, sizeof(why)));
        ASSERT(!brief_epoch_checkout(json_get(&reply.data, "next"), quoted));
        zcl_command_reply_free(&reply);
#endif
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_fetch_focus(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192];
    struct zcl_command_reply reply;
    TEST("code.guide keeps exact fetch proof visible under the test cap") {
        ASSERT(brief_fixture(root, sizeof(root)));
        ASSERT(brief_run(root,
            "{\"paths\":[\"cognition/modules/codeindex/src/codeindex_fetch.c\"]}",
            &reply, why, sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *tests = json_get(&reply.data, "tests");
        ASSERT(brief_array_has(tests, "code_fetch"));
        ASSERT_STR_EQ(json_get_str(json_at(tests, 0)), "code_fetch");
        struct agent_impact_acc acc;
        bool risk = false;
        const char *route = zcl_native_code_route_for_path(
            "cognition/modules/codeindex/src/codeindex_fetch.c", &acc, &risk);
        ASSERT(brief_array_has(tests, route));
        ASSERT(json_size(tests) <= 12);
        ASSERT(brief_array_has(json_get(&reply.data, "cut"), "tests"));
        ASSERT(json_write(&reply.data, NULL, 0) <= 2048);
        zcl_command_reply_free(&reply);
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_literal_priority(void)
{
    int failures = 0;
    TEST("code.guide priority accepts literal alternatives and excludes glob-only matches") {
        const char *literal_paths[] = {
            "cognition/modules/codeindex/src/codeindex_fetch.c",
            "cognition/modules/codeindex/include/codeindex/codeindex_fetch.h",
        };
        for (size_t i = 0; i < sizeof(literal_paths) / sizeof(*literal_paths); i++) {
            struct agent_impact_acc acc = {0};
            agent_impact_collect_literal_groups(literal_paths[i], &acc);
            ASSERT(acc.groups_len > 0);
            ASSERT_STR_EQ(acc.groups[0], "code_fetch");
        }
        struct agent_impact_acc literal = {0}, full = {0};
        const char *glob_only = "cognition/modules/codeindex/src/brief_no_literal_rule.c";
        agent_impact_collect_literal_groups(glob_only, &literal);
        ASSERT_EQ(literal.groups_len, 0);
        ASSERT(agent_impact_apply_shared_rules(glob_only, &full));
        ASSERT(full.groups_len > 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_devagent_focus(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192];
    struct zcl_command_reply reply;
    const char *leaves[] = {"claim", "start", "done"};
    TEST("code.guide recommends the devagent behavioral proof before generic catalog checks") {
        ASSERT(brief_fixture(root, sizeof(root)));
        for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
            char input[192], proof[96], group[64];
            snprintf(input, sizeof(input), "{\"paths\":[\"tools/command/native_devagent_%s.c\"]}", leaves[i]);
            snprintf(proof, sizeof(proof), "make -j8 t-fast-exact ONLY=test_devagent_%s # first mapped group", leaves[i]);
            snprintf(group, sizeof(group), "devagent_%s", leaves[i]);
            ASSERT(brief_run(root, input, &reply, why, sizeof(why)));
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            const struct json_value *next = json_get(&reply.data, "next");
            ASSERT_STR_EQ(json_get_str(json_at(next, 0)), proof);
            ASSERT_STR_EQ(json_get_str(json_at(next, 1)), "make -j\"$(nproc 2>/dev/null || echo 2)\" lint-fast-preflight");
            ASSERT(brief_array_has(json_get(&reply.data, "tests"), group));
            ASSERT(brief_array_has(json_get(&reply.data, "tests"), "command_registry_catalog"));
            ASSERT(brief_array_has(json_get(&reply.data, "tests"), "make_lint_gates"));
            ASSERT(json_write(&reply.data, NULL, 0) <= 2048);
            zcl_command_reply_free(&reply);
        }
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_brief_budget(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192];
    struct zcl_command_reply reply;
    TEST("code.guide brief stays within its budget, reports every cut and keeps UTF-8 whole") {
        ASSERT(brief_fixture(root, sizeof(root)));
        ASSERT(brief_run(root,
                         "{\"paths\":[\"tools/command/native_command.c\"],\"budget\":512}",
                         &reply, why, sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_write(&reply.data, NULL, 0) <= 512);
        ASSERT(json_get_bool(json_get(&reply.data, "truncated")));
        ASSERT(json_size(json_get(&reply.data, "cut")) > 0);
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root,
                         "{\"paths\":[\"tools/command/native_command.c\"],\"budget\":8192}",
                         &reply, why, sizeof(why)));
        const struct json_value *rules =
            json_get(json_at(json_get(&reply.data, "owners"), 0), "rules");
        const char *wide = json_get_str(json_at(rules, 1));
        size_t n = strlen(wide);
        ASSERT(n > 3 && n < 200);
        ASSERT_STR_EQ(wide + n - 3, "...");
        size_t prefix_len = n - 3;
        ASSERT(prefix_len % 2 == 0);
        for (size_t i = 0; i < prefix_len; i += 2)
            ASSERT((unsigned char)wide[i] == 0xC3 && (unsigned char)wide[i + 1] == 0xA9);
        ASSERT(json_get_bool(json_get(&reply.data, "truncated")));
        ASSERT(brief_array_has(json_get(&reply.data, "cut"), "owner_rules"));
        zcl_command_reply_free(&reply);
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_lint_catalog(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192], family[1024], expected[1200];
    struct zcl_command_reply reply;
    TEST("code.guide exposes the lint catalog after sole-fallback proof commands") {
        ASSERT(zcl_test_group_family_csv("make_lint_gates", family, sizeof(family)));
        ASSERT(snprintf(expected, sizeof(expected), "make -j8 t-fast-exact ONLY=%s # first mapped group", family) < (int)sizeof(expected));
        ASSERT(brief_fixture(root, sizeof(root)));
        ASSERT(brief_run(root, "{\"paths\":[\"tools/zcc.c\"]}",
                         &reply, why, sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *next = json_get(&reply.data, "next");
        ASSERT_EQ(json_size(next), 3u);
        ASSERT_STR_EQ(json_get_str(json_at(next, 0)), expected);
        ASSERT_STR_EQ(json_get_str(json_at(next, 1)), "build/bin/z23-lint run --list");
        ASSERT_STR_EQ(json_get_str(json_at(next, 2)),
                      "z23 ops host gc --apply=false");
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root,
                         "{\"paths\":[\"tools/guide_catalog" "_fixture.def\"],\"budget\":8192}",
                         &reply, why, sizeof(why)));
        next = json_get(&reply.data, "next");
        ASSERT_EQ(json_size(next), 4u);
        ASSERT_STR_EQ(json_get_str(json_at(next, 0)), expected);
        ASSERT_STR_EQ(json_get_str(json_at(next, 1)), "make -j\"$(nproc 2>/dev/null || echo 2)\" lint-fast-preflight");
        ASSERT_STR_EQ(json_get_str(json_at(next, 2)), "build/bin/z23-lint run --list");
        ASSERT_STR_EQ(json_get_str(json_at(next, 3)),
                      "z23 ops host gc --apply=false");
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root,
                         "{\"paths\":[\"tools/guide_catalog" "_fixture.def\"],\"budget\":256}",
                         &reply, why, sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_write(&reply.data, NULL, 0) <= 256);
        ASSERT(json_get_bool(json_get(&reply.data, "truncated")));
        ASSERT(brief_array_has(json_get(&reply.data, "cut"), "next"));
        ASSERT(json_get(&reply.data, "next") == NULL);
        ASSERT(!brief_array_has(json_get(&reply.data, "next"), "build/bin/z23-lint run --list"));
        ASSERT(!brief_array_has(json_get(&reply.data, "next"),
                                "z23 ops host gc --apply=false"));
        zcl_command_reply_free(&reply);
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_lint_catalog_exclusions(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192];
    struct zcl_command_reply reply;
    const char *inputs[] = {
        "{\"paths\":[\"tools/command/native_command.c\"]}",
        "{\"paths\":[\"tools/zcc.c\",\"tools/command/native_command.c\"]}",
        "{\"paths\":[\"tools/zcc.c\",\"tools/command/native_command.c\"],\"budget\":256}",
        ("{\"paths\":[\"does/not/" "exist.xyz\"]}")
    };
    TEST("code.guide does not infer lint catalog eligibility from reduced or unmapped groups") {
        ASSERT(brief_fixture(root, sizeof(root)));
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
            ASSERT(brief_run(root, inputs[i], &reply, why, sizeof(why)));
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            ASSERT(!brief_array_has(json_get(&reply.data, "next"), "build/bin/z23-lint run --list"));
            zcl_command_reply_free(&reply);
        }
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_code_guide_brief_edges(void)
{
    int failures = 0;
    char root[PATH_MAX], why[192];
    struct zcl_command_reply reply;
    TEST("code.guide brief marks unmapped paths and refuses bad input") {
        ASSERT(brief_fixture(root, sizeof(root)));
        ASSERT(brief_run(root, "{\"paths\":\"does/not/" "exist.xyz\"}", &reply, why,
                         sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&reply.data, "tests_unmapped")));
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&reply.data, "next"), 0)),
                      "build/bin/z23 code cost does/not/" "exist.xyz");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(json_get(&reply.data, "owners"), 0), "file")),
                      "AGENTS.md");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "lessons_unavailable")),
                      "NODE_UNAVAILABLE");
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root, "{\"paths\":[\"../etc/passwd\"]}", &reply, why, sizeof(why)));
        ASSERT_STR_EQ(reply.error.code, "BAD_CODE_GUIDE_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root, "{\"paths\":\"/etc/passwd\"}", &reply, why, sizeof(why)));
        ASSERT_STR_EQ(reply.error.code, "BAD_CODE_GUIDE_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root, "{\"paths\":[\"a\\u0001b.c\"]}", &reply, why, sizeof(why)));
        ASSERT_STR_EQ(reply.error.code, "BAD_CODE_GUIDE_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root, "{\"paths\":\"tools/x.c,does/not/" "exist.xyz\"}", &reply, why,
                         sizeof(why)));
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_size(json_get(&reply.data, "owners")), 2u);
        ASSERT(json_get_bool(json_get(&reply.data, "tests_unmapped")));
        zcl_command_reply_free(&reply);
        ASSERT(brief_run(root, "{\"budget\":512}", &reply, why, sizeof(why)));
        ASSERT_STR_EQ(reply.error.code, "BAD_CODE_GUIDE_INPUT");
        zcl_command_reply_free(&reply);
        ASSERT(!brief_run(root, "{\"paths\":[\"a.c\"],\"bogus\":\"x\"}", &reply, why,
                          sizeof(why)));
        zcl_command_reply_free(&reply);
        ASSERT(!brief_run(root, "{\"paths\":[\"a.c\"],\"budget\":99}", &reply, why,
                          sizeof(why)));
        zcl_command_reply_free(&reply);
        test_rm_rf_recursive(root);
        PASS();
    } _test_next:;
    return failures;
}

static int test_root_menu_budget(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("root menu is within its byte budget") {
        size_t n = zcl_command_registry_menu_json(reg, "root", out,
                                                  sizeof(out));
        ASSERT(n > 0);
        ASSERT(n <= ZCL_COMMAND_ROOT_BUDGET);
        PASS();
    } _test_next:;
    return failures;
}

static int test_branch_menus_shallow(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("branch menus stay in budget and list only immediate children") {
        const char *branches[] = { "core", "core.chain", "core.wallet",
                                   "ops", "ops.debug", "discover" };
        for (size_t b = 0; b < sizeof(branches) / sizeof(branches[0]); b++) {
            size_t n = zcl_command_registry_menu_json(reg, branches[b], out,
                                                      sizeof(out));
            ASSERT(n > 0);
            ASSERT(n <= ZCL_COMMAND_BRANCH_BUDGET);
            struct json_value doc;
            ASSERT(json_read(&doc, out, n) && doc.type == JSON_OBJ);
            const struct json_value *children = json_get(&doc, "children");
            ASSERT(children && children->type == JSON_ARR);
            for (size_t i = 0; i < children->num_children; i++) {
                const char *cpath =
                    json_get_str(json_get(&children->children[i], "path"));
                const struct zcl_command_spec *cs = find_spec(reg, cpath);
                ASSERT(cs != NULL);
                ASSERT_STR_EQ(cs->parent, branches[b]);
            }
            json_free(&doc);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_bounded(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("search returns at most five ranked matches") {
        const char *queries[] = { "block", "wallet", "sync", "peer", "a" };
        for (size_t q = 0; q < sizeof(queries) / sizeof(queries[0]); q++) {
            size_t n = zcl_command_registry_search_json(reg, queries[q], out,
                                                        sizeof(out));
            ASSERT(n > 0);
            struct json_value doc;
            ASSERT(json_read(&doc, out, n) && doc.type == JSON_OBJ);
            const struct json_value *matches = json_get(&doc, "matches");
            ASSERT(matches && matches->type == JSON_ARR);
            ASSERT(matches->num_children <= ZCL_COMMAND_SEARCH_LIMIT);
            json_free(&doc);
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool search_string_is(const struct json_value *value, const char *expected)
{
    const char *text = json_get_str(value);
    return text && expected && strcmp(text, expected) == 0;
}

static int test_search_brief(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *search = find_spec(reg, "discover.search");
    TEST("search brief returns registry contracts and preserves ordinary search") {
        ASSERT(search && search->handler);
        char expected[ZCL_COMMAND_LIST_BUDGET + 1], actual[sizeof(expected)], why[256];
        size_t n = zcl_command_registry_search_json(reg, search->path, expected, sizeof(expected));
        ASSERT(n > 0);
        const char *cases[] = {
            "{\"query\":\"discover.search\"}",
            "{\"query\":\"discover.search\",\"brief\":false}",
            "{\"query\":\"discover.search\",\"brief\":true}",
            "{\"query\":\"discover.search\",\"brief\":\"true\"}"
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct json_value input;
            ASSERT(json_read(&input, cases[i], strlen(cases[i])));
            bool valid = zcl_command_registry_input_validate(search, &input, why, sizeof(why));
            ASSERT_EQ(valid, i != 3);
            if (!valid) { json_free(&input); continue; }
            struct zcl_command_request request = { .spec = search, .input = &input };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, search->output_schema);
            search->handler(&request, &reply);
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            const struct json_value *matches = json_get(&reply.data, "matches");
            ASSERT(matches && matches->num_children == ZCL_COMMAND_SEARCH_LIMIT);
            const struct json_value *first = json_at(matches, 0);
            if (i < 2) {
                ASSERT_EQ(json_write(&reply.data, actual, sizeof(actual)), n);
                ASSERT(memcmp(actual, expected, n) == 0);
                ASSERT(!json_get(first, "policy"));
            } else {
                ASSERT(search_string_is(json_get(first, "path"), search->path));
                ASSERT(search_string_is(json_at(json_get(first, "required_keys"), 0), "query"));
                for (size_t j = 0; j < matches->num_children; j++) {
                    const struct json_value *hit = json_at(matches, j);
                    const char *path = json_get_str(json_get(hit, "path"));
                    ASSERT(path);
                    const struct zcl_command_spec *spec = find_spec(reg, path);
                    ASSERT(spec);
                    ASSERT(search_string_is(json_get(hit, "summary"), spec->summary));
                    ASSERT(search_string_is(json_get(hit, "example"), spec->example));
                    const struct json_value *policy = json_get(hit, "policy");
                    ASSERT(search_string_is(json_get(policy, "layer"), zcl_command_layer_name(spec->layer)));
                    ASSERT(search_string_is(json_get(policy, "effect"), zcl_command_effect_name(spec->effect)));
                    ASSERT(search_string_is(json_get(policy, "risk"), zcl_command_risk_name(spec->risk)));
                    ASSERT(search_string_is(json_get(policy, "authority"), zcl_command_authority_name(spec->authority)));
                    ASSERT(search_string_is(json_get(policy, "confirmation"), zcl_command_confirmation_name(spec->confirmation)));
                }
            }
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static size_t search_total_matches(const struct zcl_command_registry *reg,
                                   const char *query, char *out, size_t out_sz)
{
    size_t n = zcl_command_registry_search_json(reg, query, out, out_sz);
    if (n == 0)
        return 0;
    struct json_value doc;
    if (!json_read(&doc, out, n) || doc.type != JSON_OBJ)
        return 0;
    const struct json_value *tm = json_get(&doc, "total_matches");
    size_t total = tm && tm->type == JSON_INT ? (size_t)json_get_int(tm) : 0;
    json_free(&doc);
    return total;
}

static int test_search_multiword(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("a space-separated query matches dotted command paths") {
        /* Multi-word queries match on any word and rank full coverage first; a
         * nonsense word alone matches nothing. */
        ASSERT(search_total_matches(reg, "dev loop", out, sizeof(out)) > 0);
        ASSERT(search_total_matches(reg, "loop dev", out, sizeof(out)) > 0);
        ASSERT(search_total_matches(reg, "zzznope", out, sizeof(out)) == 0);
        /* Single-word behavior is unchanged and still finds matches. */
        ASSERT(search_total_matches(reg, "loop", out, sizeof(out)) > 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_receive_address_search(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("receive address intent finds transparent address creation") {
        size_t n = zcl_command_registry_search_json(
            reg, "receive address", out, sizeof(out));
        ASSERT(n > 0);
        struct json_value doc;
        ASSERT(json_read(&doc, out, n) && doc.type == JSON_OBJ);
        const struct json_value *matches = json_get(&doc, "matches");
        ASSERT(matches && matches->type == JSON_ARR);
        bool found = false;
        for (size_t i = 0; i < matches->num_children; i++) {
            const char *path = json_get_str(
                json_get(&matches->children[i], "path"));
            if (path && strcmp(path, "core.wallet.address.new") == 0)
                found = true;
        }
        ASSERT(found);
        json_free(&doc);
        PASS();
    } _test_next:;
    return failures;
}

static int test_common_intent_search(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const char *queries[] = {"receiving funds", "checking sync",
                             "diagnosing peers", "using C23 packages", "ironwood", "ballot"};
    const char *paths[] = {"core.wallet.address.new", "core.sync.status",
                           "core.network.peers.list", "zcode.package.dev.use",
                           "core.chain.ballot", "core.chain.ballot"};
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("common user intents select the appropriate command first") {
        for (size_t i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
            size_t n = zcl_command_registry_search_json(reg, queries[i], out,
                                                       sizeof(out));
            ASSERT(n > 0);
            struct json_value doc;
            ASSERT(json_read(&doc, out, n) && doc.type == JSON_OBJ);
            const struct json_value *matches = json_get(&doc, "matches");
            ASSERT(matches && matches->type == JSON_ARR);
            ASSERT(matches->num_children > 0);
            const char *path = json_get_str(json_get(&matches->children[0], "path"));
            bool correct = path && strcmp(path, paths[i]) == 0;
            json_free(&doc);
            ASSERT(correct);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Ranking benchmark for discover.search. Each row is a plain-language intent
 * with the leaves that answer it (comma-separated). Measured against the
 * catalog at base d0a7aa0af on 2026-10-18 with the lexical, stemmed,
 * synonym-aware scorer: tuning set hit@1 = 21/25, hit@5 = 23/25; the same
 * 25 intents scored hit@1 = 10/25, hit@5 = 13/25 with the previous
 * all-terms-substring scorer. Held-out set (written before tuning, never used
 * to tune): hit@1 = 8/10, hit@5 = 9/10. The asserted floors leave room for
 * leaves added later. Known misses: "open a shell on another machine"
 * (ops.mesh.terminal ranks below the ssh shell leaves) and "telemetry events"
 * (ops.telemetry.watch ranks below its siblings and dev.loop.events). */
struct search_rank_case {
    const char *query;
    const char *expected;
};

static const struct search_rank_case SEARCH_RANK_TUNING[] = {
    {"search the wiki", "fleet.wiki.find"},
    {"post to the board", "fleet.board.post"},
    {"disk usage on a machine", "fleet.vitals.table,fleet.vitals.sample"},
    {"open a shell on another machine", "ops.mesh.terminal"},
    {"show help for a command", "discover.describe,discover.help"},
    {"input schema of a command", "discover.schema"},
    {"find source code for a feature", "code.guide,code.find"},
    {"check fleet health", "fleet.doctor"},
    {"telemetry events", "ops.telemetry.watch"},
    {"list agent workspaces", "dev.fleet.agents"},
    {"write a wiki page", "fleet.wiki.write"},
    {"list wiki pages", "fleet.wiki.list"},
    {"list fleet machines", "fleet.machines"},
    {"install a plugin", "plugin.install"},
    {"invite a machine", "fleet.invite"},
    {"grant a role", "fleet.roles.grant"},
    {"wallet balance", "core.wallet.balance"},
    {"package a checkout",
     "zcode.package.checkout,zcode.workspace.source.package.checkout"},
    {"node sync status", "core.sync.status,core.status,status"},
    {"retry a proof", "dev.proof.retry"},
    {"list work cards", "work.list"},
    {"show a work card", "work.show"},
    {"land a change", "dev.land.submit"},
    {"landing queue status", "dev.land.status"},
    {"read a wiki page", "fleet.wiki.read"},
};

static const struct search_rank_case SEARCH_RANK_HELD_OUT[] = {
    {"who is on the roster", "fleet.roster.head,ops.mesh.roster"},
    {"revoke a role", "fleet.roles.revoke"},
    {"wait for a block height", "core.chain.wait.height"},
    {"send a transaction", "core.wallet.transaction.send"},
    {"list peers", "core.network.peers.list"},
    {"rescan the wallet", "core.wallet.rescan"},
    {"back up my wallet", "core.wallet.backup.now"},
    {"show the latest failure diagnosis",
     "dev.diagnose.latest,dev.diagnose.show"},
    {"mempool contents", "core.chain.mempool.list"},
    {"register a name", "app.names.register"},
};

/* 1-based rank of the first expected leaf among the returned matches, or 0. */
static size_t search_rank_of(const struct zcl_command_registry *reg,
                             const char *query, const char *expected)
{
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    size_t n = zcl_command_registry_search_json(reg, query, out, sizeof(out));
    struct json_value doc;
    if (n == 0 || !json_read(&doc, out, n))
        return 0;
    size_t rank = 0;
    const struct json_value *matches = json_get(&doc, "matches");
    for (size_t i = 0; matches && !rank && i < matches->num_children; i++) {
        const char *path =
            json_get_str(json_get(&matches->children[i], "path"));
        char key[ZCL_COMMAND_MAX_PATH + 3];
        snprintf(key, sizeof(key), ",%s,", path ? path : "");
        char list[512];
        snprintf(list, sizeof(list), ",%s,", expected);
        if (path && strstr(list, key))
            rank = i + 1;
    }
    json_free(&doc);
    return rank;
}

static int test_lab_feedback_search(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const char *queries[] = {"feedback", "reflex"};
    const char *paths[] = {"lab.run", "lab.test"};
    TEST("feedback and reflex find ready lab leaves") {
        for (size_t p = 0; p < sizeof(paths) / sizeof(paths[0]); p++) {
            const struct zcl_command_spec *spec = find_spec(reg, paths[p]);
            ASSERT(spec != NULL);
            ASSERT_EQ(spec->availability, ZCL_COMMAND_READY);
            for (size_t q = 0; q < sizeof(queries) / sizeof(queries[0]); q++)
                ASSERT(search_rank_of(reg, queries[q], paths[p]) > 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static void search_rank_tally(const struct zcl_command_registry *reg,
                              const struct search_rank_case *cases, size_t n,
                              size_t *hit1, size_t *hit5)
{
    *hit1 = 0;
    *hit5 = 0;
    for (size_t i = 0; i < n; i++) {
        size_t rank = search_rank_of(reg, cases[i].query, cases[i].expected);
        *hit1 += rank == 1;
        *hit5 += rank >= 1;
    }
}

static int test_search_rank_benchmark(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("search ranks plain-language intents: hit@5 >= 22/25, hit@1 >= 15/25") {
        size_t hit1, hit5;
        search_rank_tally(reg, SEARCH_RANK_TUNING,
                          sizeof(SEARCH_RANK_TUNING) /
                              sizeof(SEARCH_RANK_TUNING[0]),
                          &hit1, &hit5);
        printf("[search-rank tuning] hit@1=%zu/25 hit@5=%zu/25\n", hit1, hit5);
        ASSERT(hit5 >= 22);
        ASSERT(hit1 >= 15);
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_rank_held_out(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("search ranks held-out intents: hit@5 >= 8/10, hit@1 >= 6/10") {
        size_t hit1, hit5;
        search_rank_tally(reg, SEARCH_RANK_HELD_OUT,
                          sizeof(SEARCH_RANK_HELD_OUT) /
                              sizeof(SEARCH_RANK_HELD_OUT[0]),
                          &hit1, &hit5);
        printf("[search-rank held-out] hit@1=%zu/10 hit@5=%zu/10\n", hit1,
               hit5);
        ASSERT(hit5 >= 8);
        ASSERT(hit1 >= 6);
        PASS();
    } _test_next:;
    return failures;
}

static size_t search_top_paths(const struct zcl_command_registry *reg,
                               const char *query,
                               char paths[][ZCL_COMMAND_MAX_PATH])
{
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    size_t n = zcl_command_registry_search_json(reg, query, out, sizeof(out));
    struct json_value doc;
    if (n == 0 || !json_read(&doc, out, n))
        return 0;
    const struct json_value *matches = json_get(&doc, "matches");
    size_t count = matches ? matches->num_children : 0;
    for (size_t i = 0; i < count && i < ZCL_COMMAND_SEARCH_LIMIT; i++)
        snprintf(paths[i], ZCL_COMMAND_MAX_PATH, "%s",
                 json_get_str(json_get(&matches->children[i], "path")));
    json_free(&doc);
    return count;
}

static bool search_top_paths_equal(const struct zcl_command_registry *reg,
                                   const char *a, const char *b)
{
    char pa[ZCL_COMMAND_SEARCH_LIMIT][ZCL_COMMAND_MAX_PATH];
    char pb[ZCL_COMMAND_SEARCH_LIMIT][ZCL_COMMAND_MAX_PATH];
    size_t na = search_top_paths(reg, a, pa);
    size_t nb = search_top_paths(reg, b, pb);
    if (na == 0 || na != nb)
        return false;
    for (size_t i = 0; i < na; i++)
        if (strcmp(pa[i], pb[i]) != 0)
            return false;
    return true;
}

/* Front-door onboarding intents: a new agent's first query must reach the
 * wiki, the lab or the work cards within three results. Written for the
 * onboarding tags, separate from the tuning and held-out sets above. */
static const struct search_rank_case SEARCH_RANK_FRONT_DOOR[] = {
    {"first steps", "discover.wiki,lab.run,work.list"},
    {"start", "discover.wiki,lab.run,work.list"},
    {"getting started", "discover.wiki,lab.run,work.list"},
    {"new agent", "discover.wiki,lab.run,work.list"},
};

static int test_search_rank_front_door(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("search puts the wiki, lab or work cards in the top three for newcomer queries") {
        for (size_t i = 0; i < sizeof(SEARCH_RANK_FRONT_DOOR) /
                                   sizeof(SEARCH_RANK_FRONT_DOOR[0]);
             i++) {
            size_t rank = search_rank_of(reg, SEARCH_RANK_FRONT_DOOR[i].query,
                                         SEARCH_RANK_FRONT_DOOR[i].expected);
            if (rank < 1 || rank > 3)
                printf("[front-door] \"%s\" rank=%zu\n",
                       SEARCH_RANK_FRONT_DOOR[i].query, rank);
            ASSERT(rank >= 1 && rank <= 3);
        }
        char paths[ZCL_COMMAND_SEARCH_LIMIT][ZCL_COMMAND_MAX_PATH];
        size_t n = search_top_paths(reg, "first steps", paths);
        ASSERT(n > 0);
        for (size_t i = 0; i < n; i++)
            ASSERT(strcmp(paths[i], "core.wallet.recovery.restore") != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_stop_words(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("stop words do not change ranking") {
        ASSERT(search_rank_of(reg, "list wiki pages", "fleet.wiki.list") == 1);
        ASSERT(search_rank_of(reg, "please list the wiki pages for me",
                              "fleet.wiki.list") == 1);
        ASSERT(search_top_paths_equal(reg, "list wiki pages",
                                      "list of the wiki pages"));
        ASSERT(search_total_matches(reg, "the of", out, sizeof(out)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_stemming(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("suffix stemming matches -s, -ing and -ed forms") {
        ASSERT(search_rank_of(reg, "reading wiki pages", "fleet.wiki.read") == 1);
        ASSERT(search_rank_of(reg, "writing wiki page", "fleet.wiki.write") == 1);
        ASSERT(search_rank_of(reg, "retrying proof", "dev.proof.retry") == 1);
        ASSERT(search_rank_of(reg, "granted roles", "fleet.roles.grant") == 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_vocabulary(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("vocabulary groups bridge words the leaf does not use") {
        /* health -> doctor; machine -> host/node; disk -> vitals */
        ASSERT(search_rank_of(reg, "check fleet health", "fleet.doctor") == 1);
        ASSERT(search_rank_of(reg, "disk usage on a machine",
                              "fleet.vitals.table") >= 1);
        ASSERT(search_rank_of(reg, "shell mesh", "ops.mesh.terminal") >= 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_any_word(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("any matching word counts: no all-words requirement") {
        ASSERT(search_total_matches(reg, "wiki zzznope", out, sizeof(out)) > 0);
        ASSERT(search_total_matches(reg, "zzznope", out, sizeof(out)) == 0);
        ASSERT(search_rank_of(reg, "zzznope fleet wiki find",
                              "fleet.wiki.find") >= 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_search_latency(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("search latency is reported against the 50 ms leaf budget") {
        enum { RUNS = 200 };
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < RUNS; i++)
            ASSERT(zcl_command_registry_search_json(
                       reg, "open a shell on another machine", out,
                       sizeof(out)) > 0);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double us = ((double)(t1.tv_sec - t0.tv_sec) * 1e6 +
                     (double)(t1.tv_nsec - t0.tv_nsec) / 1e3) / RUNS;
        printf("[search-rank latency] mean=%.0f us over %d runs\n", us, RUNS);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ready_leaves_bound(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every READY leaf has a non-NULL handler and bridge binding") {
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *s = &reg->commands[i];
            if (s->mode == ZCL_COMMAND_MODE_BRANCH)
                continue;
            if (s->availability != ZCL_COMMAND_READY)
                continue;
            ASSERT(s->handler != NULL);
            if (s->handler == zcl_native_bridge_command)
                ASSERT(bridge_has_exact_binding(s->path));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_bridge_bindings_reverse(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every sampled bridge binding names a READY native leaf") {
        const char *sample[] = {
            "status", "core.status", "core.chain.tip", "ops.health",
            "ops.metrics", "core.storage.query", "core.chain.block.get",
        };
        for (size_t i = 0; i < sizeof(sample) / sizeof(sample[0]); i++) {
            ASSERT(bridge_has_exact_binding(sample[i]));
            const struct zcl_command_spec *s = find_spec(reg, sample[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT(s->handler == zcl_native_bridge_command);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_bootstatus_projects_recovery_and_blocker(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("core.node.bootstatus projects typed recovery and named blocker") {
        const struct zcl_command_spec *spec =
            find_spec(reg, "core.node.bootstatus");
        char tmpl[256];
        char *dir = test_mkdtemp(tmpl, sizeof(tmpl), "zcl_native_bootstatus");
        ASSERT(spec != NULL);
        ASSERT(dir != NULL);

        boot_status_init(dir);
        boot_status_note_stage((int)BOOT_STAGE_DB_OPEN);
        boot_status_set_progress("reindex_chainstate", 7000, 12000);
        boot_status_set_blocker("reindex_read_failed",
                                "block 7001 is unreadable");
        boot_status_init(NULL);

        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "datadir", dir);
        struct zcl_command_request request = {
            .spec = spec, .input = &input, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, spec->output_schema);
        zcl_native_handle_core_node_bootstatus(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "activity")),
                      "reindex_chainstate");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "progress_current")),
                  7000);
        ASSERT_EQ(json_get_int(json_get(&reply.data, "progress_target")),
                  12000);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "blocker")),
                      "reindex_read_failed");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "blocker_reason")),
                      "block 7001 is unreadable");
        zcl_command_reply_free(&reply);
        json_free(&input);

        char path[512];
        snprintf(path, sizeof(path), "%s/%s", dir,
                 ZCL_BOOT_STATUS_FILENAME);
        (void)unlink(path);
        (void)rmdir(dir);
        PASS();
    } _test_next:;
    boot_status_init(NULL);
    return failures;
}

#ifndef _WIN32
static int test_bootwait_requires_live_datadir_owner(void)
{
    int failures = 0;
    int owner_fd = -1;
    bool input_ready = false, reply_ready = false;
    char tmpl[512] = {0};
    char *dir = NULL;
    char path[512] = {0};
    struct json_value input;
    struct zcl_command_reply reply;
    TEST("bootwait refuses a stale serving beacon and accepts its live owner") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "core.node.bootwait");
        ASSERT(spec != NULL);
        dir = test_mkdtemp(tmpl, sizeof(tmpl), "zcl_native_bootwait");
        ASSERT(dir != NULL);
        boot_status_init(dir);
        boot_status_note_stage((int)BOOT_STAGE_READY);
        boot_status_init(NULL);

        json_init(&input);
        input_ready = true;
        json_set_object(&input);
        (void)json_push_kv_str(&input, "datadir", dir);
        (void)json_push_kv_int(&input, "timeout_ms", 1);
        struct zcl_command_request request = {
            .spec = spec, .input = &input, .view = "normal",
        };
        zcl_command_reply_init(&reply, spec->output_schema);
        reply_ready = true;
        zcl_native_handle_core_node_bootwait(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(reply.error.code, "BOOT_NODE_NOT_RUNNING");
        zcl_command_reply_free(&reply);
        reply_ready = false;

        ASSERT(snprintf(path, sizeof(path), "%s/zclassic23.pid", dir) > 0);
        owner_fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        ASSERT(owner_fd >= 0);
        ASSERT(flock(owner_fd, LOCK_EX | LOCK_NB) == 0);
        zcl_command_reply_init(&reply, spec->output_schema);
        reply_ready = true;
        zcl_native_handle_core_node_bootwait(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        PASS();
    } _test_next:;
    if (reply_ready) zcl_command_reply_free(&reply);
    if (input_ready) json_free(&input);
    if (owner_fd >= 0) (void)close(owner_fd);
    if (dir) {
        if (path[0]) (void)unlink(path);
        (void)snprintf(path, sizeof(path), "%s/%s", dir,
                       ZCL_BOOT_STATUS_FILENAME);
        (void)unlink(path);
        (void)rmdir(dir);
    }
    boot_status_init(NULL);
    return failures;
}
#endif

#ifndef _WIN32
/* bootwait range fixtures: drive zcl_command_registry_execute_json, which
 * (unlike the CLI front door) does not run the input validator. */
enum bw_kind { BW_INT, BW_STR };

static bool bw_dispatch(const struct zcl_command_spec *spec, const char *dir,
                        const char *key, enum bw_kind kind, int64_t val,
                        enum zcl_command_exit *code, char *code_str,
                        size_t code_str_sz, bool *msg_nonempty, int64_t *ms)
{
    static char out[8192];
    struct zcl_command_context ctx = {
        .registry = zcl_command_catalog(),
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    (void)json_push_kv_str(&input, "datadir", dir);
    if (kind == BW_INT)
        (void)json_push_kv_int(&input, key, val);
    else
        (void)json_push_kv_str(&input, key, "abc");
    if (strcmp(key, "heartbeat_ms") == 0)
        (void)json_push_kv_int(&input, "timeout_ms", 300);
    int64_t t0 = platform_time_monotonic_ms();
    size_t n = zcl_command_registry_execute_json(
        ctx.registry, spec, &ctx, &input, false, spec->path, "normal", 0, 0,
        NULL, out, sizeof(out), code);
    *ms = platform_time_monotonic_ms() - t0;
    json_free(&input);
    code_str[0] = '\0';
    *msg_nonempty = false;
    struct json_value env;
    if (n == 0 || !json_read(&env, out, n))
        return false;
    const struct json_value *err = json_get(&env, "error");
    const char *c = err ? json_get_str(json_get(err, "code")) : NULL;
    const char *m = err ? json_get_str(json_get(err, "message")) : NULL;
    if (c)
        (void)snprintf(code_str, code_str_sz, "%s", c);
    *msg_nonempty = m && m[0] && strstr(m, key) != NULL;
    json_free(&env);
    return true;
}

static int test_bootwait_input_ranges_through_dispatch(void)
{
    static const struct { const char *key; int64_t lo, hi; } keys[] = {
        { "timeout_ms", 1, 300000 }, { "heartbeat_ms", 100, 60000 },
    };
    int failures = 0;
    char tmpl[512] = {0};
    char *dir = NULL;
    char path[560] = {0};
    int owner_fd = -1;
    TEST("bootwait refuses out-of-range and mistyped timeout_ms/heartbeat_ms") {
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "core.node.bootwait");
        ASSERT(spec != NULL);
        dir = test_mkdtemp(tmpl, sizeof(tmpl), "zcl_native_bootwait_rng");
        ASSERT(dir != NULL);
        /* A serving beacon with a live owner, so every accepted request
         * returns at once and a missed refusal cannot hang the test. */
        boot_status_init(dir);
        boot_status_note_stage((int)BOOT_STAGE_READY);
        boot_status_init(NULL);
        ASSERT(snprintf(path, sizeof(path), "%s/zclassic23.pid", dir) > 0);
        owner_fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        ASSERT(owner_fd >= 0);
        ASSERT(flock(owner_fd, LOCK_EX | LOCK_NB) == 0);
        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
            const int64_t bad[] = { keys[k].lo - 1, keys[k].hi + 1, -1 };
            for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
                enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
                char cs[64];
                bool msg = false;
                int64_t ms = 0;
                ASSERT(bw_dispatch(spec, dir, keys[k].key, BW_INT, bad[i],
                                   &code, cs, sizeof(cs), &msg, &ms));
                ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
                ASSERT_STR_EQ(cs, "INVALID_INPUT");
                ASSERT(msg);
                ASSERT(ms < 200);
            }
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            char cs[64];
            bool msg = false;
            int64_t ms = 0;
            ASSERT(bw_dispatch(spec, dir, keys[k].key, BW_STR, 0, &code, cs,
                               sizeof(cs), &msg, &ms));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT_STR_EQ(cs, "INVALID_INPUT");
            ASSERT(msg);
            ASSERT(ms < 200);
        }
        /* Minimum and maximum of each key reach the existing behaviour. */
        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
            const int64_t good[] = { keys[k].lo, keys[k].hi };
            for (size_t i = 0; i < 2; i++) {
                enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
                char cs[64];
                bool msg = false;
                int64_t ms = 0;
                ASSERT(bw_dispatch(spec, dir, keys[k].key, BW_INT, good[i],
                                   &code, cs, sizeof(cs), &msg, &ms));
                ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            }
        }
        PASS();
    } _test_next:;
    if (owner_fd >= 0) (void)close(owner_fd);
    if (dir) {
        (void)snprintf(path, sizeof(path), "%s/zclassic23.pid", dir);
        (void)unlink(path);
        (void)snprintf(path, sizeof(path), "%s/%s", dir,
                       ZCL_BOOT_STATUS_FILENAME);
        (void)unlink(path);
        (void)rmdir(dir);
    }
    boot_status_init(NULL);
    return failures;
}
#endif

static int test_bridge_replacement_rejects_non_bridge_leaf(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("explicit bridge replacement rejects a non-bridge READY leaf") {
        const struct zcl_command_spec *target = find_spec(reg, "discover.help");
        zcl_native_body_fn replacement =
            zcl_native_bridge_body_for_path("core.status");
        ASSERT(target != NULL);
        ASSERT_EQ(target->availability, ZCL_COMMAND_READY);
        ASSERT(target->handler != zcl_native_bridge_command);
        ASSERT(replacement != NULL);

        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        struct zcl_command_request request = {
            .spec = target,
            .input = &input,
            .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, target->output_schema);
        zcl_native_bridge_run(&request, replacement, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INTERNAL);
        ASSERT_STR_EQ(reply.error.code, "NO_BRIDGE_BINDING");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* node_rpc_call strips the JSON-RPC envelope on node errors and keeps the
 * {"error": {...}} wrapper on local transport failures. The bridge must fail
 * closed for both shapes. */
static const char *g_bridge_rpc_error_fixture;
static const char *g_bridge_rpc_method_fixture;

static char *bridge_rpc_error_mock(const char *method,
                                   const char *params_json)
{
    (void)params_json;
    if (!g_bridge_rpc_method_fixture ||
        strcmp(method, g_bridge_rpc_method_fixture) != 0 ||
        !g_bridge_rpc_error_fixture)
        return strdup("null");
    return strdup(g_bridge_rpc_error_fixture);
}

static char *bridge_rpc_null_mock(const char *method,
                                  const char *params_json)
{
    (void)method;
    (void)params_json;
    return NULL;
}

static int test_messaging_inbox_wraps_rpc_array(void)
{
    int failures = 0;
    TEST("native messaging inbox preserves the RPC array in an object") {
        g_bridge_rpc_method_fixture = "msg_inbox_index";
        g_bridge_rpc_error_fixture =
            "[{\"msg_id\":\"abc\",\"read\":false}]";
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);

        struct zcl_native_body_err err = {0};
        char *body = zcl_native_msg_inbox_body(NULL, &err);
        struct json_value doc;
        json_init(&doc);
        bool parsed = body && json_read(&doc, body, strlen(body));
        const struct json_value *messages =
            parsed ? json_get(&doc, "messages") : NULL;
        const struct json_value *first =
            messages && messages->type == JSON_ARR ? json_at(messages, 0)
                                                   : NULL;
        bool ok = parsed && doc.type == JSON_OBJ && messages &&
                  messages->type == JSON_ARR && json_size(messages) == 1 &&
                  json_get_int(json_get(&doc, "shown")) == 1 &&
                  json_get(&doc, "total") == NULL &&
                  first && strcmp(json_get_str(json_get(first, "msg_id")),
                                  "abc") == 0;

        json_free(&doc);
        free(body);
        node_rpc_client_set_test_hook(NULL);
        g_bridge_rpc_method_fixture = NULL;
        g_bridge_rpc_error_fixture = NULL;
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

static int g_peer_add_rpc_calls;
static char g_peer_add_params[256];
static const char *g_peer_add_reply;

static char *peer_add_rpc_mock(const char *method, const char *params_json)
{
    if (!method || strcmp(method, "addnode") != 0)
        return strdup("{\"code\":-32601,\"message\":\"unexpected method\"}");
    g_peer_add_rpc_calls++;
    (void)snprintf(g_peer_add_params, sizeof(g_peer_add_params), "%s",
                   params_json ? params_json : "");
    return strdup(g_peer_add_reply ? g_peer_add_reply : "null");
}

/* msg_inbox serves the index object ({messages, shown, total}) directly now;
 * the wrapper must hand it through unchanged — same rows, same counts. */
static int test_messaging_inbox_passes_index_object_through(void)
{
    int failures = 0;
    TEST("native messaging inbox passes the index object through") {
        g_bridge_rpc_method_fixture = "msg_inbox_index";
        g_bridge_rpc_error_fixture =
            "{\"messages\":[{\"msg_id\":\"abc\",\"read\":false}],"
            "\"shown\":1,\"total\":7}";
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);

        struct zcl_native_body_err err = {0};
        char *body = zcl_native_msg_inbox_body(NULL, &err);
        struct json_value doc;
        json_init(&doc);
        bool parsed = body && json_read(&doc, body, strlen(body));
        const struct json_value *messages =
            parsed ? json_get(&doc, "messages") : NULL;
        bool ok = parsed && doc.type == JSON_OBJ &&
                  json_get_int(json_get(&doc, "shown")) == 1 &&
                  json_get_int(json_get(&doc, "total")) == 7 &&
                  messages && messages->type == JSON_ARR &&
                  json_size(messages) == 1;

        json_free(&doc);
        free(body);

        g_bridge_rpc_error_fixture = "{\"messages\":[],\"shown\":0}";
        body = zcl_native_msg_inbox_body(NULL, &err);
        json_init(&doc);
        parsed = body && json_read(&doc, body, strlen(body));
        ok = ok && parsed && doc.type == JSON_OBJ &&
             json_get(&doc, "total") == NULL &&
             json_get_int(json_get(&doc, "shown")) == 0;
        json_free(&doc);
        free(body);

        node_rpc_client_set_test_hook(NULL);
        g_bridge_rpc_method_fixture = NULL;
        g_bridge_rpc_error_fixture = NULL;
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

static int test_messaging_inbox_rejects_invalid_index(void)
{
    static const char *const invalid[] = {
        "null",
        "not-json",
        "{}",
        "{\"messages\":[],\"shown\":-1}",
        "{\"messages\":[],\"shown\":1}",
        "{\"messages\":{},\"shown\":0}",
        "{\"messages\":[],\"shown\":0,\"total\":-1}",
        "{\"messages\":[],\"shown\":0,\"total\":0.0}",
        "{\"messages\":[],\"shown\":0,\"extra\":0}",
        "{\"messages\":[],\"messages\":[],\"shown\":0}",
    };
    int failures = 0;
    TEST("native messaging inbox rejects malformed index results") {
        bool ok = true;
        g_bridge_rpc_method_fixture = "msg_inbox_index";
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            g_bridge_rpc_error_fixture = invalid[i];
            struct zcl_native_body_err err = {0};
            char *body = zcl_native_msg_inbox_body(NULL, &err);
            ok = ok && !body && err.status == ZCL_NATIVE_BODY_UNAVAILABLE &&
                 err.message[0] != '\0';
            free(body);
        }
        node_rpc_client_set_test_hook(NULL);
        g_bridge_rpc_method_fixture = NULL;
        g_bridge_rpc_error_fixture = NULL;
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

static int test_network_peer_add_binding(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("typed peer add requests numeric or direct onion P2P edges") {
        const struct zcl_command_spec *spec =
            find_spec(reg, "core.network.peers.add");
        ASSERT(spec != NULL);
        ASSERT_EQ(spec->availability, ZCL_COMMAND_READY);
        ASSERT(spec->handler == zcl_native_handle_network_peer_add);

        g_peer_add_rpc_calls = 0;
        g_peer_add_params[0] = '\0';
        g_peer_add_reply = "null";
        node_rpc_client_set_test_hook(peer_add_rpc_mock);

        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "address", "203.0.113.8:39023");
        struct zcl_command_request request = {
            .spec = spec, .input = &input, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, spec->output_schema);
        zcl_native_handle_network_peer_add(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_peer_add_rpc_calls, 1);
        ASSERT_STR_EQ(g_peer_add_params,
                      "[\"203.0.113.8:39023\",\"add\"]");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")),
                      "dial_requested");
        zcl_command_reply_free(&reply);
        json_free(&input);

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(
            &input, "address",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion");
        request.input = &input;
        zcl_command_reply_init(&reply, spec->output_schema);
        zcl_native_handle_network_peer_add(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(reply.error.mutated);
        ASSERT_EQ(g_peer_add_rpc_calls, 2);
        ASSERT(strstr(g_peer_add_params, ".onion") != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "transport")),
                      "tor+p2p_tcp");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "rendezvous")),
                      "direct_onion_p2p");
        zcl_command_reply_free(&reply);
        json_free(&input);

        /* Live node_rpc_call returns the JSON-RPC envelope, not a bare
         * null. The shipped handler must treat result:null as dial_requested
         * and still refuse a real error envelope. */
        g_peer_add_reply = "{\"result\":null,\"error\":null,\"id\":1}";
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(
            &input, "address",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8055");
        request.input = &input;
        zcl_command_reply_init(&reply, spec->output_schema);
        zcl_native_handle_network_peer_add(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(reply.error.code, "");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "status")),
                      "dial_requested");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "transport")),
                      "tor+p2p_tcp");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "rendezvous")),
                      "direct_onion_p2p");
        zcl_command_reply_free(&reply);
        json_free(&input);

        g_peer_add_reply =
            "{\"result\":null,\"error\":{\"code\":-8,\"message\":"
            "\"addnode: invalid .onion address\"},\"id\":1}";
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "address", "not-an-onion:8055");
        request.input = &input;
        zcl_command_reply_init(&reply, spec->output_schema);
        zcl_native_handle_network_peer_add(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(reply.error.code, "PEER_ADD_REFUSED");
        ASSERT(strstr(reply.error.message, "invalid .onion") != NULL);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    g_peer_add_reply = NULL;
    return failures;
}

static int test_bridge_rpc_errors_fail_closed(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.chain.tip");
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("native bridge rejects bare and wrapped JSON-RPC errors") {
        static const struct {
            const char *body;
            const char *message;
        } cases[] = {
            {
                "{\"code\":-32601,\"message\":\"Method not found\","
                "\"method\":\"getchaintip\"}",
                "Method not found",
            },
            {
                "{\"error\":{\"code\":-32603,"
                "\"message\":\"cannot connect to node\"}}",
                "cannot connect to node",
            },
        };
        ASSERT(s != NULL);
        ASSERT(s->handler == zcl_native_bridge_command);
        ASSERT(zcl_native_bridge_body_for_path(s->path) == NULL);
        ASSERT_STR_EQ(zcl_native_bridge_rpc_for_path(s->path), "getchaintip");

        g_bridge_rpc_method_fixture = "getchaintip";
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            g_bridge_rpc_error_fixture = cases[i].body;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, "\"status\":\"failed\"") != NULL);
            ASSERT(strstr(out, "\"code\":\"TOOL_ERROR\"") != NULL);
            ASSERT(strstr(out, cases[i].message) != NULL);
        }
        PASS();
    } _test_next:;
    g_bridge_rpc_error_fixture = NULL;
    g_bridge_rpc_method_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* A loopback port nothing listens on: bind, read the port, close. */
static int closed_loopback_port(void)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = { .sin_family = AF_INET,
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t alen = sizeof(addr);
    int port = -1;
    if (fd >= 0 && bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
        getsockname(fd, (struct sockaddr *)&addr, &alen) == 0)
        port = ntohs(addr.sin_port);
    if (fd >= 0)
        close(fd);
    return port;
}

/* The real transport, no test hook: nothing answers, so the summary replies
 * NODE_UNAVAILABLE (blocked, retryable) and not a failure the node reported. */
static int test_wallet_summary_stopped_node(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.wallet.summary");
    char dir[PATH_MAX] = "", cookie[PATH_MAX + 16] = "";
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.wallet.summary on a stopped node replies NODE_UNAVAILABLE") {
        ASSERT(s != NULL && s->handler == zcl_native_bridge_command);
        ASSERT(zcl_native_bridge_body_for_path(s->path) != NULL);
        ASSERT(test_mkdtemp(dir, sizeof(dir), "summary_stopped") != NULL);
        int port = closed_loopback_port();
        ASSERT(port > 0);
        node_rpc_client_set_test_hook(NULL);
        for (int pass = 0; pass < 2; pass++) {
            /* Pass 0: no auth cookie. Pass 1: a cookie and a refused port. */
            if (pass == 1) {
                (void)snprintf(cookie, sizeof(cookie), "%s/.cookie", dir);
                FILE *cf = fopen(cookie, "w");
                ASSERT(cf != NULL);
                (void)fprintf(cf, "user:pass\n");
                (void)fclose(cf);
            }
            node_rpc_client_init(dir, port);
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_TRANSIENT);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, "\"status\":\"blocked\"") != NULL);
            ASSERT(strstr(out, "\"retryable\":true") != NULL);
            ASSERT(strstr(out, "\"code\":\"NODE_UNAVAILABLE\"") != NULL);
            ASSERT(strstr(out, "\"code\":\"TOOL_ERROR\"") == NULL);
            ASSERT(strstr(out, dir) == NULL);
        }
        PASS();
    } _test_next:;
    node_rpc_client_init("", 0);
    if (cookie[0])
        (void)unlink(cookie);
    if (dir[0])
        (void)rmdir(dir);
    return failures;
}

static char *raw_transaction_string_mock(const char *method,
                                         const char *params_json)
{
    if (!method || strcmp(method, "getrawtransaction") != 0 || !params_json)
        return NULL;
    if (strstr(params_json, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))
        return strdup("\"Transaction not found\"");
    if (strstr(params_json, ",0]"))
        return strdup("\"02a1ff\"");
    if (strstr(params_json, ",1]"))
        return strdup("{\"txid\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                      "\"vin\":[{\"scriptSig\":{\"hex\":\"0123\"}}],"
                      "\"blockhash\":\"cccccccccccccccccccccccccccccccc"
                      "cccccccccccccccccccccccccccccccc\","
                      "\"confirmations\":3}");
    return NULL;
}

#define RAW_BLOCK_HASH "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
enum { RAW_BLOCK_TEST_BYTES = 2305 };
static char g_raw_block_hex_json[RAW_BLOCK_TEST_BYTES * 2 + 3];

static char *raw_block_page_mock(const char *method, const char *params)
{
    if (!method || !params) return NULL;
    if (strcmp(method, "getblockhash") == 0)
        return strdup("\"" RAW_BLOCK_HASH "\"");
    if (strcmp(method, "getblock") != 0) return NULL;
    if (strstr(params, "bbbbbbbbbbbbbbbb")) return strdup("\"Block not found\"");
    if (strstr(params, "cccccccccccccccc")) return NULL;
    if (strstr(params, ",0]")) return strdup(g_raw_block_hex_json);
    return strdup("{\"hash\":\"" RAW_BLOCK_HASH "\",\"height\":3339420,\"tx\":[]}");
}

static void raw_block_page_fixture(void)
{
    static const char digits[] = "0123456789abcdef";
    g_raw_block_hex_json[0] = '"';
    for (size_t i = 0; i < RAW_BLOCK_TEST_BYTES; ++i) {
        unsigned byte = (unsigned)(i * 37 + i / 256) & 255u;
        g_raw_block_hex_json[i * 2 + 1] = digits[byte >> 4];
        g_raw_block_hex_json[i * 2 + 2] = digits[byte & 15u];
    }
    g_raw_block_hex_json[RAW_BLOCK_TEST_BYTES * 2 + 1] = '"';
    g_raw_block_hex_json[RAW_BLOCK_TEST_BYTES * 2 + 2] = 0;
    node_rpc_client_set_test_hook(raw_block_page_mock);
}

static bool raw_block_page_exec(const char *args, struct json_value *doc,
                                 enum zcl_command_exit *code)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = find_spec(reg, "core.chain.block.get");
    if (!spec) return false;
    struct zcl_command_context ctx = {.registry = reg,
        .granted_capabilities = ~(uint64_t)0, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input; json_init(&input);
    if (!json_read(&input, args, strlen(args))) {
        json_free(&input);
        return false;
    }
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input, false,
        spec->path, "normal", 0, 0, NULL, out, sizeof(out), code);
    json_free(&input); json_free(doc); json_init(doc);
    return n > 0 && json_read(doc, out, strlen(out));
}

static int test_raw_block_pages_reconstruct(void)
{
    int failures = 0; struct json_value doc; json_init(&doc);
    TEST("raw block registry pages preserve byte offsets and reconstruct all hex") {
        raw_block_page_fixture();
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(raw_block_page_exec("{\"height\":3339420,\"verbosity\":0}", &doc, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *data = json_get(&doc, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "schema")), "zcl.raw_block.v1");
        ASSERT_STR_EQ(json_get_str(json_get(data, "hash")), RAW_BLOCK_HASH);
        ASSERT_STR_EQ(json_get_str(json_get(data, "encoding")), "hex");
        ASSERT_EQ(json_get_int(json_get(data, "chunk_bytes")), 1024);
        ASSERT_EQ(json_get_int(json_get(data, "total_bytes")), RAW_BLOCK_TEST_BYTES);
        char reconstructed[RAW_BLOCK_TEST_BYTES * 2 + 1] = {0};
        for (size_t offset = 0; offset < RAW_BLOCK_TEST_BYTES;) {
            char args[256];
            (void)snprintf(args, sizeof(args), "{\"hash\":\"%s\",\"verbosity\":0,"
                "\"raw_offset\":%zu,\"raw_bytes\":257}", RAW_BLOCK_HASH, offset);
            ASSERT(raw_block_page_exec(args, &doc, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            data = json_get(&doc, "data");
            size_t chunk = RAW_BLOCK_TEST_BYTES - offset;
            if (chunk > 257) chunk = 257;
            ASSERT_EQ(json_get_int(json_get(data, "offset_bytes")), (int64_t)offset);
            ASSERT_EQ(json_get_int(json_get(data, "chunk_bytes")), (int64_t)chunk);
            const char *hex = json_get_str(json_get(data, "raw_hex"));
            ASSERT(hex != NULL);
            ASSERT_EQ(strlen(hex), chunk * 2);
            memcpy(reconstructed + offset * 2, hex, chunk * 2);
            offset += chunk;
            ASSERT_EQ(json_get_bool(json_get(data, "complete")), offset == RAW_BLOCK_TEST_BYTES);
            if (offset < RAW_BLOCK_TEST_BYTES)
                ASSERT_EQ(json_get_int(json_get(data, "next_offset")), (int64_t)offset);
        }
        ASSERT_EQ(memcmp(reconstructed, g_raw_block_hex_json + 1,
                         RAW_BLOCK_TEST_BYTES * 2), 0);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL); json_free(&doc);
    return failures;
}

static int test_raw_block_page_ranges(void)
{
    int failures = 0; struct json_value doc; json_init(&doc);
    TEST("raw block registry refuses invalid ranges and defines the empty final page") {
        static const char *invalid[] = {"\"raw_offset\":-1", "\"raw_offset\":2306",
            "\"raw_offset\":4294967296", "\"raw_offset\":0.5", "\"raw_bytes\":0",
            "\"raw_bytes\":1025", "\"raw_bytes\":\"1\""};
        raw_block_page_fixture();
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
            char args[256];
            (void)snprintf(args, sizeof(args), "{\"hash\":\"%s\",\"verbosity\":0,%s}",
                           RAW_BLOCK_HASH, invalid[i]);
            ASSERT(raw_block_page_exec(args, &doc, &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
        }
        ASSERT(raw_block_page_exec("{\"hash\":\"" RAW_BLOCK_HASH "\",\"verbosity\":0,"
                                  "\"raw_offset\":2305}", &doc, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *data = json_get(&doc, "data");
        ASSERT_EQ(json_get_int(json_get(data, "chunk_bytes")), 0);
        ASSERT(json_get_bool(json_get(data, "complete")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "raw_hex")), "");
        ASSERT(json_get(data, "next_offset") == NULL);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL); json_free(&doc);
    return failures;
}

static int test_raw_block_existing_replies(void)
{
    int failures = 0; struct json_value doc; json_init(&doc);
    TEST("raw block registry retains verbose objects and nonhex RPC errors") {
        raw_block_page_fixture();
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(raw_block_page_exec("{\"hash\":\"" RAW_BLOCK_HASH "\",\"verbosity\":1}",
                                  &doc, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(json_get(&doc, "data"), "height")), 3339420);
        ASSERT(raw_block_page_exec("{\"hash\":\"" RAW_BLOCK_HASH "\"}", &doc, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(json_get(&doc, "data"), "height")), 3339420);
        ASSERT(raw_block_page_exec("{\"hash\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"verbosity\":0}", &doc, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&doc, "error"), "code")), "TOOL_ERROR");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&doc, "error"), "message")), "Block not found");
        ASSERT(raw_block_page_exec("{\"hash\":\"cccccccccccccccccccccccccccccccc"
            "cccccccccccccccccccccccccccccccc\",\"verbosity\":0}", &doc, &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_TRANSIENT);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "status")), "blocked");
        const struct json_value *error = json_get(&doc, "error");
        ASSERT_STR_EQ(json_get_str(json_get(error, "code")), "TOOL_ERROR");
        ASSERT(json_get_bool(json_get(error, "retryable")));
        ASSERT(strstr(json_get_str(json_get(error, "message")), "RPC getblock failed:") != NULL);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL); json_free(&doc);
    return failures;
}

static int test_raw_transaction_string_is_typed(void)
{
    int failures = 0;
    TEST("raw transaction mode wraps full hex instead of reporting an error") {
        struct json_value args;
        json_init(&args);
        json_set_object(&args);
        (void)json_push_kv_str(
            &args, "txid",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_bool(&args, "verbose", false);
        (void)json_push_kv_int(&args, "raw_bytes", 2);
        struct zcl_native_body_err err = {0};
        node_rpc_client_set_test_hook(raw_transaction_string_mock);
        char *body = zcl_native_getrawtransaction_body(&args, &err);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(body != NULL);
        struct json_value doc;
        json_init(&doc);
        ASSERT(json_read(&doc, body, strlen(body)));
        ASSERT_EQ(doc.type, JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "schema")),
                      "zcl.raw_transaction.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "encoding")), "hex");
        ASSERT_EQ(json_get_int(json_get(&doc, "offset_bytes")), 0);
        ASSERT_EQ(json_get_int(json_get(&doc, "chunk_bytes")), 2);
        ASSERT_EQ(json_get_int(json_get(&doc, "total_bytes")), 3);
        ASSERT(!json_get_bool(json_get(&doc, "complete")));
        ASSERT_EQ(json_get_int(json_get(&doc, "next_offset")), 2);
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "raw_hex")), "02a1");
        json_free(&doc);
        free(body);
        json_free(&args);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_raw_transaction_verbose_bool(void)
{
    int failures = 0;
    TEST("verbose=true remains decoded mode rather than becoming raw mode") {
        struct json_value args;
        json_init(&args);
        json_set_object(&args);
        (void)json_push_kv_str(
            &args, "txid",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_bool(&args, "verbose", true);
        struct zcl_native_body_err err = {0};
        node_rpc_client_set_test_hook(raw_transaction_string_mock);
        char *body = zcl_native_getrawtransaction_body(&args, &err);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(body != NULL);
        ASSERT(strstr(body, "\"txid\"") != NULL);
        const char *confirmations = strstr(body, "\"confirmations\"");
        const char *inputs = strstr(body, "\"vin\"");
        ASSERT(confirmations != NULL);
        ASSERT(inputs != NULL);
        ASSERT(confirmations < inputs);
        ASSERT(strstr(body, "zcl.raw_transaction.v1") == NULL);
        free(body);
        json_free(&args);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_raw_transaction_error_string(void)
{
    int failures = 0;
    TEST("raw mode preserves a bare non-hex RPC error for bridge handling") {
        struct json_value args;
        json_init(&args);
        json_set_object(&args);
        (void)json_push_kv_str(
            &args, "txid",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        (void)json_push_kv_bool(&args, "verbose", false);
        struct zcl_native_body_err err = {0};
        node_rpc_client_set_test_hook(raw_transaction_string_mock);
        char *body = zcl_native_getrawtransaction_body(&args, &err);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(body != NULL);
        ASSERT_STR_EQ(body, "\"Transaction not found\"");
        free(body);
        json_free(&args);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* Direct-RPC leaves intentionally preserve zclassicd-compatible result bodies,
 * which do not carry z23 schema labels. Prove each binding instead
 * checks its stable minimum field/type shape, and prove the three legitimate
 * top-level arrays accept empty/valid lists while rejecting mixed elements. */
static const char *g_ballot_full_fixture;
static bool g_ballot_called_no_args;

static char *ballot_full_rpc_mock(const char *method, const char *params)
{
    g_ballot_called_no_args = strcmp(method, "getballotstatus") == 0 && params == NULL;
    return g_ballot_called_no_args && g_ballot_full_fixture ? strdup(g_ballot_full_fixture) : NULL;
}

static int test_ballot_full_round_bridge(void)
{
    int failures = 0;
    TEST("ballot CLI routes the full pinned round without truncation") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *spec = find_spec(reg, "core.chain.ballot");
        ASSERT(spec != NULL);
        ASSERT_STR_EQ(zcl_native_bridge_rpc_for_path(spec->path), "getballotstatus");
        ASSERT_EQ(spec->budget_bytes, 65536);
        char fixture[60000];
        int n = snprintf(fixture, sizeof(fixture),
            "{\"schedule_source\":\"pinned_catalog\",\"catalog\":\"abc\","
            "\"parent_height\":3,\"parent_hash\":\"abc\",\"proposals\":[");
        ASSERT(n > 0);
        size_t used = (size_t)n;
        for (int i = 0; i < 256; i++) {
            n = snprintf(fixture + used, sizeof(fixture) - used,
                "%s{\"rule_revision\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\","
                "\"slot\":%d,\"activation\":100,\"votes\":2,\"phase_of_next_block\":\"scheduled\"}",
                i ? "," : "", i);
            ASSERT(n > 0 && (size_t)n < sizeof(fixture) - used);
            used += (size_t)n;
        }
        ASSERT(used > 4096 && used + 3 < sizeof(fixture));
        memcpy(fixture + used, "]}", 3);
        g_ballot_full_fixture = fixture;
        g_ballot_called_no_args = false;
        node_rpc_client_set_test_hook(ballot_full_rpc_mock);
        char out[65537];
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool executed = exec_leaf(reg, spec, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        g_ballot_full_fixture = NULL;
        ASSERT(executed && code == ZCL_COMMAND_EXIT_OK && g_ballot_called_no_args);
        struct json_value doc;
        ASSERT(json_read(&doc, out, strlen(out)));
        const struct json_value *data = json_get(&doc, "data");
        const struct json_value *proposals = json_get(data, "proposals");
        ASSERT(proposals && proposals->type == JSON_ARR && proposals->num_children == 256);
        json_free(&doc);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    g_ballot_full_fixture = NULL;
    return failures;
}

static int test_bridge_rpc_success_shapes_fail_closed(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    static const struct {
        const char *path;
        const char *valid;
        const char *invalid;
    } cases[] = {
        { "core.chain.ballot",
          "{\"schedule_source\":\"pinned_catalog\",\"catalog\":\"abc\",\"parent_height\":3,\"parent_hash\":\"abc\",\"proposals\":[]}",
          "{\"schedule_source\":\"pinned_catalog\",\"catalog\":\"abc\",\"parent_height\":3,\"proposals\":[]}" },
        { "core.chain.tip",
          "{\"hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"height\":1}",
          "{\"hash\":1,\"height\":\"1\"}" },
        { "core.chain.mempool.status", "{\"size\":0,\"bytes\":0}",
          "{}" },
        { "core.chain.mempool.list",
          "[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"]",
          "[\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",7]" },
        { "core.sync.status", "{\"state\":\"syncing\",\"state_id\":1}",
          "{}" },
        { "core.sync.validation", "{\"state\":\"not_initialized\"}",
          "{\"state\":1}" },
        { "core.consensus.integrity",
          "{\"source\":\"persisted_consensus_tables\",\"master\":\"abc\"}",
          "{}" },
        { "core.consensus.utxo.commitment",
          "{\"sha3_hash\":\"abc\",\"height\":1,\"utxo_count\":2}",
          "{\"sha3_hash\":\"abc\",\"height\":1}" },
        { "core.consensus.mmb", "{\"mmr_root\":\"abc\",\"num_leaves\":1}",
          "{}" },
        { "core.network.status", "{\"connections\":0,\"networks\":[]}",
          "{\"connections\":\"0\",\"networks\":[]}" },
        { "core.network.peers.list", "[{\"id\":1,\"addr\":\"peer\"}]",
          "[{\"id\":1,\"addr\":\"peer\"},{}]" },
        { "core.network.peers.latency",
          "[{\"peer_id\":1,\"addr\":\"peer\"}]",
          "[{\"peer_id\":1,\"addr\":7}]" },
        { "core.network.onion.status",
          "{\"schema\":\"zcl.onion_status.v1\","
          "\"bootstrap_state\":\"ready\",\"tor_ready\":true,"
          "\"onion_service_ready\":true,\"onion_address\":\"node.onion\"}",
          "{}" },
        { "core.wallet.status", "{\"balance\":\"1.0\",\"txcount\":0}",
          "{}" },
        { "core.wallet.balance",
          "{\"transparent\":\"1.0\",\"total\":\"1.0\"}", "{}" },
        { "core.wallet.fleet.status",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"agree\","
          "\"member\":true,\"refuses_send\":false,\"machines\":[]}", "{}" },
        { "core.wallet.fleet.status",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"agree\","
          "\"member\":true,\"refuses_send\":false,\"machines\":[]}",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"disagree\","
          "\"member\":true,\"machines\":[]}" },
        { "core.wallet.fleet.status",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"agree\","
          "\"member\":true,\"refuses_send\":false,\"machines\":[]}",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"disagree\","
          "\"member\":true,\"refuses_send\":\"false\",\"machines\":[]}" },
        { "core.wallet.fleet.status",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"agree\","
          "\"member\":true,\"refuses_send\":false,\"machines\":[]}",
          "{\"schema\":\"zcl.fleet_status.v1\",\"verdict\":\"disagree\","
          "\"member\":true,\"refuses_send\":null,\"machines\":[]}" },
        { "core.wallet.backup.status", "{\"running\":false,\"total_runs\":0}",
          "{}" },
        { "core.wallet.audit", "{\"chain_height\":1,\"summary\":{}}",
          "{\"chain_height\":1,\"summary\":[]}" },
        { "core.storage.stats", "{\"tip_height\":1,\"utxo_count\":2}",
          "{}" },
        { "core.mining.status", "{\"blocks\":1,\"chain\":\"main\"}",
          "{}" },
        { "core.mining.benchmark",
          "{\"primary_benchmark_source\":\"local\",\"primary_benchmarks\":[]}",
          "{}" },
        { "ops.lanes", "{\"status\":\"ok\",\"lanes\":[]}", "{}" },
        { "ops.recovery.status",
          "{\"ready_for_refold\":false,\"primary_blocker\":\"missing\"}",
          "{}" },
    };

    TEST("direct RPC bridge validates every legacy success shape") {
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, cases[i].path);
            ASSERT(s != NULL);
            ASSERT(s->handler == zcl_native_bridge_command);
            ASSERT(zcl_native_bridge_body_for_path(s->path) == NULL);
            g_bridge_rpc_method_fixture =
                zcl_native_bridge_rpc_for_path(s->path);
            ASSERT(g_bridge_rpc_method_fixture != NULL);

            char out[ZCL_COMMAND_RESULT_BUDGET + 1];
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            g_bridge_rpc_error_fixture = cases[i].valid;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(out, "\"ok\":true") != NULL);

            g_bridge_rpc_error_fixture = cases[i].invalid;
            code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, "\"code\":\"TOOL_ERROR\"") != NULL);
            ASSERT(strstr(out, "incompatible success body") != NULL);
        }

        /* Empty arrays are real no-data states, not schema failures. */
        const char *empty_paths[] = {
            "core.chain.mempool.list", "core.network.peers.list",
            "core.network.peers.latency",
        };
        for (size_t i = 0;
             i < sizeof(empty_paths) / sizeof(empty_paths[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, empty_paths[i]);
            ASSERT(s != NULL);
            g_bridge_rpc_method_fixture =
                zcl_native_bridge_rpc_for_path(s->path);
            g_bridge_rpc_error_fixture = "[]";
            char out[ZCL_COMMAND_RESULT_BUDGET + 1];
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(out, "\"items\":[]") != NULL);
            ASSERT(strstr(out, "\"total_items\":0") != NULL);
        }
        PASS();
    } _test_next:;
    g_bridge_rpc_error_fixture = NULL;
    g_bridge_rpc_method_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_ops_health_body_fails_closed(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("ops.health body preserves and validates the healthcheck payload") {
        const struct zcl_command_spec *s = find_spec(reg, "ops.health");
        ASSERT(s != NULL);
        ASSERT(s->handler == zcl_native_bridge_command);
        ASSERT(zcl_native_bridge_body_for_path(s->path) != NULL);
        ASSERT(zcl_native_bridge_rpc_for_path(s->path) == NULL);

        g_bridge_rpc_method_fixture = "healthcheck";
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);
        char out[ZCL_COMMAND_RESULT_BUDGET + 1];
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;

        g_bridge_rpc_error_fixture =
            "{\"status\":\"blocked\",\"healthy\":false,\"serving\":false}";
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "\"status\":\"blocked\"") != NULL);
        ASSERT(strstr(out, "\"serving\":false") != NULL);

        g_bridge_rpc_error_fixture =
            "{\"error\":{\"code\":-32097,\"message\":\"cannot read RPC auth cookie\"}}";
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_TRANSIENT);
        ASSERT(strstr(out, "NODE_UNAVAILABLE") != NULL);
        ASSERT(strstr(out, "cannot read RPC auth cookie") != NULL);

        g_bridge_rpc_error_fixture =
            "{\"error\":{\"code\":-32603,\"message\":\"health service failed\"}}";
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "health service failed") != NULL);

        g_bridge_rpc_error_fixture =
            "{\"code\":-32603,\"message\":\"bare health error\"}";
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "bare health error") != NULL);

        g_bridge_rpc_error_fixture =
            "{\"status\":\"blocked\",\"healthy\":false}";
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "incompatible success body") != NULL);

        g_bridge_rpc_error_fixture =
            "{\"error\":{\"code\":-32097,\"message\":\"truncated\"}";
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "incompatible success body") != NULL);

        g_bridge_rpc_error_fixture =
            "{\"error\":{\"code\":-32097,\"message\":\"extra\"}} trailing";
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "incompatible success body") != NULL);

        node_rpc_client_set_test_hook(bridge_rpc_null_mock);
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_TRANSIENT);
        ASSERT(strstr(out, "healthcheck RPC returned null") != NULL);
        PASS();
    } _test_next:;
    g_bridge_rpc_error_fixture = NULL;
    g_bridge_rpc_method_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* Stubs the one bounded cached status document core.status.brief projects,
 * so the envelope test below runs without a live node (node_rpc_call's
 * ZCL_TESTING hook wins over both RPC backends). */
static const char *g_status_brief_agent_fixture;

static char *status_brief_mock_rpc(const char *method,
                                   const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "agent") == 0 && g_status_brief_agent_fixture)
        return strdup(g_status_brief_agent_fixture);
    if (strcmp(method, "agent") == 0)
        return strdup(
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":3117073,\"header_height\":3117074,"
            "\"served_height_known\":true,"
            "\"header_height_known\":true,"
            "\"gap\":1,\"peer_best_height\":3117074,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":3117074,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"at_tip\",\"serving\":true,"
            "\"healthy\":true,\"primary_blocker\":\"none\","
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":1},"
            "\"conditions\":{"
                "\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":2},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":512,\"swap_mb\":186},"
            "\"reducer\":{\"tip_advance_age_seconds\":3},"
            "\"security_posture\":{"
                "\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false}}");
    return strdup("null");
}

static bool g_status_journey_plaintext;
static bool g_status_journey_typed_blocker;
static bool g_status_journey_progress_busy;
static bool g_status_journey_witness_ready = true;
static bool g_status_journey_live_prover;

/* The prover_ready the wallet readiness controller reports now, when the
 * test asks for the live answer; otherwise a fixed true. */
static bool status_journey_prover_ready(void)
{
    if (!g_status_journey_live_prover)
        return true;
    struct json_value res;
    json_init(&res);
    json_set_object(&res);
    wallet_readiness_append_sapling(&res);
    bool ready = json_get_bool(
        json_get(json_get(&res, "sapling"), "prover_ready"));
    json_free(&res);
    return ready;
}

/* Directory holding both Sapling proving files at their exact sizes with no
 * content: enough for the pair to be present, nothing is ever read. */
static bool status_journey_pair_dir(char *dir, size_t cap)
{
    static const struct { const char *name; off_t size; } files[] = {
        {"sapling-spend.params", 47958396},
        {"sapling-output.params", 3592860},
    };
    if (!test_mkdtemp(dir, cap, "journey_pair"))
        return false;
    for (size_t i = 0; i < 2; i++) {
        char p[1400];
        snprintf(p, sizeof(p), "%s/%s", dir, files[i].name);
        int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd < 0 || ftruncate(fd, files[i].size) != 0) {
            if (fd >= 0) close(fd);
            return false;
        }
        close(fd);
    }
    return true;
}

static void status_journey_pair_dir_remove(const char *dir)
{
    static const char *const names[] = {"sapling-spend.params",
                                        "sapling-output.params"};
    for (size_t i = 0; i < 2; i++) {
        char p[1400];
        snprintf(p, sizeof(p), "%s/%s", dir, names[i]);
        (void)unlink(p);
    }
    (void)rmdir(dir);
}

static char *status_journey_mock_rpc(const char *method,
                                     const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "agent") == 0) {
        char body[2048];
        (void)snprintf(
            body, sizeof(body),
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":3117074,\"header_height\":3117074,"
            "\"served_height_known\":true,\"header_height_known\":true,"
            "\"gap\":0,\"peer_best_height\":3117074,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":3117074,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"blocks_download\",\"serving\":true,"
            "\"healthy\":%s,"
            "\"primary_blocker\":\"%s\",\"tip_follow\":true,"
            "\"wallet_view_ready\":true,\"wallet_spend_allowed\":true,"
            "\"archive_complete\":\"incomplete\","
            "\"full_replay_verified\":false,"
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":3},"
            "\"conditions\":{\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":64},"
            "\"reducer\":{\"tip_advance_age_seconds\":2},"
            "\"security_posture\":{\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false}}",
            g_status_journey_typed_blocker ? "false" : "true",
            g_status_journey_typed_blocker
                ? (g_status_journey_progress_busy ? "review_required_progress_store_busy"
                                                  : "review_required_bootstrap_trust")
                : "none"
        );
        return strdup(body);
    }
    if (strcmp(method, "agentsession") == 0)
        return strdup(
            "{\"ok\":true,\"snapshot\":{\"status\":\"CURRENT\","
            "\"complete\":true,\"confirmed_zat\":10000000,"
            "\"transparent_spendable_zat\":0,"
            "\"shielded_spendable_zat\":10000000,\"pending_zat\":0,"
            "\"encumbered_zat\":0,\"intent_reserved_zat\":0,"
            "\"agent_available_zat\":10000000,"
            "\"wallet_instance_id\":\"must-not-cross-front-door\"}}"
        );
    if (strcmp(method, "getwalletinfo") == 0) {
        char body[512];
        (void)snprintf(body, sizeof(body),
            "{\"persistence\":{\"healthy\":true},"
            "\"lock\":{\"encrypted_at_rest\":%s,\"unlocked\":true},"
            "\"sapling\":{\"prover_ready\":%s,"
            "\"checkpoint_healthy\":true,\"witness_ready\":%s,"
            "\"witness_state\":\"%s\"}}",
            g_status_journey_plaintext ? "false" : "true",
            status_journey_prover_ready() ? "true" : "false",
            g_status_journey_witness_ready ? "true" : "false",
            g_status_journey_witness_ready ? "ready"
                                           : "rescan_required_stale");
        return strdup(body);
    }
    if (strcmp(method, "walletbackupstatus") == 0)
        return strdup(
            "{\"healthy\":true,\"encrypted_backup_available\":true,"
            "\"last_path\":\"must-not-cross-front-door\"}"
        );
    if (strcmp(method, "getmempoolinfo") == 0)
        return strdup("{\"size\":1}");
    if (strcmp(method, "getnodepace") == 0)
        return strdup("{\"pace\":\"gentle\",\"body_history\":{"
                      "\"backfill\":\"off\",\"status\":\"incomplete\","
                      "\"held\":10,\"missing\":3,\"unmeasured\":4,"
                      "\"lowest_missing\":7}}");
    return strdup("null");
}

/* core.status.brief is READY-bridged, yields a zcl.result.v1 envelope, and
 * `data` stays flat with exactly the fourteen documented keys. */
static int test_status_brief_flat_lean_envelope(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief: flat lean zcl.result.v1 body, fourteen "
        "sync/serving fields") {
        const struct zcl_command_spec *root_status = find_spec(reg, "status");
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(root_status != NULL);
        ASSERT_EQ(root_status->availability, ZCL_COMMAND_READY);
        ASSERT(root_status->handler == zcl_native_bridge_command);
        ASSERT_STR_EQ(root_status->output_schema,
                      "zcl.status_journey.v1");
        ASSERT((root_status->allowed_lanes & ZCL_COMMAND_LANE_LOCAL) != 0);
        ASSERT(bridge_has_exact_binding("status"));
        ASSERT(zcl_native_bridge_body_for_path("status") != NULL);
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT(s->handler == zcl_native_bridge_command);
        ASSERT(bridge_has_exact_binding("core.status.brief"));

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(&root, "schema")),
                      "zcl.result.v1");
        ASSERT(json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&root, "status")), "passed");

        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);

        static const char *const expected_keys[] = {
            "hstar", "header_height", "gap", "peer_best", "sync_state",
            "serving", "healthy", "peer_count", "primary_blocker",
            "blocker_age_s", "active_conditions", "rss_mb", "swap_mb",
            "tip_advance_age_seconds",
        };
        size_t expected_count =
            sizeof(expected_keys) / sizeof(expected_keys[0]);
        /* The fourteen documented fields plus the universal `_page` sidecar
         * every bridged leaf's envelope carries — nothing else. */
        ASSERT(data->num_children == expected_count + 1);
        for (size_t i = 0; i < expected_count; i++) {
            const struct json_value *v = json_get(data, expected_keys[i]);
            ASSERT(v != NULL);
            ASSERT(v->type != JSON_OBJ && v->type != JSON_ARR);
        }
        const struct json_value *page = json_get(data, "_page");
        ASSERT(page != NULL && page->type == JSON_OBJ);
        ASSERT(!json_get_bool(json_get(page, "truncated")));

        ASSERT_EQ(json_get_int(json_get(data, "hstar")),
                  (int64_t)3117073);
        ASSERT_EQ(json_get_int(json_get(data, "header_height")),
                  (int64_t)3117074);
        ASSERT_EQ(json_get_int(json_get(data, "gap")), (int64_t)1);
        ASSERT_EQ(json_get_int(json_get(data, "peer_best")),
                  (int64_t)3117074);
        ASSERT_STR_EQ(json_get_str(json_get(data, "sync_state")), "at_tip");
        ASSERT(json_get_bool(json_get(data, "serving")));
        ASSERT(json_get_bool(json_get(data, "healthy")));
        ASSERT_EQ(json_get_int(json_get(data, "peer_count")), (int64_t)1);
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "none");
        /* No active blocker in the fixture -> age honestly null. */
        ASSERT(json_is_null(json_get(data, "blocker_age_s")));
        ASSERT_EQ(json_get_int(json_get(data, "active_conditions")),
                  (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(data, "rss_mb")), (int64_t)512);
        /* The fixture's 186 MiB swapped-out half surfaces beside rss_mb. */
        ASSERT_EQ(json_get_int(json_get(data, "swap_mb")), (int64_t)186);
        ASSERT_EQ(json_get_int(json_get(data, "tip_advance_age_seconds")),
                  (int64_t)3);
        json_free(&root);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_status_journey_safe_money_frontdoor(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "status");
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("root status answers the money journey and emits no sensitive fields") {
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->output_schema, "zcl.status_journey.v1");
        node_rpc_client_set_test_hook(status_journey_mock_rpc);
        g_status_journey_plaintext = false;
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data && data->type == JSON_OBJ);
        ASSERT(json_get_bool(json_get(data, "node_healthy")));
        ASSERT(json_get_bool(json_get(data, "synced")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "sync_state")),
                      "blocks_download");
        ASSERT(json_get_bool(json_get(data, "wallet_ready")));
        ASSERT(json_get_bool(json_get(data, "can_receive")));
        ASSERT(json_get_bool(json_get(data, "can_send")));
        ASSERT(!json_get_bool(json_get(data, "can_send_transparent")));
        ASSERT(json_get_bool(json_get(data, "can_send_sapling")));
        ASSERT_EQ(json_get_int(json_get(data, "spendable_zat")),
                  (int64_t)10000000);
        ASSERT_EQ(json_get_int(json_get(data, "pending_zat")), (int64_t)0);
        ASSERT_EQ(json_get_int(json_get(data, "reserved_zat")), (int64_t)0);
        ASSERT_EQ(json_get_int(json_get(data, "mempool_transactions")),
                  (int64_t)1);
        ASSERT(json_get_bool(json_get(data, "sapling_witness_ready")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "sapling_witness_state")),
                      "ready");
        ASSERT_STR_EQ(json_get_str(json_get(data, "pace")), "gentle");
        ASSERT_STR_EQ(json_get_str(json_get(data, "history_backfill")),
                      "off");
        ASSERT_STR_EQ(json_get_str(json_get(data, "history_status")),
                      "incomplete");
        ASSERT_EQ(json_get_int(json_get(data, "history_missing")),
                  (int64_t)7);
        ASSERT_STR_EQ(json_get_str(json_get(data, "error_code")), "NONE");
        ASSERT_STR_EQ(json_get_str(json_get(data, "operator_status")),
                      "healthy");
        ASSERT_STR_EQ(json_get_str(json_get(data, "summary")),
                      "node healthy at served frontier");
        ASSERT(!json_get_bool(json_get(data, "human_action_required")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "next_action")),
                      "z23 vault intent plan");
        ASSERT(strstr(out, "wallet_instance_id") == NULL);
        ASSERT(strstr(out, "last_path") == NULL);
        ASSERT(strstr(out, "must-not-cross-front-door") == NULL);
        json_free(&root);

        g_status_journey_plaintext = true;
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(!json_get_bool(json_get(data, "can_receive")));
        ASSERT(!json_get_bool(json_get(data, "can_send")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "error_code")),
                      "WALLET_PLAINTEXT");
        ASSERT_STR_EQ(json_get_str(json_get(data, "operator_status")),
                      "blocked");
        ASSERT_STR_EQ(json_get_str(json_get(data, "summary")),
                      "consensus-state trust posture requires review");
        ASSERT(json_get_bool(json_get(data, "human_action_required")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "next_action")),
                      "z23 core wallet security encrypt --input=-");
        json_free(&root);

        g_status_journey_plaintext = false;
        g_status_journey_witness_ready = false;
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(!json_get_bool(json_get(data, "can_send_sapling")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "error_code")),
                      "WITNESS_RESCAN_REQUIRED");
        ASSERT_STR_EQ(json_get_str(json_get(data, "current_state")),
                      "SHIELDED_WITNESS_NOT_READY");
        ASSERT_STR_EQ(json_get_str(json_get(data, "next_action")),
                      "z23 core wallet rescan-witnesses");
        json_free(&root);

        /* A node holding only the Sapling pair is unarmed between sends yet
         * a send would arm it: the journey must say it can send. With no
         * pair noted it must say it cannot. */
        g_status_journey_witness_ready = true;
        g_status_journey_live_prover = true;
        char pair_dir[1200];
        ASSERT(status_journey_pair_dir(pair_dir, sizeof(pair_dir)));
        sapling_note_proving_pair_dir(pair_dir);
        ASSERT(!zclassic_sapling_prover_is_ready());
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(json_get_bool(json_get(data, "can_send_sapling")));
        ASSERT(json_get_bool(json_get(data, "can_send")));
        json_free(&root);

        sapling_note_proving_pair_dir(NULL);
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(!json_get_bool(json_get(data, "can_send_sapling")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "current_state")),
                      "SHIELDED_SPEND_BLOCKED");
        json_free(&root);
        status_journey_pair_dir_remove(pair_dir);
        g_status_journey_live_prover = false;

        g_status_journey_witness_ready = true;
        g_status_journey_typed_blocker = true;
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(!json_get_bool(json_get(data, "node_healthy")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "review_required_bootstrap_trust");
        ASSERT_STR_EQ(json_get_str(json_get(data, "error_code")),
                      "NODE_TYPED_BLOCKER");
        ASSERT_STR_EQ(json_get_str(json_get(data, "next_action")),
                      "z23 core sync blockers");
        ASSERT(json_get_bool(json_get(data, "owner_review_required")));
        ASSERT(!json_get_bool(json_get(data, "retryable")));
        json_free(&root);

        g_status_journey_progress_busy = true;
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(!json_get_bool(json_get(data, "node_healthy")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "review_required_progress_store_busy");
        ASSERT_STR_EQ(json_get_str(json_get(data, "error_code")),
                      "NODE_TYPED_BLOCKER");
        ASSERT_STR_EQ(json_get_str(json_get(data, "next_action")),
                      "z23 status --format=json");
        ASSERT(json_get_bool(json_get(data, "retryable")));
        ASSERT(json_get_bool(json_get(data, "owner_review_required")));
        json_free(&root);
        PASS();
    } _test_next:;
    g_status_journey_witness_ready = true;
    g_status_journey_live_prover = false;
    sapling_note_proving_pair_dir(NULL);
    g_status_journey_plaintext = false;
    g_status_journey_typed_blocker = false;
    g_status_journey_progress_busy = false;
    g_status_journey_witness_ready = true;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* core.wallet.utxo.list wraps the bare listunspent array in the declared
 * zcl.wallet_utxos.v1 envelope; asserted on the rendered reply bytes. */
static const char *g_utxo_fixture;

static char *listunspent_mock_rpc(const char *method,
                                  const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "listunspent") == 0) {
        if (g_utxo_fixture) return strdup(g_utxo_fixture);
        return strdup(
            "[{\"txid\":\"aabbccddeeff00112233445566778899aabbccddeeff0011"
            "2233445566778899\",\"vout\":0,"
            "\"address\":\"t1Rv4ex2u7SG2G9hD9WjvjR1x4mZ3nQabcd\","
            "\"amount\":1.5,\"confirmations\":12,"
            "\"spendable\":true,\"solvable\":true},"
            "{\"txid\":\"00112233445566778899aabbccddeeff0011223344556677"
            "8899aabbccddeeff\",\"vout\":1,"
            "\"amount\":0.25,\"confirmations\":3,"
            "\"spendable\":true,\"solvable\":true}]");
    }
    return strdup("null");
}

static int test_wallet_utxo_list_envelope(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.wallet.utxo.list wraps the bare RPC array in its declared "
        "zcl.wallet_utxos.v1 envelope") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.wallet.utxo.list");
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT(s->handler == zcl_native_bridge_command);
        ASSERT_STR_EQ(s->output_schema, "zcl.wallet_utxos.v1");
        ASSERT(bridge_has_exact_binding("core.wallet.utxo.list"));

        node_rpc_client_set_test_hook(listunspent_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(&root, "schema")),
                      "zcl.result.v1");
        ASSERT(json_get_bool(json_get(&root, "ok")));

        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(data, "schema")),
                      "zcl.wallet_utxos.v1");
        const struct json_value *utxos = json_get(data, "utxos");
        ASSERT(utxos != NULL && utxos->type == JSON_ARR);
        ASSERT_EQ((int64_t)utxos->num_children, (int64_t)2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(utxos, 0), "txid")),
                      "aabbccddeeff00112233445566778899aabbccddeeff0011"
                      "2233445566778899");
        ASSERT_EQ(json_get_int(json_get(data, "count")), (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(data, "minconf")), (int64_t)1);
        ASSERT_EQ(json_get_int(json_get(data, "maxconf")), (int64_t)9999999);
        json_free(&root);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static bool utxo_reply(const char *fixture, char *out, size_t cap,
                       enum zcl_command_exit *code)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.wallet.utxo.list");
    g_utxo_fixture = fixture;
    node_rpc_client_set_test_hook(listunspent_mock_rpc);
    bool ok = s && exec_leaf(reg, s, out, cap, code);
    node_rpc_client_set_test_hook(NULL);
    g_utxo_fixture = NULL;
    return ok;
}

static int test_wallet_utxo_list_errors(void)
{
    int failures = 0;
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("wallet utxo list distinguishes empty results from invalid RPC replies") {
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(utxo_reply("[]", out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "\"utxos\":[]") != NULL);
        const char *bad[] = {"null", "42", "{}", "{\"error\":null}", "["};
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            ASSERT(utxo_reply(bad[i], out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        }
        ASSERT(utxo_reply("{\"error\":{\"code\":-13,\"message\":\"wallet locked\"}}",
                          out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "wallet locked") != NULL);
        ASSERT(strstr(out, "TOOL_ERROR") != NULL);
        g_utxo_fixture = "[]";
        node_rpc_client_set_test_hook(listunspent_mock_rpc);
        zcl_alloc_fault_fail_nth("json_push_kv_key", 1u);
        struct zcl_native_body_err err = {0};
        char *body = zcl_native_listunspent_body(NULL, &err);
        zcl_alloc_fault_clear();
        node_rpc_client_set_test_hook(NULL);
        g_utxo_fixture = NULL;
        bool refused = body == NULL && err.status == ZCL_NATIVE_BODY_INTERNAL;
        free(body);
        ASSERT(refused);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    node_rpc_client_set_test_hook(NULL);
    g_utxo_fixture = NULL;
    return failures;
}

/* core.wallet.transaction.list wraps the bare listtransactions array in the
 * declared zcl.wallet_tx_list.v1 envelope and fails closed on every other
 * RPC answer (it used to return the bare array, which the bridge rejected as
 * BAD_TOOL_BODY). */
static const char *g_txlist_fixture;

static char *txlist_mock_rpc(const char *method, const char *params_json)
{
    (void)params_json;
    if (strcmp(method, "listtransactions") != 0 || !g_txlist_fixture)
        return NULL;
    return strdup(g_txlist_fixture);
}

/* Run the body against `fixture`; returns the body (or NULL) and fills err. */
static char *txlist_body(const char *fixture, struct zcl_native_body_err *err)
{
    memset(err, 0, sizeof(*err));
    g_txlist_fixture = fixture;
    node_rpc_client_set_test_hook(txlist_mock_rpc);
    char *body = zcl_native_listtransactions_body(NULL, err);
    node_rpc_client_set_test_hook(NULL);
    g_txlist_fixture = NULL;
    return body;
}

/* Fixture that must fail with `status` and a message naming `needle`. */
static bool txlist_fails(const char *fixture,
                         enum zcl_native_body_status status,
                         const char *needle)
{
    struct zcl_native_body_err err;
    char *body = txlist_body(fixture, &err);
    bool ok = body == NULL && err.status == status &&
              strstr(err.message, needle) != NULL;
    if (!ok)
        fprintf(stderr, "txlist fixture %s: body=%s status=%d msg=%s\n",
                fixture ? fixture : "(null)", body ? "set" : "NULL",
                (int)err.status, err.message);
    free(body);
    return ok;
}

static bool txlist_reply(const char *fixture, char *out, size_t out_size,
                         enum zcl_command_exit *code)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s =
        find_spec(reg, "core.wallet.transaction.list");
    g_txlist_fixture = fixture;
    node_rpc_client_set_test_hook(txlist_mock_rpc);
    bool dispatched = s && exec_leaf(reg, s, out, out_size, code);
    node_rpc_client_set_test_hook(NULL);
    g_txlist_fixture = NULL;
    return dispatched;
}

static int test_wallet_tx_list_envelope(void)
{
    int failures = 0;
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("core.wallet.transaction.list wraps the RPC array in "
         "zcl.wallet_tx_list.v1, order and count kept") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *s =
            find_spec(reg, "core.wallet.transaction.list");
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->output_schema, "zcl.wallet_tx_list.v1");
        ASSERT(bridge_has_exact_binding("core.wallet.transaction.list"));

        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(txlist_reply(
            "[{\"txid\":\"bb\",\"category\":\"send\",\"amount\":-1.0},"
            "{\"txid\":\"aa\",\"category\":\"receive\",\"amount\":2.5}]",
            out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        ASSERT(json_get_bool(json_get(&root, "ok")));
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(data, "schema")),
                      "zcl.wallet_tx_list.v1");
        const struct json_value *txs = json_get(data, "transactions");
        ASSERT(txs != NULL && txs->type == JSON_ARR);
        ASSERT_EQ((int64_t)txs->num_children, (int64_t)2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(txs, 0), "txid")), "bb");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(txs, 1), "txid")), "aa");
        ASSERT_EQ(json_get_int(json_get(data, "count")), (int64_t)2);
        json_free(&root);

        /* An empty wallet history is an answer: count 0. */
        ASSERT(txlist_reply("[]", out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)));
        data = json_get(&root, "data");
        ASSERT(data != NULL);
        txs = json_get(data, "transactions");
        ASSERT(txs != NULL && txs->type == JSON_ARR);
        ASSERT_EQ((int64_t)txs->num_children, (int64_t)0);
        ASSERT_EQ(json_get_int(json_get(data, "count")), (int64_t)0);
        json_free(&root);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    g_txlist_fixture = NULL;
    return failures;
}

static int test_wallet_tx_list_fails_closed(void)
{
    int failures = 0;
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("core.wallet.transaction.list fails closed, never an empty success") {
        /* Each non-array answer is a typed PROTOCOL failure naming the cause. */
        ASSERT(txlist_fails("null", ZCL_NATIVE_BODY_PROTOCOL,
                            "did not return a transaction array"));
        ASSERT(txlist_fails("42", ZCL_NATIVE_BODY_PROTOCOL,
                            "did not return a transaction array"));
        ASSERT(txlist_fails("\"nope\"", ZCL_NATIVE_BODY_PROTOCOL,
                            "did not return a transaction array"));
        ASSERT(txlist_fails("{\"txid\":\"aa\"}", ZCL_NATIVE_BODY_PROTOCOL,
                            "did not return a transaction array"));
        ASSERT(txlist_fails("[{\"txid\":", ZCL_NATIVE_BODY_PROTOCOL,
                            "unparseable"));
        /* No RPC answer at all is UNAVAILABLE. */
        ASSERT(txlist_fails(NULL, ZCL_NATIVE_BODY_UNAVAILABLE,
                            "returned null"));

        /* Through the bridge: a scalar is a failure, not ok:true. */
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
        ASSERT(txlist_reply("42", out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)));
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        json_free(&root);

        /* An RPC error object surfaces as the node's own typed TOOL_ERROR. */
        ASSERT(txlist_reply(
            "{\"error\":{\"code\":-13,\"message\":\"wallet locked\"}}",
            out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_FAILED);
        ASSERT(strstr(out, "TOOL_ERROR") != NULL);
        ASSERT(strstr(out, "wallet locked") != NULL);
        ASSERT(strstr(out, "BAD_TOOL_BODY") == NULL);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    g_txlist_fixture = NULL;
    return failures;
}

static int test_wallet_tx_list_budget_and_alloc(void)
{
    int failures = 0;
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("core.wallet.transaction.list field-truncates a large list "
         "explicitly, refuses a body over the cap, and fails on alloc fault") {
        /* 200 rows overrun the 8192-byte list budget. This shows the bridge's
         * existing field projection (the rows are NOT delivered here; row
         * level paging is an open follow-up), not a useful list;
         * see the assertions below for what the registry does with it. */
        static char big[40000];
        size_t n = 0;
        big[n++] = '[';
        for (int i = 0; i < 200; i++)
            n += (size_t)snprintf(big + n, sizeof(big) - n,
                "%s{\"txid\":\"%064d\",\"category\":\"receive\","
                "\"amount\":1.0,\"confirmations\":%d}",
                i ? "," : "", i, i);
        big[n++] = ']';
        big[n] = '\0';
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
        ASSERT(txlist_reply(big, out, sizeof(out), &code));
        /* The registry pages by top-level field and says so: the reply is
         * flagged truncated and never carries a partial array as complete. */
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        struct json_value big_root;
        ASSERT(json_read(&big_root, out, strlen(out)));
        const struct json_value *big_data = json_get(&big_root, "data");
        ASSERT(big_data != NULL);
        const struct json_value *pg = json_get(big_data, "_page");
        ASSERT(pg != NULL && json_get_bool(json_get(pg, "truncated")));
        ASSERT(json_get(pg, "next_cursor") != NULL);
        const struct json_value *big_txs = json_get(big_data, "transactions");
        ASSERT(big_txs == NULL || json_size(big_txs) == 200);
        json_free(&big_root);

        /* A result larger than the 262144-byte body cap is a typed INTERNAL
         * refusal from the body itself, never a truncated or empty success. */
        static char huge[600000];
        size_t hn = 0;
        huge[hn++] = '[';
        for (int i = 0; i < 4000; i++)
            hn += (size_t)snprintf(huge + hn, sizeof(huge) - hn,
                "%s{\"txid\":\"%064d\",\"category\":\"receive\","
                "\"amount\":1.0,\"confirmations\":%d}",
                i ? "," : "", i, i);
        huge[hn++] = ']';
        huge[hn] = '\0';
        ASSERT(hn > 262144 && hn < sizeof(huge));
        ASSERT(txlist_fails(huge, ZCL_NATIVE_BODY_INTERNAL,
                            "did not fit the body buffer"));

        /* Render allocation failure is an INTERNAL failure, no body. */
        zcl_alloc_fault_fail_nth("shielded_body", 1u);
        bool failed = txlist_fails("[{\"txid\":\"aa\"}]",
                                   ZCL_NATIVE_BODY_INTERNAL, "malloc failed");
        zcl_alloc_fault_clear();
        ASSERT(failed);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    node_rpc_client_set_test_hook(NULL);
    g_txlist_fixture = NULL;
    return failures;
}

/* A TRANSIENT/DEPENDENCY blocker never drives `primary_blocker`; the overdue
 * transient count and note surface in the brief beside active_blockers. */
static int test_status_brief_overdue_transient_surfaces(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief surfaces overdue_transient_count/note from the "
         "typed-blocker registry without promoting it to primary_blocker") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(s != NULL);

        static const char fixture[] =
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":100,\"header_height\":100,"
            "\"served_height_known\":true,"
            "\"header_height_known\":true,"
            "\"gap\":0,\"peer_best_height\":100,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":100,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"at_tip\",\"serving\":true,"
            "\"healthy\":true,\"primary_blocker\":\"none\","
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":1},"
            "\"conditions\":{"
                "\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":512},"
            "\"reducer\":{\"tip_advance_age_seconds\":3},"
            "\"security_posture\":{"
                "\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false},"
            "\"blocker_registry\":{"
                "\"schema\":\"zcl.blocker_registry_summary.v1\","
                "\"active_count\":3,"
                "\"dominant_id\":\"chain_gap\","
                "\"dominant_class\":\"TRANSIENT\","
                "\"overdue_transient_count\":2,"
                "\"overdue_transient_dominant_id\":"
                    "\"catalog.address_index.lag_exceeded\","
                "\"native_state_command\":\"z23 dumpstate blocker\"}}";
        g_status_brief_agent_fixture = fixture;

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);

        /* The healthy-looking headline is untouched. */
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "none");
        ASSERT(json_get_bool(json_get(data, "healthy")));

        /* The registry truth is fully visible from the compact brief alone. */
        ASSERT_EQ(json_get_int(json_get(data, "active_blockers")),
                  (int64_t)3);
        ASSERT_STR_EQ(json_get_str(json_get(data, "blocker_head")),
                      "chain_gap");
        ASSERT_EQ(json_get_int(json_get(data, "overdue_transient_count")),
                  (int64_t)2);
        const char *note = json_get_str(
            json_get(data, "overdue_transient_note"));
        ASSERT(note != NULL);
        ASSERT(strstr(note, "2") != NULL);
        ASSERT(strstr(note, "catalog.address_index.lag_exceeded") != NULL);

        json_free(&root);
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* A node that reports its blocker as a sentence must not make the whole
 * brief fail: the client folds it into a one-line token. */
static int test_status_brief_free_text_blocker_folds_to_token(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief folds a free-text primary_blocker into a token "
         "instead of rejecting the node document") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(s != NULL);

        static const char fixture[] =
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":100,\"header_height\":100,"
            "\"served_height_known\":true,"
            "\"header_height_known\":true,"
            "\"gap\":0,\"peer_best_height\":100,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":100,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"at_tip\",\"serving\":true,"
            "\"healthy\":true,"
            "\"primary_blocker\":\"waiting for peers (3 of 8)\","
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":1},"
            "\"conditions\":{"
                "\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":512},"
            "\"reducer\":{\"tip_advance_age_seconds\":3},"
            "\"security_posture\":{"
                "\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false}}";
        g_status_brief_agent_fixture = fixture;

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "waiting_for_peers_3_of_8");
        json_free(&root);
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}
/* A node that reports its sync state as a sentence must not make the whole
 * brief fail: the client folds it into a one-line token. */
static int test_status_brief_free_text_sync_state_folds_to_token(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief folds a free-text sync_state into a token "
         "instead of rejecting the node document") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(s != NULL);

        static const char fixture[] =
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":100,\"header_height\":100,"
            "\"served_height_known\":true,"
            "\"header_height_known\":true,"
            "\"gap\":0,\"peer_best_height\":100,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":100,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"catching up (3 behind)\",\"serving\":true,"
            "\"healthy\":true,"
            "\"primary_blocker\":\"none\","
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":1},"
            "\"conditions\":{"
                "\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":512},"
            "\"reducer\":{\"tip_advance_age_seconds\":3},"
            "\"security_posture\":{"
                "\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false}}";
        g_status_brief_agent_fixture = fixture;

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(data, "sync_state")),
                      "catching_up_3_behind");
        json_free(&root);
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* Absent/zero case: a node predating the field, or with nothing overdue,
 * must never fabricate overdue_transient_count=0 or an empty note. */
static int test_status_brief_overdue_transient_absent_when_zero(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief omits overdue_transient_count/note when the "
         "registry reports zero, never fabricates a zero/empty field") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(s != NULL);

        static const char fixture[] =
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":100,\"header_height\":100,"
            "\"served_height_known\":true,"
            "\"header_height_known\":true,"
            "\"gap\":0,\"peer_best_height\":100,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":100,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"at_tip\",\"serving\":true,"
            "\"healthy\":true,\"primary_blocker\":\"none\","
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":1},"
            "\"conditions\":{"
                "\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":512},"
            "\"reducer\":{\"tip_advance_age_seconds\":3},"
            "\"security_posture\":{"
                "\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false},"
            "\"blocker_registry\":{"
                "\"schema\":\"zcl.blocker_registry_summary.v1\","
                "\"active_count\":1,"
                "\"dominant_id\":\"chain_gap\","
                "\"dominant_class\":\"TRANSIENT\","
                "\"overdue_transient_count\":0,"
                "\"overdue_transient_dominant_id\":\"none\","
                "\"native_state_command\":\"z23 dumpstate blocker\"}}";
        g_status_brief_agent_fixture = fixture;

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);

        ASSERT_EQ(json_get_int(json_get(data, "active_blockers")),
                  (int64_t)1);
        /* known-but-zero -> field present with value 0 (never omitted,
         * since the registry DID report a known count); the NOTE, however,
         * only exists when the count is positive. */
        ASSERT_EQ(json_get_int(json_get(data, "overdue_transient_count")),
                  (int64_t)0);
        ASSERT(json_get(data, "overdue_transient_note") == NULL);

        json_free(&root);
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* Trust-tier surface (agent.trust_tier, security_posture heights) flattens
 * into core.status.brief as tier/install_height/verified_height/
 * capabilities_locked, all optional. */
static int test_status_brief_trust_tier_surfaces(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief surfaces tier/install_height/verified_height/"
         "capabilities_locked from agent.trust_tier + security_posture") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(s != NULL);

        static const char fixture[] =
            "{\"schema\":\"zcl.public_status.v2\","
            "\"partial_result\":false,"
            "\"served_height\":100,\"header_height\":100,"
            "\"served_height_known\":true,"
            "\"header_height_known\":true,"
            "\"gap\":0,\"peer_best_height\":100,"
            "\"peer_best_height_known\":true,"
            "\"target_height\":100,\"target_height_known\":true,"
            "\"chain_evidence_consistent\":true,"
            "\"sync_state\":\"at_tip\",\"serving\":true,"
            "\"healthy\":true,\"primary_blocker\":\"none\","
            "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                "\"budget_ms\":250,\"partial_result\":false,"
                "\"budget_exceeded\":false},"
            "\"peers\":{\"total\":1},"
            "\"conditions\":{"
                "\"schema\":\"zcl.condition_engine_summary.v2\","
                "\"active_count\":0},"
            "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                "\"rss_mb\":512},"
            "\"reducer\":{\"tip_advance_age_seconds\":3},"
            "\"security_posture\":{"
                "\"schema\":\"zcl.security_posture.v1\","
                "\"anchor_backfill_gap\":false,"
                "\"nullifier_backfill_gap\":false,"
                "\"snapshot_anchor_height\":3000000,"
                "\"background_validation_height\":2500000},"
            "\"trust_tier\":{"
                "\"schema\":\"zcl.trust_tier.v1\","
                "\"trust_mode\":\"release_assisted\","
                "\"trust_state\":\"release_assisted_ready\","
                "\"durable_store_status\":\"available\","
                "\"mint_denied\":true,\"wallet_spend_denied\":true,"
                "\"export_bundle_denied\":true,"
                "\"capabilities_denied\":\"mint,wallet_spend,export_bundle\","
                "\"served_from_cache\":false,\"cache_age_ms\":0}}";
        g_status_brief_agent_fixture = fixture;

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);

        ASSERT_STR_EQ(json_get_str(json_get(data, "tier")),
                      "release_assisted");
        ASSERT_EQ(json_get_int(json_get(data, "install_height")),
                  (int64_t)3000000);
        ASSERT_EQ(json_get_int(json_get(data, "verified_height")),
                  (int64_t)2500000);
        ASSERT_STR_EQ(json_get_str(json_get(data, "capabilities_locked")),
                      "mint,wallet_spend,export_bundle");

        json_free(&root);
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* Absent agent.trust_tier and security_posture heights: all four keys are
 * omitted, never fabricated. Uses the default status_brief_mock_rpc fixture. */
static int test_status_brief_trust_tier_absent_when_missing(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief omits tier/install_height/verified_height/"
         "capabilities_locked when the source document predates them") {
        const struct zcl_command_spec *s =
            find_spec(reg, "core.status.brief");
        ASSERT(s != NULL);

        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        bool dispatched = exec_leaf(reg, s, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        ASSERT(dispatched);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);

        ASSERT(json_get(data, "tier") == NULL);
        ASSERT(json_get(data, "install_height") == NULL);
        ASSERT(json_get(data, "verified_height") == NULL);
        ASSERT(json_get(data, "capabilities_locked") == NULL);

        json_free(&root);
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_status_brief_composite_fails_closed(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status.brief");
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief rejects RPC errors, unrecognized schemas, and wrong "
        "field types") {
        static const char *const cases[] = {
            "{\"code\":-32601,\"message\":\"Method not found\"}",
            "{\"error\":{\"code\":-32603,"
                "\"message\":\"cannot connect to node\"}}",
            /* Outside the known zcl.public_status.* family entirely (not a
             * version-skew case -- see
             * test_status_brief_schema_skew_degrades_gracefully for a
             * PRESENT-but-older/newer zcl.public_status.vN schema, which
             * now degrades instead of failing closed). */
            "{\"schema\":\"zcl.other_status.v1\"}",
            "{\"schema\":\"zcl.public_status.v2\","
                "\"served_height\":\"3117073\"}",
        };
        ASSERT(s != NULL);
        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        /* RPC error objects (cases 0-1) surface the REAL transport/RPC
         * reason verbatim ("node status unavailable: ..."); a completely
         * unrecognized schema and a genuine field fault (cases 2-3) read as
         * a schema error. The version named is the one the DOCUMENT declared
         * when this build strictly reads it (case 3 is a v2 document, so the
         * error says v2); an out-of-family schema has no version to name, so
         * case 2 names the contract this build targets. Transport absence is
         * retryable; a malformed producer contract is not. */
        static const char *const expect_msg[] = {
            "node status unavailable: Method not found",
            "node status unavailable: cannot connect to node",
            "invalid zcl.public_status.v3",
            "invalid zcl.public_status.v2",
        };
        static const enum zcl_command_exit expect_exit[] = {
            ZCL_COMMAND_EXIT_TRANSIENT,
            ZCL_COMMAND_EXIT_TRANSIENT,
            ZCL_COMMAND_EXIT_INTERNAL,
            ZCL_COMMAND_EXIT_INTERNAL,
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            g_status_brief_agent_fixture = cases[i];
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, expect_exit[i]);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, i < 2 ? "\"status\":\"blocked\""
                                    : "\"status\":\"failed\"") != NULL);
            ASSERT(strstr(out, i < 2 ? "\"retryable\":true"
                                    : "\"retryable\":false") != NULL);
            ASSERT(strstr(out, "\"code\":\"TOOL_ERROR\"") != NULL);
            ASSERT(strstr(out, expect_msg[i]) != NULL);
        }
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* A present schema in the zcl.public_status.* family other than the strictly
 * read version degrades: known fields surface with `partial_result` and
 * `schema_skew`. An out-of-family schema or a malformed v2 field still fails
 * closed. */
static int test_status_brief_schema_skew_degrades_gracefully(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status.brief");
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief degrades a different zcl.public_status.vN "
        "schema instead of hard-failing") {
        ASSERT(s != NULL);
        node_rpc_client_set_test_hook(status_brief_mock_rpc);

        /* An older node (v1) still carries the fields this CLI knows about
         * under the SAME names -- those must come through untouched. */
        static const char older[] =
            "{\"schema\":\"zcl.public_status.v1\","
            "\"served_height\":100,\"served_height_known\":true,"
            "\"header_height\":101,\"header_height_known\":true,"
            "\"gap\":1,\"sync_state\":\"syncing\",\"serving\":true,"
            "\"healthy\":false,\"primary_blocker\":\"body_fetch.stalled\"}";
        g_status_brief_agent_fixture = older;
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "\"ok\":true") != NULL);
        ASSERT(strstr(out, "missing/invalid field") == NULL);

        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(data, "hstar")), (int64_t)100);
        ASSERT_EQ(json_get_int(json_get(data, "header_height")),
                  (int64_t)101);
        ASSERT_EQ(json_get_int(json_get(data, "gap")), (int64_t)1);
        ASSERT_STR_EQ(json_get_str(json_get(data, "sync_state")), "syncing");
        ASSERT(json_get_bool(json_get(data, "serving")));
        ASSERT(!json_get_bool(json_get(data, "healthy")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "body_fetch.stalled");
        ASSERT(json_get_bool(json_get(data, "partial_result")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "schema_skew")),
                      "zcl.public_status.v1");
        json_free(&root);

        /* A newer node (v4) whose document this CLI build recognizes
         * nothing else about still degrades to an all-unknown-but-ok brief
         * instead of failing. (v3 and v2 are BOTH validated strictly by this
         * build, so neither is a skew case — see
         * status_schema_is_strictly_read().) */
        static const char newer[] = "{\"schema\":\"zcl.public_status.v4\"}";
        g_status_brief_agent_fixture = newer;
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        ASSERT(json_is_null(json_get(data, "hstar")));
        ASSERT(json_is_null(json_get(data, "sync_state")));
        ASSERT(!json_get_bool(json_get(data, "serving")));
        ASSERT_STR_EQ(json_get_str(json_get(data, "schema_skew")),
                      "zcl.public_status.v4");
        json_free(&root);

        /* An ENTIRELY ABSENT schema key is unchanged: still the harder
         * "node binary predates the CLI contract" version-skew failure, not
         * the new graceful degrade (which requires a schema value to name). */
        static const char no_schema[] = "{\"served_height\":100}";
        g_status_brief_agent_fixture = no_schema;
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_INTERNAL);
        ASSERT(strstr(out, "predates the CLI contract") != NULL);
        ASSERT(strstr(out, "field schema") != NULL);

        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static void status_brief_fixture_write(
    char *out, size_t out_size,
    int64_t served, bool served_known,
    int64_t header, bool header_known,
    int64_t peer_best, bool peer_best_known,
    int64_t target, bool target_known,
    int64_t gap, bool chain_consistent,
    int64_t tip_age, bool partial, bool include_resources,
    bool serving, bool healthy, bool budget_exceeded,
    bool anchor_gap, bool nullifier_gap)
{
    (void)snprintf(
        out, out_size,
        "{\"schema\":\"zcl.public_status.v2\","
        "\"partial_result\":%s%s,"
        "\"served_height\":%lld,\"served_height_known\":%s,"
        "\"header_height\":%lld,\"header_height_known\":%s,"
        "\"gap\":%lld,\"peer_best_height\":%lld,"
        "\"peer_best_height_known\":%s,"
        "\"target_height\":%lld,\"target_height_known\":%s,"
        "\"chain_evidence_consistent\":%s,"
        "\"sync_state\":\"idle\",\"serving\":%s,\"healthy\":%s,"
        "\"primary_blocker\":\"none\","
        "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
        "\"budget_ms\":250,\"partial_result\":%s,"
        "\"budget_exceeded\":%s},"
        "\"peers\":{\"total\":0},"
        "\"conditions\":{"
        "\"schema\":\"zcl.condition_engine_summary.v2\","
        "\"active_count\":0},%s"
        "\"reducer\":{\"tip_advance_age_seconds\":%lld},"
        "\"security_posture\":{"
        "\"schema\":\"zcl.security_posture.v1\","
        "\"anchor_backfill_gap\":%s,"
        "\"nullifier_backfill_gap\":%s}}",
        partial ? "true" : "false",
        partial ? ",\"partial_reason\":\"optional_detail_budget_guard:resources\""
                : "",
        (long long)served, served_known ? "true" : "false",
        (long long)header, header_known ? "true" : "false",
        (long long)gap, (long long)peer_best,
        peer_best_known ? "true" : "false", (long long)target,
        target_known ? "true" : "false",
        chain_consistent ? "true" : "false",
        serving ? "true" : "false", healthy ? "true" : "false",
        partial ? "true" : "false",
        budget_exceeded ? "true" : "false",
        include_resources
            ? "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
              "\"rss_mb\":512},"
            : "",
        (long long)tip_age, anchor_gap ? "true" : "false",
        nullifier_gap ? "true" : "false");
}

static int test_status_brief_valid_unknown_and_partial_contracts(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status.brief");
    char fixture[2048];
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief preserves valid boot/no-peer/partial unknowns") {
        ASSERT(s != NULL);
        node_rpc_client_set_test_hook(status_brief_mock_rpc);

        /* Fresh boot: no selected frontier, header, peer height, or tip-age
         * sample is a valid v1 response, not schema skew. */
        status_brief_fixture_write(
            fixture, sizeof(fixture), 0, false, -1, false, -1, false,
            0, false, 0, false, -1, false, true,
            false, false, false, false, false);
        g_status_brief_agent_fixture = fixture;
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        struct json_value root;
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        const struct json_value *data = json_get(&root, "data");
        ASSERT(data && data->type == JSON_OBJ);
        ASSERT(json_is_null(json_get(data, "hstar")));
        ASSERT(json_is_null(json_get(data, "header_height")));
        ASSERT(json_is_null(json_get(data, "gap")));
        ASSERT(json_is_null(json_get(data, "peer_best")));
        ASSERT(json_is_null(json_get(data, "tip_advance_age_seconds")));
        ASSERT_EQ(json_get_int(json_get(data, "peer_count")), (int64_t)0);
        json_free(&root);

        /* The producer intentionally omits resources when its optional-detail
         * guard fires before the 250ms first-call budget. */
        status_brief_fixture_write(
            fixture, sizeof(fixture), 100, true, 101, true, -1, false,
            101, true, 1, true, 3, true, false,
            true, true, false, false, false);
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(data && json_is_null(json_get(data, "rss_mb")));
        ASSERT_EQ(json_get_int(json_get(data, "hstar")), (int64_t)100);
        json_free(&root);

        /* Causal shielded gaps outrank the general latch without changing the
         * honest unknown peer projection. */
        status_brief_fixture_write(
            fixture, sizeof(fixture), 100, true, 101, true, -1, false,
            101, true, 1, true, 3, false, true,
            true, false, false, true, true);
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT_STR_EQ(json_get_str(json_get(data, "primary_blocker")),
                      "utxo_apply.anchor_backfill_gap");
        ASSERT(json_get_bool(json_get(data, "serving")));
        ASSERT(!json_get_bool(json_get(data, "healthy")));
        json_free(&root);

        /* A first call that overran its 250ms budget reports
         * budget_exceeded=true and partial_result=true, and must validate. */
        status_brief_fixture_write(
            fixture, sizeof(fixture), 100, true, 101, true, -1, false,
            101, true, 1, true, 3, true, false,
            true, true, true, false, false);
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT(json_get_bool(json_get(data, "serving")));
        ASSERT_EQ(json_get_int(json_get(data, "hstar")), (int64_t)100);
        json_free(&root);

        /* Over budget yet COMPLETE (budget_exceeded=true, partial_result=
         * false, resources present) is equally honest and must validate:
         * budget overrun is a timing fact, orthogonal to completeness. */
        status_brief_fixture_write(
            fixture, sizeof(fixture), 100, true, 101, true, -1, false,
            101, true, 1, true, 3, false, true,
            true, true, true, false, false);
        code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
        data = json_get(&root, "data");
        ASSERT_EQ(json_get_int(json_get(data, "hstar")), (int64_t)100);
        json_free(&root);
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_status_brief_rejects_contract_contradictions(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status.brief");
    char fixture[2048];
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief rejects known/sentinel, gap, and partial faults") {
        ASSERT(s != NULL);
        node_rpc_client_set_test_hook(status_brief_mock_rpc);
        /* budget_exceeded=true with partial_result=false is valid: budget
         * overrun is timing, orthogonal to completeness. */
        static const int cases = 3;
        for (int i = 0; i < cases; i++) {
            if (i == 0) {
                /* known peer height may not carry the -1 sentinel. */
                status_brief_fixture_write(
                    fixture, sizeof(fixture), 100, true, 101, true, -1, true,
                    101, true, 1, true, 3, false, true,
                    true, true, false, false, false);
            } else if (i == 1) {
                /* A consistent chain's gap is exact header-H*. */
                status_brief_fixture_write(
                    fixture, sizeof(fixture), 100, true, 101, true, 101, true,
                    101, true, 9, true, 3, false, true,
                    true, true, false, false, false);
            } else {
                /* Full results cannot silently omit the resources member. */
                status_brief_fixture_write(
                    fixture, sizeof(fixture), 100, true, 101, true, 101, true,
                    101, true, 1, true, 3, false, false,
                    true, true, false, false, false);
            }
            g_status_brief_agent_fixture = fixture;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INTERNAL);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, "\"code\":\"TOOL_ERROR\"") != NULL);
        }
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* A fully valid zcl.public_status.v2 document, still read strictly. Mirrors
 * status_brief_mock_rpc's default fixture. */
static const char g_status_brief_valid_doc[] =
    "{\"schema\":\"zcl.public_status.v2\","
    "\"partial_result\":false,"
    "\"served_height\":3117073,\"header_height\":3117074,"
    "\"served_height_known\":true,"
    "\"header_height_known\":true,"
    "\"gap\":1,\"peer_best_height\":3117074,"
    "\"peer_best_height_known\":true,"
    "\"target_height\":3117074,\"target_height_known\":true,"
    "\"chain_evidence_consistent\":true,"
    "\"sync_state\":\"at_tip\",\"serving\":true,"
    "\"healthy\":true,\"primary_blocker\":\"none\","
    "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
        "\"budget_ms\":250,\"partial_result\":false,"
        "\"budget_exceeded\":false},"
    "\"peers\":{\"total\":1},"
    "\"conditions\":{"
        "\"schema\":\"zcl.condition_engine_summary.v2\","
        "\"active_count\":2},"
    "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
        "\"rss_mb\":512},"
    "\"reducer\":{\"tip_advance_age_seconds\":3},"
    "\"security_posture\":{"
        "\"schema\":\"zcl.security_posture.v1\","
        "\"anchor_backfill_gap\":false,"
        "\"nullifier_backfill_gap\":false}}";

/* Removing or corrupting one field of a valid document yields an error that
 * names that field; an absent key is classified as schema/version skew. */
static int test_status_brief_names_first_failing_field(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status.brief");
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("core.status.brief names the first failing public-status field") {
        ASSERT(s != NULL);
        node_rpc_client_set_test_hook(status_brief_mock_rpc);

        /* Case 1: an entirely-absent top-level bool field (as an older node
         * binary's agent RPC would omit) -> named + classified as version
         * skew, not a generic malformed-document error. */
        {
            const char *removed =
                "{\"schema\":\"zcl.public_status.v2\","
                "\"partial_result\":false,"
                "\"served_height\":3117073,\"header_height\":3117074,"
                "\"served_height_known\":true,"
                "\"header_height_known\":true,"
                "\"gap\":1,\"peer_best_height\":3117074,"
                "\"peer_best_height_known\":true,"
                "\"target_height\":3117074,\"target_height_known\":true,"
                "\"sync_state\":\"at_tip\",\"serving\":true,"
                "\"healthy\":true,\"primary_blocker\":\"none\","
                "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                    "\"budget_ms\":250,\"partial_result\":false,"
                    "\"budget_exceeded\":false},"
                "\"peers\":{\"total\":1},"
                "\"conditions\":{"
                    "\"schema\":\"zcl.condition_engine_summary.v2\","
                    "\"active_count\":2},"
                "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                    "\"rss_mb\":512},"
                "\"reducer\":{\"tip_advance_age_seconds\":3},"
                "\"security_posture\":{"
                    "\"schema\":\"zcl.security_posture.v1\","
                    "\"anchor_backfill_gap\":false,"
                    "\"nullifier_backfill_gap\":false}}";
            g_status_brief_agent_fixture = removed;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INTERNAL);
            ASSERT(strstr(out, "chain_evidence_consistent") != NULL);
            ASSERT(strstr(out, "predates the CLI contract") != NULL);
        }

        /* Case 2: an entirely-absent nested object (a whole newer subsystem
         * projection an older node never emitted) -> named + version skew. */
        {
            const char *removed =
                "{\"schema\":\"zcl.public_status.v2\","
                "\"partial_result\":false,"
                "\"served_height\":3117073,\"header_height\":3117074,"
                "\"served_height_known\":true,"
                "\"header_height_known\":true,"
                "\"gap\":1,\"peer_best_height\":3117074,"
                "\"peer_best_height_known\":true,"
                "\"target_height\":3117074,\"target_height_known\":true,"
                "\"chain_evidence_consistent\":true,"
                "\"sync_state\":\"at_tip\",\"serving\":true,"
                "\"healthy\":true,\"primary_blocker\":\"none\","
                "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                    "\"budget_ms\":250,\"partial_result\":false,"
                    "\"budget_exceeded\":false},"
                "\"peers\":{\"total\":1},"
                "\"conditions\":{"
                    "\"schema\":\"zcl.condition_engine_summary.v2\","
                    "\"active_count\":2},"
                "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                    "\"rss_mb\":512},"
                "\"reducer\":{\"tip_advance_age_seconds\":3}}";
            g_status_brief_agent_fixture = removed;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INTERNAL);
            ASSERT(strstr(out, "security_posture") != NULL);
            ASSERT(strstr(out, "predates the CLI contract") != NULL);
        }

        /* Case 3: a field that is PRESENT but the wrong JSON type -> named,
         * but classified as malformed, not version skew (the key exists;
         * its value just violates the contract). */
        {
            const char *malformed =
                "{\"schema\":\"zcl.public_status.v2\","
                "\"partial_result\":false,"
                "\"served_height\":3117073,\"header_height\":3117074,"
                "\"served_height_known\":true,"
                "\"header_height_known\":true,"
                "\"gap\":1,\"peer_best_height\":3117074,"
                "\"peer_best_height_known\":true,"
                "\"target_height\":3117074,\"target_height_known\":true,"
                "\"chain_evidence_consistent\":true,"
                "\"sync_state\":\"at_tip\",\"serving\":true,"
                "\"healthy\":\"yes\",\"primary_blocker\":\"none\","
                "\"first_call\":{\"schema\":\"zcl.first_call_contract.v1\","
                    "\"budget_ms\":250,\"partial_result\":false,"
                    "\"budget_exceeded\":false},"
                "\"peers\":{\"total\":1},"
                "\"conditions\":{"
                    "\"schema\":\"zcl.condition_engine_summary.v2\","
                    "\"active_count\":2},"
                "\"resources\":{\"schema\":\"zcl.node_resources.v1\","
                    "\"rss_mb\":512},"
                "\"reducer\":{\"tip_advance_age_seconds\":3},"
                "\"security_posture\":{"
                    "\"schema\":\"zcl.security_posture.v1\","
                    "\"anchor_backfill_gap\":false,"
                    "\"nullifier_backfill_gap\":false}}";
            g_status_brief_agent_fixture = malformed;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INTERNAL);
            ASSERT(strstr(out, "\"healthy\"") != NULL ||
                   strstr(out, "field healthy") != NULL);
            ASSERT(strstr(out, "predates the CLI contract") == NULL);
            ASSERT(strstr(out, "missing/invalid field healthy") != NULL);
        }

        /* Baseline: the fully valid document names nothing and passes. */
        {
            g_status_brief_agent_fixture = g_status_brief_valid_doc;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        }
        PASS();
    } _test_next:;
    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

/* `z23 status` returns ok:true, schema-valid, within its latency budget, on
 * both a caught-up node and a fresh node. */
int command_registry_status_latency_contract(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status.brief");
    char fixture[2048];
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];

    TEST("core.status.brief is schema-valid and fast on both a "
         "healthy node and a fresh not-yet-synced node") {
        ASSERT(s != NULL);
        node_rpc_client_set_test_hook(status_brief_mock_rpc);

        /* Case 1: healthy, at tip (status_brief_mock_rpc's default fixture). */
        {
            g_status_brief_agent_fixture = NULL;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(out, "\"ok\":true") != NULL);

            struct json_value root;
            ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
            ASSERT_STR_EQ(json_get_str(json_get(&root, "schema")),
                          "zcl.result.v1");
            ASSERT_STR_EQ(json_get_str(json_get(&root, "status")), "passed");
            int64_t budget_ms = json_get_int(json_get(&root, "budget_ms"));
            int64_t elapsed_ms = json_get_int(json_get(&root, "elapsed_ms"));
            ASSERT(budget_ms > 0);
            ASSERT(elapsed_ms >= 0 && elapsed_ms < budget_ms);
            ASSERT(!json_get_bool(json_get(&root, "budget_exceeded")));
            const struct json_value *data = json_get(&root, "data");
            ASSERT(data != NULL && data->type == JSON_OBJ);
            ASSERT(json_get_bool(json_get(data, "healthy")));
            json_free(&root);
        }

        /* Case 2: brand-new datadir -- nothing served, no header/peer-height
         * evidence, chain evidence not yet consistent -- every fact honestly
         * unknown rather than fabricated, but still a complete, valid
         * document that must degrade gracefully, never error. */
        {
            status_brief_fixture_write(
                fixture, sizeof(fixture), 0, false, -1, false, -1, false,
                0, false, 0, false, -1, false, true,
                false, false, false, false, false);
            g_status_brief_agent_fixture = fixture;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(out, "\"ok\":true") != NULL);

            struct json_value root;
            ASSERT(json_read(&root, out, strlen(out)) && root.type == JSON_OBJ);
            ASSERT_STR_EQ(json_get_str(json_get(&root, "schema")),
                          "zcl.result.v1");
            ASSERT_STR_EQ(json_get_str(json_get(&root, "status")), "passed");
            int64_t budget_ms = json_get_int(json_get(&root, "budget_ms"));
            int64_t elapsed_ms = json_get_int(json_get(&root, "elapsed_ms"));
            ASSERT(budget_ms > 0);
            ASSERT(elapsed_ms >= 0 && elapsed_ms < budget_ms);
            ASSERT(!json_get_bool(json_get(&root, "budget_exceeded")));
            const struct json_value *data = json_get(&root, "data");
            ASSERT(data != NULL && data->type == JSON_OBJ);
            ASSERT(json_is_null(json_get(data, "hstar")));
            ASSERT(!json_get_bool(json_get(data, "serving")));
            ASSERT(!json_get_bool(json_get(data, "healthy")));
            json_free(&root);
        }
        PASS();
    } _test_next:;

    g_status_brief_agent_fixture = NULL;
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static int test_planned_fail_closed(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("every planned leaf blocks with exit 3 and no handler") {
        int checked = 0;
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *s = &reg->commands[i];
            if (s->mode == ZCL_COMMAND_MODE_BRANCH)
                continue;
            if (s->availability != ZCL_COMMAND_PLANNED)
                continue;
            ASSERT(s->handler == NULL);
            ASSERT(s->availability_reason && s->availability_reason[0]);
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_BLOCKED);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            ASSERT(strstr(out, "COMMAND_PLANNED") != NULL);
            checked++;
        }
        ASSERT(checked > 5);
        PASS();
    } _test_next:;
    return failures;
}

static int test_envelope_vectors(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("a local discovery leaf returns a passing common envelope") {
        const struct zcl_command_spec *s = find_spec(reg, "discover.describe");
        ASSERT(s != NULL);
        struct zcl_command_context ctx = {
            .registry = reg, .granted_capabilities = ~(uint64_t)0,
            .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        };
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "path", "core.status");
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        size_t n = zcl_command_registry_execute_json(
            reg, s, &ctx, &input, false, "discover.describe", "normal", 0, 0,
            NULL, out, sizeof(out), &code);
        json_free(&input);
        ASSERT(n > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "\"schema\":\"zcl.result.v1\"") != NULL);
        ASSERT(strstr(out, "\"ok\":true") != NULL);
        ASSERT(strstr(out, "core.status") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_typo_stays_branch(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("a typo under a canonical branch resolves to the branch, not a leaf") {
        /* `core chain bogus`: longest path is the core.chain BRANCH with the
         * unknown word left over. The adapter turns this into the structured
         * unknown-command error; the registry never invents a leaf for it, so
         * it can never fall through to an arbitrary RPC method. */
        const char *words[] = { "core", "chain", "bogus" };
        size_t consumed = 0;
        bool alias = false;
        char invoked[ZCL_COMMAND_MAX_PATH];
        const struct zcl_command_spec *s = zcl_command_registry_resolve_words(
            reg, words, 3, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "core.chain");
        ASSERT_EQ(s->mode, ZCL_COMMAND_MODE_BRANCH);
        ASSERT_EQ(consumed, (size_t)2);
        ASSERT(find_spec(reg, "core.chain.bogus") == NULL);
        ASSERT(zcl_command_registry_find(reg, "core.chain.bogus", NULL) ==
               NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_fleet_wiki_positionals_and_alias(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("fleet wiki find and history take their documented positional; wiki aliases discover.wiki") {
        const struct zcl_command_spec *find = find_spec(reg, "fleet.wiki.find");
        const struct zcl_command_spec *history = find_spec(reg, "fleet.wiki.history");
        ASSERT(find != NULL && history != NULL);
        ASSERT_STR_EQ(find->positional_keys, "q");
        ASSERT_STR_EQ(history->positional_keys, "slug");
        ASSERT(zcl_native_command_is_root("wiki"));
        const char *words[] = { "wiki", "push-gate" };
        size_t consumed = 0;
        bool alias = false;
        char invoked[ZCL_COMMAND_MAX_PATH];
        const struct zcl_command_spec *s = zcl_command_registry_resolve_words(
            reg, words, 2, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "discover.wiki");
        ASSERT_STR_EQ(find->aliases, "");
        ASSERT(alias);
        ASSERT_EQ(consumed, (size_t)1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_version_alias_resolves_to_ops_debug(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("version resolves to ops.debug.version and reports the build identity") {
        ASSERT(zcl_native_command_is_root("version"));
        const char *words[] = { "version" };
        size_t consumed = 0;
        bool alias = false;
        char invoked[ZCL_COMMAND_MAX_PATH];
        const struct zcl_command_spec *s = zcl_command_registry_resolve_words(
            reg, words, 1, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "ops.debug.version");
        ASSERT(alias);
        ASSERT_EQ(consumed, (size_t)1);

        struct zcl_command_request request;
        memset(&request, 0, sizeof(request));
        request.spec = s;
        struct zcl_command_reply reply;
        memset(&reply, 0, sizeof(reply));
        json_init(&reply.data);
        json_set_object(&reply.data);
        zcl_native_handle_ops_debug_version(&request, &reply);
        const struct json_value *version = json_get(&reply.data, "version");
        const struct json_value *source = json_get(&reply.data, "source_id");
        const struct json_value *tor = json_get(&reply.data, "tor");
        ASSERT(version && source && tor);
        char expect[32];
        (void)snprintf(expect, sizeof(expect), "%d.%d.%d",
                       CLIENT_VERSION_MAJOR, CLIENT_VERSION_MINOR,
                       CLIENT_VERSION_REVISION);
        ASSERT_STR_EQ(json_get_str(version), expect);
        ASSERT_STR_EQ(json_get_str(source), zcl_build_source_id_sha256());
        ASSERT(strcmp(json_get_str(tor), "full") == 0 ||
               strcmp(json_get_str(tor), "stub") == 0);
        json_free(&reply.data);
        PASS();
    } _test_next:;
    return failures;
}

static int test_card_alias_resolves_to_work(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("card and card show resolve to work.list and work.show") {
        ASSERT(zcl_native_command_is_root("card"));
        const char *list_words[] = { "card", "--level=haiku" };
        const char *show_words[] = { "card", "show", "abc" };
        size_t consumed = 0;
        bool alias = false;
        char invoked[ZCL_COMMAND_MAX_PATH];
        const struct zcl_command_spec *s = zcl_command_registry_resolve_words(
            reg, list_words, 2, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "work.list");
        ASSERT(alias);
        ASSERT_EQ(consumed, (size_t)1);
        s = zcl_command_registry_resolve_words(
            reg, show_words, 3, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "work.show");
        ASSERT(alias);
        ASSERT_EQ(consumed, (size_t)2);
        ASSERT(zcl_native_command_is_root("supply"));
        const char *supply_words[] = { "supply", "--audit_blocks=true" };
        s = zcl_command_registry_resolve_words(
            reg, supply_words, 2, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "core.chain.supply");
        ASSERT(alias);
        ASSERT_EQ(consumed, (size_t)1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_dev_branch_leaves(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("dev branch carries the expected ready/planned leaf availability") {
        const struct zcl_command_spec *dev = find_spec(reg, "dev");
        ASSERT(dev != NULL);
        ASSERT_EQ(dev->mode, ZCL_COMMAND_MODE_BRANCH);

        const char *ready[] = {
            "dev.status", "dev.core.boundary", "dev.app.describe",
            "dev.app.plan", "dev.app.simulate", "dev.change.plan",
            "dev.app.list", "dev.test.plan",
        };
        for (size_t i = 0; i < sizeof(ready) / sizeof(ready[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, ready[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT(s->handler != NULL);
        }
        /* Unfinished dev operations are explicitly planned + handlerless, so
         * discovery can never advertise a dev command that cannot dispatch. */
        const char *planned[] = {
            "dev.core.proof", "dev.app.inspect", "dev.test.replay",
        };
        for (size_t i = 0; i < sizeof(planned) / sizeof(planned[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, planned[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_PLANNED);
            ASSERT(s->handler == NULL);
        }
        /* Dev executors are real handlers only in ZCL_DEV_BUILD.  This test
         * binary is a release-shaped catalog, so those leaves must remain
         * explicit COMPAT entries rather than falsely READY. */
        const char *compat[] = {
            "dev.change.apply", "dev.begin", "dev.drive",
            "dev.publication.mirror.record",
            "dev.loop.ensure", "dev.loop.status",
            "dev.loop.wait", "dev.loop.events", "dev.loop.stop", "dev.test.run",
            "dev.test.sim", "dev.generation.current",
            "dev.generation.history", "dev.generation.rollback",
            "dev.diagnose.latest",
            "dev.diagnose.show",
            "dev.vcs.revert", "dev.vcs.seal.grant",
        };
        for (size_t i = 0; i < sizeof(compat) / sizeof(compat[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, compat[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_COMPAT);
            ASSERT(s->handler == NULL);
            ASSERT(s->compat_target != NULL && s->compat_target[0]);
        }

        const struct zcl_command_spec *failure_latest =
            find_spec(reg, "dev.diagnose.latest");
        const struct zcl_command_spec *failure_show =
            find_spec(reg, "dev.diagnose.show");
        ASSERT(failure_latest != NULL && failure_show != NULL);
        ASSERT_STR_EQ(failure_latest->output_schema,
                      "zcl.dev_failure_latest_result.v1");
        ASSERT_EQ(failure_latest->budget_bytes, (size_t)2048);
        ASSERT_STR_EQ(failure_show->output_schema,
                      "zcl.dev_failure_show.v1");
        ASSERT_EQ(failure_show->budget_bytes, (size_t)6144);
        ASSERT_STR_EQ(failure_show->positional_keys, "failure_id");

        const struct zcl_command_spec *loop_wait =
            find_spec(reg, "dev.loop.wait");
        ASSERT(loop_wait != NULL);
        ASSERT_EQ(loop_wait->budget_bytes,
                  (size_t)ZCL_COMMAND_LIST_BUDGET);

        PASS();
    } _test_next:;
    return failures;
}

/* Build a body larger than the ordinary-result budget: several long scalar
 * fields plus one nested container, so projection must drop or page. */
static void make_large_body(struct json_value *body)
{
    char big[420];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = 0;
    json_init(body);
    json_set_object(body);
    for (int i = 0; i < 8; i++) {
        char key[16];
        (void)snprintf(key, sizeof(key), "s%d", i);
        (void)json_push_kv_str(body, key, big);
    }
    struct json_value nested;
    json_init(&nested);
    json_set_object(&nested);
    (void)json_push_kv_str(&nested, "a", big);
    (void)json_push_kv_str(&nested, "b", big);
    (void)json_push_kv(body, "nested", &nested);
    json_free(&nested);
}

static int test_board_list_budget_pages(void)
{
    int failures = 0;
    TEST("board list: large messages page with paired lines and intact posts") {
        /* Enough 1800-byte posts that the 64 KiB list budget, not the row limit,
         * must cut the first page (48 x ~3.7 KiB with their paired lines). */
        const size_t total = 48;
        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "fleet.board.list");
        ASSERT(spec != NULL);
        struct json_value body;
        json_init(&body);
        json_set_object(&body);
        char text[1801];
        memset(text, 'x', sizeof(text) - 1);
        text[sizeof(text) - 1] = 0;
        size_t seen = 0;
        char previous_id[65] = "";
        int64_t previous_time = 0;
        for (size_t attempt = 0; attempt < total && seen < total; attempt++) {
            struct json_value page_posts, input;
            json_init(&page_posts); json_set_array(&page_posts);
            json_init(&input); json_set_object(&input);
            for (size_t i = seen; i < total; i++) {
                struct json_value post;
                char id[65];
                json_init(&post); json_set_object(&post);
                (void)snprintf(id, sizeof(id), "%064zu", i);
                ASSERT(json_push_kv_int(&post, "seq", (int64_t)i));
                ASSERT(json_push_kv_int(&post, "created_at", (int64_t)(total - i)));
                ASSERT(json_push_kv_str(&post, "id", id));
                ASSERT(json_push_kv_str(&post, "text", text));
                ASSERT(json_push_kv_str(&post, "signature", "fixture-signature"));
                ASSERT(json_push_back(&page_posts, &post));
                json_free(&post);
            }
            json_set_object(&body);
            ASSERT(json_push_kv(&body, "posts", &page_posts));
            ASSERT(json_push_kv_bool(&body, "has_more", false));
            if (seen) {
                ASSERT(json_push_kv_int(&input, "before_created_at", previous_time));
                ASSERT(json_push_kv_str(&input, "before_id", previous_id));
            }
            char encoded[ZCL_COMMAND_LARGE_LIST_BUDGET + 1];
            struct zcl_command_request req = {
                .spec = spec, .view = "normal", .input = &input,
            };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, spec->output_schema);
            zcl_native_fleet_board_project_list(&req, &body, &reply);
            size_t n = json_write(&reply.data, encoded, sizeof(encoded));
            ASSERT(n > 0 && n < (size_t)spec->budget_bytes - 512);
            const struct json_value *rows = json_get(&reply.data, "posts");
            size_t count = json_size(rows);
            ASSERT(count > 0 && count < total);
            ASSERT_EQ(json_size(json_get(&reply.data, "lines")), count);
            ASSERT_EQ(json_get_int(json_get(&reply.data, "returned")), (int64_t)count);
            for (size_t i = 0; i < count; i++) {
                const struct json_value *row = json_at(rows, i);
                ASSERT_EQ(json_get_int(json_get(row, "seq")), (int64_t)(seen + i));
                ASSERT_STR_EQ(json_get_str(json_get(row, "text")), text);
                ASSERT_STR_EQ(json_get_str(json_get(row, "signature")), "fixture-signature");
            }
            seen += count;
            ASSERT_EQ(json_get_bool(json_get(&reply.data, "has_more")), seen < total);
            if (seen < total) {
                previous_time = json_get_int(json_get(&reply.data, "next_created_at"));
                const char *next_id = json_get_str(json_get(&reply.data, "next_id"));
                ASSERT(next_id != NULL);
                (void)snprintf(previous_id, sizeof(previous_id), "%s", next_id);
                ASSERT_EQ(previous_time, (int64_t)(total + 1 - seen));
            }
            zcl_command_reply_free(&reply);
            json_free(&input); json_free(&page_posts);
        }
        ASSERT_EQ(seen, total);
        json_free(&body);
        PASS();
    } _test_next:;
    return failures;
}

/* Serializer qualification only: the real work handler and proof identities
 * are exercised separately by test_zcode_package_dev. Keep its causal fixture
 * unchanged while testing escaped input and the complete configured ceiling. */
static char work_envelope_padding[ZCL_COMMAND_LIST_BUDGET + 1u];

static void work_envelope_echo(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply)
{
    if (!json_push_kv_str(&reply->data, "echo",
                         json_get_str(json_get(request->input, "workspace"))) ||
        !json_push_kv_str(&reply->data, "padding", work_envelope_padding)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                              ZCL_COMMAND_EXIT_INTERNAL, "TEST_ALLOCATION",
                              "serialize", false, false,
                              "work envelope fixture allocation failed", "");
        return;
    }
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
}

static bool work_budget_payload(struct zcl_command_reply *reply, size_t padding)
{
    static const char escaped[] = "quote\" backslash\\ newline\n tab\t";
    if (padding > ZCL_COMMAND_LIST_BUDGET) return false;
    memset(work_envelope_padding, 'x', padding);
    work_envelope_padding[padding] = '\0';
    json_free(&reply->data); json_init(&reply->data); json_set_object(&reply->data);
    return json_push_kv_str(&reply->data, "echo", escaped) &&
           json_push_kv_str(&reply->data, "padding", work_envelope_padding);
}

static bool work_budget_measure(const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, struct zcl_command_budget_fixture *fixture,
    size_t padding, size_t *bytes)
{
    char wire[ZCL_COMMAND_LIST_BUDGET + 3u];
    size_t usable = 0;
    return work_budget_payload(reply, padding) &&
        zcl_command_registry_test_success_budget(spec, reply, fixture, &usable,
                                                 wire, sizeof(wire), bytes);
}

static bool work_budget_boundary(const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, struct zcl_command_budget_fixture *f,
    size_t padding)
{
    size_t below = 0, exact = 0, refused = 0;
    return padding > 0 &&
        work_budget_measure(spec, reply, f, padding - 1, &below) &&
        below == ZCL_COMMAND_LIST_BUDGET - 1u &&
        work_budget_measure(spec, reply, f, padding, &exact) &&
        exact == ZCL_COMMAND_LIST_BUDGET &&
        work_budget_measure(spec, reply, f, padding + 1, &refused) && refused == 0;
}

static bool work_budget_witness(const struct zcl_command_spec *spec,
    struct zcl_command_reply *reply, struct zcl_command_budget_fixture *f,
    size_t padding)
{
    size_t exact = 0, refused = 0;
    f->elapsed_us = 10;
    bool ok = work_budget_measure(spec, reply, f, padding - 1, &exact) &&
        exact == ZCL_COMMAND_LIST_BUDGET &&
        work_budget_measure(spec, reply, f, padding, &refused) && refused == 0;
    if (ok) printf("work ceiling witness: path=%s padding_step=1 elapsed_us=9->10 first_bytes=8191 next=refused limit=8192\n",
                   spec->path);
    return ok;
}

static bool work_budget_fixed(const struct zcl_command_spec *spec)
{
    struct zcl_command_budget_fixture f = {.elapsed_us = 9,
        .budget_bytes = ZCL_COMMAND_LIST_BUDGET};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, spec->output_schema);
    reply.status = ZCL_COMMAND_STATUS_PASSED;
    reply.exit_code = ZCL_COMMAND_EXIT_OK;
    size_t empty = 0;
    bool ok = work_budget_measure(spec, &reply, &f, 0, &empty) &&
        empty > 0 && empty < ZCL_COMMAND_LIST_BUDGET;
    size_t padding = ok ? ZCL_COMMAND_LIST_BUDGET - empty : 0;
    ok = ok && work_budget_boundary(spec, &reply, &f, padding) &&
        work_budget_witness(spec, &reply, &f, padding);
    zcl_command_reply_free(&reply);
    return ok;
}

static int test_work_envelope_ceiling(void)
{
    int failures = 0;
    TEST("work aliases: escaped full envelopes fit or refuse at their ceiling") {
        const struct zcl_command_registry *catalog = zcl_command_catalog();
        const char *paths[] = { "zcode.work.show", "zcode.work.status" };
        static const char escaped[] = "quote\" backslash\\ newline\n tab\t";
        for (size_t alias = 0; alias < sizeof(paths) / sizeof(paths[0]); ++alias) {
            const struct zcl_command_spec *real = find_spec(catalog, paths[alias]);
            ASSERT(real != NULL);
            ASSERT_EQ(real->budget_bytes, ZCL_COMMAND_LIST_BUDGET);
            struct zcl_command_spec spec = *real;
            spec.handler = work_envelope_echo;
            struct zcl_command_registry registry = { .commands = &spec, .count = 1 };
            struct zcl_command_context context = {
                .registry = &registry,
                .granted_capabilities = ~(uint64_t)0,
                .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
            };
            struct json_value input;
            json_init(&input);
            json_set_object(&input);
            ASSERT(json_push_kv_str(&input, "workspace", escaped));
            ASSERT(json_push_kv_str(&input, "work", "serializer-fixture"));
            ASSERT(json_push_kv_bool(&input, "details", true));
            size_t input_bytes = json_write(&input, NULL, 0);
            ASSERT(work_budget_fixed(real));
            bool saw_refusal = false;
            for (size_t padding = ZCL_COMMAND_LIST_BUDGET - 1024u;
                 padding <= ZCL_COMMAND_LIST_BUDGET; ++padding) {
                memset(work_envelope_padding, 'x', padding);
                work_envelope_padding[padding] = '\0';
                struct {
                    char bytes[ZCL_COMMAND_LIST_BUDGET + 1u];
                    unsigned char fence[16];
                } output;
                memset(&output, 0xa5, sizeof(output));
                enum zcl_command_exit rc = ZCL_COMMAND_EXIT_INTERNAL;
                size_t n = zcl_command_registry_execute_json(
                    &registry, &spec, &context, &input, false, spec.path,
                    "normal", 0, 0, NULL, output.bytes, sizeof(output.bytes), &rc);
                ASSERT(n > 0u && n <= ZCL_COMMAND_LIST_BUDGET);
                ASSERT(output.bytes[n] == '\0');
                for (size_t j = 0; j < sizeof(output.fence); ++j)
                    ASSERT(output.fence[j] == 0xa5);
                struct json_value envelope;
                json_init(&envelope);
                ASSERT(json_read(&envelope, output.bytes, n));
                ASSERT_EQ(json_write(&envelope, NULL, 0), n);
                if (rc == ZCL_COMMAND_EXIT_OK) {
                    ASSERT(json_get_bool(json_get(&envelope, "ok")));
                    ASSERT_STR_EQ(json_get_str(json_get(&envelope, "command")),
                                  paths[alias]);
                    const struct json_value *data = json_get(&envelope, "data");
                    ASSERT(data != NULL);
                    ASSERT_STR_EQ(json_get_str(json_get(data, "echo")), escaped);
                    ASSERT_STR_EQ(json_get_str(json_get(data, "padding")),
                                  work_envelope_padding);
                } else {
                    ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INTERNAL);
                    ASSERT(!json_get_bool(json_get(&envelope, "ok")));
                    ASSERT_STR_EQ(json_get_str(json_get(
                                      json_get(&envelope, "error"), "code")),
                                  "RESPONSE_BUDGET_EXCEEDED");
                    saw_refusal = true;
                }
                ASSERT_EQ(json_write(&input, NULL, 0), input_bytes);
                ASSERT_STR_EQ(json_get_str(json_get(&input, "workspace")), escaped);
                json_free(&envelope);
            }
            ASSERT(saw_refusal);
            printf("work serializer ceiling: path=%s limit=%d capacity=%zu refused=1 escaped=1\n",
                   paths[alias], spec.budget_bytes,
                   (size_t)ZCL_COMMAND_LIST_BUDGET + 1u);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int g_blocker_page_case;
static int64_t blocker_page_retry_budget(void)
{
    return g_blocker_page_case == 11 || g_blocker_page_case == 12 ? -1
        : g_blocker_page_case == 13 ? -2
        : g_blocker_page_case == 14 ? INT64_C(2147483648)
        : g_blocker_page_case == 17 ? 0 : g_blocker_page_case == 18 ? INT32_MAX : 5;
}

static void blocker_page_rows(struct json_value *rows, int total)
{
    char reason[256]; memset(reason, 'r', 255); reason[255] = 0;
    if (g_blocker_page_case == 22) { memset(reason, 0x61, 79); memcpy(reason + 79, "\xc3\xa9", 2); memset(reason + 81, 0x62, 20); reason[101] = 0; }
    for (int i = 0; i < total; i++) {
        struct json_value row = {0}; char id[32];
        snprintf(id, sizeof(id), "blocker-%d", i);
        json_set_object(&row);
        bool oversized = g_blocker_page_case == 6 && i == 0;
        char escaped_reason[256], escaped_id[64], escaped_owner[40];
        memset(escaped_reason, 1, 255); escaped_reason[255] = 0;
        memset(escaped_id, 1, 63); escaped_id[63] = 0;
        memset(escaped_owner, 1, 39); escaped_owner[39] = 0;
        json_push_kv_str(&row, "id", oversized ? escaped_id : id);
        json_push_kv_str(&row, "owner", oversized ? escaped_owner : "sync");
        json_push_kv_str(&row, "class", g_blocker_page_case == 12 ? "dependency" : "permanent");
        json_push_kv_str(&row, "escape_action", oversized ? escaped_id : "inspect");
        json_push_kv_str(&row, "reason", oversized ? escaped_reason
            : g_blocker_page_case == 10 ? "changed stored reason" : reason);
        json_push_kv_int(&row, "retry_count", g_blocker_page_case == 16 ? -1
            : g_blocker_page_case == 3 ? 1 : 0);
        if (g_blocker_page_case == 15)
            json_push_kv_str(&row, "retry_budget", "-1");
        else
            json_push_kv_int(&row, "retry_budget", blocker_page_retry_budget());
        json_push_kv_int(&row, "fire_count", 1);
        json_push_kv_int(&row, "age_us", g_blocker_page_case == 1 ? 20 : 10);
        json_push_kv_int(&row, "deadline_remaining_us", 0);
        if (g_blocker_page_case == 5)
            json_push_kv_str(&row, "unbound_extra", "must-not-cross-page");
        json_push_back(rows, &row); json_free(&row);
    }
}

/* Case 20: seven rows over every class and several ages, in registry order
 * that is not causal order. Counts are derived from the rows. */
static const struct { const char *id, *class_name; int64_t age; } g_mixed_rows[] = {
    {"t-old", "transient", 900}, {"dep-young", "dependency", 10},
    {"perm-young", "permanent", 20}, {"res", "resource", 5},
    {"dep-old", "dependency", 800},
    {"utxo_apply.anchor_backfill_gap", "permanent", 1},
    {"perm-old", "permanent", 700},
};
static const char *const g_mixed_order[] = {
    "res", "utxo_apply.anchor_backfill_gap", "perm-old", "perm-young",
    "dep-old", "dep-young", "t-old",
};

static void blocker_mixed_rows(struct json_value *rows, struct json_value *counts)
{
    static const char *const keys[] = {"permanent_count", "transient_count",
                                       "dependency_count", "resource_count"};
    static const char *const names[] = {"permanent", "transient", "dependency", "resource"};
    int64_t n[4] = {0, 0, 0, 0};
    for (size_t i = 0; i < sizeof(g_mixed_rows) / sizeof(g_mixed_rows[0]); i++) {
        struct json_value row = {0};
        json_set_object(&row);
        json_push_kv_str(&row, "id", g_mixed_rows[i].id);
        json_push_kv_str(&row, "owner", "sync");
        json_push_kv_str(&row, "class", g_mixed_rows[i].class_name);
        json_push_kv_str(&row, "escape_action", "inspect");
        json_push_kv_str(&row, "reason", "short");
        json_push_kv_int(&row, "retry_count", 0);
        json_push_kv_int(&row, "retry_budget", 5);
        json_push_kv_int(&row, "fire_count", 1);
        json_push_kv_int(&row, "age_us", g_mixed_rows[i].age);
        json_push_kv_int(&row, "deadline_remaining_us", 0);
        json_push_back(rows, &row); json_free(&row);
        for (size_t c = 0; c < 4; c++)
            if (!strcmp(names[c], g_mixed_rows[i].class_name)) n[c]++;
    }
    for (size_t c = 0; c < 4; c++) json_push_kv_int(counts, keys[c], n[c]);
}

static int blocker_page_total(void)
{
    switch (g_blocker_page_case) {
    case 4: return 0;
    case 19: case 20: return 7;
    case 21: return 20;
    default: return 8;
    }
}
/* Counts and rows of the fixture registry for the current case. */
static void blocker_page_fill(struct json_value *blockers, struct json_value *rows, int total)
{
    json_push_kv_int(blockers, "active_count", total);
    if (g_blocker_page_case == 20) {
        blocker_mixed_rows(rows, blockers);
    } else {
        json_push_kv_int(blockers, "permanent_count", g_blocker_page_case == 12 ? 0 : total);
        json_push_kv_int(blockers, "transient_count", 0);
        json_push_kv_int(blockers, "dependency_count", g_blocker_page_case == 12 ? total : 0);
        json_push_kv_int(blockers, "resource_count", 0);
        blocker_page_rows(rows, total);
    }
}

static char *blocker_page_rpc(const char *method, const char *params)
{
    (void)params;
    bool legacy = !strcmp(method, "dumpstate");
    if (!legacy && strcmp(method, "operatorsnapshot")) return NULL;
    struct json_value root = {0}, blockers = {0}, rows = {0};
    json_set_object(&root); json_set_object(&blockers); json_set_array(&rows);
    json_push_kv_str(&root, "schema", "zcl.operator_snapshot.v3");
    json_push_kv_int(&root, "process_id", g_blocker_page_case == 2 ? 42 : 41);
    char instance[160]; memset(instance, 1, 159); instance[159] = 0;
    json_push_kv_str(&root, "node_instance_id", g_blocker_page_case == 6
        ? instance : g_blocker_page_case == 8 ? "source:pid41:restarted-instance"
                                             : "source:pid41:opaque-instance");
    json_push_kv_str(&root, "source_id_sha256", g_blocker_page_case == 7
        ? "0000000000000000000000000000000000000000000000000000000000000000"
        : g_blocker_page_case == 9
        ? "1123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        : "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    json_push_kv_bool(&root, "healthy", false);
    json_push_kv_bool(&blockers, "known", true);
    json_push_kv_int(&blockers, "generation", 9);
    int total = blocker_page_total();
    blocker_page_fill(&blockers, &rows, total);
    json_push_kv_int(&blockers, "escape_dispatched_total", 0);
    json_push_kv(&blockers, "blockers", &rows);
    if (legacy) {
        json_free(&root); json_set_object(&root);
        json_push_kv_str(&root, "subsystem", "blocker");
        json_push_kv_int(&root, "captured_at", 123);
        json_push_kv(&root, "state", &blockers);
    } else json_push_kv(&root, "blockers", &blockers);
    size_t n = json_write(&root, NULL, 0);
    char *out = malloc(n + 1);
    if (out && json_write(&root, out, n + 1) != n) { free(out); out = NULL; }
    json_free(&root); json_free(&blockers); json_free(&rows);
    return out;
}
static size_t blocker_page_execute(struct json_value *input, const char *view,
                                    size_t budget, const char *cursor, char out[8193],
                                    enum zcl_command_exit *code)
{
    const struct zcl_command_registry *registry = zcl_command_catalog();
    const struct zcl_command_spec *spec = find_spec(registry, "core.sync.blockers");
    struct zcl_command_context context = {.registry = registry,
        .granted_capabilities = ~(uint64_t)0, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    return zcl_command_registry_execute_json(registry, spec, &context, input,
        false, spec->path, view, budget, 0, cursor, out, 8193, code);
}
/* The reply's first next entry, copied into `input` for the follow-up call.
 * Returns false unless it names core.sync.blockers with an object input. */
static bool blocker_next_input(const struct json_value *envelope,
                               struct json_value *input)
{
    const struct json_value *next = json_get(envelope, "next");
    if (!next || next->type != JSON_ARR || next->num_children == 0)
        return false;
    const struct json_value *first = &next->children[0];
    const struct json_value *body = json_get(first, "input");
    const char *command = json_get_str(json_get(first, "command"));
    if (!command || strcmp(command, "core.sync.blockers") || !body ||
        body->type != JSON_OBJ)
        return false;
    json_free(input);
    json_init(input);
    json_copy(input, body);
    return true;
}
static int test_blocker_paging_controls(void)
{
    int failures = 0;
    char out[8193];
    struct json_value input = {0}, envelope = {0};
    node_rpc_client_set_test_hook(blocker_page_rpc);
    g_blocker_page_case = 0;
    TEST("blocker item_limit alone pages every row and each next is the exact request") {
        size_t seen = 0;
        bool done = false;
        json_set_object(&input);
        ASSERT(json_push_kv_int(&input, "item_limit", 3));
        for (int round = 0; round < 10 && !done; round++) {
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            json_free(&envelope);
            ASSERT(json_read(&envelope, out, strlen(out)));
            const struct json_value *page = json_get(json_get(&envelope, "data"), "blocker_page");
            ASSERT(page && page->type == JSON_OBJ);
            ASSERT_EQ(json_get_int(json_get(page, "item_offset")), (int64_t)seen);
            seen += (size_t)json_get_int(json_get(page, "returned_count"));
            done = json_get_bool(json_get(page, "page_complete"));
            if (done) break;
            ASSERT(blocker_next_input(&envelope, &input));
            ASSERT_EQ(json_get_int(json_get(&input, "item_offset")), (int64_t)seen);
            ASSERT_EQ(json_get_int(json_get(&input, "item_limit")), 3);
            ASSERT(json_get(&input, "expected_snapshot") != NULL);
        }
        ASSERT(done);
        ASSERT_EQ((long long)seen, 8);
        json_free(&input); json_free(&envelope); PASS();
    }
    TEST("blocker item_offset 0 alone uses the default limit and fills the page budget") {
        json_set_object(&input);
        ASSERT(json_push_kv_int(&input, "item_offset", 0));
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&envelope, out, strlen(out)));
        const struct json_value *page = json_get(json_get(&envelope, "data"), "blocker_page");
        ASSERT(page && json_get_int(json_get(page, "returned_count")) > 1);
        json_free(&input); json_free(&envelope); PASS();
    }
    TEST("blocker paging refusals name the exact rule") {
        static const struct { const char *key; int64_t value; const char *extra; const char *rule; } cases[] = {
            {"item_offset", 2, NULL, "item_offset > 0 requires expected_snapshot"},
            {"item_limit", 0, NULL, "input key 'item_limit': expected an integer from 1 to 128, default 128"},
            {"item_limit", 129, NULL, "input key 'item_limit': expected an integer from 1 to 128, default 128"},
            {"item_offset", 129, NULL, "input key 'item_offset': expected an integer from 0 to 128, default 0"},
            {"cursor", 1, "item_limit", "cursor pages the summary fields; it cannot be combined"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            json_set_object(&input);
            ASSERT(json_push_kv_int(&input, cases[i].key, cases[i].value));
            if (cases[i].extra) ASSERT(json_push_kv_int(&input, cases[i].extra, 2));
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT(code != ZCL_COMMAND_EXIT_OK);
            if (!strstr(out, cases[i].rule)) printf("[case %zu: %s] ", i, out);
            ASSERT(strstr(out, cases[i].rule) != NULL);
            json_free(&input);
        }
        PASS();
    }
    TEST("blocker field pages continue with the advertised cursor input") {
        int64_t last = -1;
        int pages = 0;
        bool truncated = true;
        json_set_object(&input);
        while (truncated && pages < 40) {
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "normal", 1100, NULL, out, &code) > 0);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            json_free(&envelope);
            ASSERT(json_read(&envelope, out, strlen(out)));
            const struct json_value *meta = json_get(json_get(&envelope, "data"), "_page");
            ASSERT(meta && meta->type == JSON_OBJ);
            truncated = json_get_bool(json_get(meta, "truncated"));
            pages++;
            if (!truncated) break;
            int64_t cursor = json_get_int(json_get(meta, "next_cursor"));
            ASSERT(cursor > last);
            last = cursor;
            ASSERT(blocker_next_input(&envelope, &input));
            ASSERT_EQ(json_get_int(json_get(&input, "cursor")), cursor);
            ASSERT_EQ((long long)input.num_children, 1);
        }
        ASSERT(!truncated);
        ASSERT(pages >= 2);
        json_free(&input); json_free(&envelope); PASS();
    }
_test_next:;
    json_free(&input); json_free(&envelope);
    node_rpc_client_set_test_hook(NULL); g_blocker_page_case = 0;
    return failures;
}
/* The default view carries the active blockers as compact rows; item paging
 * keeps the full reasons. */
static int test_blocker_default_view(void)
{
    int failures = 0;
    char out[8193];
    struct json_value input = {0}, envelope = {0};
    node_rpc_client_set_test_hook(blocker_page_rpc);
    TEST("blocker default view lists all 7 near-256-byte blockers within the budget") {
        g_blocker_page_case = 19;
        json_set_object(&input);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "normal", 4096, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strlen(out) <= 4096);
        ASSERT(json_read(&envelope, out, strlen(out)));
        const struct json_value *data = json_get(&envelope, "data");
        const struct json_value *list = json_get(data, "blockers");
        ASSERT(list && list->type == JSON_ARR);
        ASSERT_EQ((long long)list->num_children, 7);
        ASSERT(json_get(data, "blockers_omitted") == NULL);
        for (size_t i = 0; i < list->num_children; i++) {
            const struct json_value *row = &list->children[i];
            ASSERT(json_get_str(json_get(row, "id")) != NULL);
            ASSERT(json_get_str(json_get(row, "owner")) != NULL);
            ASSERT(json_get_str(json_get(row, "class")) != NULL);
            ASSERT(json_get(row, "age_us") != NULL);
            const char *reason = json_get_str(json_get(row, "reason"));
            ASSERT(reason != NULL);
            ASSERT_EQ((long long)strlen(reason), 83);
            ASSERT(strcmp(reason + 80, "...") == 0);
        }
        json_free(&input); json_free(&envelope); PASS();
    }
    TEST("blocker item paging still returns the full near-256-byte reasons") {
        g_blocker_page_case = 19;
        json_set_object(&input);
        ASSERT(json_push_kv_int(&input, "item_limit", 1));
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&envelope, out, strlen(out)));
        const struct json_value *page = json_get(json_get(&envelope, "data"), "blocker_page");
        const struct json_value *rows = json_get(page, "rows");
        ASSERT(rows && rows->num_children == 1);
        ASSERT_EQ((long long)strlen(json_get_str(json_get(&rows->children[0], "reason"))), 255);
        ASSERT_EQ(json_get_int(json_get(page, "total_items")), 7);
        g_blocker_page_case = 0;
        json_free(&input); json_free(&envelope); PASS();
    }
_test_next:;
    json_free(&input); json_free(&envelope);
    node_rpc_client_set_test_hook(NULL); g_blocker_page_case = 0;
    return failures;
}
/* Parses the reply for the dumpstate-backed default view at `budget`. */
static bool blocker_default_reply(int fixture, size_t budget, struct json_value *envelope)
{
    char out[8193];
    struct json_value input = {0};
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    g_blocker_page_case = fixture;
    json_set_object(&input);
    size_t n = blocker_page_execute(&input, "normal", budget, NULL, out, &code);
    json_free(&input);
    json_free(envelope);
    return n > 0 && code == ZCL_COMMAND_EXIT_OK && strlen(out) <= budget &&
           json_read(envelope, out, strlen(out));
}
static int test_blocker_default_contract(void)
{
    int failures = 0;
    struct json_value envelope = {0};
    node_rpc_client_set_test_hook(blocker_page_rpc);
    TEST("blocker default list follows causal priority and starts with the dominant") {
        ASSERT(blocker_default_reply(20, 4096, &envelope));
        const struct json_value *data = json_get(&envelope, "data");
        ASSERT(data && data->num_children > 0 && !strcmp(data->keys[0], "blockers"));
        const struct json_value *list = json_get(data, "blockers");
        ASSERT(list && list->num_children == sizeof(g_mixed_order) / sizeof(g_mixed_order[0]));
        for (size_t i = 0; i < list->num_children; i++)
            ASSERT(!strcmp(json_get_str(json_get(&list->children[i], "id")), g_mixed_order[i]));
        ASSERT(!strcmp(json_get_str(json_get(&list->children[0], "id")),
                       json_get_str(json_get(json_get(data, "dominant"), "id"))));
        json_free(&envelope); PASS();
    }
    TEST("blocker list over the byte cap omits whole rows and counts them") {
        ASSERT(blocker_default_reply(21, 4096, &envelope));
        const struct json_value *data = json_get(&envelope, "data");
        ASSERT(data && !strcmp(data->keys[0], "blockers"));
        const struct json_value *list = json_get(data, "blockers");
        ASSERT(list && list->type == JSON_ARR);
        size_t shown = list->num_children;
        ASSERT(shown > 0 && shown < 20);
        ASSERT_EQ(json_get_int(json_get(data, "blockers_omitted")), (int64_t)(20 - shown));
        ASSERT(json_write(list, NULL, 0) <= 2304);
        for (size_t i = 0; i < shown; i++) {
            const struct json_value *row = &list->children[i];
            ASSERT_EQ((long long)row->num_children, 5);
            ASSERT(json_get_str(json_get(row, "id")) && json_get_str(json_get(row, "owner")) &&
                   json_get_str(json_get(row, "class")) && json_get(row, "age_us"));
            ASSERT_EQ((long long)strlen(json_get_str(json_get(row, "reason"))), 83);
        }
        json_free(&envelope); PASS();
    }
    TEST("blocker reason cut backs up over a UTF-8 character straddling byte 80") {
        ASSERT(blocker_default_reply(22, 4096, &envelope));
        const struct json_value *list = json_get(json_get(&envelope, "data"), "blockers");
        ASSERT(list && list->num_children > 0);
        const char *reason = json_get_str(json_get(&list->children[0], "reason"));
        ASSERT(reason != NULL);
        ASSERT_EQ((long long)strlen(reason), 82);
        for (size_t i = 0; i < 79; i++) ASSERT(reason[i] == 0x61);
        ASSERT(strcmp(reason + 79, "...") == 0);
        json_free(&envelope); PASS();
    }
    TEST("blocker list needs a 3100-byte response budget and is skipped as oversize below it") {
        ASSERT(blocker_default_reply(21, 3100, &envelope));
        ASSERT(json_get(json_get(&envelope, "data"), "blockers") != NULL);
        ASSERT(blocker_default_reply(21, 1100, &envelope));
        const struct json_value *data = json_get(&envelope, "data");
        ASSERT(json_get(data, "blockers") == NULL);
        ASSERT(!strcmp(json_get_str(json_get(json_get(data, "_page"), "skipped_oversize")), "blockers"));
        json_free(&envelope); PASS();
    }
_test_next:;
    json_free(&envelope);
    node_rpc_client_set_test_hook(NULL); g_blocker_page_case = 0;
    return failures;
}
/* Every leaf's describe document is one valid JSON object naming its path. */
static int test_every_describe_document_parses(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    static char out[ZCL_COMMAND_SPEC_BUDGET + 1];
    static const char *const required[] = {
        "core.identity.anchor", "core.identity.rotate", "core.identity.revoke",
        "dev.agent.worker", "zcode.endpoint.publish"};
    TEST("every leaf's describe document parses as a JSON object naming its path") {
        bool covered[sizeof(required) / sizeof(required[0])] = {false};
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *spec = &reg->commands[i];
            if (spec->mode == ZCL_COMMAND_MODE_BRANCH) continue;
            size_t n = zcl_command_registry_describe_json(reg, spec->path, out, sizeof(out));
            if (n == 0) { printf("[no document: %s] ", spec->path); ASSERT(n > 0); }
            struct json_value doc = {0};
            bool ok = json_read(&doc, out, n) && doc.type == JSON_OBJ &&
                      !strcmp(json_get_str(json_get(&doc, "path")), spec->path);
            json_free(&doc);
            if (!ok) printf("[unparsable: %s] ", spec->path);
            ASSERT(ok);
            for (size_t r = 0; r < sizeof(required) / sizeof(required[0]); r++)
                if (!strcmp(required[r], spec->path)) covered[r] = true;
        }
        for (size_t r = 0; r < sizeof(required) / sizeof(required[0]); r++)
            ASSERT(covered[r]);
        PASS();
    }
_test_next:;
    return failures;
}
static int test_blocker_basic_pages(void)
{
    int failures = 0;
    char out[8193]; struct json_value input = {0}, envelope = {0}, token = {0};
    node_rpc_client_set_test_hook(blocker_page_rpc); g_blocker_page_case = 0;
    TEST("blocker paging fixture preserves the valid legacy dumpstate route") {
        json_set_object(&input);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "target blocker state unavailable") == NULL);
        json_free(&input); PASS();
    }
    TEST("blocker BASIC paging recovers each row once while health is false") {
        size_t offset = 0;
        while (offset < 8) {
            json_set_object(&input);
            ASSERT(json_push_kv_int(&input, "item_offset", (int64_t)offset));
            ASSERT(json_push_kv_int(&input, "item_limit", 3));
            if (offset) ASSERT(json_push_kv(&input, "expected_snapshot", &token));
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(json_read(&envelope, out, strlen(out)));
            const struct json_value *data = json_get(&envelope, "data");
            const struct json_value *page = json_get(data, "blocker_page");
            ASSERT(page && page->type == JSON_OBJ);
            ASSERT(json_write(data, NULL, 0) <= 3328);
            const struct json_value *rows = json_get(page, "rows");
            ASSERT(rows && rows->type == JSON_ARR && rows->num_children > 0);
            ASSERT_EQ(json_get_int(json_get(page, "item_offset")), (int64_t)offset);
            for (size_t i = 0; i < rows->num_children; i++) {
                char id[32]; snprintf(id, sizeof(id), "blocker-%zu", offset + i);
                ASSERT_STR_EQ(json_get_str(json_get(&rows->children[i], "id")), id);
            }
            offset += rows->num_children;
            ASSERT_EQ(json_get_int(json_get(page, "next_item_offset")), (int64_t)offset);
            ASSERT_EQ(json_get_bool(json_get(page, "page_complete")), offset == 8);
            json_free(&token);
            json_copy(&token, json_get(page, "snapshot")); ASSERT(token.type == JSON_OBJ);
            json_free(&input); json_free(&envelope);
        }
        PASS();
    }
    TEST("blocker semantic continuation allows ages but refuses identity and stored drift") {
        json_set_object(&input); ASSERT(json_push_kv_int(&input, "item_offset", 1));
        ASSERT(json_push_kv(&input, "expected_snapshot", &token));
        for (int mode = 1; mode <= 3; mode++) {
            g_blocker_page_case = mode;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            if (mode == 1) ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            else { ASSERT(code != ZCL_COMMAND_EXIT_OK); ASSERT(strstr(out, "BLOCKER_SNAPSHOT_CHANGED")); }
        }
        for (int mode = 8; mode <= 10; mode++) {
            g_blocker_page_case = mode;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT(code != ZCL_COMMAND_EXIT_OK); ASSERT(strstr(out, "BLOCKER_SNAPSHOT_CHANGED"));
        }
        g_blocker_page_case = 0;
        json_free(&input); json_set_object(&input);
        ASSERT(json_push_kv_int(&input, "item_offset", 8));
        ASSERT(json_push_kv(&input, "expected_snapshot", &token));
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK); ASSERT(json_read(&envelope, out, strlen(out)));
        const struct json_value *page = json_get(json_get(&envelope, "data"), "blocker_page");
        ASSERT(page && json_get_bool(json_get(page, "page_complete")));
        ASSERT_EQ(json_get_int(json_get(page, "returned_count")), 0);
        json_free(&envelope);
        PASS();
    }
    g_blocker_page_case = 0; json_free(&input);
    TEST("blocker atomic page projection never exposes detached completion") {
        json_set_object(&input); ASSERT(json_push_kv_int(&input, "item_offset", 0));
        const char *views[] = {"summary", "full", "full"};
        const char *cursors[] = {NULL, "1", NULL};
        size_t budgets[] = {8192, 8192, 512};
        for (size_t i = 0; i < 3; i++) {
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, views[i], budgets[i], cursors[i], out, &code) > 0);
            ASSERT(json_read(&envelope, out, strlen(out)));
            const struct json_value *data = json_get(&envelope, "data");
            ASSERT(json_get(data, "blocker_page") == NULL);
            ASSERT(json_get(data, "page_complete") == NULL);
            ASSERT(json_get(data, "next_item_offset") == NULL);
            json_free(&envelope);
        }
        PASS();
    }
_test_next:;
    json_free(&input); json_free(&envelope); json_free(&token);
    node_rpc_client_set_test_hook(NULL); g_blocker_page_case = 0;
    return failures;
}
static int test_blocker_basic_refusals(void)
{
    int failures = 0; char out[8193];
    struct json_value input = {0}, envelope = {0};
    node_rpc_client_set_test_hook(blocker_page_rpc);
    TEST("blocker zero rows and exact end offsets are terminal, not missing pages") {
        g_blocker_page_case = 4;
        json_set_object(&input); ASSERT(json_push_kv_int(&input, "item_offset", 0));
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&envelope, out, strlen(out)));
        const struct json_value *page = json_get(json_get(&envelope, "data"), "blocker_page");
        ASSERT(page && page->type == JSON_OBJ);
        ASSERT(json_get_bool(json_get(page, "page_complete")));
        ASSERT_EQ(json_get_int(json_get(page, "returned_count")), 0);
        json_free(&envelope); PASS();
    }
    TEST("blocker valid budget boundaries survive BASIC paging") {
        const int modes[] = {11, 12, 17, 18};
        for (size_t m = 0; m < sizeof(modes) / sizeof(modes[0]); m++) {
            int mode = modes[m];
            g_blocker_page_case = mode;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(json_read(&envelope, out, strlen(out)));
            const struct json_value *page = json_get(json_get(&envelope, "data"), "blocker_page");
            const struct json_value *rows = json_get(page, "rows");
            ASSERT(rows && rows->type == JSON_ARR && rows->num_children > 0);
            for (size_t i = 0; i < rows->num_children; i++) {
                const struct json_value *row = &rows->children[i];
                ASSERT_STR_EQ(json_get_str(json_get(row, "class")),
                              mode == 12 ? "dependency" : "permanent");
                const struct json_value *budget = json_get(row, "retry_budget");
                ASSERT(budget && budget->type == JSON_INT);
                ASSERT_EQ(json_get_int(budget), mode == 17 ? 0 : mode == 18 ? INT32_MAX : -1);
            }
            json_free(&envelope);
        }
        PASS();
    }
    TEST("blocker invalid budgets and negative retry counts refuse without a page") {
        for (int mode = 13; mode <= 16; mode++) {
            g_blocker_page_case = mode;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT(code != ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(out, "target BASIC blocker snapshot unavailable"));
            ASSERT(json_read(&envelope, out, strlen(out)));
            ASSERT(json_get(json_get(&envelope, "data"), "blocker_page") == NULL);
            json_free(&envelope);
        }
        PASS();
    }
    TEST("blocker unknown returned member and escaped oversized row refuse without advance") {
        for (int mode = 5; mode <= 7; mode++) {
            g_blocker_page_case = mode;
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT(code != ZCL_COMMAND_EXIT_OK);
            ASSERT(strstr(out, "blocker_page") == NULL);
            ASSERT(strstr(out, "must-not-cross-page") == NULL);
            if (mode == 6) ASSERT(strstr(out, "BLOCKER_ITEM_TOO_LARGE"));
        }
        PASS();
    }
    g_blocker_page_case = 0; json_free(&input);
    TEST("blocker invalid paging input refuses before any page is emitted") {
        const char *cases[] = {
            "{\"item_offset\":-1}", "{\"item_offset\":0,\"item_limit\":0}",
            "{\"item_offset\":0,\"item_limit\":129}", "{\"item_offset\":1}",
            "{\"item_offset\":null}", "{\"item_offset\":0,\"item_offset\":1}",
            "{\"item_offset\":0,\"expected_snapshot\":null}",
            "{\"item_offset\":0,\"unknown\":1}", "{\"item_offset\":0,\"item_limit\":9223372036854775807}"
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            ASSERT(json_read(&input, cases[i], strlen(cases[i])));
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
            ASSERT(code != ZCL_COMMAND_EXIT_OK); ASSERT(strstr(out, "blocker_page") == NULL);
            json_free(&input);
        }
        PASS();
    }
    TEST("postprojection field selection cannot expose a detached completion scalar") {
        json_set_object(&input); ASSERT(json_push_kv_int(&input, "item_offset", 0));
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(blocker_page_execute(&input, "full", 8192, NULL, out, &code) > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK); ASSERT(json_read(&envelope, out, strlen(out)));
        char selected[4096] = "unchanged", error[320];
        const struct json_value *data = json_get(&envelope, "data");
        ASSERT(!zcl_native_render_field_selection(data, "page_complete", selected,
                                                  sizeof(selected), error, sizeof(error)));
        ASSERT_STR_EQ(selected, "unchanged");
        ASSERT(!zcl_native_render_field_selection(data, "blocker_page.page_complete", selected,
                                                  sizeof(selected), error, sizeof(error)));
        ASSERT_STR_EQ(selected, "unchanged");
        PASS();
    }
_test_next:;
    json_free(&input); json_free(&envelope);
    node_rpc_client_set_test_hook(NULL); g_blocker_page_case = 0;
    return failures;
}
static int test_response_budget_views(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "core.status");
    char scratch[ZCL_COMMAND_LIST_BUDGET + 1];

    TEST("bridge projection: summary/normal/full page a too-large body") {
        ASSERT(s != NULL);

        /* summary: drop containers, fit the ordinary-result budget. */
        struct json_value body;
        make_large_body(&body);
        struct zcl_command_request req = { .spec = s, .view = "summary" };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, s->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        size_t n = json_write(&reply.data, scratch, sizeof(scratch));
        ASSERT(n > 0 && n <= ZCL_COMMAND_RESULT_BUDGET);
        ASSERT(json_get(&reply.data, "nested") == NULL);
        const struct json_value *page = json_get(&reply.data, "_page");
        ASSERT(page != NULL && page->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(page, "view")), "summary");
        ASSERT(json_get(page, "truncated") != NULL);
        zcl_command_reply_free(&reply);
        json_free(&body);

        /* normal: truncate, expose an advancing cursor, and point at the
         * command contract without emitting a self-loop. */
        make_large_body(&body);
        req = (struct zcl_command_request){ .spec = s, .view = "normal" };
        zcl_command_reply_init(&reply, s->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        n = json_write(&reply.data, scratch, sizeof(scratch));
        ASSERT(n > 0 && n <= ZCL_COMMAND_RESULT_BUDGET);
        page = json_get(&reply.data, "_page");
        ASSERT(page != NULL);
        const struct json_value *trunc = json_get(page, "truncated");
        ASSERT(trunc != NULL && trunc->type == JSON_BOOL && trunc->val.b);
        ASSERT(json_get(page, "next_cursor") != NULL);
        ASSERT(reply.next_count >= 1);
        ASSERT_STR_EQ(reply.next[0].command, "discover.describe");
        ASSERT(strstr(reply.next[0].input_json, "core.status") != NULL);
        zcl_command_reply_free(&reply);
        json_free(&body);

        /* full: honor --max-items and page via an advancing cursor. */
        make_large_body(&body);
        req = (struct zcl_command_request){
            .spec = s, .view = "full", .max_items = 3, .cursor = "0",
        };
        zcl_command_reply_init(&reply, s->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        page = json_get(&reply.data, "_page");
        ASSERT(page != NULL);
        ASSERT_EQ(json_get_int(json_get(page, "included")), (int64_t)3);
        const struct json_value *nc = json_get(page, "next_cursor");
        ASSERT(nc != NULL);
        ASSERT_EQ(json_get_int(nc), (int64_t)3);
        zcl_command_reply_free(&reply);
        json_free(&body);
        PASS();
    }
    TEST("peer list projection: slim rows fill the list budget; cursor continues") {
        const struct zcl_command_spec *peers =
            find_spec(reg, "core.network.peers.list");
        ASSERT(peers != NULL);
        struct json_value body;
        json_init(&body);
        json_set_array(&body);
        for (int i = 0; i < 29; i++) {
            struct json_value row;
            json_init(&row);
            json_set_object(&row);
            (void)json_push_kv_int(&row, "id", i);
            (void)json_push_kv_str(&row, "addr", "203.0.113.10:8033");
            (void)json_push_kv_str(&row, "subver", "/ZClassic23:0.1.0/");
            (void)json_push_kv_bool(&row, "zclassic23", true);
            (void)json_push_back(&body, &row);
            json_free(&row);
        }
        struct zcl_command_request req = { .spec = peers, .view = "normal" };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, peers->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        const struct json_value *page = json_get(&reply.data, "_page");
        ASSERT(page != NULL);
        ASSERT_EQ(json_get_int(json_get(page, "total_items")), (int64_t)29);
        ASSERT_EQ(json_get_int(json_get(page, "included")), (int64_t)29);
        ASSERT(!json_get_bool(json_get(page, "truncated")));
        zcl_command_reply_free(&reply);

        json_free(&body);
        json_init(&body);
        json_set_array(&body);
        {
            const struct {
                const char *addr;
                bool z23;
                bool bean;
            } mix[] = {
                { "203.0.113.1:8033", false, true },
                { "203.0.113.2:8033", false, true },
                { "203.0.113.10:8033", true, false },
            };
            for (size_t i = 0; i < 3; i++) {
                struct json_value row;
                json_init(&row);
                json_set_object(&row);
                (void)json_push_kv_int(&row, "id", (int64_t)i);
                (void)json_push_kv_str(&row, "addr", mix[i].addr);
                (void)json_push_kv_bool(&row, "zclassic23", mix[i].z23);
                (void)json_push_kv_bool(&row, "magicbean", mix[i].bean);
                (void)json_push_back(&body, &row);
                json_free(&row);
            }
        }
        req = (struct zcl_command_request){ .spec = peers, .view = "normal" };
        zcl_command_reply_init(&reply, peers->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        {
            const struct json_value *listed = json_get(&reply.data, "items");
            ASSERT(listed && listed->type == JSON_ARR &&
                   listed->num_children == 3);
            ASSERT(json_get_bool(json_get(&listed->children[0],
                                          "zclassic23")));
            ASSERT_STR_EQ(json_get_str(json_get(&listed->children[0], "addr")),
                          "203.0.113.10:8033");
            ASSERT(!json_get_bool(json_get(&listed->children[1],
                                           "zclassic23")));
        }
        zcl_command_reply_free(&reply);

        /* A fat nested blob must not stall the default view: cursor continues. */
        json_free(&body);
        json_init(&body);
        json_set_array(&body);
        char fat[1200];
        memset(fat, 'x', sizeof(fat) - 1);
        fat[sizeof(fat) - 1] = 0;
        for (int i = 0; i < 8; i++) {
            struct json_value row, life;
            json_init(&row);
            json_init(&life);
            json_set_object(&row);
            json_set_object(&life);
            (void)json_push_kv_int(&row, "id", i);
            (void)json_push_kv_str(&row, "addr", "203.0.113.10:8033");
            (void)json_push_kv_str(&life, "blob", fat);
            (void)json_push_kv(&row, "lifecycle", &life);
            (void)json_push_back(&body, &row);
            json_free(&life);
            json_free(&row);
        }
        req = (struct zcl_command_request){ .spec = peers, .view = "normal" };
        zcl_command_reply_init(&reply, peers->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        page = json_get(&reply.data, "_page");
        ASSERT(page != NULL);
        ASSERT(json_get_bool(json_get(page, "truncated")));
        const struct json_value *nc = json_get(page, "next_cursor");
        ASSERT(nc != NULL && json_get_int(nc) > 0);
        char cursor[32];
        (void)snprintf(cursor, sizeof(cursor), "%lld",
                       (long long)json_get_int(nc));
        size_t first_included = (size_t)json_get_int(json_get(page, "included"));
        ASSERT(first_included > 0 && first_included < 8);
        ASSERT(strstr(json_get_str(json_get(page, "continue")),
                      "z23 core network peers list --cursor=") != NULL);
        zcl_command_reply_free(&reply);

        req = (struct zcl_command_request){
            .spec = peers, .view = "normal", .cursor = cursor,
        };
        zcl_command_reply_init(&reply, peers->output_schema);
        zcl_native_bridge_project(&req, &body, &reply);
        page = json_get(&reply.data, "_page");
        ASSERT(page != NULL);
        ASSERT_EQ(json_get_int(json_get(page, "included")),
                  (int64_t)(8 - (long long)first_included));
        zcl_command_reply_free(&reply);
        json_free(&body);
        PASS();
    } _test_next:;

    return failures;
}

/* dev.vcs.revert: the non-ZCL_DEV_BUILD stub fails closed (BLOCKED, never a
 * silent no-op). */
static int test_dev_vcs_revert_release_stub(void)
{
    int failures = 0;
    TEST("dev.vcs.revert fails closed (BLOCKED) outside a dev build") {
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "to",
                               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        (void)json_push_kv_bool(&input, "relink_generation", true);

        const struct zcl_command_spec *spec =
            find_spec(zcl_command_catalog(), "dev.vcs.revert");
        char why[128] = {0};
        ASSERT(spec != NULL);
        ASSERT(zcl_command_registry_input_validate(spec, &input, why,
                                                   sizeof(why)));

        struct zcl_command_request request = {
            .spec = NULL,
            .context = NULL,
            .input = &input,
            .view = "normal",
            .budget_bytes = 0,
            .invoked_by_alias = false,
            .invoked_name = "dev.vcs.revert",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_vcs_revert.v1");
        zcl_native_handle_dev_vcs_revert(&request, &reply);

        ASSERT_EQ((int)reply.status, (int)ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT_EQ((int)reply.exit_code, (int)ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(reply.error.code, "DEV_BUILD_REQUIRED");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    } _test_next:;
    return failures;
}

/* dev.vcs.seal.grant: the non-ZCL_DEV_BUILD stub fails closed (BLOCKED),
 * whether or not the request is well-formed and confirmed. */
static int test_dev_vcs_seal_grant_release_stub(void)
{
    int failures = 0;
    TEST("dev.vcs.seal.grant fails closed (BLOCKED) outside a dev build, "
         "confirmed or not") {
        const bool confirms[] = { true, false };
        for (size_t i = 0; i < sizeof(confirms) / sizeof(confirms[0]); i++) {
            struct json_value input;
            json_init(&input);
            json_set_object(&input);
            (void)json_push_kv_str(&input, "reason", "post-baseline review");
            (void)json_push_kv_bool(&input, "confirm", confirms[i]);

            struct zcl_command_request request = {
                .spec = NULL,
                .context = NULL,
                .input = &input,
                .view = "normal",
                .budget_bytes = 0,
                .invoked_by_alias = false,
                .invoked_name = "dev.vcs.seal.grant",
            };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, "zcl.dev_vcs_seal_grant.v1");
            zcl_native_handle_dev_vcs_seal_grant(&request, &reply);

            ASSERT_EQ((int)reply.status, (int)ZCL_COMMAND_STATUS_BLOCKED);
            ASSERT_EQ((int)reply.exit_code, (int)ZCL_COMMAND_EXIT_BLOCKED);
            ASSERT_STR_EQ(reply.error.code, "DEV_BUILD_REQUIRED");
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Every bridged READY leaf must resolve to exactly one dispatch: a
 * transport-neutral body function XOR a direct JSON-RPC method. */
static int test_oprindex_recovery_catalog(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("OP_RETURN recovery exposes typed owner-confirmed reset and status") {
        const struct zcl_command_spec *status = find_spec(reg, "app.oprindex.status");
        const struct zcl_command_spec *reset = find_spec(reg, "app.oprindex.rebuild");
        ASSERT(status && reset);
        ASSERT_EQ(status->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(status->authority, ZCL_COMMAND_AUTH_OPERATOR);
        ASSERT_STR_EQ(zcl_native_bridge_rpc_for_path(status->path), "oprindex_status");
        ASSERT_EQ(reset->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(reset->authority, ZCL_COMMAND_AUTH_OWNER);
        ASSERT_EQ(reset->confirmation, ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        ASSERT(reset->handler == zcl_native_handle_oprindex_rebuild);
        struct json_value input = {0};
        json_set_object(&input);
        json_push_kv_bool(&input, "confirm", true);
        char why[160];
        bool valid = zcl_command_registry_input_validate(reset, &input, why, sizeof(why));
        json_free(&input);
        ASSERT(valid);
        PASS();
    } _test_next:;
    return failures;
}

static int test_bridge_bindings(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every bridged leaf has exactly one dispatch binding") {
        int checked = 0;
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *s = &reg->commands[i];
            if (s->mode == ZCL_COMMAND_MODE_BRANCH)
                continue;
            if (s->handler != zcl_native_bridge_command)
                continue;
            zcl_native_body_fn body = zcl_native_bridge_body_for_path(s->path);
            const char *rpc = zcl_native_bridge_rpc_for_path(s->path);
            /* exactly one of the two dispatch kinds */
            ASSERT((body != NULL) != (rpc != NULL));
            checked++;
        }
        /* the full bridged read surface, not a sample */
        ASSERT(checked >= 40);
        PASS();
    } _test_next:;
    return failures;
}

/* ops.selftest is a native, node-free sweep of the catalog's static
 * well-formedness the registry guarantees. Because test_catalog_wellformed
 * already proves the whole catalog validates, ops.selftest MUST report
 * fail == 0 with a passing envelope, so the dev-lane deploy verify can gate
 * on it without a running node. */
static int test_ops_selftest_registry(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_LIST_BUDGET + 1];
    TEST("ops.selftest sweeps the registry and reports fail:0") {
        const struct zcl_command_spec *s = find_spec(reg, "ops.selftest");
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT(s->handler != NULL);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "\"ok\":true") != NULL);
        ASSERT(strstr(out, "\"mode\":\"registry\"") != NULL);
        ASSERT(strstr(out, "\"fail\":0") != NULL);
        /* At least the READY read/discovery leaves pass. */
        ASSERT(strstr(out, "\"pass\":0") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* ops.state contacts the dumpstate RPC and therefore needs a live node, but its input
 * guard is node-free: a missing `subsystem` must fail INVALID before any RPC,
 * naming MISSING_SUBSYSTEM and offering an executable next command. */
static int test_ops_state_requires_subsystem(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("ops.state fails INVALID without a subsystem, before any node call") {
        const struct zcl_command_spec *s = find_spec(reg, "ops.state");
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT(s->handler != NULL);
        /* `explain` opts the reply into the telemetry-ontology verdicts
         * (util/telemetry_ontology.h) instead of bare numbers; it is optional
         * and off by default, so a routine dump is unchanged. */
        ASSERT_STR_EQ(s->input_keys, "subsystem,key,explain");
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(out, "\"ok\":false") != NULL);
        ASSERT(strstr(out, "MISSING_SUBSYSTEM") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ops_state_covered_reply_serializes(void)
{
    int failures = 0;
    struct json_value env;
    json_init(&env);
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("ops.state covered telemetry preserves a serializable reply") {
        const struct zcl_command_spec *spec = find_spec(reg, "ops.state");
        ASSERT(spec != NULL);
        /* Selected values from the Windows connman dump; no live RPC. */
        g_bridge_rpc_method_fixture = "dumpstate";
        g_bridge_rpc_error_fixture =
            "{\"subsystem\":\"connman\",\"state\":{\"wired\":true,"
            "\"outbound\":{\"total\":0,\"healthy\":0,\"connecting\":0}}}";
        node_rpc_client_set_test_hook(bridge_rpc_error_mock);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "subsystem", "connman");
        struct zcl_command_context ctx = {
            .registry = reg,
            .granted_capabilities = UINT64_MAX,
            .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        };
        char out[ZCL_COMMAND_RESULT_BUDGET + 1];
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        size_t n = zcl_command_registry_execute_json(
            reg, spec, &ctx, &input, false, "ops.state", "normal", 0, 0,
            NULL, out, sizeof(out), &code);
        node_rpc_client_set_test_hook(NULL);
        g_bridge_rpc_method_fixture = NULL;
        g_bridge_rpc_error_fixture = NULL;
        json_free(&input);
        ASSERT(n > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_read(&env, out, n));
        const struct json_value *data = json_get(&env, "data");
        ASSERT(json_get_bool(json_get(&env, "ok")));
        ASSERT(json_get_bool(json_get(data, "meaning_available")));
        ASSERT(json_get_bool(json_get(json_get(data, "state"), "wired")));
        const struct json_value *next = json_at(json_get(&env, "next"), 0);
        ASSERT(next != NULL);
        const char *command = json_get_str(json_get(next, "command"));
        ASSERT(command != NULL);
        ASSERT_STR_EQ(command, "discover.describe");
        const char *path = json_get_str(json_get(json_get(next, "input"), "path"));
        ASSERT(path != NULL);
        ASSERT_STR_EQ(path, "ops.state");
        const char *reason = json_get_str(json_get(next, "reason"));
        ASSERT(reason != NULL && strstr(reason, "explain") != NULL);
        PASS();
    } _test_next:;
    json_free(&env);
    return failures;
}

static char *ops_supervisor_dump_rpc(const char *method, const char *params_json)
{
    if (strcmp(method, "dumpstate")) return NULL;
    struct json_value params, result;
    json_init(&params); json_init(&result);
    bool ok = json_read(&params, params_json, strlen(params_json)) &&
              diag_rpc_dumpstate_builtin(&params, false, &result);
    char wire[65536];
    size_t n = ok ? json_write(&result, wire, sizeof(wire)) : 0;
    json_free(&params); json_free(&result);
    return n && n < sizeof(wire) ? strdup(wire) : NULL;
}

static bool ops_supervisor_execute_options(const char *key, struct json_value *env, size_t budget, bool explain)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = find_spec(reg, "ops.state");
    struct zcl_command_context ctx = {.registry = reg, .granted_capabilities = UINT64_MAX,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input;
    json_init(&input); json_set_object(&input);
    bool ok = spec && json_push_kv_str(&input, "subsystem", "supervisor") &&
              (!key || json_push_kv_str(&input, "key", key)) &&
              (!explain || json_push_kv_bool(&input, "explain", true));
    char wire[4097]; enum zcl_command_exit code;
    size_t n = ok ? zcl_command_registry_execute_json(reg, spec, &ctx, &input,
        false, "ops.state", "normal", budget, 0, NULL, wire, sizeof(wire), &code) : 0;
    json_free(&input);
    return n > 0 && n <= 4096 && json_read(env, wire, n);
}
static bool ops_supervisor_execute_budget(const char *key, struct json_value *env, size_t budget)
{ return ops_supervisor_execute_options(key, env, budget, false); }
static bool ops_supervisor_execute(const char *key, struct json_value *env)
{ return ops_supervisor_execute_budget(key, env, 0); }

static const char *ops_supervisor_wire;
static char *ops_supervisor_wire_rpc(const char *method, const char *params)
{
    (void)params;
    return !strcmp(method, "dumpstate") && ops_supervisor_wire ? strdup(ops_supervisor_wire) : NULL;
}

static int test_ops_supervisor_null_key(void)
{
    int failures = 0;
    struct json_value env; json_init(&env);
    node_rpc_client_set_test_hook(ops_supervisor_wire_rpc);
    TEST("ops.state distinguishes a keyed supervisor refusal") {
        ops_supervisor_wire = "\"dumpstate: dump function returned false\"";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT(!json_get_bool(json_get(&env, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "STATE_KEY_UNAVAILABLE");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "null";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "BAD_STATE_BODY");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "\"dumpstate: dump function returned false\\u0000suffix\"";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "BAD_STATE_BODY");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "\"other\"";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "BAD_STATE_BODY");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "\"dumpstate: dump function returned false\"";
        ASSERT(ops_supervisor_execute(NULL, &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "BAD_STATE_BODY");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "{";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "BAD_STATE_BODY");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "17";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "BAD_STATE_BODY");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = NULL;
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "NODE_UNAVAILABLE");
        json_free(&env); json_init(&env);
        ops_supervisor_wire = "{\"code\":-1,\"message\":\"fixture error\"}";
        ASSERT(ops_supervisor_execute("summary", &env));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&env, "error"), "code")), "STATE_ERROR");
        PASS();
    } _test_next:;
    json_free(&env);
    node_rpc_client_set_test_hook(NULL);
    ops_supervisor_wire = NULL;
    return failures;
}
static bool ops_supervisor_no_self_next(const struct json_value *env)
{
    const struct json_value *next = json_get(env, "next");
    for (size_t i = 0; i < json_size(next); i++)
        if (!strcmp(json_get_str(json_get(json_at(next, i), "command")), "ops.state")) return false;
    return true;
}

static bool ops_supervisor_bad_offsets(void)
{
    const char *bad[] = {"-1", "01", "129", "999999999999999999999999", "1x", ""};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char key[128]; (void)snprintf(key, sizeof(key), "supervisor.stalled.children.live.discovery.v1:%s", bad[i]);
        struct json_value env; json_init(&env);
        bool ok = ops_supervisor_execute(key, &env) && !json_get_bool(json_get(&env, "ok"));
        json_free(&env); if (!ok) return false;
    }
    return true;
}
static bool ops_supervisor_small_and_explain(void)
{
    const char *key = "supervisor.stalled.children.live.discovery.v1:26";
    struct json_value env; json_init(&env);
    bool ok = ops_supervisor_execute_budget(key, &env, 2048) && !json_get_bool(json_get(&env, "ok")) &&
        !strcmp(json_get_str(json_get(json_get(&env, "error"), "code")), "STATE_PROJECTION_FAILED") &&
        json_size(json_get(&env, "next")) == 1 &&
        !strcmp(json_get_str(json_get(json_at(json_get(&env, "next"), 0), "command")), "discover.describe") &&
        !strcmp(json_get_str(json_get(json_get(json_at(json_get(&env, "next"), 0), "input"), "path")), "ops.state");
    json_free(&env); json_init(&env);
    ok = ok && ops_supervisor_execute_options(key, &env, 0, true) && json_get_bool(json_get(&env, "ok"));
    if (ok) {
        const struct json_value *data = json_get(&env, "data");
        const struct json_value *state = json_get(data, "state");
        const char *next = json_get_str(json_get(state, "next_key"));
        const struct json_value *action = json_at(json_get(&env, "next"), 0);
        ok = json_size(json_get(state, "children")) == 8 && !json_get(data, "meaning") && next[0] &&
            !strcmp(next, json_get_str(json_get(json_get(action, "input"), "key")));
    }
    json_free(&env); return ok;
}
static int test_ops_supervisor_drilldown(void)
{
    int failures = 0;
    static struct liveness_contract children[25];
    supervisor_child_id ids[24];
    struct json_value env;
    supervisor_reset_for_testing();
    supervisor_domain_t *domain = supervisor_create_domain("net");
    bool prepared = domain != NULL;
    for (int i = 0; prepared && i < 24; i++) {
        char name[48]; (void)snprintf(name, sizeof(name), "net.fixture_%02d", i);
        liveness_contract_init(&children[i], name);
        supervisor_child_id id = supervisor_register_in_domain(domain, &children[i]);
        ids[i] = id;
        prepared = id != SUPERVISOR_INVALID_ID;
        if (prepared && i == 0) { supervisor_tick(id); supervisor_progress(id, 42); }
    }
    supervisor_domain_t *single = supervisor_create_domain("single");
    liveness_contract_init(&children[24], "single.fixture");
    prepared = prepared && single &&
        supervisor_register_in_domain(single, &children[24]) != SUPERVISOR_INVALID_ID;
    node_rpc_client_set_test_hook(ops_supervisor_dump_rpc);
    TEST("ops.state supervisor supports bounded summary and exact child") {
        ASSERT(prepared);
        json_init(&env); ASSERT(ops_supervisor_execute("summary", &env));
        const struct json_value *state = json_get(json_get(&env, "data"), "state");
        ASSERT(json_get_bool(json_get(&env, "ok"))); ASSERT(json_get(state, "running"));
        ASSERT(json_get(state, "tick_ms")); ASSERT(!json_get(state, "domains"));
        ASSERT(ops_supervisor_no_self_next(&env)); json_free(&env);
        json_init(&env); ASSERT(ops_supervisor_execute("net.fixture_00", &env));
        state = json_get(json_get(&env, "data"), "state");
        ASSERT(json_get_bool(json_get(&env, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(state, "name")), "net.fixture_00");
        ASSERT_EQ(json_get_int(json_get(state, "progress_marker")), 42);
        ASSERT(json_get(state, "ticks_run")); ASSERT(json_get(state, "stall_fires"));
        ASSERT(ops_supervisor_no_self_next(&env)); json_free(&env);
        json_init(&env); ASSERT(ops_supervisor_execute("single", &env));
        state = json_get(json_get(&env, "data"), "state");
        ASSERT_STR_EQ(json_get_str(json_get(state, "name")), "single");
        ASSERT_EQ(json_size(json_get(state, "children")), 1u); json_free(&env);
        json_init(&env); ASSERT(ops_supervisor_execute("does-not-exist", &env));
        ASSERT(!json_get_bool(json_get(&env, "ok"))); json_free(&env);
        json_init(&env); ASSERT(ops_supervisor_execute(NULL, &env));
        const struct json_value *page = json_get(json_get(&env, "data"), "_page");
        if (!json_get_bool(json_get(page, "truncated"))) {
            char wire[4097]; size_t n = json_write(&env, wire, sizeof(wire));
            if (n && n < sizeof(wire)) fprintf(stderr, "supervisor projection fixture: %s\n", wire);
        }
        ASSERT(json_get_bool(json_get(page, "truncated"))); ASSERT(!json_get(page, "next_cursor"));
        const struct json_value *next = json_at(json_get(&env, "next"), 0);
        ASSERT(strstr(json_get_str(json_get(next, "reason")), "key=summary") != NULL);
        ASSERT(strstr(json_get_str(json_get(next, "reason")), "if supported") != NULL);
        json_free(&env);
        PASS();
    }
    TEST("ops.state supervisor discovers stalled children in bounded pages") {
        ASSERT(prepared);
        for (int i = 0; i < 24; i++) supervisor_report_stall(ids[i], SUPERVISOR_STALL_CHILD_REPORTED);
        json_init(&env); ASSERT(ops_supervisor_execute("supervisor.stalled.children.live.discovery.v1:0", &env));
        const struct json_value *state = json_get(json_get(&env, "data"), "state");
        const struct json_value *rows = json_get(state, "children");
        ASSERT(json_get_bool(json_get(&env, "ok"))); ASSERT_EQ(json_size(rows), 8u);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 0), "name")), "net.fixture_00");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 0), "reason")), "child_reported");
        const char *next = json_get_str(json_get(state, "next_key"));
        ASSERT(next && strlen(next) < 128); char key[128]; (void)snprintf(key, sizeof(key), "%s", next);
        const struct json_value *follow = json_at(json_get(&env, "next"), 0);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(follow, "input"), "key")), key);
        json_free(&env); json_init(&env); ASSERT(ops_supervisor_execute(key, &env));
        state = json_get(json_get(&env, "data"), "state"); rows = json_get(state, "children");
        ASSERT_EQ(json_size(rows), 8u); next = json_get_str(json_get(state, "next_key"));
        ASSERT(next && strlen(next) < sizeof(key)); (void)snprintf(key, sizeof(key), "%s", next);
        json_free(&env); json_init(&env); ASSERT(ops_supervisor_execute(key, &env));
        state = json_get(json_get(&env, "data"), "state"); rows = json_get(state, "children");
        ASSERT_EQ(json_size(rows), 8u);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 7), "name")), "net.fixture_23");
        ASSERT(!json_get(state, "next_key")); ASSERT(ops_supervisor_no_self_next(&env)); json_free(&env); PASS();
    }
    TEST("stalled view rejects malformed offsets and fits maximum child names") {
        static struct liveness_contract longest;
        const char *name = "123456789012345678901234567890123456789";
        liveness_contract_init(&longest, name);
        supervisor_child_id id = supervisor_register_in_domain(domain, &longest);
        ASSERT(id != SUPERVISOR_INVALID_ID); supervisor_report_stall(id, SUPERVISOR_STALL_CHILD_REPORTED);
        json_init(&env); ASSERT(ops_supervisor_execute("supervisor.stalled.children.live.discovery.v1:24", &env));
        const struct json_value *state = json_get(json_get(&env, "data"), "state");
        const struct json_value *rows = json_get(state, "children");
        ASSERT_EQ(json_size(rows), 1u); ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, 0), "name")), name);
        ASSERT(!json_get(state, "next_key")); json_free(&env);
        ASSERT(ops_supervisor_bad_offsets());
        PASS();
    }
    TEST("stalled pages fit escaped maximum names and advance across retired slots") {
        static struct liveness_contract many[10];
        supervisor_unregister(ids[5]);
        json_init(&env); ASSERT(ops_supervisor_execute("supervisor.stalled.children.live.discovery.v1:0", &env));
        const struct json_value *sparse = json_get(json_get(json_get(&env, "data"), "state"), "children");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(sparse, 5), "name")), "net.fixture_06"); json_free(&env);
        for (int i = 0; i < 10; i++) {
            char name[40]; memset(name, 1, sizeof(name) - 1); name[0] = (char)('a' + i); name[39] = 0;
            liveness_contract_init(&many[i], name);
            supervisor_child_id id = supervisor_register_in_domain(domain, &many[i]);
            ASSERT(id != SUPERVISOR_INVALID_ID); supervisor_report_stall(id, SUPERVISOR_STALL_CHILD_REPORTED);
        }
        json_init(&env); ASSERT(ops_supervisor_execute("supervisor.stalled.children.live.discovery.v1:26", &env));
        const struct json_value *state = json_get(json_get(&env, "data"), "state");
        ASSERT(json_get_bool(json_get(&env, "ok"))); ASSERT_EQ(json_size(json_get(state, "children")), 8u);
        const char *next = json_get_str(json_get(state, "next_key")); ASSERT(next && next[0]);
        char key[128]; (void)snprintf(key, sizeof(key), "%s", next); json_free(&env);
        ASSERT(ops_supervisor_small_and_explain());
        json_init(&env); ASSERT(ops_supervisor_execute(key, &env));
        state = json_get(json_get(&env, "data"), "state");
        ASSERT_EQ(json_size(json_get(state, "children")), 1u); ASSERT(!json_get(state, "next_key"));
        json_free(&env); PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    supervisor_reset_for_testing();
    return failures;
}

static int test_is_root_ownership(void)
{
    int failures = 0;
    TEST("is_root owns every canonical native root including story") {
        ASSERT(zcl_native_command_is_root("core"));
        ASSERT(zcl_native_command_is_root("app"));
        ASSERT(zcl_native_command_is_root("ops"));
        ASSERT(zcl_native_command_is_root("discover"));
        ASSERT(zcl_native_command_is_root("code"));
        ASSERT(zcl_native_command_is_root("help"));
        ASSERT(zcl_native_command_is_root("search"));
        ASSERT(zcl_native_command_is_root("status"));
        ASSERT(zcl_native_command_is_root("dev"));
        ASSERT(zcl_native_command_is_root("vault"));
        ASSERT(zcl_native_command_is_root("zses"));
        ASSERT(zcl_native_command_is_root("story"));
        ASSERT(zcl_native_command_is_root("pair"));
        ASSERT(zcl_native_command_is_root("tunnel"));
        ASSERT(!zcl_native_command_is_root("getblockcount"));
        /* Dotted first-token form: `<root>.<rest>` is owned too (the
         * canonical documented invocation), split into segments by
         * zcl_native_command_main before resolution. */
        ASSERT(zcl_native_command_is_root("zcode.science.study.list"));
        ASSERT(zcl_native_command_is_root("ops.state"));
        ASSERT(zcl_native_command_is_root("discover.search"));
        ASSERT(!zcl_native_command_is_root("getblockcount.foo"));
        ASSERT(!zcl_native_command_is_root("zcodeextra.leaf"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_zses_invite_leaves(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("zses invite create/accept and ops.mesh.join are discoverable") {
        const struct zcl_command_spec *create =
            find_spec(reg, "zses.invite.create");
        const struct zcl_command_spec *accept =
            find_spec(reg, "zses.invite.accept");
        const struct zcl_command_spec *join =
            find_spec(reg, "ops.mesh.join");
        const struct zcl_command_spec *st =
            find_spec(reg, "ops.mesh.join_status");
        const struct zcl_command_spec *identity =
            find_spec(reg, "ops.mesh.identity");
        const struct zcl_command_spec *pair_list =
            find_spec(reg, "ops.mesh.pair.list");
        const struct zcl_command_spec *pair_revoke =
            find_spec(reg, "ops.mesh.pair.revoke");
        const struct zcl_command_spec *machines =
            find_spec(reg, "ops.mesh.machines");
        ASSERT(create != NULL);
        ASSERT(accept != NULL);
        ASSERT(join != NULL);
        ASSERT(st != NULL);
        ASSERT(identity != NULL);
        ASSERT(pair_list != NULL);
        ASSERT(pair_revoke != NULL);
        ASSERT(machines != NULL);
        ASSERT_EQ(create->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(accept->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(join->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(machines->availability, ZCL_COMMAND_READY);
        ASSERT(create->handler == zcl_native_handle_zses_invite_create);
        ASSERT(accept->handler == zcl_native_handle_zses_invite_accept);
        ASSERT(join->handler == zcl_native_handle_ops_mesh_join);
        ASSERT(st->handler == zcl_native_handle_ops_mesh_join_status);
        ASSERT(identity->handler == zcl_native_handle_ops_mesh_identity);
        ASSERT(pair_list->handler == zcl_native_handle_ops_mesh_pair_list);
        ASSERT(pair_revoke->handler == zcl_native_handle_ops_mesh_pair_revoke);
        ASSERT(machines->handler == zcl_native_handle_ops_mesh_machines);
        ASSERT_EQ(machines->effect, ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ(pair_revoke->effect, ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT_EQ(pair_revoke->authority, ZCL_COMMAND_AUTH_OWNER);
        ASSERT_EQ(pair_revoke->confirmation,
                  ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        ASSERT(strcmp(identity->aliases,
                      "ops.machine.status,machine.status") == 0);
        ASSERT(strstr(create->input_keys, "endpoint") != NULL);
        ASSERT(strstr(create->input_keys, "expires") != NULL);
        ASSERT(strstr(create->input_keys, "capability-tag") != NULL);
        ASSERT(strstr(accept->input_keys, "invite") != NULL);
        ASSERT(strstr(join->input_keys, "endpoint") != NULL);
        PASS();
    }

    TEST("ops.mesh pair plan/commit are discoverable") {
        const struct zcl_command_spec *plan =
            find_spec(reg, "ops.mesh.pair.plan");
        const struct zcl_command_spec *commit =
            find_spec(reg, "ops.mesh.pair.commit");
        ASSERT(plan != NULL);
        ASSERT(commit != NULL);
        ASSERT_EQ(plan->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(commit->availability, ZCL_COMMAND_READY);
        ASSERT(plan->handler == zcl_native_handle_ops_mesh_pair_plan);
        ASSERT(commit->handler == zcl_native_handle_ops_mesh_pair_commit);
        ASSERT_EQ(commit->effect, ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT_EQ(commit->confirmation, ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        ASSERT(strstr(commit->input_keys, "fingerprint") != NULL);
        ASSERT(strstr(commit->input_keys, "days") != NULL);
        ASSERT(strstr(plan->input_keys, "peer") != NULL);
        PASS();
    }

    TEST("create signs a zses:v1 invite and accept verifies it") {
        const struct zcl_command_spec *create =
            find_spec(reg, "zses.invite.create");
        const struct zcl_command_spec *accept =
            find_spec(reg, "zses.invite.accept");
        ASSERT(create && accept);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(
            &input, "endpoint",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8055");
        (void)json_push_kv_int(&input, "expires", 2000000000);
        struct zcl_command_request request = {
            .spec = create, .input = &input, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, create->output_schema);
        zcl_native_handle_zses_invite_create(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *invite = json_get_str(json_get(&reply.data, "invite"));
        ASSERT(invite && invite[0]);
        ASSERT(strstr(invite, "zses:v1") != NULL);

        struct json_value acc_in;
        json_init(&acc_in);
        json_set_object(&acc_in);
        (void)json_push_kv_str(&acc_in, "invite", invite);
        (void)json_push_kv_int(&acc_in, "now", 1900000000);
        struct zcl_command_request acc_req = {
            .spec = accept, .input = &acc_in, .view = "normal",
        };
        struct zcl_command_reply acc_reply;
        zcl_command_reply_init(&acc_reply, accept->output_schema);
        zcl_native_handle_zses_invite_accept(&acc_req, &acc_reply);
        ASSERT_EQ(acc_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&acc_reply.data, "accepted")));
        zcl_command_reply_free(&acc_reply);
        json_free(&acc_in);
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    }

    TEST("create refuses a numeric endpoint unless posture=clearnet") {
        const struct zcl_command_spec *create =
            find_spec(reg, "zses.invite.create");
        ASSERT(create);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "endpoint", "203.0.113.9:8033");
        struct zcl_command_request request = {
            .spec = create, .input = &input, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, create->output_schema);
        zcl_native_handle_zses_invite_create(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "CLEARNET_FORBIDDEN");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    }

    TEST("create refuses DNS and quasi-onion endpoints under onion posture") {
        const struct zcl_command_spec *create =
            find_spec(reg, "zses.invite.create");
        ASSERT(create);
        const char *bad[] = {
            "example.com:8055",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion.evil:8055",
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            struct json_value input;
            json_init(&input);
            json_set_object(&input);
            (void)json_push_kv_str(&input, "endpoint", bad[i]);
            struct zcl_command_request request = {
                .spec = create, .input = &input, .view = "normal",
            };
            struct zcl_command_reply reply;
            zcl_command_reply_init(&reply, create->output_schema);
            zcl_native_handle_zses_invite_create(&request, &reply);
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
            ASSERT_STR_EQ(reply.error.code, "NO_ONION_ENDPOINT");
            zcl_command_reply_free(&reply);
            json_free(&input);
        }
        PASS();
    }

    TEST("create permits DNS only under explicit clearnet posture") {
        const struct zcl_command_spec *create =
            find_spec(reg, "zses.invite.create");
        ASSERT(create);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "endpoint", "example.com:8055");
        (void)json_push_kv_str(&input, "posture", "clearnet");
        (void)json_push_kv_int(&input, "expires", 2000000000);
        struct zcl_command_request request = {
            .spec = create, .input = &input, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, create->output_schema);
        zcl_native_handle_zses_invite_create(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "posture")),
                      "clearnet");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    }

    TEST("accept refuses an unsigned invite by name") {
        const struct zcl_command_spec *accept =
            find_spec(reg, "zses.invite.accept");
        ASSERT(accept);
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(
            &input, "invite",
            "{\"schema\":\"zses:v1\",\"endpoint\":"
            "\"abcdeabcdeabcdeabcdeabcdeabcdeabcdeabcdeabcdeabcdeabcd.onion:8055\","
            "\"expires\":2000000000,\"capability_tag\":\"session\"}");
        (void)json_push_kv_int(&input, "now", 1900000000);
        struct zcl_command_request request = {
            .spec = accept, .input = &input, .view = "normal",
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, accept->output_schema);
        zcl_native_handle_zses_invite_accept(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(reply.error.code, "unsigned");
        zcl_command_reply_free(&reply);
        json_free(&input);
        PASS();
    }
_test_next:;
    return failures;
}

static void contract_noop_handler(const struct zcl_command_request *request,
                                  struct zcl_command_reply *reply)
{
    (void)request;
    (void)reply;
}

/* OS-B1: validate must reject a READY leaf without a distinct, non-empty
 * `semantics` contract and a budget_bytes outside {0} ∪ [256, 65536]. Built as
 * a two-entry fixture registry (a branch parent + one leaf) mutated per case. */
static int test_semantics_contract_negative(void)
{
    int failures = 0;
    TEST("validate rejects missing/duplicate semantics and out-of-range budget") {
        struct zcl_command_spec branch = {
            .path = "x", .parent = "", .aliases = "", .summary = "branch x",
            .semantics = "", .tags = "", .input_schema = "",
            .output_schema = "", .input_keys = "", .positional_keys = "",
            .example = "", .availability_reason = "", .compat_target = "",
            .budget_bytes = 0, .layer = ZCL_COMMAND_LAYER_OPS,
            .effect = ZCL_COMMAND_EFFECT_READ, .risk = ZCL_COMMAND_RISK_READ,
            .scope = ZCL_COMMAND_SCOPE_LOCAL, .authority = ZCL_COMMAND_AUTH_PUBLIC,
            .availability = ZCL_COMMAND_READY, .mode = ZCL_COMMAND_MODE_BRANCH,
            .latency = ZCL_COMMAND_LATENCY_INSTANT, .cost = ZCL_COMMAND_COST_TINY,
            .confirmation = ZCL_COMMAND_CONFIRM_NONE,
            .allowed_lanes = ZCL_COMMAND_LANE_LOCAL,
            .transports = ZCL_COMMAND_TRANSPORT_NATIVE, .handler = NULL,
        };
        struct zcl_command_spec leaf_base = {
            .path = "x.y", .parent = "x", .aliases = "", .summary = "do a thing",
            .semantics = "the settled result of the thing, read locally",
            .tags = "t", .input_schema = "zcl.in.v1",
            .output_schema = "zcl.out.v1", .input_keys = "",
            .positional_keys = "", .example = "zclassic23 x y",
            .availability_reason = "", .compat_target = "", .budget_bytes = 0,
            .layer = ZCL_COMMAND_LAYER_OPS, .effect = ZCL_COMMAND_EFFECT_READ,
            .risk = ZCL_COMMAND_RISK_READ, .scope = ZCL_COMMAND_SCOPE_LOCAL,
            .authority = ZCL_COMMAND_AUTH_PUBLIC,
            .availability = ZCL_COMMAND_READY, .mode = ZCL_COMMAND_MODE_SYNC,
            .latency = ZCL_COMMAND_LATENCY_INSTANT, .cost = ZCL_COMMAND_COST_TINY,
            .confirmation = ZCL_COMMAND_CONFIRM_NONE,
            .allowed_lanes = ZCL_COMMAND_LANE_LOCAL,
            .transports = ZCL_COMMAND_TRANSPORT_NATIVE,
            .handler = contract_noop_handler,
        };
        char why[128] = { 0 };

        struct zcl_command_spec ok_specs[2] = { branch, leaf_base };
        struct zcl_command_registry ok_reg = { .commands = ok_specs, .count = 2 };
        ASSERT(zcl_command_registry_validate(&ok_reg, why, sizeof(why)));

        struct zcl_command_spec miss = leaf_base;
        miss.semantics = "";
        struct zcl_command_spec miss_specs[2] = { branch, miss };
        struct zcl_command_registry miss_reg = {
            .commands = miss_specs, .count = 2 };
        ASSERT(!zcl_command_registry_validate(&miss_reg, why, sizeof(why)));

        struct zcl_command_spec dup = leaf_base;
        dup.semantics = dup.summary;
        struct zcl_command_spec dup_specs[2] = { branch, dup };
        struct zcl_command_registry dup_reg = {
            .commands = dup_specs, .count = 2 };
        ASSERT(!zcl_command_registry_validate(&dup_reg, why, sizeof(why)));

        struct zcl_command_spec big = leaf_base;
        big.budget_bytes = 100000;
        struct zcl_command_spec big_specs[2] = { branch, big };
        struct zcl_command_registry big_reg = {
            .commands = big_specs, .count = 2 };
        ASSERT(!zcl_command_registry_validate(&big_reg, why, sizeof(why)));

        PASS();
    } _test_next:;
    return failures;
}

/* Builds the two-entry {branch, leaf} fixture registry both trait-bit tests
 * below share, with `leaf.traits` set to a bit above ZCL_COMMAND_TRAIT_PROSE
 * (the highest trait command_registry.c currently knows). A caller-set stale
 * or future trait bit must fail validate() closed, not pass through
 * silently. */
static struct zcl_command_registry
test_unknown_trait_bit_registry(struct zcl_command_spec out_specs[2])
{
    struct zcl_command_spec branch = {
        .path = "x", .parent = "", .aliases = "", .summary = "branch x",
        .semantics = "", .tags = "", .input_schema = "",
        .output_schema = "", .input_keys = "", .positional_keys = "",
        .example = "", .availability_reason = "", .compat_target = "",
        .budget_bytes = 0, .layer = ZCL_COMMAND_LAYER_OPS,
        .effect = ZCL_COMMAND_EFFECT_READ, .risk = ZCL_COMMAND_RISK_READ,
        .scope = ZCL_COMMAND_SCOPE_LOCAL, .authority = ZCL_COMMAND_AUTH_PUBLIC,
        .availability = ZCL_COMMAND_READY, .mode = ZCL_COMMAND_MODE_BRANCH,
        .latency = ZCL_COMMAND_LATENCY_INSTANT, .cost = ZCL_COMMAND_COST_TINY,
        .confirmation = ZCL_COMMAND_CONFIRM_NONE,
        .allowed_lanes = ZCL_COMMAND_LANE_LOCAL,
        .transports = ZCL_COMMAND_TRANSPORT_NATIVE, .handler = NULL,
    };
    struct zcl_command_spec leaf = {
        .path = "x.y", .parent = "x", .aliases = "", .summary = "do a thing",
        .semantics = "the settled result of the thing, read locally",
        .tags = "t", .input_schema = "zcl.in.v1",
        .output_schema = "zcl.out.v1", .input_keys = "",
        .positional_keys = "", .example = "zclassic23 x y",
        .availability_reason = "", .compat_target = "", .budget_bytes = 0,
        .layer = ZCL_COMMAND_LAYER_OPS, .effect = ZCL_COMMAND_EFFECT_READ,
        .risk = ZCL_COMMAND_RISK_READ, .scope = ZCL_COMMAND_SCOPE_LOCAL,
        .authority = ZCL_COMMAND_AUTH_PUBLIC,
        .availability = ZCL_COMMAND_READY, .mode = ZCL_COMMAND_MODE_SYNC,
        .latency = ZCL_COMMAND_LATENCY_INSTANT, .cost = ZCL_COMMAND_COST_TINY,
        .confirmation = ZCL_COMMAND_CONFIRM_NONE,
        .allowed_lanes = ZCL_COMMAND_LANE_LOCAL,
        .transports = ZCL_COMMAND_TRANSPORT_NATIVE,
        .handler = contract_noop_handler,
        .traits = 1U << 8,
    };
    out_specs[0] = branch;
    out_specs[1] = leaf;
    return (struct zcl_command_registry){ .commands = out_specs, .count = 2 };
}

/* A trait bit above ZCL_COMMAND_TRAIT_SECRET_OUTPUT is not one the registry knows
 * about; validate() must refuse it rather than let an unrecognized bit ride
 * through into a real catalog undetected. */
static int test_unknown_trait_bit_rejected(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    TEST("validate rejects a trait bit above SECRET_OUTPUT") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

/* The rejection above must name the actual defect, not a generic refusal, so
 * a contributor who trips it does not have to go read command_registry.c to
 * learn why their new trait bit was refused. */
static int test_unknown_trait_bit_names_defect(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    TEST("the rejection names unknown command trait") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "unknown command trait") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* The secret-output trait is a known bit: a spec carrying it validates, its
 * describe policy names it, and the next bit up is still refused. One test
 * per function (one _test_next label each). */
static int test_secret_output_trait_validates(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = ZCL_COMMAND_TRAIT_SECRET_OUTPUT;
    TEST("validate accepts ZCL_COMMAND_TRAIT_SECRET_OUTPUT") {
        ASSERT(zcl_command_registry_validate(&reg, why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_secret_output_trait_described(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char out[4096];
    specs[1].traits = ZCL_COMMAND_TRAIT_SECRET_OUTPUT;
    TEST("describe names secret_output for a secret-output spec") {
        size_t n = zcl_command_registry_describe_json(&reg, "x.y", out,
                                                      sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\"secret_output\":true") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_secret_output_next_bit_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 1U << 8;
    TEST("validate still refuses the bit above SECRET_OUTPUT") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "unknown command trait") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_alias_matching_path_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].aliases = "x";
    TEST("validate refuses an alias that matches another path") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "path/alias collision for x.y") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_duplicate_alias_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[3];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].aliases = "same";
    specs[2] = specs[1];
    specs[2].path = "x.z";
    reg.count = 3;
    TEST("validate refuses one alias used by two commands") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "duplicate alias same") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_duplicate_path_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].path = "x";
    TEST("validate refuses a repeated command path") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "path/alias collision for x") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_distinct_alias_accepted(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].aliases = "xy";
    TEST("validate accepts an alias that matches no path") {
        ASSERT(zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(why[0] == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* A child may be listed before its branch. The parent scan accepts that
 * order; the refusal text stays "missing branch parent …" when the branch
 * is absent or is a leaf. */
static int test_parent_listed_after_child_accepted(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_spec ordered[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    ordered[0] = specs[1];
    ordered[1] = specs[0];
    reg.commands = ordered;
    reg.count = 2;
    TEST("validate accepts a branch parent listed after its child") {
        ASSERT(zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(why[0] == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_missing_branch_parent_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[2];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    reg.commands = &specs[1];
    reg.count = 1;
    TEST("validate names a missing branch parent") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "missing branch parent x for x.y") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_leaf_parent_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[3];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[2] = specs[1];
    specs[2].path = "x.y.z";
    specs[2].parent = "x.y";
    reg.count = 3;
    TEST("validate refuses a parent that is not a branch") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "missing branch parent x.y for x.y.z") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* OS-B1: the real catalog now carries the contract on every leaf. */
static int test_leaf_semantics_and_budget(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every READY leaf has distinct non-empty semantics and a valid budget") {
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *s = &reg->commands[i];
            ASSERT(s->budget_bytes == 0 ||
                   (s->budget_bytes >= 256 && s->budget_bytes <= 65536));
            if (s->mode == ZCL_COMMAND_MODE_BRANCH)
                continue;
            if (s->availability != ZCL_COMMAND_READY)
                continue;
            ASSERT(s->semantics != NULL && s->semantics[0] != 0);
            ASSERT(strcmp(s->semantics, s->summary) != 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_dev_compat_guidance(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[16384];
    TEST("landing status names its developer binary without public execution") {
        const struct zcl_command_spec *spec = find_spec(reg, "dev.land.status");
        ASSERT(spec != NULL);
        ASSERT_STR_EQ(spec->example, "z23-dev dev land status");
        size_t n = zcl_command_registry_describe_json(reg, spec->path, out, sizeof(out));
        struct json_value description;
        json_init(&description);
        ASSERT(n > 0 && json_read(&description, out, n));
        ASSERT_STR_EQ(json_get_str(json_get(&description, "example")),
                      "z23-dev dev land status");
        if (spec->availability == ZCL_COMMAND_COMPAT) {
            ASSERT(spec->handler == NULL);
            ASSERT_STR_EQ(json_get_str(json_get(&description, "compat_target")),
                          "z23-dev dev land status");
            enum zcl_command_exit code;
            ASSERT(exec_leaf(reg, spec, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_BLOCKED);
            struct json_value refusal;
            json_init(&refusal);
            ASSERT(json_read(&refusal, out, strlen(out)));
            ASSERT_STR_EQ(json_get_str(json_get(json_get(&refusal, "error"), "code")),
                          "COMMAND_COMPAT_ONLY");
            json_free(&refusal);
        } else {
            ASSERT_EQ(spec->availability, ZCL_COMMAND_READY);
            ASSERT(spec->handler != NULL);
            ASSERT(json_get(&description, "compat_target") == NULL);
        }
        json_free(&description);
        PASS();
    } _test_next:;
    return failures;
}

/* OS-B1: describe surfaces the semantics contract and effective budget. */
static int test_describe_emits_semantics(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_SPEC_BUDGET + 1];
    TEST("describe emits the semantics contract and budget for a leaf") {
        size_t n = zcl_command_registry_describe_json(reg, "core.status", out,
                                                      sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\"semantics\"") != NULL);
        ASSERT(strstr(out, "\"budget_bytes\"") != NULL);
        ASSERT(strstr(out, "\"display_only\":false") != NULL);
        n = zcl_command_registry_describe_json(
            reg, "app.presentation.show", out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\"display_only\":true") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_presentation_leaves_are_display_only(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every native presentation leaf declares one display-only boundary") {
        const char *paths[] = {
            "app.qr.show",
            "app.presentation.show",
            "app.presentation.status",
            "app.presentation.corpus",
            "app.presentation.code-growth",
            "app.presentation.ecosystem",
            "app.presentation.code-change",
            "app.presentation.reproduction",
            "app.presentation.publication-confirm",
            "app.presentation.release-confirm",
            "app.presentation.publication-status",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            const struct zcl_command_spec *spec = find_spec(reg, paths[i]);
            ASSERT(spec != NULL);
            ASSERT_EQ(spec->availability, ZCL_COMMAND_READY);
            ASSERT((spec->traits & ZCL_COMMAND_TRAIT_DISPLAY_ONLY) != 0);
            ASSERT_EQ(spec->effect, ZCL_COMMAND_EFFECT_MUTATE);
            ASSERT_EQ(spec->risk, ZCL_COMMAND_RISK_APP_WRITE);
            ASSERT_EQ(spec->confirmation, ZCL_COMMAND_CONFIRM_NONE);
            ASSERT_EQ(spec->required_capabilities, ZCL_COMMAND_CAP_NONE);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Every leaf's describe document fits its budget; an over-budget document
 * renders as nothing. See tools/lint/lintc/gate_describe_budget.c. */
static int test_every_describe_document_fits(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_SPEC_BUDGET + 1];
    TEST("every leaf's describe document fits its byte budget") {
        size_t leaves = 0, overflowed = 0;
        char first_bad[ZCL_COMMAND_MAX_PATH] = "";
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *spec = &reg->commands[i];
            if (spec->mode == ZCL_COMMAND_MODE_BRANCH)
                continue;
            leaves++;
            if (zcl_command_registry_describe_json(reg, spec->path, out,
                                                   sizeof(out)) > 0)
                continue;
            overflowed++;
            if (first_bad[0] == '\0')
                snprintf(first_bad, sizeof(first_bad), "%s", spec->path);
        }
        if (overflowed)
            printf("    over budget: %zu leaf/leaves, first=%s\n", overflowed,
                   first_bad);
        ASSERT(leaves > 200);          /* anti-vacuous: the catalog was walked */
        ASSERT(overflowed == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int g_bad_next_case;
static int g_supervisor_next_case;
static void supervisor_next_fixture(const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    (void)request;
    struct json_value state; json_init(&state); json_set_object(&state);
    (void)json_push_kv_str(&reply->data, "subsystem", "supervisor");
    (void)json_push_kv_str(&state, "next_key", g_supervisor_next_case == 2 ?
        "supervisor.stalled.children.live.discovery.v1:bad" : "supervisor.stalled.children.live.discovery.v1:8");
    (void)json_push_kv(&reply->data, "state", &state); json_free(&state);
    const char *key = g_supervisor_next_case == 0 ? "supervisor.stalled.children.live.discovery.v1:8" :
        g_supervisor_next_case == 1 ? "supervisor.stalled.children.live.discovery.v1:9" :
        "supervisor.stalled.children.live.discovery.v1:bad";
    char input[256]; (void)snprintf(input, sizeof(input), "{\"subsystem\":\"%s\",\"key\":\"%s\"}",
        g_supervisor_next_case == 3 ? "other" : "supervisor", key);
    (void)zcl_command_reply_add_next(reply, "ops.state", input, "fixture");
}
static int test_supervisor_next_binding(void)
{
    int failures = 0; const struct zcl_command_registry *catalog = zcl_command_catalog();
    TEST("supervisor next action binds the returned page and refuses forged keys") {
        const struct zcl_command_spec *base = find_spec(catalog, "ops.state"); ASSERT(base);
        struct zcl_command_spec executable = *base; executable.handler = supervisor_next_fixture;
        struct zcl_command_registry local = {.commands = &executable, .count = 1};
        struct zcl_command_context context = {.registry = catalog, .operator_lane = "dev",
            .granted_capabilities = ~(uint64_t)0, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
        struct json_value input; json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "subsystem", "supervisor"));
        for (g_supervisor_next_case = 0; g_supervisor_next_case < 4; g_supervisor_next_case++) {
            char out[ZCL_COMMAND_RESULT_BUDGET + 1]; enum zcl_command_exit code;
            size_t n = zcl_command_registry_execute_json(&local, &executable, &context, &input, false,
                executable.path, "normal", 0, 0, NULL, out, sizeof(out), &code);
            ASSERT(n > 0); ASSERT_EQ(code == ZCL_COMMAND_EXIT_OK, g_supervisor_next_case == 0);
        }
        json_free(&input); PASS();
    } _test_next:;
    return failures;
}

static int g_android_next_case;
static void android_next_fixture(const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    (void)request;
    (void)json_push_kv_str(&reply->data, "state", g_android_next_case == 2 ? "artifact_observed" : "running");
    (void)json_push_kv_str(&reply->data, "job_id", "job-1");
    const char *input = g_android_next_case == 1 ? "{\"job_id\":\"job-2\"}" :
        g_android_next_case == 3 ? "{\"job_id\":\"job-1\",\"timeout_s\":\"bad\"}" : "{\"job_id\":\"job-1\"}";
    (void)zcl_command_reply_add_next(reply, "dev.android.status", input, "poll");
}
static int test_android_next_binding(void)
{
    int failures = 0; const struct zcl_command_registry *catalog = zcl_command_catalog();
    TEST("android running next action binds job and validates input") {
        const struct zcl_command_spec *base = find_spec(catalog, "dev.android.status"); ASSERT(base);
        struct zcl_command_spec executable = *base; executable.handler = android_next_fixture;
        struct zcl_command_registry local = {.commands = &executable, .count = 1};
        struct zcl_command_context context = {.registry = catalog, .operator_lane = "dev",
            .granted_capabilities = ~(uint64_t)0, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
        struct json_value input; json_init(&input); json_set_object(&input);
        ASSERT(json_push_kv_str(&input, "job_id", "job-1"));
        for (g_android_next_case = 0; g_android_next_case < 4; g_android_next_case++) {
            char out[ZCL_COMMAND_RESULT_BUDGET + 1]; enum zcl_command_exit code;
            size_t n = zcl_command_registry_execute_json(&local, &executable, &context, &input, false,
                executable.path, "normal", 0, 0, NULL, out, sizeof(out), &code);
            ASSERT(n > 0); ASSERT_EQ(code == ZCL_COMMAND_EXIT_OK, g_android_next_case == 0);
        }
        json_free(&input); PASS();
    } _test_next:;
    return failures;
}

static void contract_bad_next_handler(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = ZCL_COMMAND_EXIT_OK;
    reply->error.mutated = g_bad_next_case == 3;
    if (g_bad_next_case == 0)
        (void)zcl_command_reply_add_next(reply, request->spec->path, "{}",
                                         "illegal self-loop");
    else if (g_bad_next_case == 1)
        (void)zcl_command_reply_add_next(reply, "discover.describe", "{}",
                                         "missing required path");
    else
        (void)zcl_command_reply_add_next(reply, "unknown.command", "{}",
                                         "unknown command");
}

static int test_next_actions_fail_closed(void)
{
    int failures = 0;
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    TEST("next actions reject self-loops, missing required input, and unknown leaves") {
        const struct zcl_command_spec *base = find_spec(catalog, "core.status");
        ASSERT(base != NULL);
        struct zcl_command_spec executable = *base;
        executable.handler = contract_bad_next_handler;
        struct zcl_command_registry local = {
            .commands = &executable,
            .count = 1,
        };
        struct zcl_command_context context = {
            .registry = catalog,
            .operator_lane = "dev",
            .granted_capabilities = ~(uint64_t)0,
            .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        };
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        for (g_bad_next_case = 0; g_bad_next_case < 4; g_bad_next_case++) {
            char out[ZCL_COMMAND_RESULT_BUDGET + 1];
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            size_t n = zcl_command_registry_execute_json(
                &local, &executable, &context, &input, false,
                executable.path, "normal", 0, 0, NULL, out, sizeof(out),
                &code);
            ASSERT(n > 0);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_INTERNAL);
            ASSERT(strstr(out, "\"ok\":false") != NULL);
            struct json_value reply;
            ASSERT(json_read(&reply, out, n));
            const struct json_value *error = json_get(&reply, "error");
            ASSERT(error && error->type == JSON_OBJ);
            ASSERT(json_get_str(json_get(error, "code")) != NULL);
            ASSERT_STR_EQ(json_get_str(json_get(error, "code")), "RESPONSE_NEXT_UNVALIDATABLE");
            ASSERT_EQ(json_get_bool(json_get(error, "mutated")), g_bad_next_case == 3);
            ASSERT_STR_EQ(json_get_str(json_get(error, "error_code")),
                          json_get_str(json_get(error, "code")));
            ASSERT(json_get_str(json_get(error, "current_state")) != NULL);
            ASSERT(json_get(error, "retryable") != NULL);
            ASSERT(json_get(error, "human_action_required") != NULL);
            ASSERT(json_get_str(json_get(error, "next_action")) != NULL);
            if (g_bad_next_case != 3)
                ASSERT_STR_EQ(json_get_str(json_get(error, "next_action")),
                              "inspect why the next action could not be validated");
            json_free(&reply);
        }
        char short_output[32];
        enum zcl_command_exit short_code = ZCL_COMMAND_EXIT_OK;
        g_bad_next_case = 3;
        ASSERT_EQ(zcl_command_registry_execute_json(
            &local, &executable, &context, &input, false, executable.path,
            "normal", 0, 0, NULL, short_output, sizeof(short_output),
            &short_code), 0u);
        ASSERT_EQ(short_code, ZCL_COMMAND_EXIT_INTERNAL);
        json_free(&input);

        char menu[ZCL_COMMAND_ROOT_BUDGET + 1];
        size_t n = zcl_command_registry_menu_json(catalog, "", menu,
                                                   sizeof(menu));
        ASSERT(n > 0);
        struct json_value root;
        ASSERT(json_read(&root, menu, n));
        const struct json_value *next = json_get(&root, "next");
        ASSERT(next && next->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(next, "command")),
                      "discover.describe");
        const struct json_value *next_input = json_get(next, "input");
        const struct zcl_command_spec *describe =
            find_spec(catalog, "discover.describe");
        char why[160] = {0};
        ASSERT(describe && next_input &&
               zcl_command_registry_input_validate(describe, next_input, why,
                                                   sizeof(why)));
        json_free(&root);
        PASS();
    } _test_next:;
    return failures;
}

/* ── OS-B2: the per-command latency envelope ─────────────────────────── */

static int test_latency_budget_mapping(void)
{
    int failures = 0;
    TEST("latency enum maps to the documented ms budget, total over the enum") {
        ASSERT_EQ(zcl_command_latency_budget_ms(ZCL_COMMAND_LATENCY_INSTANT),
                  (int64_t)50);
        ASSERT_EQ(zcl_command_latency_budget_ms(ZCL_COMMAND_LATENCY_FAST),
                  (int64_t)250);
        ASSERT_EQ(zcl_command_latency_budget_ms(ZCL_COMMAND_LATENCY_FOREGROUND),
                  (int64_t)750);
        ASSERT_EQ(zcl_command_latency_budget_ms(ZCL_COMMAND_LATENCY_BACKGROUND),
                  (int64_t)900);
        ASSERT_EQ(zcl_command_latency_budget_ms(ZCL_COMMAND_LATENCY_PERSISTENT),
                  (int64_t)900);
        /* Out-of-range falls back to the PERSISTENT/900ms ceiling. */
        ASSERT_EQ(zcl_command_latency_budget_ms((enum zcl_command_latency)999),
                  (int64_t)900);
        PASS();
    } _test_next:;
    return failures;
}

static int test_envelope_carries_latency_contract(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    TEST("zcl.result.v1 carries budget_ms/elapsed_ms/budget_exceeded") {
        const struct zcl_command_spec *s = find_spec(reg, "discover.help");
        ASSERT(s != NULL);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        ASSERT(strstr(out, "\"budget_ms\"") != NULL);
        ASSERT(strstr(out, "\"elapsed_ms\"") != NULL);
        ASSERT(strstr(out, "\"budget_exceeded\":false") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool b2_latency_in_scope(const struct zcl_command_spec *s)
{
    if (s->availability != ZCL_COMMAND_READY ||
        s->effect != ZCL_COMMAND_EFFECT_READ ||
        s->mode != ZCL_COMMAND_MODE_SYNC)
        return false;
    return strncmp(s->path, "discover.", 9) == 0 ||
           strncmp(s->path, "code.", 5) == 0;
}

/* Largest per-leaf response budget (65536) plus envelope slack, so a leaf
 * that declares a large budget is timed rather than truncated. */
enum { B2_LATENCY_WIRE = 65536 + 8192 };

int command_registry_ready_read_latency_contract(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("every READY discover.*/code.* leaf's WARM dispatch meets its latency bucket") {
        /* budget_ms is a WARM-latency contract (docs/dev/NATIVE_COMMAND_INTERFACE.md
         * §8 "warm latency class"). code.* leaves lazily build the in-binary
         * code index on their first call (a ~1s one-time O(codebase) scan);
         * that cold build is not the steady-state read this bucket budgets. So
         * warm each in-scope leaf once (result ignored), then assert the SECOND
         * dispatch's envelope meets the bucket. */
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *s = &reg->commands[i];
            if (!b2_latency_in_scope(s))
                continue;
            static char warm[B2_LATENCY_WIRE];
            enum zcl_command_exit wcode = ZCL_COMMAND_EXIT_INTERNAL;
            (void)exec_leaf(reg, s, warm, sizeof(warm), &wcode);
        }
        for (size_t i = 0; i < reg->count; i++) {
            const struct zcl_command_spec *s = &reg->commands[i];
            if (!b2_latency_in_scope(s))
                continue;
            static char out[B2_LATENCY_WIRE];
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            /* Dispatch with an empty object; leaves needing a required
             * positional fail input validation FAST (before any I/O) — still a
             * valid latency measurement, ok=false is expected and not asserted
             * here. A single wall-clock sample can include an involuntary
             * scheduler pause, so take up to three samples while keeping the
             * exact same latency threshold. A persistently slow leaf still
             * fails all three. */
            bool met_budget = false;
            for (int attempt = 0; attempt < 3 && !met_budget; attempt++) {
                ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
                met_budget = strstr(out,
                                    "\"budget_exceeded\":false") != NULL;
            }
            if (!met_budget)
                fprintf(stderr, "latency budget repeatedly exceeded: %s: %s\n",
                        s->path, out);
            ASSERT(met_budget);
        }
        PASS();
    } _test_next:;
    return failures;
}

static pthread_mutex_t latency_gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t latency_gate_cond = PTHREAD_COND_INITIALIZER;
static unsigned latency_gate_arrivals;
static bool latency_gate_enabled, latency_gate_failed, latency_poison;
static _Atomic unsigned latency_dispatches;
static _Thread_local bool latency_wait, latency_finished;
static struct zcl_command_spec latency_specs[ZCL_COMMAND_LATENCY_TABLE_MAX];
static const struct zcl_command_registry latency_registry = {
    .commands = latency_specs, .count = ZCL_COMMAND_LATENCY_TABLE_MAX };
static int64_t latency_race_monotonic(void *self)
{
    (void)self; return latency_finished ? 1321000 : 1000000;
}
static int64_t latency_race_wall(void *self)
{
    (void)self;
    if (!latency_wait) return latency_poison ? -1 : 1700000000000;
    latency_wait = false;
    struct timespec deadline;
    int rc = clock_gettime(CLOCK_REALTIME, &deadline);
    if (rc == 0) deadline.tv_sec += 10;
    pthread_mutex_lock(&latency_gate_lock);
    latency_gate_arrivals++;
    pthread_cond_broadcast(&latency_gate_cond);
    while (rc == 0 && latency_gate_arrivals < 2 && !latency_gate_failed)
        rc = pthread_cond_timedwait(&latency_gate_cond, &latency_gate_lock,
                                    &deadline);
    latency_gate_failed |= rc != 0;
    pthread_cond_broadcast(&latency_gate_cond);
    pthread_mutex_unlock(&latency_gate_lock);
    return 1700000000000;
}
static void latency_race_handler(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply)
{
    (void)request; (void)reply;
    atomic_fetch_add(&latency_dispatches, 1);
    latency_finished = true;
    latency_wait = latency_gate_enabled;
}
static void *latency_race_dispatch(void *raw)
{
    char out[ZCL_COMMAND_RESULT_BUDGET + 1];
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    latency_finished = false;
    *(bool *)raw = exec_leaf(&latency_registry,
        &latency_specs[ZCL_COMMAND_LATENCY_TABLE_MAX - 1], out, sizeof(out), &code)
        && code == ZCL_COMMAND_EXIT_OK;
    return NULL;
}
static bool latency_race_observed(int64_t samples, int64_t p99)
{
    char out[ZCL_COMMAND_SPEC_BUDGET + 1];
    size_t n = zcl_command_registry_describe_json(&latency_registry,
        "latency.race", out, sizeof(out));
    struct json_value root;
    if (!n || !json_read(&root, out, n)) return false;
    const struct json_value *policy = json_get(&root, "policy");
    bool ok = json_get_int(json_get(policy, "observed_samples")) == samples &&
              json_get_int(json_get(policy, "observed_p99_us")) == p99;
    json_free(&root);
    return ok;
}
static bool latency_race_qualify(void)
{
    static const clock_iface_t clock = {
        .now_monotonic_ns = latency_race_monotonic,
        .now_wall_ms = latency_race_wall };
    for (size_t i = 0; i < ZCL_COMMAND_LATENCY_TABLE_MAX; i++)
        latency_specs[i].path = "";
    struct zcl_command_spec *leaf = &latency_specs[ZCL_COMMAND_LATENCY_TABLE_MAX - 1];
    *leaf = *find_spec(zcl_command_catalog(), "discover.help");
    leaf->path = "latency.race"; leaf->handler = latency_race_handler;
    const clock_iface_t *saved = clock_default();
    clock_set_default(&clock);
    latency_gate_enabled = false; latency_gate_arrivals = 0;
    latency_gate_failed = false; latency_poison = false;
    atomic_store(&latency_dispatches, 0);
    bool ok = latency_race_observed(0, 0), dispatch[2] = {false, false};
    for (unsigned i = 0; i < 63; i++)
        { latency_race_dispatch(&dispatch[0]); ok &= dispatch[0]; }
    ok &= latency_race_observed(63, 321);
    latency_gate_enabled = true;
    pthread_t writers[2];
    int a = pthread_create(&writers[0], NULL, latency_race_dispatch, &dispatch[0]);
    int b = pthread_create(&writers[1], NULL, latency_race_dispatch, &dispatch[1]);
    if (a == 0) ok &= pthread_join(writers[0], NULL) == 0;
    if (b == 0) ok &= pthread_join(writers[1], NULL) == 0;
    latency_gate_enabled = false;
    ok &= a == 0 && b == 0 && dispatch[0] && dispatch[1];
    ok &= !latency_gate_failed && latency_gate_arrivals == 2;
    ok &= atomic_load(&latency_dispatches) == 65;
    ok &= latency_race_observed(64, 321);
    latency_poison = true;
    ok &= latency_race_observed(0, 0);
    latency_poison = false; clock_set_default(saved);
    return ok;
}
static int test_describe_emits_observed_p99(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("describe surfaces observed_p99_us/observed_samples after repeated dispatch") {
        const struct zcl_command_spec *s = find_spec(reg, "discover.help");
        ASSERT(s != NULL);
        char out[ZCL_COMMAND_RESULT_BUDGET + 1];
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        for (int i = 0; i < 10; i++)
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
        char describe_out[ZCL_COMMAND_SPEC_BUDGET + 1];
        size_t n = zcl_command_registry_describe_json(reg, "discover.help",
                                                       describe_out,
                                                       sizeof(describe_out));
        ASSERT(n > 0);
        ASSERT(strstr(describe_out, "\"observed_p99_us\"") != NULL);
        /* Earlier tests in this binary already dispatched discover.help, so the
         * ring holds >= 10 samples (tests share the static g_latency_rings). */
        struct json_value root;
        ASSERT(json_read(&root, describe_out, n));
        const struct json_value *policy = json_get(&root, "policy");
        ASSERT(policy != NULL);
        int64_t samples = json_get_int(json_get(policy, "observed_samples"));
        ASSERT(samples >= (int64_t)10);
        json_free(&root);
        ASSERT(reg->count < ZCL_COMMAND_LATENCY_TABLE_MAX);
        ASSERT(latency_race_qualify());
        PASS();
    } _test_next:;
    return failures;
}

static bool describe_budget_finished, describe_budget_baseline;
static int64_t describe_budget_monotonic(void *self)
{
    (void)self;
    return describe_budget_finished ? INT64_MAX : 0;
}
static int64_t describe_budget_wall(void *self)
{
    (void)self;
    return describe_budget_baseline ? -1 : INT64_C(1700000000000);
}
static void describe_budget_handler(const struct zcl_command_request *request,
                                    struct zcl_command_reply *reply)
{
    (void)request;
    (void)reply;
    describe_budget_finished = true;
}

/* Record through ordinary dispatch at the catalog's ring offset, but execute
 * only this inert handler, never the real command (including wallet leaves). */
static bool describe_budget_record(size_t index)
{
    const struct zcl_command_spec *base =
        find_spec(zcl_command_catalog(), "discover.help");
    if (!base || index >= ZCL_COMMAND_LATENCY_TABLE_MAX) return false;
    struct zcl_command_spec *probe = &latency_specs[index];
    *probe = *base;
    probe->path = "latency.describe.budget";
    probe->handler = describe_budget_handler;
    char wire[ZCL_COMMAND_RESULT_BUDGET + 1];
    bool ok = true;
    for (unsigned sample = 0; sample < 64 && ok; sample++) {
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        describe_budget_finished = false;
        ok = exec_leaf(&latency_registry, probe, wire, sizeof(wire), &code) &&
             code == ZCL_COMMAND_EXIT_OK;
    }
    size_t n = zcl_command_registry_describe_json(&latency_registry,
        probe->path, wire, sizeof(wire));
    struct json_value document = {0};
    ok = ok && n > 0 && json_read(&document, wire, n);
    const struct json_value *policy = json_get(&document, "policy");
    ok = ok && json_get_int(json_get(policy, "observed_p99_us")) == INT64_MAX / 1000 &&
         json_get_int(json_get(policy, "observed_samples")) == 64;
    json_free(&document);
    probe->path = "";
    return ok;
}

struct describe_budget_census {
    size_t leaves, aliases, canonical_aliases, overflows, maximum;
    char largest[ZCL_COMMAND_MAX_PATH];
};

static bool describe_budget_compare(const struct zcl_command_registry *registry,
                                     const char *path, struct json_value *document,
                                     size_t baseline,
                                     struct describe_budget_census *census)
{
    char wire[ZCL_COMMAND_SPEC_BUDGET + 1];
    size_t required = json_write(document, NULL, 0);
    size_t actual = zcl_command_registry_describe_json(registry, path, wire,
                                                       sizeof(wire));
    if (required > census->maximum) {
        census->maximum = required;
        (void)snprintf(census->largest, sizeof(census->largest), "%s", path);
    }
    if (required > ZCL_COMMAND_SPEC_BUDGET) {
        printf("\n[wide describe: %s baseline=%zu required=%zu cap=%u actual=%zu] ",
               path, baseline, required, ZCL_COMMAND_SPEC_BUDGET, actual);
        census->overflows++;
        return actual == 0;
    }
    char expected[ZCL_COMMAND_SPEC_BUDGET + 1];
    size_t expected_length = json_write(document, expected, sizeof(expected));
    bool matches = actual == required && expected_length == required &&
                   memcmp(wire, expected, required) == 0;
    if (!matches) {
        printf("\n[wide describe mismatch: %s required=%zu expected=%zu actual=%zu] ",
               path, required, expected_length, actual);
        if (actual > 0) printf("\nactual: %.*s\n", (int)actual, wire);
        if (expected_length == required) printf("expected: %s\n", expected);
    }
    return matches;
}

static bool describe_budget_aliases(const struct zcl_command_registry *registry,
                                     const struct zcl_command_spec *spec,
                                     struct json_value *document, size_t baseline,
                                     struct describe_budget_census *census)
{
    if (!spec->aliases || !spec->aliases[0]) return true;
    size_t canonical_size = json_write(document, NULL, 0);
    if (!json_push_kv_str(document, "canonical_path", spec->path)) return false;
    size_t alias_baseline = baseline + json_write(document, NULL, 0) - canonical_size;
    const char *at = spec->aliases;
    while (*at) {
        const char *end = strchr(at, ',');
        size_t length = end ? (size_t)(end - at) : strlen(at);
        char alias[ZCL_COMMAND_MAX_PATH];
        if (!length || length >= sizeof(alias)) return false;
        memcpy(alias, at, length);
        alias[length] = '\0';
        bool was_alias = false;
        const struct zcl_command_spec *resolved =
            zcl_command_registry_find(registry, alias, &was_alias);
        bool canonical_alias = strcmp(alias, spec->path) == 0;
        if (resolved != spec || was_alias == canonical_alias) {
            printf("\n[wide alias resolution: %s expected=%s resolved=%s was_alias=%d] ",
                   alias, spec->path, resolved ? resolved->path : "missing", was_alias);
            return false;
        }
        if (canonical_alias) {
            /* Canonical lookup wins; its unchanged response was checked above. */
            census->canonical_aliases++;
        } else {
            if (!describe_budget_compare(registry, alias, document, alias_baseline,
                                          census))
                return false;
            census->aliases++;
        }
        if (!end) break;
        at = end + 1;
    }
    return true;
}

static int test_describe_wide_observation_budget(void)
{
    int failures = 0;
    const clock_iface_t *saved = clock_default();
    static const clock_iface_t clock = {
        .now_monotonic_ns = describe_budget_monotonic,
        .now_wall_ms = describe_budget_wall };
    struct json_value document = {0};
    TEST("every describe fits legal maximum observed timing and full sample ring") {
        const struct zcl_command_registry *registry = zcl_command_catalog();
        char wire[ZCL_COMMAND_SPEC_BUDGET + 1];
        struct describe_budget_census census = {0};
        for (size_t i = 0; i < ZCL_COMMAND_LATENCY_TABLE_MAX; i++)
            latency_specs[i].path = "";
        clock_set_default(&clock);
        for (size_t i = 0; i < registry->count; i++) {
            const struct zcl_command_spec *spec = &registry->commands[i];
            if (spec->mode == ZCL_COMMAND_MODE_BRANCH) continue;
            describe_budget_baseline = true;
            size_t baseline = zcl_command_registry_describe_json(registry,
                spec->path, wire, sizeof(wire));
            ASSERT(baseline > 0 && json_read(&document, wire, baseline));
            describe_budget_baseline = false;
            ASSERT(describe_budget_record(i));
            struct json_value *policy = (struct json_value *)json_get(&document, "policy");
            ASSERT(policy != NULL);
            json_set_int((struct json_value *)json_get(policy, "observed_p99_us"), INT64_MAX / 1000);
            json_set_int((struct json_value *)json_get(policy, "observed_samples"), 64);
            ASSERT(describe_budget_compare(registry, spec->path, &document,
                                            baseline, &census));
            ASSERT(describe_budget_aliases(registry, spec, &document,
                                            baseline, &census));
            json_free(&document);
            census.leaves++;
        }
        printf("\n[wide describe census: leaves=%zu aliases=%zu canonical_aliases=%zu overflow=%zu maximum=%zu path=%s] ",
               census.leaves, census.aliases, census.canonical_aliases,
               census.overflows, census.maximum, census.largest);
        ASSERT(census.overflows == 0);
        PASS();
    } _test_next:;
    clock_set_default(saved);
    describe_budget_baseline = false;
    json_free(&document);
    return failures;
}

/* core.wallet.shielded is a complete surface: the node could already SPEND
 * shielded funds through a typed command while it could not READ them, so
 * balance/notes/address are bound rather than PLANNED. balance and notes are
 * READY reads dispatched through a body function (z_getbalance answers with a
 * bare string and z_listunspent with a bare array, so neither is a 1:1
 * RPC-shape proxy); address is a READY owner mutation with its own handler,
 * like core.wallet.address.new. */
static int test_wallet_shielded_reads_bound(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("core.wallet.shielded reads are READY and bound, not PLANNED") {
        const char *reads[] = {
            "core.wallet.shielded.balance",
            "core.wallet.shielded.notes",
        };
        for (size_t i = 0; i < sizeof(reads) / sizeof(reads[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, reads[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_READ);
            ASSERT_STR_EQ(s->parent, "core.wallet.shielded");
            ASSERT(s->handler == zcl_native_bridge_command);
            ASSERT(zcl_native_bridge_body_for_path(reads[i]) != NULL);
            ASSERT(zcl_native_bridge_rpc_for_path(reads[i]) == NULL);
            /* A bound leaf carries no residual "not wired yet" excuse. */
            ASSERT(s->availability_reason != NULL);
            ASSERT(s->availability_reason[0] == 0);
            ASSERT(s->semantics != NULL && s->semantics[0]);
        }

        const struct zcl_command_spec *addr =
            find_spec(reg, "core.wallet.shielded.address");
        ASSERT(addr != NULL);
        ASSERT_EQ(addr->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(addr->effect, ZCL_COMMAND_EFFECT_MUTATE);
        ASSERT_EQ(addr->authority, ZCL_COMMAND_AUTH_OWNER);
        ASSERT(addr->handler != NULL);
        ASSERT(addr->handler != zcl_native_bridge_command);
        ASSERT(addr->availability_reason[0] == 0);

        /* The spend half was already READY; reading no longer lags it. */
        const struct zcl_command_spec *send =
            find_spec(reg, "core.wallet.shielded.send");
        ASSERT(send != NULL);
        ASSERT_EQ(send->availability, ZCL_COMMAND_READY);
        PASS();
    } _test_next:;
    return failures;
}

/* The ZCL application-feature leaves (engine/composition/commands/app_features.def).
 *
 * Read surface (names resolve/list, tokens list, messaging inbox, market
 * list/status/content, swap chains/list): READY and bridge-dispatched.
 *
 * Write surface, split on whether the backing RPC finishes its stated job:
 *   READY  — the six ZNAM writes, messaging send/read, swap
 *            initiate/participate, and private content registration. Each
 *            binds a dedicated handler in
 *            engine/controllers/src/app_write_native_handlers.c over a backing
 *            RPC that really signs/broadcasts (ZNAM), writes to the peer
 *            socket (ZMSG p2p), or mints and persists the contract (ZSWP).
 *   PLANNED — messaging send-named (nothing drains the ZMSG store onto a
 *            peer), market offer (no origin MSG_FILE_LIST announce exists),
 *            market buy (no challenge, no payment tx). These fail closed. */
static int test_app_features_leaves(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("app feature leaves: reads bridged, finished writes READY, rest closed") {
        const struct zcl_command_spec *features = find_spec(reg, "app.features");
        ASSERT(features != NULL);
        ASSERT_EQ(features->mode, ZCL_COMMAND_MODE_BRANCH);
        ASSERT_STR_EQ(features->parent, "app");
        const char *branches[] = {
            "app.names", "app.tokens", "app.messaging", "app.market", "app.swap",
            "app.oprindex", "app.store", "app.shop", "app.qr",
            "app.presentation", "app.blog", "app.payments",
        };
        for (size_t i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
            const struct zcl_command_spec *b = find_spec(reg, branches[i]);
            ASSERT(b != NULL);
            ASSERT_EQ(b->mode, ZCL_COMMAND_MODE_BRANCH);
            ASSERT_STR_EQ(b->parent, "app.features");
        }
        const struct zcl_command_spec *content_branch =
            find_spec(reg, "app.market.content");
        ASSERT(content_branch != NULL);
        ASSERT_EQ(content_branch->mode, ZCL_COMMAND_MODE_BRANCH);
        ASSERT_STR_EQ(content_branch->parent, "app.market");
        const struct zcl_command_spec *purchase_branch =
            find_spec(reg, "app.market.purchase");
        ASSERT(purchase_branch != NULL);
        ASSERT_EQ(purchase_branch->mode, ZCL_COMMAND_MODE_BRANCH);
        ASSERT_STR_EQ(purchase_branch->parent, "app.market");

        /* Read surface: READY with exactly one body-function binding. */
        const char *reads[] = {
            "app.names.resolve", "app.names.list", "app.tokens.list",
            "app.messaging.inbox", "app.market.list", "app.market.status",
            "app.market.content.list",
            "app.swap.chains", "app.swap.list",
        };
        for (size_t i = 0; i < sizeof(reads) / sizeof(reads[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, reads[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT(s->handler == zcl_native_bridge_command);
            ASSERT(zcl_native_bridge_body_for_path(s->path) != NULL);
            ASSERT(zcl_native_bridge_rpc_for_path(s->path) == NULL);
        }
        ASSERT_STR_EQ(find_spec(reg, "app.messaging.inbox")->output_schema,
                      "zcl.app_message_index.v2");

        /* Executable write surface: READY with a dedicated (non-bridge)
         * handler, and every value-moving one still gated by plan/commit so a
         * bare invocation previews instead of broadcasting. */
        const char *ready_writes[] = {
            "app.names.register", "app.names.update", "app.names.transfer",
            "app.names.renew", "app.names.set-record", "app.names.set-text",
            "app.messaging.send", "app.messaging.read",
            "app.market.content.register", "app.market.offer",
            "app.market.purchase.plan",
            "app.market.purchase.commit", "app.market.purchase.retrieve",
            "app.swap.initiate", "app.swap.participate",
        };
        for (size_t i = 0;
             i < sizeof(ready_writes) / sizeof(ready_writes[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, ready_writes[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT(s->handler != NULL);
            ASSERT(s->handler != zcl_native_bridge_command);
            ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_MUTATE);
            ASSERT_EQ(s->authority, ZCL_COMMAND_AUTH_OWNER);
            /* A READY leaf carries no availability_reason — the reason field
             * exists to explain a refusal, and there is none to explain. */
            ASSERT(s->availability_reason && !s->availability_reason[0]);
            /* Every plan/commit leaf must accept the reserved `confirm` key
             * or, for the domain-token dialect (market content and
             * moderation), the mode/plan_token pair its commit half
             * travels in — either way the commit leg must be reachable
             * through the validator. */
            if (s->confirmation == ZCL_COMMAND_CONFIRM_PLAN_COMMIT)
                ASSERT(strstr(s->input_keys, "confirm") != NULL ||
                       strstr(s->input_keys, "plan_token") != NULL);
        }
        /* These local writes have no funds/network effect and do not demand a
         * confirm round trip. Private content registration is the owned
         * exception: it moves no funds but binds serving bytes, so it runs
         * the exact plan/commit token round trip (mode/plan_token above). */
        ASSERT_EQ(find_spec(reg, "app.messaging.read")->confirmation,
                  ZCL_COMMAND_CONFIRM_NONE);
        ASSERT_EQ(find_spec(reg, "app.market.content.register")->confirmation,
                  ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        ASSERT_EQ(find_spec(reg, "app.market.purchase.plan")->confirmation,
                  ZCL_COMMAND_CONFIRM_NONE);
        ASSERT_EQ(find_spec(reg, "app.market.purchase.commit")->confirmation,
                  ZCL_COMMAND_CONFIRM_IDEMPOTENCY);
        ASSERT_EQ(find_spec(reg, "app.market.purchase.retrieve")->confirmation,
                  ZCL_COMMAND_CONFIRM_NONE);
        const struct zcl_command_spec *purchase_status =
            find_spec(reg, "app.market.purchase.status");
        const struct zcl_command_spec *purchase_guide =
            find_spec(reg, "app.market.purchase.guide");
        ASSERT(purchase_guide != NULL);
        ASSERT_EQ(purchase_guide->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(purchase_guide->effect, ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ(purchase_guide->authority, ZCL_COMMAND_AUTH_PUBLIC);
        ASSERT(purchase_guide->handler ==
               zcl_native_handle_market_purchase_guide);
        ASSERT(purchase_status != NULL);
        ASSERT_EQ(purchase_status->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(purchase_status->effect, ZCL_COMMAND_EFFECT_READ);
        ASSERT_EQ(purchase_status->authority, ZCL_COMMAND_AUTH_OWNER);
        ASSERT(purchase_status->handler ==
               zcl_native_handle_market_purchase_status);
        const struct zcl_command_spec *market_offer =
            find_spec(reg, "app.market.offer");
        ASSERT(market_offer != NULL);
        ASSERT_EQ(market_offer->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(market_offer->confirmation, ZCL_COMMAND_CONFIRM_PLAN_COMMIT);
        ASSERT(market_offer->handler == zcl_native_handle_market_offer);

        const struct zcl_command_spec *named_message =
            find_spec(reg, "app.messaging.send-named");
        ASSERT(named_message != NULL);
        ASSERT_EQ(named_message->availability, ZCL_COMMAND_READY);
        ASSERT(named_message->handler == zcl_native_handle_message_send_named);
        ASSERT_EQ(named_message->confirmation, ZCL_COMMAND_CONFIRM_PLAN_COMMIT);

        /* Still-closed surface: PLANNED, no handler, honest reason, blocks
         * with exit 3 rather than reporting work the node never performs. */
        const char *writes[] = {
            "app.market.buy",
        };
        char out[ZCL_COMMAND_RESULT_BUDGET + 1];
        for (size_t i = 0; i < sizeof(writes) / sizeof(writes[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, writes[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_PLANNED);
            ASSERT(s->handler == NULL);
            ASSERT(s->availability_reason && s->availability_reason[0]);
            ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_MUTATE);
            /* The reason must name what is missing, not restate the status:
             * a bare "not implemented"/"follow-up wave" placeholder is the
             * exact dishonesty this leaf population was cleaned of. */
            ASSERT(strstr(s->availability_reason, "needs ") != NULL);
            ASSERT(strlen(s->availability_reason) > 120);
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
            ASSERT(exec_leaf(reg, s, out, sizeof(out), &code));
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_BLOCKED);
            ASSERT(strstr(out, "COMMAND_PLANNED") != NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Each operator rollup dashboard is a READY read leaf under ops.debug.dash,
 * dispatched through a body function rather than an RPC-shape binding. */
static int test_ops_dash_dashboards_ported(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("ops.debug.dash operator dashboards are bridged READY leaves") {
        const char *leaves[] = {
            "ops.debug.dash.kpi",
            "ops.debug.dash.snapshot",
            "ops.debug.dash.summary",
            "ops.debug.dash.milestone",
            "ops.debug.dash.mirror",
            "ops.debug.dash.selfheal",
        };
        const struct zcl_command_spec *branch =
            find_spec(reg, "ops.debug.dash");
        ASSERT(branch != NULL);
        ASSERT_EQ(branch->mode, ZCL_COMMAND_MODE_BRANCH);
        ASSERT_STR_EQ(branch->parent, "ops.debug");
        for (size_t i = 0; i < sizeof(leaves) / sizeof(leaves[0]); i++) {
            const struct zcl_command_spec *s = find_spec(reg, leaves[i]);
            ASSERT(s != NULL);
            ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
            ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_READ);
            ASSERT_STR_EQ(s->parent, "ops.debug.dash");
            ASSERT(s->handler == zcl_native_bridge_command);
            /* body-backed composition, never an RPC-shape binding */
            ASSERT(zcl_native_bridge_body_for_path(leaves[i]) != NULL);
            ASSERT(zcl_native_bridge_rpc_for_path(leaves[i]) == NULL);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* engine/composition/src/command_catalog.c also builds a SECOND, parallel stringizing
 * expansion of the same .def catalogs — zcl_command_handler_index()
 * (config/command_handler_index.h). Its size must match the number of
 * catalog leaves that actually bind a handler (every such leaf produces
 * exactly one index entry, by construction), and a known handler name must
 * resolve to its command path. */
static int test_handler_index_matches_catalog(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_handler_index *idx = zcl_command_handler_index();
    TEST("handler index size matches bound-handler leaf count") {
        ASSERT(idx != NULL);
        ASSERT(idx->entries != NULL || idx->count == 0);
        size_t bound = 0;
        for (size_t i = 0; i < reg->count; i++)
            if (reg->commands[i].handler != NULL)
                bound++;
        ASSERT(idx->count == bound);
        PASS();
    } _test_next:;
    return failures;
}

static int test_handler_index_known_symbol_maps_to_path(void)
{
    int failures = 0;
    const struct zcl_command_handler_index *idx = zcl_command_handler_index();
    TEST("a known handler name maps to its command path") {
        bool found = false;
        for (size_t i = 0; i < idx->count; i++) {
            if (strcmp(idx->entries[i].handler_name,
                      "zcl_native_handle_code_sym") != 0)
                continue;
            ASSERT_STR_EQ(idx->entries[i].path, "code.sym");
            found = true;
        }
        ASSERT(found);
        PASS();
    } _test_next:;
    return failures;
}

/* ops.statecatalog reports every dumpstate subsystem name in the registry.
 * Driven through the registry path so input_validate is exercised. */
static int test_ops_statecatalog_matches_registry(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    /* Deliberately larger than the leaf's declared budget so the assert
     * below proves the response fits the BUDGET, not merely the buffer.
     * The argv path serves this leaf out of ZCL_COMMAND_LIST_BUDGET + 1,
     * so anything over that would fail RESPONSE_BUDGET_EXCEEDED there. */
    static char out[131072];
    struct zcl_command_context ctx = {
        .registry = reg, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };

    TEST("ops.statecatalog names every diagnostics-registry subsystem") {
        const struct zcl_command_spec *s = find_spec(reg, "ops.statecatalog");
        ASSERT(s != NULL);
        ASSERT_EQ(s->availability, ZCL_COMMAND_READY);
        ASSERT_EQ(s->effect, ZCL_COMMAND_EFFECT_READ);

        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        size_t n = zcl_command_registry_execute_json(
            reg, s, &ctx, &input, false, "ops.statecatalog", "normal", 0, 0,
            NULL, out, sizeof(out), &code);
        json_free(&input);
        ASSERT(n > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        /* Fits its own declared budget: a truncated catalog would read as
         * "that subsystem does not exist", which is worse than an error. */
        ASSERT(n <= ZCL_COMMAND_LIST_BUDGET);

        struct json_value env;
        ASSERT(json_read(&env, out, n));
        const struct json_value *data = json_get(&env, "data");
        ASSERT(data != NULL && data->type == JSON_OBJ);
        const struct json_value *names = json_get(data, "names");
        ASSERT(names != NULL && names->type == JSON_ARR);

        size_t registry_count = diagnostics_dumper_count();
        ASSERT(registry_count > 0);
        ASSERT(json_size(names) == registry_count);
        ASSERT(json_get_int(json_get(data, "count")) ==
               (int64_t)registry_count);
        /* Node-free by construction — the registry is compiled in, so
         * this leaf must never be the one that needs a running node. */
        ASSERT(json_get_bool(json_get(data, "node_free")));

        /* Every registry row appears by name. Not count==count. */
        for (size_t i = 0; i < registry_count; i++) {
            const struct diagnostics_dump_entry *e = diagnostics_dumper_at(i);
            ASSERT(e != NULL && e->name != NULL);
            bool found = false;
            for (size_t j = 0; j < json_size(names) && !found; j++) {
                const char *got = json_get_str(json_at(names, j));
                found = got && strcmp(got, e->name) == 0;
            }
            ASSERT(found);
        }
        json_free(&env);
        PASS();
    } _test_next:;
    return failures;
}

/* The paged half: `subsystem=` returns one full descriptor, an unknown
 * name fails closed with a next action, and walking the pages visits
 * every entry exactly once (so paging can never hide a subsystem the
 * `names` list promised). */
static int test_ops_statecatalog_paging_and_lookup(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    static char out[131072];
    struct zcl_command_context ctx = {
        .registry = reg, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    const struct zcl_command_spec *s = find_spec(reg, "ops.statecatalog");

    TEST("ops.statecatalog resolves one subsystem and refuses an unknown") {
        ASSERT(s != NULL);
        const struct diagnostics_dump_entry *first = diagnostics_dumper_at(0);
        ASSERT(first != NULL);

        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "subsystem", first->name);
        enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
        size_t n = zcl_command_registry_execute_json(
            reg, s, &ctx, &input, false, "ops.statecatalog", "normal", 0, 0,
            NULL, out, sizeof(out), &code);
        json_free(&input);
        ASSERT(n > 0);
        ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
        struct json_value env;
        ASSERT(json_read(&env, out, n));
        const struct json_value *one =
            json_get(json_get(&env, "data"), "subsystem");
        ASSERT(one != NULL && one->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(one, "name")), first->name);
        /* The full descriptor, not a trimmed row — owner_file is the
         * field that makes the catalog worth reading. */
        ASSERT_STR_EQ(json_get_str(json_get(one, "owner_file")),
                      first->owner_file);
        json_free(&env);

        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_str(&input, "subsystem", "no_such_subsystem_xyz");
        code = ZCL_COMMAND_EXIT_OK;
        n = zcl_command_registry_execute_json(
            reg, s, &ctx, &input, false, "ops.statecatalog", "normal", 0, 0,
            NULL, out, sizeof(out), &code);
        json_free(&input);
        ASSERT(n > 0);
        ASSERT(code != ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(out, "UNKNOWN_SUBSYSTEM") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ops_statecatalog_paging_covers_all(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    static char out[131072];
    struct zcl_command_context ctx = {
        .registry = reg, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    const struct zcl_command_spec *s = find_spec(reg, "ops.statecatalog");

    TEST("ops.statecatalog paging visits every entry exactly once") {
        ASSERT(s != NULL);
        size_t registry_count = diagnostics_dumper_count();
        /* The leaf clamps `limit` to its own max (8); asking for exactly
         * that keeps the absolute-index check below honest. Walking EVERY
         * page also proves no window of descriptors blows the leaf budget:
         * the largest catalog entries are ~1.3 KB and a page must still
         * serialize inside ZCL_COMMAND_LIST_BUDGET. */
        const int64_t page_size = 5;
        size_t seen = 0;
        for (int64_t page = 0; page * page_size < (int64_t)registry_count;
             page++) {
            struct json_value input;
            json_init(&input);
            json_set_object(&input);
            (void)json_push_kv_int(&input, "limit", page_size);
            (void)json_push_kv_int(&input, "page", page);
            enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
            size_t n = zcl_command_registry_execute_json(
                reg, s, &ctx, &input, false, "ops.statecatalog", "normal", 0,
                0, NULL, out, sizeof(out), &code);
            json_free(&input);
            ASSERT(n > 0);
            ASSERT_EQ(code, ZCL_COMMAND_EXIT_OK);
            ASSERT(n <= ZCL_COMMAND_LIST_BUDGET);
            struct json_value env;
            ASSERT(json_read(&env, out, n));
            const struct json_value *rows =
                json_get(json_get(&env, "data"), "subsystems");
            ASSERT(rows != NULL && rows->type == JSON_ARR);
            /* Each row must be the registry entry at its absolute index —
             * proves the page window, not just the row count. */
            for (size_t k = 0; k < json_size(rows); k++) {
                size_t abs = (size_t)(page * page_size) + k;
                const struct diagnostics_dump_entry *e =
                    diagnostics_dumper_at(abs);
                ASSERT(e != NULL);
                ASSERT_STR_EQ(json_get_str(json_get(json_at(rows, k), "name")),
                              e->name);
            }
            seen += json_size(rows);
            json_free(&env);
        }
        ASSERT(seen == registry_count);
        PASS();
    } _test_next:;
    return failures;
}

/* Run ops.statecatalog with limit/page and parse the envelope's data. */
static bool statecatalog_page_fixture(const struct zcl_command_registry *reg,
                                      const struct zcl_command_spec *s,
                                      int64_t limit, int64_t page,
                                      struct json_value *env)
{
    static char out[131072];
    struct zcl_command_context ctx = {
        .registry = reg, .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    (void)json_push_kv_int(&input, "limit", limit);
    (void)json_push_kv_int(&input, "page", page);
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    size_t n = zcl_command_registry_execute_json(
        reg, s, &ctx, &input, false, "ops.statecatalog", "normal", 0, 0,
        NULL, out, sizeof(out), &code);
    json_free(&input);
    return n > 0 && code == ZCL_COMMAND_EXIT_OK && json_read(env, out, n);
}

/* A page at or beyond `pages` is an empty well-formed page (page echoed,
 * pages unchanged, has_more false) and must never multiply page by the
 * page size unbounded. */
static int test_ops_statecatalog_page_bounds(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *s = find_spec(reg, "ops.statecatalog");

    TEST("ops.statecatalog bounds page without signed overflow") {
        ASSERT(s != NULL);
        const int64_t limit = 5;
        int64_t total = (int64_t)diagnostics_dumper_count();
        int64_t pages = (total + limit - 1) / limit;
        ASSERT(pages > 1);
        const int64_t max_page = 1000000; /* typed input range */
        const int64_t cases[] = { 0, pages - 1, pages, max_page };
        for (size_t c = 0; c < 4; c++) {
            struct json_value env;
            ASSERT(statecatalog_page_fixture(reg, s, limit, cases[c], &env));
            const struct json_value *d = json_get(&env, "data");
            const struct json_value *rows = json_get(d, "subsystems");
            ASSERT(rows != NULL && rows->type == JSON_ARR);
            ASSERT_EQ(json_get_int(json_get(d, "page")), cases[c]);
            ASSERT_EQ(json_get_int(json_get(d, "pages")), pages);
            bool in_range = cases[c] < pages;
            int64_t want_rows = in_range
                ? (cases[c] == pages - 1 ? total - cases[c] * limit : limit)
                : 0;
            ASSERT_EQ((int64_t)json_size(rows), want_rows);
            const struct json_value *hm = json_get(d, "has_more");
            ASSERT(hm != NULL && hm->type == JSON_BOOL);
            ASSERT_EQ((int)json_get_bool(hm), (int)(cases[c] < pages - 1));
            json_free(&env);
        }
        /* A page past the typed range never reaches the handler: the shared
         * dispatch refuses it. */
        struct json_value refused;
        ASSERT(!statecatalog_page_fixture(reg, s, limit, INT64_MAX, &refused));
        /* Largest admitted page with the largest limit: the page multiply
         * stays bounded here too. */
        struct json_value env;
        ASSERT(statecatalog_page_fixture(reg, s, 1000000, max_page, &env));
        const struct json_value *d = json_get(&env, "data");
        ASSERT_EQ(json_get_int(json_get(d, "page")), max_page);
        ASSERT_EQ((int64_t)json_size(json_get(d, "subsystems")), 0);
        ASSERT_EQ((int)json_get_bool(json_get(d, "has_more")), 0);
        json_free(&env);
        PASS();
    } _test_next:;
    return failures;
}

static bool data_budget_called, data_budget_seen;
static size_t data_budget_value;

static void data_budget_handler(const struct zcl_command_request *request,
                                 struct zcl_command_reply *reply)
{
    data_budget_called = true;
    data_budget_seen = request->success_data_budget_provided;
    data_budget_value = request->success_data_budget;
    /* {"fill":""} is eleven bytes, including its empty string. */
    if (!data_budget_seen || data_budget_value < 11 || data_budget_value > 8192) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_FAILED, "NO_DATA_ROOM", "prepare", false, false,
            "no serialized data fits", "fixture.budget");
        return;
    }
    char fill[8193];
    memset(fill, 'x', data_budget_value - 11);
    fill[data_budget_value - 11] = '\0';
    if (!json_push_kv_str(&reply->data, "fill", fill))
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_FAILED, "ALLOCATION_FAILED", "prepare", false, false,
            "cannot construct the fixture data", "fixture.budget");
}

static bool data_budget_result(const struct json_value *envelope, size_t n,
                                size_t cap, enum zcl_command_exit rc,
                                bool fault)
{
    if (fault) {
        const char *code = json_get_str(json_get(json_get(envelope, "error"), "code"));
        return !data_budget_called && code && !strcmp(code, "RESPONSE_PROJECTION_FAILED");
    }
    if (cap == 256)
        return data_budget_called && data_budget_seen && data_budget_value == 0 &&
            n == 0 && rc == ZCL_COMMAND_EXIT_INTERNAL;
    const struct json_value *data = json_get(envelope, "data");
    return data_budget_called && data_budget_seen && rc == ZCL_COMMAND_EXIT_OK &&
        json_write(data, NULL, 0) == data_budget_value && n > cap - 64;
}

static bool data_budget_case(const struct zcl_command_spec *base,
                              size_t budget, bool alias, bool fault)
{
    struct zcl_command_spec spec = *base;
    spec.path = "fixture.budget";
    spec.output_schema = "zcl.fixture_\"budget.v1";
    spec.input_schema = NULL;
    spec.budget_bytes = 8192;
    spec.handler = data_budget_handler;
    struct zcl_command_registry registry = {.commands = &spec, .count = 1};
    /* Error replies resolve their real discover.describe continuation. */
    struct zcl_command_context context = {.registry = zcl_command_catalog(),
        .granted_capabilities = ~(uint64_t)0, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input, envelope;
    json_init(&input); json_set_object(&input);
    json_init(&envelope);
    data_budget_called = data_budget_seen = false;
    data_budget_value = 0;
    size_t before = json_test_live_blocks();
    if (fault) zcl_alloc_fault_fail_nth("json_set_str", 1);
    char wire[8193];
    enum zcl_command_exit rc;
    size_t n = zcl_command_registry_execute_json(&registry, &spec, &context,
        &input, alias, "budget-alias", "full", budget, 0, NULL, wire, sizeof(wire), &rc);
    zcl_alloc_fault_clear();
    bool ok = json_test_live_blocks() == before;
    size_t cap = budget < 8192 ? budget : 8192;
    ok = ok && n <= cap && (n == 0 || json_read(&envelope, wire, n));
    ok = ok && data_budget_result(&envelope, n, cap, rc, fault);
    if (!ok)
        fprintf(stderr, "data budget case: cap=%zu alias=%d fault=%d bytes=%zu "
            "exit=%d called=%d provided=%d usable=%zu live_before=%zu live_now=%zu\n",
            cap, alias, fault, n, rc, data_budget_called, data_budget_seen,
            data_budget_value, before, json_test_live_blocks());
    json_free(&envelope);
    json_free(&input);
    return ok;
}

static bool data_budget_fill(struct zcl_command_reply *reply, size_t length)
{
    char fill[8193];
    if (length >= sizeof(fill)) return false;
    memset(fill, 'x', length); fill[length] = '\0';
    json_free(&reply->data); json_init(&reply->data); json_set_object(&reply->data);
    return json_push_kv_str(&reply->data, "fill", fill);
}

static bool data_budget_boundary(const struct zcl_command_spec *spec,
    const struct zcl_command_budget_fixture *fixture, struct zcl_command_reply *reply,
    size_t usable, size_t first_bytes)
{
    char wire[8193];
    size_t cap = fixture->budget_bytes < 8192 ? fixture->budget_bytes : 8192;
    size_t fill = usable - 11 + cap - first_bytes;
    size_t observed = 0, allowance = 0;
    bool ok = data_budget_fill(reply, fill) &&
        zcl_command_registry_test_success_budget(spec, reply, fixture,
            &allowance, wire, sizeof(wire), &observed) && observed == cap;
    ok = ok && data_budget_fill(reply, fill + 1) &&
        zcl_command_registry_test_success_budget(spec, reply, fixture,
            &allowance, wire, sizeof(wire), &observed) && observed == 0;
    return ok;
}

/* Synthetic policy evidence tests serialization, not policy authorization. */
static bool data_budget_synthetic(const struct zcl_command_spec *base,
                                   bool presented, bool alias, size_t cap)
{
    struct zcl_command_spec spec = *base;
    spec.output_schema = "zcl.fixture_\"budget.v1";
    spec.budget_bytes = 8192;
    struct zcl_command_budget_fixture fixture = {.authority_evidence = "session:\"\\\n\303\251",
        .debited_zat = INT64_MAX, .remaining_zat = INT64_MAX, .elapsed_us = INT64_MAX,
        .budget_bytes = cap, .presented = presented, .alias = alias};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, spec.output_schema);
    size_t usable = 0, n = 0;
    char wire[8193];
    bool ok = zcl_command_registry_test_success_budget(&spec, &reply, &fixture,
        &usable, wire, sizeof(wire), &n) && usable > 11;
    if (ok) ok = data_budget_fill(&reply, usable - 11) &&
        zcl_command_registry_test_success_budget(&spec, &reply, &fixture,
            &usable, wire, sizeof(wire), &n) && n > 0 && n <= cap;
    struct json_value envelope;
    json_init(&envelope);
    if (ok) ok = json_read(&envelope, wire, n);
    const char *session = json_get_str(json_get(json_get(&envelope, "authority"), "agent_session"));
    const char *expected = presented ? fixture.authority_evidence : "none (local operator)";
    ok = ok && session && !strcmp(session, expected) &&
        json_get_int(json_get(&envelope, "elapsed_us")) == INT64_MAX &&
        json_write(json_get(&envelope, "data"), NULL, 0) == usable;
    if (ok) ok = data_budget_boundary(&spec, &fixture, &reply, usable, n);
    json_free(&envelope);
    zcl_command_reply_free(&reply);
    return ok;
}

static int test_success_data_budget(void)
{
    int failures = 0;
    TEST("registry: measured success-data allowance bounds aliases, escaped schema, "
         "caller/spec caps, zero room and allocation refusal") {
        const struct zcl_command_spec *base = find_spec(zcl_command_catalog(), "discover.help");
        ASSERT(base);
        const size_t caps[] = {8192, 4096, 256, 16384};
        for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
            ASSERT(data_budget_case(base, caps[i], false, false));
            ASSERT(data_budget_case(base, caps[i], true, false));
        }
        ASSERT(data_budget_case(base, 8192, false, true));
        ASSERT(data_budget_synthetic(base, false, false, 8192));
        ASSERT(data_budget_synthetic(base, true, false, 8192));
        ASSERT(data_budget_synthetic(base, true, true, 4096));
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    return failures;
}

/* '-' and '_' are one character inside a command word. An exact spelling
 * wins; a folded hit resolves to the canonical spec and reports as an alias
 * so callers print the canonical path. Dots and word breaks stay exact. */
static int test_separator_fold_find(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("find folds - and _ inside a segment, exact spelling first") {
        bool alias = true;
        const struct zcl_command_spec *exact =
            zcl_command_registry_find(reg, "dev.land.check_offer", &alias);
        ASSERT(exact != NULL);
        ASSERT(!alias);
        const struct zcl_command_spec *folded =
            zcl_command_registry_find(reg, "dev.land.check-offer", &alias);
        ASSERT(folded == exact);
        ASSERT(alias);
        const struct zcl_command_spec *other =
            zcl_command_registry_find(reg, "app.names.set_record", &alias);
        ASSERT(other != NULL);
        ASSERT_STR_EQ(other->path, "app.names.set-record");
        ASSERT(alias);
        ASSERT(zcl_command_registry_find(reg, "app.names.set-record",
                                         &alias) == other);
        ASSERT(!alias);
        ASSERT(zcl_command_registry_find(reg, "dev.land.checkoffer", NULL) ==
               NULL);
        ASSERT(zcl_command_registry_find(reg, "dev-land.check_offer", NULL) ==
               NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_resolve(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("resolve_words reaches a folded word and names the invoked spelling") {
        const char *words[] = { "dev", "land", "check-offer" };
        size_t consumed = 0;
        bool alias = false;
        char invoked[ZCL_COMMAND_MAX_PATH];
        const struct zcl_command_spec *s = zcl_command_registry_resolve_words(
            reg, words, 3, &consumed, &alias, invoked, sizeof(invoked));
        ASSERT(s != NULL);
        ASSERT_STR_EQ(s->path, "dev.land.check_offer");
        ASSERT_EQ(consumed, (size_t)3);
        ASSERT(alias);
        ASSERT_STR_EQ(invoked, "dev.land.check-offer");
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_input_key(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("a folded input key resolves to the declared spelling") {
        const struct zcl_command_spec *s = find_spec(reg, "dev.train.keep");
        ASSERT(s != NULL);
        char key[64];
        ASSERT(zcl_command_registry_input_key_canonical(s, "dry-run", key,
                                                        sizeof(key)));
        ASSERT_STR_EQ(key, "dry_run");
        ASSERT(zcl_command_registry_input_key_canonical(s, "dry_run", key,
                                                        sizeof(key)));
        ASSERT_STR_EQ(key, "dry_run");
        ASSERT(!zcl_command_registry_input_key_canonical(s, "dryrun", key,
                                                         sizeof(key)));
        ASSERT(!zcl_command_registry_input_key_canonical(s, "dry-run", key, 3));
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_collision_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[3];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].path = "x.a-b";
    specs[2] = specs[1];
    specs[2].path = "x.a_b";
    reg.count = 3;
    TEST("validate refuses sibling paths that differ only by - vs _") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "differs only by - vs _") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_distinct_ok(void)
{
    int failures = 0;
    struct zcl_command_spec specs[3];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].path = "x.a-b";
    specs[2] = specs[1];
    specs[2].path = "x.ab";
    reg.count = 3;
    TEST("validate accepts paths that differ in more than the separator") {
        ASSERT(zcl_command_registry_validate(&reg, why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_keys_refused(void)
{
    int failures = 0;
    struct zcl_command_spec specs[3];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    char why[128] = { 0 };
    specs[1].traits = 0;
    specs[1].path = "x.a-b";
    specs[2] = specs[1];
    reg.count = 3;
    specs[2].path = "x.c";
    specs[1].input_keys = "dry_run,x,dry-run";
    TEST("validate refuses input keys that differ only by - vs _") {
        ASSERT(!zcl_command_registry_validate(&reg, why, sizeof(why)));
        ASSERT(strstr(why, "input keys of x.a-b differ only by") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* An alias takes part in the fold: two commands whose aliases (or an alias
 * and a path) differ only by - vs _ would both match one input and the first
 * row would win silently. A command may list its own name in a second
 * spelling. Returns validate's verdict for two sibling leaves under x. */
static bool fold_alias_registry_ok(const char *path1, const char *aliases1,
                                   const char *path2, const char *aliases2,
                                   char *why, size_t why_size)
{
    struct zcl_command_spec specs[3];
    struct zcl_command_registry reg = test_unknown_trait_bit_registry(specs);
    specs[1].traits = 0;
    specs[1].path = path1;
    specs[1].aliases = aliases1;
    specs[2] = specs[1];
    specs[2].path = path2;
    specs[2].aliases = aliases2;
    reg.count = 3;
    return zcl_command_registry_validate(&reg, why, why_size);
}

static int test_separator_fold_aliases_refused(void)
{
    int failures = 0;
    char why[160] = { 0 };
    TEST("validate refuses aliases of two commands that differ only by - vs _") {
        ASSERT(!fold_alias_registry_ok("x.a", "x.q-y_z", "x.c", "x.q_y-z", why,
                                       sizeof(why)));
        ASSERT(strstr(why, "alias x.q_y-z of x.c differs only by - vs _") !=
               NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_alias_onto_path_refused(void)
{
    int failures = 0;
    char why[160] = { 0 };
    TEST("validate refuses an alias that folds onto another command's path") {
        ASSERT(!fold_alias_registry_ok("x.a-b", "", "x.c", "x.a_b", why,
                                       sizeof(why)));
        ASSERT(strstr(why, "alias x.a_b of x.c differs only by - vs _") !=
               NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_separator_fold_own_spellings_ok(void)
{
    int failures = 0;
    char why[160] = { 0 };
    TEST("validate accepts one command listing its own name in two spellings") {
        ASSERT(fold_alias_registry_ok("x.a-b", "x.a_b,x.m-n,x.m_n", "x.c", "",
                                      why, sizeof(why)));
        PASS();
    } _test_next:;
    return failures;
}
/* The in-code exemption for rows that declare both spellings of one key
 * (their handlers read both from unfolded JSON input) must stay in step with
 * the rows: a row that drops a spelling no longer needs the exemption. */
static int test_separator_fold_legacy_rows_still_need_it(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("the two exempt rows still declare both spellings of one key") {
        const struct zcl_command_spec *invite =
            find_spec(reg, "zses.invite.create");
        const struct zcl_command_spec *select =
            find_spec(reg, "dev.proof.select");
        ASSERT(invite != NULL && select != NULL);
        ASSERT(strstr(invite->input_keys, "capability_tag") != NULL);
        ASSERT(strstr(invite->input_keys, "capability-tag") != NULL);
        ASSERT(strstr(select->input_keys, "route_only") != NULL);
        ASSERT(strstr(select->input_keys, "route-only") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* The opt-in compact envelope (Z23_OUTPUT=compact): the default wire is
 * untouched, the compact wire keeps identity, data_schema and data, and drops
 * timing, an exempt authority block, an empty next and next reasons. The size
 * bound is pinned so the envelope cannot silently grow back. */
static size_t envelope_wire_for(const char *mode, bool with_next, char *wire, size_t cap)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, "code.guide", NULL);
    struct zcl_command_reply reply;
    size_t n = 0;
    if (mode) setenv("Z23_OUTPUT", mode, 1);
    else unsetenv("Z23_OUTPUT");
    if (spec) {
        zcl_command_reply_init(&reply, "zcl.test.envelope.v1");
        bool ok = json_push_kv_str(&reply.data, "k", "v") &&
            (!with_next || zcl_command_reply_add_next(&reply, "discover.help", "{}",
                                                      "a long reason that compact drops"));
        if (ok) n = zcl_command_registry_test_reply_wire(reg, spec, &reply, wire, cap);
        zcl_command_reply_free(&reply);
    }
    unsetenv("Z23_OUTPUT");
    return n;
}

static int test_compact_envelope_opt_in(void)
{
    int failures = 0;
    TEST("Z23_OUTPUT=compact omits timing, exempt authority and empty next; default and other values are byte-identical") {
        char plain[2048], other[2048], compact[2048], with_next[2048];
        size_t p = envelope_wire_for(NULL, false, plain, sizeof(plain));
        size_t o = envelope_wire_for("verbose", false, other, sizeof(other));
        size_t c = envelope_wire_for("compact", false, compact, sizeof(compact));
        size_t cn = envelope_wire_for("compact", true, with_next, sizeof(with_next));
        ASSERT(p > 0 && c > 0 && cn > 0);
        ASSERT_EQ((int64_t)o, (int64_t)p);
        ASSERT_STR_EQ(other, plain);
        ASSERT(strstr(plain, "\"elapsed_us\"") && strstr(plain, "\"authority\"") &&
               strstr(plain, "\"budget_exceeded\"") && strstr(plain, "\"next\":[]"));
        ASSERT(!strstr(compact, "elapsed") && !strstr(compact, "authority") &&
               !strstr(compact, "budget") && !strstr(compact, "\"next\""));
        ASSERT(strstr(compact, "\"schema\":\"zcl.result.v1\"") && strstr(compact, "\"ok\":true") &&
               strstr(compact, "\"status\":\"passed\"") && strstr(compact, "\"request_id\"") &&
               strstr(compact, "\"data_schema\":\"zcl.test.envelope.v1\"") &&
               strstr(compact, "\"data\":{\"k\":\"v\"}"));
        /* Pinned: the compact envelope of a one-field answer stays under 190
         * bytes and saves at least 100 bytes against the default. */
        ASSERT(c < 190);
        ASSERT(c + 100 <= p);
        ASSERT(strstr(with_next, "\"next\":[{\"command\":\"discover.help\",\"input\":{}}]") != NULL);
        ASSERT(strstr(with_next, "reason") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool discover_onboard_wire(const struct zcl_command_registry *reg,
                                  const char *path, char *packet, size_t cap)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, path, NULL);
    char wire[2048];
    enum zcl_command_exit code;
    if (!spec || !exec_leaf(reg, spec, wire, sizeof(wire), &code) ||
        code != ZCL_COMMAND_EXIT_OK)
        return false;
    struct json_value result;
    if (!json_read(&result, wire, strlen(wire))) {
        json_free(&result);
        return false;
    }
    const struct json_value *data = json_get(&result, "data");
    size_t n = data && json_get_bool(json_get(&result, "ok"))
        ? json_write(data, packet, cap) : 0;
    json_free(&result);
    return n > 0 && n < cap;
}

static int test_discover_onboard(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("discover onboarding is compact and deterministic without a node") {
        const struct zcl_command_spec *spec = find_spec(reg, "discover.onboard");
        ASSERT(spec != NULL);
        bool alias = false;
        ASSERT(zcl_command_registry_find(reg, "onboard", &alias) == spec && alias);
        ASSERT(zcl_native_command_is_root("onboard"));
        ASSERT_EQ(spec->scope, ZCL_COMMAND_SCOPE_LOCAL);
        ASSERT_EQ(spec->authority, ZCL_COMMAND_AUTH_PUBLIC);
        ASSERT_EQ(spec->latency, ZCL_COMMAND_LATENCY_INSTANT);
        ASSERT_EQ(spec->cost, ZCL_COMMAND_COST_TINY);
        ASSERT_EQ(spec->budget_bytes, 0);
        ASSERT(strcmp(spec->output_schema, "zcl.discover.onboard.v1") == 0);
        char first[2048], again[2048];
        ASSERT(discover_onboard_wire(reg, spec->path, first, sizeof(first)));
        ASSERT(discover_onboard_wire(reg, spec->path, again, sizeof(again)));
        ASSERT(strcmp(first, again) == 0);
        ASSERT(discover_onboard_wire(reg, "onboard", again, sizeof(again)));
        ASSERT(strcmp(first, again) == 0);
        const char *required[] = {
            "\"schema\":\"zcl.discover.onboard.v1\"", "\"product\":\"z23\"",
            "Claude Code", "Codex", "Grok", "Kimi",
            "\"id\":\"apps\"", "app.library", "Sky Combat", "My Apps", "without a node",
            "\"id\":\"mesh\"", "ops.mesh.pair.invite", "ops.mesh.pair.join", "ops.mesh.machines",
            "\"id\":\"lab\"", "lab.run", "inline source",
            "\"id\":\"node\"", "core.status.brief", "ZClassic",
            "\"discovery\":[", "discover.help", "discover.search", "discover.describe",
            "discover.schema", "discover.validate", "code.guide",
            "\"safety\":[", "operator consent", "preview, keep, or share",
            "confined C23", "no remote shell", "explicit owner authorization",
            "spending, key export, or destructive node changes",
        };
        for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++)
            ASSERT(strstr(first, required[i]) != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool discover_doctor_wire(const struct zcl_command_registry *reg,
                                 const char *path, char *wire, size_t cap)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, path, NULL);
    enum zcl_command_exit code;
    return spec && exec_leaf(reg, spec, wire, cap, &code) &&
           code == ZCL_COMMAND_EXIT_OK;
}

static bool discover_doctor_check(const struct json_value *result, size_t i,
                                  const char *id, const char *status, bool needs_fix)
{
    const struct json_value *data = json_get(result, "data");
    const struct json_value *check = json_at(json_get(data, "checks"), i);
    const char *actual_id = json_get_str(json_get(check, "id"));
    const char *actual_status = json_get_str(json_get(check, "status"));
    const char *fix = json_get_str(json_get(check, "fix"));
    return actual_id && strcmp(actual_id, id) == 0 && actual_status &&
           (!status || strcmp(actual_status, status) == 0) &&
           fix && (!needs_fix || *fix);
}

static int test_discover_doctor(void)
{
    int failures = 0;
    struct json_value result = {0};
    const struct zcl_command_registry *reg = zcl_command_catalog();
    TEST("offline doctor and its alias report five host checks and render a checklist") {
        const struct zcl_command_spec *spec = find_spec(reg, "discover.doctor");
        bool alias = false;
        ASSERT(spec && zcl_command_registry_find(reg, "doctor", &alias) == spec && alias);
        ASSERT(zcl_native_command_is_root("doctor"));
        ASSERT_EQ(spec->scope, ZCL_COMMAND_SCOPE_LOCAL);
        ASSERT_EQ(spec->authority, ZCL_COMMAND_AUTH_PUBLIC);
        ASSERT_EQ(spec->latency, ZCL_COMMAND_LATENCY_INSTANT);
        ASSERT_EQ(spec->cost, ZCL_COMMAND_COST_TINY);
        const char *paths[] = {"discover.doctor", "doctor"};
        const char *ids[] = {"platform", "path", "c23_compiler", "confined_build", "gui_session"};
        const char *confined = app_build_make_confinable() ? "ok" : "unsupported";
        char wire[3072], human[3072];
        struct zcl_cli_render_env env = {.human = true, .width = 100};
        for (size_t j = 0; j < sizeof(paths) / sizeof(paths[0]); j++) {
            ASSERT(discover_doctor_wire(reg, paths[j], wire, sizeof(wire)));
            ASSERT(json_read(&result, wire, strlen(wire)));
            ASSERT(json_get_bool(json_get(&result, "ok")));
            const char *schema = json_get_str(json_get(&result, "data_schema"));
            ASSERT(schema && strcmp(schema, "zcl.discover.doctor.v1") == 0);
            const struct json_value *data = json_get(&result, "data");
            ASSERT_EQ(json_size(json_get(data, "checks")), 5);
            for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++)
                ASSERT(discover_doctor_check(&result, i, ids[i], NULL, false));
            ASSERT(discover_doctor_check(&result, 3, "confined_build", confined, false));
            const struct json_value *summary = json_get(data, "summary");
            ASSERT_EQ(json_get_int(json_get(summary, "ok_count")) +
                      json_get_int(json_get(summary, "warn_count")) +
                      json_get_int(json_get(summary, "unsupported_count")), 5);
            ASSERT(zcl_cli_render_doc(wire, strlen(wire), spec->path,
                                      &env, human, sizeof(human)) > 0);
            ASSERT(strstr(human, "Z23 host readiness") && strstr(human, "z23 discover onboard"));
            for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++)
                ASSERT(strstr(human, ids[i]) != NULL);
            json_free(&result);
        }
        PASS();
    } _test_next:;
    json_free(&result);
    return failures;
}

static int test_discover_doctor_unavailable(void)
{
    int failures = 0;
    struct json_value result = {0};
    TEST("doctor warns on empty PATH and respects the lab confinement override") {
        const char *path = getenv("PATH");
        char *saved = path ? strdup(path) : NULL;
        ASSERT(!path || saved);
        bool emptied = setenv("PATH", "", 1) == 0;
        lab_test_force_sandbox_unavailable(true);
        char wire[3072];
        bool ran = emptied && discover_doctor_wire(zcl_command_catalog(),
                                                   "doctor", wire, sizeof(wire));
        lab_test_force_sandbox_unavailable(false);
        int restored = saved ? setenv("PATH", saved, 1) : unsetenv("PATH");
        free(saved);
        ASSERT_EQ(restored, 0);
        ASSERT(ran && json_read(&result, wire, strlen(wire)));
        ASSERT(discover_doctor_check(&result, 1, "path", "warn", true));
        ASSERT(discover_doctor_check(&result, 2, "c23_compiler", "warn", true));
        ASSERT(discover_doctor_check(&result, 3, "confined_build", "unsupported", true));
        ASSERT(strstr(wire, "CONFINEMENT_UNAVAILABLE") != NULL);
        ASSERT(!json_get_bool(json_get(json_get(json_get(&result, "data"), "summary"),
                                       "ready_for_lab")));
        PASS();
    } _test_next:;
    json_free(&result);
    return failures;
}

static bool discover_validate_case(const char *wire, const char *expected)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = find_spec(reg, "discover.validate");
    struct zcl_command_context ctx = {.registry = reg,
        .granted_capabilities = UINT64_MAX, .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input;
    json_init(&input);
    bool parsed = json_read(&input, wire, strlen(wire));
    char out[8192]; enum zcl_command_exit code;
    size_t n = parsed && spec ? zcl_command_registry_execute_json(reg, spec,
        &ctx, &input, false, spec->path, "normal", 0, 0, NULL, out,
        sizeof(out), &code) : 0;
    json_free(&input);
    return n && n < sizeof(out) && strstr(out, expected) != NULL;
}

#ifndef _WIN32
static int registry_capture_cli(const char *root, const char *const *args, int nargs,
                               const char *datadir, char *text, size_t cap)
{
    FILE *out = tmpfile();
    int saved = out ? dup(STDOUT_FILENO) : -1;
    if (saved < 0) { if (out) fclose(out); return -1; }
    fflush(stdout);
    if (dup2(fileno(out), STDOUT_FILENO) < 0) {
        close(saved); fclose(out); return -1;
    }
    int rc = zcl_native_command_main(root, args, nargs, datadir ? datadir : "",
                                     0, CHAIN_MAIN, datadir != NULL);
    fflush(stdout);
    bool restored = dup2(saved, STDOUT_FILENO) >= 0;
    close(saved);
    rewind(out);
    size_t n = fread(text, 1, cap - 1, out);
    bool ok = feof(out) && !ferror(out);
    text[n] = 0;
    bool closed = fclose(out) == 0;
    return restored && ok && closed ? rc : -1;
}

static bool discover_validate_cli(const char *input, int expected_rc, const char *expected)
{
    char flag[4096], text[8192];
    int written = snprintf(flag, sizeof(flag), "--input=%s", input);
    const char *args[] = {"validate", flag, "--json"};
    return written > 0 && (size_t)written < sizeof(flag) &&
        registry_capture_cli("discover", args, 3, NULL, text, sizeof(text)) == expected_rc &&
        strstr(text, expected);
}

static bool onboard_string_is(const struct json_value *value, const char *expected)
{
    const char *text = json_get_str(value);
    return text && strcmp(text, expected) == 0;
}

static bool gpu_field(const struct json_value *obj, const char *key, enum json_type type)
{
    const struct json_value *field = json_get(obj, key);
    return field && field->type == type;
}

static bool gpu_is_hardware(const struct json_value *row)
{
    const char *type = json_get_str(json_get(row, "device_type"));
    return type && (!strcmp(type, "integrated") || !strcmp(type, "discrete"));
}

static bool gpu_status_row(const struct json_value *row, size_t index)
{
    static const char *const ints[] = {
        "index", "vendor_id", "device_id", "api_version", "vram_bytes", "max_workgroup_x"
    };
    for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); ++i)
        if (!gpu_field(row, ints[i], JSON_INT))
            return false;
    return json_get_int(json_get(row, "index")) == (int64_t)index &&
           gpu_field(row, "device_name", JSON_STR) &&
           gpu_field(row, "device_type", JSON_STR) &&
           gpu_field(row, "vendor_name", JSON_STR) &&
           gpu_field(row, "supports_compute", JSON_BOOL) &&
           gpu_field(row, "hardware_verified", JSON_BOOL) &&
           !json_get_bool(json_get(row, "hardware_verified")) &&
           onboard_string_is(json_get(row, "evidence"), "enumerated");
}

static bool gpu_qualification_matches(const struct json_value *data,
                                      const struct json_value *row)
{
    static const char *const identity[] = {"device_type", "vendor_name", "device_name"};
    for (size_t i = 0; i < sizeof(identity) / sizeof(identity[0]); ++i)
        if (!onboard_string_is(json_get(data, identity[i]), json_get_str(json_get(row, identity[i]))))
            return false;
    bool ok = onboard_string_is(json_get(data, "qualify_status"), "ok");
    return gpu_field(data, "qualify_status", JSON_STR) &&
           gpu_field(data, "adapter_index", JSON_INT) &&
           json_get_int(json_get(data, "adapter_index")) == 0 &&
           gpu_field(data, "elapsed_us", JSON_INT) &&
           json_get_int(json_get(data, "elapsed_us")) >= 0 &&
           onboard_string_is(json_get(data, "evidence"), ok ? "compute_verified" : "enumerated") &&
           gpu_field(data, "hardware_verified", JSON_BOOL) &&
           json_get_bool(json_get(data, "hardware_verified")) == (ok && gpu_is_hardware(row));
}

static int test_gpu_cli(void)
{
    int failures = 0;
    struct json_value status = {0}, qualification = {0};
    char fixture[256] = {0}, datadir[320], text[B2_LATENCY_WIRE];
    TEST("ops.gpu separates discovery from live evidence without opening a datadir") {
        ASSERT(test_mkdtemp(fixture, sizeof(fixture), "gpu_cli") != NULL);
        snprintf(datadir, sizeof(datadir), "%s/missing", fixture);
        ASSERT(zcl_native_command_is_root("gpu"));
        ASSERT(zcl_native_command_is_root("gpu.status"));
        ASSERT(zcl_native_command_is_root("gpu.qualify"));
        const char *args[] = {"gpu", "status", "--json"};
        ASSERT_EQ(registry_capture_cli("ops", args, 3, datadir, text, sizeof(text)), 0);
        ASSERT(json_read(&status, text, strlen(text)));
        ASSERT(onboard_string_is(json_get(&status, "data_schema"), "zcl.gpu.status.v1"));
        const struct json_value *data = json_get(&status, "data");
        ASSERT(gpu_field(data, "probe_status", JSON_STR));
#ifdef __linux__
        if (access("/dev/dri/renderD128", R_OK | W_OK) != 0 && errno == EACCES) {
            ASSERT(onboard_string_is(json_get(data, "render_node_access"), "eacces"));
            ASSERT(onboard_string_is(json_get(data, "remediation"), "sudo usermod -aG render $USER"));
        }
#endif
        ASSERT(gpu_field(data, "adapter_count", JSON_INT));
        ASSERT(gpu_field(data, "hardware_gpu_count", JSON_INT));
        ASSERT(json_get_bool(json_get(data, "cpu_fallback_available")));
        const struct json_value *rows = json_get(data, "adapters");
        ASSERT(rows && rows->type == JSON_ARR);
        ASSERT_EQ(json_get_int(json_get(data, "adapter_count")), (int64_t)rows->num_children);
        int64_t hardware = 0;
        for (size_t i = 0; i < rows->num_children; ++i) {
            ASSERT(gpu_status_row(json_at(rows, i), i));
            hardware += gpu_is_hardware(json_at(rows, i));
        }
        ASSERT_EQ(json_get_int(json_get(data, "hardware_gpu_count")), hardware);
        const char *qualify[] = {"gpu", "qualify", "--json", "--adapter=-1"};
        int rc = registry_capture_cli("ops", qualify, 3, datadir, text, sizeof(text));
        if (rows->num_children) {
            ASSERT_EQ(rc, 0);
            ASSERT(json_read(&qualification, text, strlen(text)));
            ASSERT(onboard_string_is(json_get(&qualification, "data_schema"), "zcl.gpu.qualify.v1"));
            ASSERT(gpu_qualification_matches(json_get(&qualification, "data"), json_at(rows, 0)));
        } else {
            ASSERT_EQ(rc, ZCL_COMMAND_EXIT_INVALID);
            ASSERT(strstr(text, "INVALID_ADAPTER"));
        }
        ASSERT_EQ(registry_capture_cli("ops", qualify, 4, datadir, text, sizeof(text)),
                  ZCL_COMMAND_EXIT_INVALID);
        char beyond[48];
        snprintf(beyond, sizeof(beyond), "--adapter=%zu", rows->num_children);
        qualify[3] = beyond;
        ASSERT_EQ(registry_capture_cli("ops", qualify, 4, datadir, text, sizeof(text)),
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT(rmdir(fixture) == 0);
        fixture[0] = 0;
        PASS();
    } _test_next:;
    json_free(&qualification);
    json_free(&status);
    if (fixture[0]) TEST_DISCARD(rmdir(fixture));
    return failures;
}

static bool app_onboard_configs_match(const struct json_value *setup, const char *flag)
{
    const struct json_value *args = json_get(setup, "args");
    char expected[1024];
    snprintf(expected, sizeof(expected), "claude mcp add --transport stdio z23_apps -- z23 mcp serve '%s'", flag);
    if (!onboard_string_is(json_get(setup, "claude_cmd"), expected)) return false;
    snprintf(expected, sizeof(expected),
             "[mcp_servers.z23_apps]\ncommand = \"z23\"\nargs = [\"mcp\", \"serve\", \"%s\"]\n", flag);
    return onboard_string_is(json_get(setup, "codex_toml"), expected) &&
        onboard_string_is(json_get(setup, "command"), "z23") && json_size(args) == 3 &&
        onboard_string_is(json_at(args, 0), "mcp") &&
        onboard_string_is(json_at(args, 1), "serve") &&
        onboard_string_is(json_at(args, 2), flag);
}

static bool app_onboard_matches(const struct json_value *reply, const char *datadir,
                                const char *flag, bool confined)
{
    const struct json_value *data = json_get(reply, "data");
    const struct json_value *caps = json_get(data, "capabilities");
    const struct json_value *available = json_get(caps, "confined_build");
    const char *reason = json_get_str(json_get(json_get(caps, "refusal_reason"), "confined_build"));
    const struct json_value *consent = json_get(data, "consent");
    const struct json_value *executes = json_get(consent, "receive_executes");
    return json_get_bool(json_get(reply, "ok")) &&
        onboard_string_is(json_get(reply, "data_schema"), "zcl.app.onboard.v1") &&
        onboard_string_is(json_get(data, "datadir"), datadir) &&
        available && available->type == JSON_BOOL && json_get_bool(available) == confined &&
        (confined || strstr(reason, "CONFINEMENT_UNAVAILABLE")) &&
        app_onboard_configs_match(json_get(data, "mcp_setup"), flag) &&
        executes && executes->type == JSON_BOOL && !json_get_bool(executes) &&
        json_get_bool(json_get(consent, "keep_is_explicit")) &&
        json_get_bool(json_get(consent, "share_is_explicit"));
}

static int test_app_onboard(void)
{
    int failures = 0;
    struct json_value reply = {0};
    char fixture[256] = {0}, datadir[320], flag[336], text[8192];
    bool created = false;
    TEST("app.onboard reports live confinement without creating app data") {
        ASSERT(test_mkdtemp(fixture, sizeof(fixture), "app_onboard") != NULL);
        created = true;
        snprintf(datadir, sizeof(datadir), "%s/app data/missing", fixture);
        snprintf(flag, sizeof(flag), "--datadir=%s", datadir);
        const char *args[] = {"onboard", flag, "--json"};
        const bool confined = app_build_make_confinable();
        ASSERT(registry_capture_cli("app", args, 3, NULL, text, sizeof(text)) == 0);
        ASSERT(json_read(&reply, text, strlen(text)));
        ASSERT(app_onboard_matches(&reply, datadir, flag, confined));
        ASSERT(!strstr(text, "--checkout") && !strstr(text, "--wallet") &&
               !strstr(text, "--fleet") && !strstr(text, "$HOME") && !strchr(text, '~'));
        json_free(&reply);
        const char *target_args[] = {"onboard", "--json"};
        lab_test_force_sandbox_unavailable(true);
        int rc = registry_capture_cli("app", target_args, 2, datadir, text, sizeof(text));
        lab_test_force_sandbox_unavailable(false);
        ASSERT(rc == 0 && json_read(&reply, text, strlen(text)));
        ASSERT(app_onboard_matches(&reply, datadir, flag, false));
        json_free(&reply);
        snprintf(flag, sizeof(flag), "--datadir=%s/a'b\"c\\d", fixture);
        ASSERT(registry_capture_cli("app", args, 3, NULL, text, sizeof(text)) == 0);
        ASSERT(json_read(&reply, text, strlen(text)));
        const struct json_value *setup = json_get(json_get(&reply, "data"), "mcp_setup");
        ASSERT(onboard_string_is(json_at(json_get(setup, "args"), 2), flag));
        const char *claude = json_get_str(json_get(setup, "claude_cmd"));
        const char *toml = json_get_str(json_get(setup, "codex_toml"));
        ASSERT(claude && strstr(claude, "/a'\\''b\"c\\d'"));
        ASSERT(toml && strstr(toml, "/a'b\\\"c\\\\d\"]"));
        json_free(&reply);
        const char *home = getenv("HOME");
        ASSERT(home && *home == '/');
        int n = snprintf(datadir, sizeof(datadir), "%s/.local/share/z23-app-data", home);
        ASSERT(n > 0 && (size_t)n < sizeof(datadir));
        snprintf(flag, sizeof(flag), "--datadir=%s", datadir);
        ASSERT(registry_capture_cli("app", target_args, 2, NULL, text, sizeof(text)) == 0);
        ASSERT(json_read(&reply, text, strlen(text)));
        ASSERT(app_onboard_matches(&reply, datadir, flag, confined));
        ASSERT(rmdir(fixture) == 0);
        created = false;
        PASS();
    } _test_next:;
    json_free(&reply);
    if (created) TEST_DISCARD(rmdir(fixture));
    return failures;
}
#endif

static int test_discover_validate_input(void)
{
    int failures = 0;
    TEST("discover validates represented transport rules without invoking target") {
        ASSERT(discover_validate_case("{\"path\":\"app.run.confined\",\"example\":{\"args\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\"]}}", "\"valid\":true"));
        ASSERT(discover_validate_case("{\"path\":\"app.run.confined\",\"example\":{\"args\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\",\"7\",\"8\",\"9\",\"10\",\"11\",\"12\"]}}", "INVALID_INPUT"));
        ASSERT(discover_validate_case("{\"path\":\"missing.command\",\"example\":{}}", "UNKNOWN_PATH"));
        ASSERT(discover_validate_case("{\"path\":\"discover\",\"example\":{}}", "UNKNOWN_PATH"));
        ASSERT(discover_validate_case("{\"path\":\"app.run.confined\"}", "INVALID_INPUT"));
        ASSERT(discover_validate_case("{\"path\":\"app.run.confined\",\"example\":false}", "INVALID_INPUT"));
        ASSERT(discover_validate_case("{\"path\":\"app.run.confined\",\"example\":{\"typo\":true}}", "INVALID_INPUT"));
        ASSERT(discover_validate_case("{\"path\":\"dev.agent.claim\",\"example\":{\"release\":true}}", "\"valid\":true"));
#ifndef _WIN32
        ASSERT(discover_validate_cli("{\"path\":\"app.run.confined\",\"example\":{\"args\":[\"1\",\"2\",\"3\",\"4\",\"5\",\"6\"]}}", 0, "\"valid\":true"));
        ASSERT(discover_validate_cli("{\"path\":\"discover\",\"example\":{}}", 2, "UNKNOWN_PATH"));
#endif
        PASS();
    } _test_next:;
    return failures;
}

/* -- command_schema_desc.h: declarative schema proof ---------------------
 *
 * One field list compiles into a typed request struct plus a metadata
 * table whose offset is the exact offsetof of its member, and the same
 * row constructors drive the registry's leaf tables in
 * command_registry_input_schemas.def. */
#define SCHEMA_PROBE_FIELDS \
    ZCL_DESC_REQ(ZCL_DESC_STR(path, 1, 64)), \
    ZCL_DESC_INT(offset, 0, 4096), \
    ZCL_DESC_BOOL(verbose), \
    ZCL_DESC_OBJ(birthday, 2), \
    ZCL_DESC_ARR(files, 0, 8)

ZCL_DEFINE_REQ(schema_probe_req, SCHEMA_PROBE_FIELDS);

static int test_command_schema_desc_define_req(void)
{
    int failures = 0;
    TEST("command_schema_desc: ZCL_DEFINE_REQ rows carry exact offsetof") {
        ASSERT_STR_EQ(schema_probe_req_schema[0].name, "path");
        ASSERT_EQ((int)schema_probe_req_schema[0].kind, (int)ZCL_SF_STR);
        ASSERT(schema_probe_req_schema[0].required);
        ASSERT_EQ(schema_probe_req_schema[0].offset,
                  offsetof(struct schema_probe_req, path));
        ASSERT_EQ(schema_probe_req_schema[0].width,
                  sizeof(((struct schema_probe_req *)0)->path));
        ASSERT_EQ(schema_probe_req_schema[0].min_len_or_val, 1);
        ASSERT_EQ(schema_probe_req_schema[0].max_len_or_val, 64);
        ASSERT_EQ(schema_probe_req_schema[1].offset,
                  offsetof(struct schema_probe_req, offset));
        ASSERT_EQ(schema_probe_req_schema[1].width, sizeof(int64_t));
        ASSERT(!schema_probe_req_schema[1].required);
        ASSERT_EQ(schema_probe_req_schema[1].min_len_or_val, 0);
        ASSERT_EQ(schema_probe_req_schema[1].max_len_or_val, 4096);
        ASSERT_EQ((int)schema_probe_req_schema[2].kind, (int)ZCL_SF_BOOL);
        ASSERT_EQ(schema_probe_req_schema[2].width, sizeof(bool));
        ASSERT_EQ((int)schema_probe_req_schema[3].kind, (int)ZCL_SF_OBJ);
        ASSERT_EQ(schema_probe_req_schema[3].max_len_or_val, 2);
        ASSERT_EQ((int)schema_probe_req_schema[4].kind, (int)ZCL_SF_ARR);
        ASSERT_EQ(schema_probe_req_schema[4].max_len_or_val, 8);
        /* the struct the same list declared has the typed members */
        ASSERT(sizeof(((struct schema_probe_req *)0)->birthday) ==
               sizeof(const struct json_value *));
        ASSERT(sizeof(((struct schema_probe_req *)0)->files) ==
               sizeof(const struct json_value *));
        PASS();
    } _test_next:;
    return failures;
}

static int test_command_schema_desc_bind(void)
{
    int failures = 0;
    TEST("command_schema_desc: bind_json fills typed slots fail-closed") {
        struct schema_probe_req req;
        char why[128];
        struct json_value doc, nested;
        json_init(&doc);
        json_set_object(&doc);
        ASSERT(json_push_kv_str(&doc, "path", "fleet.invite"));
        ASSERT(json_push_kv_int(&doc, "offset", 4096));
        ASSERT(json_push_kv_bool(&doc, "verbose", true));
        json_init(&nested);
        json_set_object(&nested);
        ASSERT(json_push_kv_int(&nested, "height", 1));
        ASSERT(json_push_kv_int(&nested, "hash", 2));
        ASSERT(json_push_kv(&doc, "birthday", &nested));
        json_free(&nested);
        json_init(&nested);
        json_set_array(&nested);
        {
            struct json_value item;
            json_init(&item);
            json_set_str(&item, "a.c");
            ASSERT(json_push_back(&nested, &item));
            json_free(&item);
        }
        ASSERT(json_push_kv(&doc, "files", &nested));
        json_free(&nested);
        ASSERT(zcl_schema_bind_json(&doc, schema_probe_req_schema,
                                    sizeof schema_probe_req_schema /
                                        sizeof schema_probe_req_schema[0],
                                    &req, sizeof req, why, sizeof why));
        ASSERT_STR_EQ(req.path, "fleet.invite");
        ASSERT_EQ(req.offset, 4096);
        ASSERT(req.verbose);
        ASSERT(req.birthday != NULL && json_size(req.birthday) == 2);
        ASSERT(req.files != NULL && json_size(req.files) == 1);
        json_free(&doc);

        /* a missing required field refuses and names the field */
        json_init(&doc);
        json_set_object(&doc);
        ASSERT(json_push_kv_int(&doc, "offset", 1));
        ASSERT(!zcl_schema_bind_json(&doc, schema_probe_req_schema,
                                     sizeof schema_probe_req_schema /
                                         sizeof schema_probe_req_schema[0],
                                     &req, sizeof req, why, sizeof why));
        ASSERT(strstr(why, "path") != NULL);
        json_free(&doc);

        /* a kind mismatch and an out-of-range value both refuse */
        json_init(&doc);
        json_set_object(&doc);
        ASSERT(json_push_kv_str(&doc, "path", "fleet.invite"));
        ASSERT(json_push_kv_str(&doc, "offset", "7"));
        ASSERT(!zcl_schema_bind_json(&doc, schema_probe_req_schema,
                                     sizeof schema_probe_req_schema /
                                         sizeof schema_probe_req_schema[0],
                                     &req, sizeof req, why, sizeof why));
        json_free(&doc);
        json_init(&doc);
        json_set_object(&doc);
        ASSERT(json_push_kv_str(&doc, "path", "fleet.invite"));
        ASSERT(json_push_kv_int(&doc, "offset", 4097));
        ASSERT(!zcl_schema_bind_json(&doc, schema_probe_req_schema,
                                     sizeof schema_probe_req_schema /
                                         sizeof schema_probe_req_schema[0],
                                     &req, sizeof req, why, sizeof why));
        json_free(&doc);

        /* an absent optional field reads back as a zeroed slot */
        json_init(&doc);
        json_set_object(&doc);
        ASSERT(json_push_kv_str(&doc, "path", "fleet.invite"));
        ASSERT(zcl_schema_bind_json(&doc, schema_probe_req_schema,
                                    sizeof schema_probe_req_schema /
                                        sizeof schema_probe_req_schema[0],
                                    &req, sizeof req, why, sizeof why));
        ASSERT(req.files == NULL && req.birthday == NULL && !req.verbose);
        json_free(&doc);

        /* a non-object document refuses without touching the output */
        json_init(&doc);
        json_set_array(&doc);
        ASSERT(!zcl_schema_bind_json(&doc, schema_probe_req_schema,
                                     sizeof schema_probe_req_schema /
                                         sizeof schema_probe_req_schema[0],
                                     &req, sizeof req, why, sizeof why));
        json_free(&doc);
        ASSERT(!zcl_schema_bind_json(NULL, schema_probe_req_schema,
                                     sizeof schema_probe_req_schema /
                                         sizeof schema_probe_req_schema[0],
                                     &req, sizeof req, why, sizeof why));
        PASS();
    } _test_next:;
    return failures;
}

/* One row per migrated leaf family: the bounds the hand-written helper
 * produced before command_registry_input_schemas.def, the validation
 * verdicts at both edges and one past each, and whether the descriptor
 * arm publishes the key (match rows are enforced but never published). */
struct schema_parity_row {
    const char *path;
    const char *key;
    int64_t lo;
    int64_t hi;
    bool published;
};

static const struct schema_parity_row k_schema_parity[] = {
    { "ops.gpu.qualify", "adapter", 0, 63, true },
    { "ops.mesh.device.pair.renew", "grant_days", 1, 30, true },
    { "ops.mesh.device.pair.status", "renew_before_s", 3600, 2592000, true },
    { "ops.mesh.device.pair.renew", "renew_before_s", 3600, 2592000, true },
    { "core.consensus.utxo.compare.offline", "example_limit", 0, 32, true },
    { "fleet.invite", "ttl_hours", 1, 168, true },
    { "plugin.attest_verify", "threshold", 1, 256, true },
    { "dev.fleet.job", "timeout_s", 1, 230, true },
    { "dev.loop.job.wait", "timeout_s", 1, 1000000, true },
    { "dev.loop.job.wait", "tail_lines", 1, 1000000, true },
    { "dev.android.status", "timeout_s", 1, 1000000, true },
    { "dev.cx.next", "count", 1, 1000000, true },
    { "plugin.pack", "interface", 1, 3, true },
    { "lab.run", "timeout_ms", 1, 60000, true },
    { "lab.run", "mem_mb", 1, 2048, true },
    { "plugin.call", "timeout_ms", 1, 60000, true },
    { "plugin.dev", "mem_mb", 1, 2048, true },
    { "fleet.vitals.history", "after_seq", 0, INT64_MAX, true },
    { "fleet.vitals.history", "limit", 1, 64, true },
    { "discover.read", "offset", 0, INT64_MAX, true },
    { "discover.read", "bytes", 1, 16384, true },
    { "fleet.board.thread", "offset", 0, 10000, true },
    { "fleet.board.thread", "limit", 1, 32, true },
    { "app.adopt", "kept_generation", 1, INT64_MAX, true },
    { "app.personalize", "expected_revision", 1, INT64_MAX, true },
    { "app.edit", "offset", 0, 1024 * 1024, true },
    { "app.edit", "delete_length", 0, 1024 * 1024, true },
    { "app.customize", "expected_revision", 0, INT64_MAX, true },
    { "app.customize", "offset", 0, 1024 * 1024, true },
    { "app.customize", "limit", 1, 2048, true },
    { "app.customize", "page", 0, 16384, true },
    { "ops.mesh.device.plan", "backend", 1, UINT32_MAX, true },
    { "ops.mesh.device.commit", "inbound_port", 0, UINT16_MAX, true },
    { "ops.mesh.device.host.client", "connect_ms", 1, 10000, true },
    { "ops.mesh.device.host.client", "session_ms", 1, 28800000, true },
    { "ops.mesh.device.host.receiver", "max_active", 1, 4, true },
    { "ops.mesh.device.host.receiver", "max_sessions", 1, 64, true },
    { "ops.mesh.device.host.package.run", "launch_ms", 1, 10000, true },
    { "ops.mesh.device.host.package.run", "execution_ms", 1, 600000, true },
    { "ops.mesh.device.host.package.run", "cleanup_ms", 1, 10000, true },
    /* match rows: enforced by the validator, never published */
    { "core.wallet.security.unlock", "timeout_seconds", 1, 3600, false },
    { "core.network.onion.remote-status", "timeout_secs", 5, 60, false },
    { "fleet.wiki.read", "offset", 0, 16384, false },
    { "fleet.wiki.read", "bytes", 1, 1024, false },
    { "fleet.steer.wiki-read", "offset", 0, 16384, false },
    { "fleet.steer.wiki-read", "bytes", 1, 1024, false },
    { "core.network.onion.vanity", "threads", 1, 64, false },
    { "core.network.onion.vanity", "max_tries", 1, INT64_MAX, false },
    { "core.network.onion.vanity", "timeout_s", 1, 31536000, false },
    { "fleet.bundle.fetch", "size", 1, 5242880, false },
    { "fleet.bundle.fetch", "timeout_s", 1, 1800, false },
    { "dev.land.attach_publish", "wait_ms", 1, 900000, false },
    { "dev.app.machine.data", "size_mib", 1, INT64_MAX, false },
    { "fleet.steer.deliver", "size", INT64_MIN, INT64_MAX, false },
    { "fleet.steer.deliver", "offset", INT64_MIN, INT64_MAX, false },
    { "fleet.objectives.step", "max_in_flight", INT64_MIN, INT64_MAX, false },
    { "fleet.machines", "offset", 0, INT64_MAX, false },
};

static bool schema_int_case(const struct zcl_command_spec *spec,
                            const char *key, int64_t value)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool built = json_push_kv_int(&input, key, value);
    bool ok = built && zcl_command_registry_input_validate(spec, &input,
                                                            NULL, 0);
    json_free(&input);
    return ok;
}

static bool schema_str_case(const struct zcl_command_spec *spec,
                            const char *key)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool built = json_push_kv_str(&input, key, "1");
    bool ok = built && zcl_command_registry_input_validate(spec, &input,
                                                            NULL, 0);
    json_free(&input);
    return ok;
}

static int test_command_schema_desc_registry_parity(void)
{
    int failures = 0;
    TEST("command_schema_desc: migrated leaf rows keep their bounds and verdicts") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        for (size_t i = 0;
             i < sizeof k_schema_parity / sizeof k_schema_parity[0]; i++) {
            const struct schema_parity_row *row = &k_schema_parity[i];
            const struct zcl_command_spec *spec = find_spec(reg, row->path);
            ASSERT(spec != NULL);
            struct zcl_command_input_descriptor d;
            bool described = zcl_command_registry_input_descriptor(
                spec, row->key, &d);
            ASSERT(described == row->published);
            if (row->published) {
                ASSERT_EQ((int)d.type, (int)JSON_INT);
                ASSERT_EQ(d.minimum, row->lo);
                ASSERT_EQ(d.maximum, row->hi);
            }
            ASSERT(schema_int_case(spec, row->key, row->lo));
            ASSERT(schema_int_case(spec, row->key, row->hi));
            if (row->lo > INT64_MIN)
                ASSERT(!schema_int_case(spec, row->key, row->lo - 1));
            if (row->hi < INT64_MAX)
                ASSERT(!schema_int_case(spec, row->key, row->hi + 1));
            ASSERT(!schema_str_case(spec, row->key));
        }
        /* the birthday match row: a bounded object, not an integer */
        {
            const struct zcl_command_spec *spec =
                find_spec(reg, "core.wallet.recovery.restore");
            ASSERT(spec != NULL);
            struct json_value input, birthday;
            char why[128] = {0};
            json_init(&input);
            json_set_object(&input);
            json_init(&birthday);
            json_set_object(&birthday);
            ASSERT(json_push_kv_int(&birthday, "height", 1));
            ASSERT(json_push_kv_int(&birthday, "hash", 2));
            ASSERT(json_push_kv(&input, "birthday", &birthday));
            json_free(&birthday);
            ASSERT(zcl_command_registry_input_validate(spec, &input, why,
                                                        sizeof(why)));
            json_free(&input);
            json_init(&input);
            json_set_object(&input);
            json_init(&birthday);
            json_set_object(&birthday);
            ASSERT(json_push_kv_int(&birthday, "height", 1));
            ASSERT(json_push_kv_int(&birthday, "hash", 2));
            ASSERT(json_push_kv_int(&birthday, "extra", 3));
            ASSERT(json_push_kv(&input, "birthday", &birthday));
            json_free(&birthday);
            ASSERT(!zcl_command_registry_input_validate(spec, &input, why,
                                                         sizeof(why)));
            json_free(&input);
        }
        PASS();
    } _test_next:;
    return failures;
}

int test_command_registry_catalog(void)
{
    int failures = 0;
    failures += test_command_schema_desc_define_req();
    failures += test_command_schema_desc_bind();
    failures += test_command_schema_desc_registry_parity();
    failures += test_discover_validate_input();
    failures += test_discover_onboard();
    failures += test_discover_doctor();
    failures += test_discover_doctor_unavailable();
#ifndef _WIN32
    failures += test_app_onboard();
    failures += test_gpu_cli();
#endif
    failures += test_compact_envelope_opt_in();
    failures += test_app_sync_unknown_topic_guidance();
    failures += test_catalog_wellformed();
    failures += test_code_corpus_roots_follow_registry();
#ifndef _WIN32
    failures += test_corpus_inventory_replacement();
#endif
    failures += test_code_map_governed_count_matches_corpus();
    failures += test_network_records_leaf_input();
    failures += test_producer_session_retire_rpc_port_input();
    failures += test_retrieval_experiment_profile_input();
    failures += test_ops_statecatalog_matches_registry();
    failures += test_ops_statecatalog_paging_and_lookup();
    failures += test_ops_statecatalog_paging_covers_all();
    failures += test_ops_statecatalog_page_bounds();
    failures += test_handler_index_matches_catalog();
    failures += test_handler_index_known_symbol_maps_to_path();
    failures += test_app_features_leaves();
    failures += test_presentation_leaves_are_display_only();
    failures += test_wallet_shielded_reads_bound();
    failures += test_ops_dash_dashboards_ported();
    failures += test_semantics_contract_negative();
    failures += test_unknown_trait_bit_rejected();
    failures += test_unknown_trait_bit_names_defect();
    failures += test_secret_output_trait_validates();
    failures += test_secret_output_trait_described();
    failures += test_secret_output_next_bit_refused();
    failures += test_alias_matching_path_refused();
    failures += test_duplicate_alias_refused();
    failures += test_duplicate_path_refused();
    failures += test_separator_fold_find();
    failures += test_separator_fold_resolve();
    failures += test_separator_fold_input_key();
    failures += test_separator_fold_collision_refused();
    failures += test_separator_fold_distinct_ok();
    failures += test_separator_fold_keys_refused();
    failures += test_separator_fold_aliases_refused();
    failures += test_separator_fold_alias_onto_path_refused();
    failures += test_separator_fold_own_spellings_ok();
    failures += test_separator_fold_legacy_rows_still_need_it();
    failures += test_distinct_alias_accepted();
    failures += test_parent_listed_after_child_accepted();
    failures += test_missing_branch_parent_refused();
    failures += test_leaf_parent_refused();
    failures += test_leaf_semantics_and_budget();
    failures += test_describe_emits_semantics();
    failures += test_dev_compat_guidance();
    failures += test_every_describe_document_fits();
    failures += test_latency_budget_mapping();
    failures += test_envelope_carries_latency_contract();
    failures += test_describe_emits_observed_p99();
    failures += test_next_actions_fail_closed();
    failures += test_supervisor_next_binding();
    failures += test_android_next_binding();
    failures += test_domain_leaf_counts();
    failures += test_seventeen_roots();
    failures += test_yardsale_guide();
    failures += test_code_guide_leaf();
    failures += test_code_guide_brief();
    failures += test_code_guide_fetch_focus();
    failures += test_code_guide_literal_priority();
    failures += test_code_guide_brief_budget();
    failures += test_code_guide_devagent_focus();
    failures += test_code_guide_lint_catalog();
    failures += test_code_guide_lint_catalog_exclusions();
    failures += test_code_guide_brief_edges();
    failures += test_root_menu_budget();
    failures += test_branch_menus_shallow();
    failures += test_search_bounded();
    failures += test_search_brief();
    failures += test_search_multiword();
    failures += test_search_rank_benchmark();
    failures += test_search_rank_held_out();
    failures += test_search_rank_front_door();
    failures += test_search_stop_words();
    failures += test_search_stemming();
    failures += test_search_vocabulary();
    failures += test_search_any_word();
    failures += test_search_latency();
    failures += test_receive_address_search();
    failures += test_common_intent_search();
    failures += test_lab_feedback_search();
    failures += test_ready_leaves_bound();
    failures += test_bridge_bindings_reverse();
    failures += test_bootstatus_projects_recovery_and_blocker();
#ifndef _WIN32
    failures += test_bootwait_requires_live_datadir_owner();
#endif
#ifndef _WIN32
    failures += test_bootwait_input_ranges_through_dispatch();
#endif
    failures += test_bridge_replacement_rejects_non_bridge_leaf();
    failures += test_messaging_inbox_wraps_rpc_array();
    failures += test_messaging_inbox_passes_index_object_through();
    failures += test_messaging_inbox_rejects_invalid_index();
    failures += test_network_peer_add_binding();
    failures += test_bridge_rpc_errors_fail_closed();
    failures += test_wallet_summary_stopped_node();
    failures += test_raw_transaction_string_is_typed();
    failures += test_raw_transaction_verbose_bool();
    failures += test_raw_transaction_error_string();
    failures += test_raw_block_pages_reconstruct();
    failures += test_raw_block_page_ranges();
    failures += test_raw_block_existing_replies();
    failures += test_bridge_rpc_success_shapes_fail_closed();
    failures += test_ballot_full_round_bridge();
    failures += test_ops_health_body_fails_closed();
    failures += test_status_brief_flat_lean_envelope();
    failures += test_status_journey_safe_money_frontdoor();
    failures += test_wallet_utxo_list_envelope();
    failures += test_wallet_utxo_list_errors();
    failures += test_wallet_tx_list_envelope();
    failures += test_wallet_tx_list_fails_closed();
    failures += test_wallet_tx_list_budget_and_alloc();
    failures += test_status_brief_overdue_transient_surfaces();
    failures += test_status_brief_free_text_blocker_folds_to_token();
    failures += test_status_brief_free_text_sync_state_folds_to_token();
    failures += test_status_brief_overdue_transient_absent_when_zero();
    failures += test_status_brief_trust_tier_surfaces();
    failures += test_status_brief_trust_tier_absent_when_missing();
    failures += test_status_brief_composite_fails_closed();
    failures += test_status_brief_schema_skew_degrades_gracefully();
    failures += test_status_brief_valid_unknown_and_partial_contracts();
    failures += test_status_brief_rejects_contract_contradictions();
    failures += test_status_brief_names_first_failing_field();
    failures += test_bridge_bindings();
    failures += test_oprindex_recovery_catalog();
    failures += test_planned_fail_closed();
    failures += test_envelope_vectors();
    failures += test_dev_branch_leaves();
    failures += test_board_list_budget_pages();
    failures += test_response_budget_views();
    failures += test_blocker_basic_pages();
    failures += test_blocker_paging_controls();
    failures += test_blocker_default_view();
    failures += test_blocker_default_contract();
    failures += test_every_describe_document_parses();
    failures += test_blocker_basic_refusals();
    failures += test_work_envelope_ceiling();
    failures += test_success_data_budget();
    failures += test_typo_stays_branch();
    failures += test_fleet_wiki_positionals_and_alias();
    failures += test_card_alias_resolves_to_work();
    failures += test_version_alias_resolves_to_ops_debug();
    failures += test_ops_selftest_registry();
    failures += test_ops_dash_dashboards_ported();
    failures += test_ops_state_requires_subsystem();
    failures += test_ops_state_covered_reply_serializes();
    failures += test_ops_supervisor_drilldown();
    failures += test_ops_supervisor_null_key();
    failures += test_dev_vcs_revert_release_stub();
    failures += test_dev_vcs_seal_grant_release_stub();
    failures += test_is_root_ownership();
    failures += test_zses_invite_leaves();
    failures += test_describe_wide_observation_budget();
    printf("=== command_registry_catalog: %d failures ===\n", failures);
    return failures;
}

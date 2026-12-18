/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"
#include "test/test_timing_budget.h"
#include "test_group_catalog.h"

#include "base/hex.h"
#include "codeindex/codeindex.h"
#include "command/native_command.h"
#include "command/native_dev_hotswap.h"
#include "command/native_dev_loop_command.h"
#include "command/lab.h"
#include "command/source_edits.h"
#include "config/command_catalog.h"
#include "crypto/sha256.h"
#include "dev_activation.h"
#include "dev_failure_store.h"
#include "devloop.h"
#include "devloop_action_root.h"
#include "devloop_hotfork_shape.h"
#include "devloop_watch_session.h"
#include "kernel/command_registry.h"
#include "hotswap/hotfork_capsule.h"
#include "framework/app_definition.h"
#include "framework/app_platform.h"
#include "hotswap/hotswap_module.h"
#include "json/json.h"
#include "zutf8/zutf8.h"
#include "keys/key.h"
#include "platform/directory_compat.h"
#include "platform/environment_compat.h"
#include "test/fixture_environment.h"
#include "platform/time_compat.h"
#include "platform/file_watch_compat.h"
#include "platform/os_proc.h"
#include "services/dev_reflex_policy_service.h"
#include "sim/social_app_sim.h"
#include "util/safe_alloc.h"
#include "util/spawn.h"
#include "vcs/build_action.h"
#include "wallet/wallet.h"

#include <fcntl.h>
#include <errno.h>
#if defined(__linux__)
#include <elf.h>
#include <pthread.h>
#endif
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <poll.h>
#include <sys/file.h>
#include <sys/wait.h>
#endif
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#include <time.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <sys/resource.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int dp_environment_unset(const char *name)
{
    return platform_environment_unset(name);
}

static int route_handler(const struct zcl_app_request_v1 *request,
                         struct zcl_app_mut_bytes *response,
                         struct zcl_app_error *error)
{
    (void)request;
    (void)response;
    (void)error;
    return 0;
}

static int app_self_test(const struct zcl_app_host_v1 *host,
                         struct zcl_app_error *error)
{
    (void)host;
    (void)error;
    return 0;
}

static int app_quiesce(const struct zcl_app_host_v1 *host,
                       uint32_t timeout_ms,
                       struct zcl_app_error *error)
{
    (void)host;
    (void)timeout_ms;
    (void)error;
    return 0;
}

static struct zcl_app_manifest_v1 valid_manifest(void)
{
    static const struct zcl_app_route_v1 routes[] = {
        {
            .struct_size = sizeof(struct zcl_app_route_v1),
            .method = "GET",
            .path = "/posts",
            .flags = ZCL_APP_ROUTE_READ_ONLY,
            .handler = route_handler,
        },
    };
    return (struct zcl_app_manifest_v1) {
        .struct_size = sizeof(struct zcl_app_manifest_v1),
        .manifest_version = ZCL_APP_MANIFEST_V1,
        .required_host_abi = ZCL_APP_HOST_ABI_V1,
        .state_schema_version = 0,
        .app_id = "social",
        .display_name = "ZClassic Social",
        .app_version = "0.1.0",
        .build_identity = "build",
        .content_sha256 =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        .required_capabilities = ZCL_APP_CAP_WEB_ROUTES,
        .routes = routes,
        .route_count = 1,
        .self_test = app_self_test,
        .quiesce = app_quiesce,
    };
}

static int g_app_prepare_calls;
static int g_app_commit_calls;
static int g_app_abort_calls;
static bool g_app_commit_fail;

static int app_state_open(void *ctx, const char *app_id, uint32_t schema,
                          zcl_app_state_handle *out,
                          struct zcl_app_error *error)
{
    (void)ctx;
    (void)schema;
    (void)error;
    if (!app_id || strcmp(app_id, "social") != 0 || !out)
        return -1;
    *out = 77;
    return 0;
}

static int app_state_read(void *ctx, zcl_app_state_handle state,
                          struct zcl_app_bytes key,
                          struct zcl_app_mut_bytes *value,
                          struct zcl_app_error *error)
{
    (void)ctx; (void)state; (void)key; (void)value; (void)error;
    return 0;
}

static int app_state_write(void *ctx, zcl_app_state_handle state,
                           struct zcl_app_bytes key,
                           struct zcl_app_bytes value,
                           struct zcl_app_error *error)
{
    (void)ctx; (void)state; (void)key; (void)value; (void)error;
    return 0;
}

static int app_migration_prepare(const struct zcl_app_host_v1 *host,
                                 zcl_app_state_handle state,
                                 struct zcl_app_error *error)
{
    (void)host; (void)error;
    if (state != 77) return -1;
    g_app_prepare_calls++;
    return 0;
}

static int app_migration_commit(const struct zcl_app_host_v1 *host,
                                zcl_app_state_handle state,
                                struct zcl_app_error *error)
{
    (void)host; (void)state;
    g_app_commit_calls++;
    if (!g_app_commit_fail) return 0;
    (void)snprintf(error->message, sizeof(error->message), "%s",
                   "injected commit refusal");
    return -1;
}

static void app_migration_abort(const struct zcl_app_host_v1 *host,
                                zcl_app_state_handle state)
{
    (void)host; (void)state;
    g_app_abort_calls++;
}

static const uint8_t g_test_social_chain_id[ZCL_APP_EVENT_CHAIN_ID_SIZE] = {
    0x02, 0x06, 0x26, 0x01, 0x43, 0x83, 0x8b, 0x5f,
    0xf5, 0x2d, 0xc2, 0xeb, 0x7b, 0x4b, 0x80, 0x99,
    0xd4, 0xe4, 0xc9, 0x9d, 0xc3, 0xef, 0x19, 0x79,
    0x42, 0x89, 0xa2, 0xcd, 0x4c, 0x10, 0x07, 0x00,
};

static struct zcl_app_event_scope_v1 test_social_scope(void)
{
    struct zcl_app_event_scope_v1 scope;
    memset(&scope, 0, sizeof(scope));
    scope.struct_size = sizeof(scope);
    memcpy(scope.app_id, "social", sizeof("social"));
    memcpy(scope.topic, "social.events.v1", sizeof("social.events.v1"));
    memcpy(scope.chain_id, g_test_social_chain_id, sizeof(scope.chain_id));
    scope.max_event_bytes = 65536;
    return scope;
}

static struct zcl_app_event_intent_v1 test_social_intent(
    const uint8_t *payload, size_t payload_len)
{
    struct zcl_app_event_intent_v1 intent;
    memset(&intent, 0, sizeof(intent));
    intent.struct_size = sizeof(intent);
    intent.kind = 1;
    intent.sequence = 1;
    intent.created_at = UINT64_C(1700000000);
    intent.payload.data = payload;
    intent.payload.len = payload_len;
    return intent;
}

static int test_menu_and_search(void)
{
    int failures = 0;
    TEST("dev platform: shallow menu and semantic search are compact JSON") {
        char body[32768];
        /* Menu/help/search are registry-driven: the schema is
         * zcl.command_menu.v1 and the shape comes from the command catalog. */
        size_t n = zcl_devloop_menu_json("dev", body, sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        struct json_value root = {0};
        ASSERT(json_read(&root, body, n));
        ASSERT(strcmp(json_get_str(json_get(&root, "schema")),
                      "zcl.command_menu.v1") == 0);
        /* Shallow: dev's immediate children appear, deep social nodes do not. */
        ASSERT(strstr(body, "dev.app") != NULL);
        ASSERT(strstr(body, "dev.app.describe") == NULL);
        ASSERT(strstr(body, "dev.app.social.resources") == NULL);
        json_free(&root);

        /* "censorship" is a registry tag on the deterministic App simulator. */
        n = zcl_devloop_menu_search_json("censorship", body, sizeof(body));
        ASSERT(n > 0);
        ASSERT(strstr(body, "dev.app.simulate") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_change_classification(void)
{
    int failures = 0;
    TEST("dev platform: classification maps every provider probe and keeps Core reload-only") {
        struct zcl_devloop_plan plan;
        static const struct {
            const char *path;
            const char *probe;
        } hot[] = {
            { "engine/controllers/src/status_native_handlers.c", "core.status" },
            { "engine/controllers/src/meta_native_handlers.c", "ops.metrics" },
            { "engine/controllers/src/chain_native_handlers.c", "core.consensus.utxo.audit" },
            { "engine/controllers/src/net_native_handlers.c", "core.network.peers.incidents" },
            { "contexts/wallet/controllers/src/wallet_native_handlers.c", "core.wallet.address.list" },
        };
        for (size_t i = 0; i < sizeof(hot) / sizeof(hot[0]); i++) {
            const char *files[] = { hot[i].path };
            ASSERT(zcl_devloop_plan_files(files, 1, &plan));
            ASSERT(plan.action == ZCL_DEVLOOP_HOTSWAP);
            ASSERT(strcmp(plan.proof_group, "hotswap_simnet") == 0);
            ASSERT(strcmp(plan.probe_tool, hot[i].probe) == 0);
        }

        const char *island_member[] = {
            "cognition/services/src/metaverse_agent_service.c",
        };
        ASSERT(zcl_devloop_plan_files(island_member, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_HOTSWAP);
        ASSERT(strcmp(plan.proof_group, "hotswap_simnet") == 0);
        ASSERT(strcmp(plan.probe_tool, "metaverse.property.list") == 0);

        const char *service_source[] = {
            "contexts/commons/services/src/zcode_c23_corpus_service.c",
        };
        ASSERT(zcl_devloop_plan_files(service_source, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_HOTSWAP);
        ASSERT(strcmp(plan.probe_tool, "zcode.commons.corpus.show") == 0);
        const char *story_service[] = {
            "contexts/wallet/services/src/vault_intent_decision_service.c",
        };
        ASSERT(zcl_devloop_plan_files(story_service, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_HOTSWAP);
        ASSERT(strcmp(plan.proof_group, "transaction_intent") == 0);
        ASSERT(strcmp(plan.probe_tool, "dev.test.story") == 0);
        const char *service_header[] = {
            "contexts/commons/services/include/services/zcode_c23_corpus_service.h",
        };
        ASSERT(zcl_devloop_plan_files(service_header, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD);

        const char *service_batch[] = {
            "contexts/commons/services/src/zcode_c23_economics_service.c",
            "contexts/commons/services/src/zcode_c23_economics_internal.h",
        };
        ASSERT(zcl_devloop_plan_files(service_batch, 2, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_HOTSWAP);
        ASSERT(strcmp(plan.probe_tool,
                      "zcode.commons.economics.status") == 0);
        ASSERT(strcmp(plan.reason, "single_service_island_batch") == 0);

        struct zcl_devloop_restart_source_set restart_set = {0};
        ASSERT(zcl_devloop_restart_source_set_add(
            &restart_set, service_batch, 2));
        ASSERT(restart_set.count == 1);
        ASSERT_STR_EQ(restart_set.sources[0],
                      "contexts/commons/services/src/zcode_c23_economics_service.c");
        const char *later_static[] = {
            "tests/harness/src/test_zcode_commons.c",
            "contexts/commons/services/src/zcode_c23_economics_internal.h",
        };
        ASSERT(zcl_devloop_restart_source_set_add(
            &restart_set, later_static, 2));
        ASSERT(restart_set.count == 2);
        ASSERT_STR_EQ(restart_set.sources[1],
                      "tests/harness/src/test_zcode_commons.c");

        const char *cross_service_batch[] = {
            "contexts/commons/services/src/zcode_c23_economics_service.c",
            "contexts/commons/services/src/zcode_c23_corpus_service.c",
        };
        ASSERT(zcl_devloop_plan_files(cross_service_batch, 2, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD);

        const char *multi_hot[] = {
            hot[0].path, hot[1].path,
        };
        ASSERT(zcl_devloop_plan_files(multi_hot, 2, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD);
        ASSERT(strcmp(plan.reason,
                      "multi_provider_generation_not_yet_admitted") == 0);

        const char *core[] = { "core/params/src/params.c" };
        ASSERT(zcl_devloop_plan_files(core, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD);
        ASSERT(plan.consensus_risk);

        const char *docs[] = { "docs/dev/BUILD.md" };
        ASSERT(zcl_devloop_plan_files(docs, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_CHECK);
        ASSERT(plan.docs_only);

        /* A package lifecycle source maps to its owner groups where it now
         * lives; an unmapped change refuses the restart reflex outright. */
        const char *store[] = {
            "contexts/commons/services/src/package_lifecycle_store.c" };
        const char *refusal = NULL;
        ASSERT(zcl_devloop_plan_files(store, 1, &plan));
        ASSERT(plan.path_groups_len > 0);
        ASSERT(zcl_devloop_plan_proof_admissible(&plan, &refusal) ||
               (refusal && strcmp(refusal, "unmapped-code-change") != 0));
        PASS();
    } _test_next:;
    return failures;
}

/* Read and verify the worktree-scoped SHA3-sealed cycle verdict. */
static size_t read_native_cycle(const char *repo_root, char *buf, size_t cap)
{
    size_t len = 0;
    return zcl_devloop_cycle_state_read(repo_root, buf, cap, &len, NULL,
                                        NULL, 0) ==
                   ZCL_DEVLOOP_STATE_FOUND
               ? len : 0;
}

/* Write <dir>/<rel> creating parent dirs (mirrors test_codeindex's mk_write). */
/* Give a fixture file a settled mtime in the past. A cache that honours the
 * racy-clean rule re-reads any file whose mtime is not strictly older than the
 * pass that captured it, so a fixture written moments ago cannot demonstrate
 * reuse; a settled one can, and a distinct seq per write keeps every edit
 * visible in the stat key without depending on the clock ticking. */
static bool dp_settle(const char *dir, const char *rel, long seq)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    struct timespec times[2];
    times[0].tv_sec = times[1].tv_sec = (time_t)(1600000000L + seq);
    times[0].tv_nsec = times[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, full, times, 0) == 0;
}

static bool dp_mk_write(const char *dir, const char *rel, const char *content)
{
    char full[4096];
    snprintf(full, sizeof(full), "%s/%s", dir, rel);
    for (char *p = full + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; platform_directory_create(full, 0755); *p = '/'; }
    }
    FILE *f = fopen(full, "wb");
    if (!f) return false;
    if (content && content[0]) fwrite(content, 1, strlen(content), f);
    fclose(f);
    return true;
}

static bool dp_group_in(const char (*groups)[ZCL_DEVLOOP_GROUP_MAX],
                        size_t len, const char *g)
{
    for (size_t i = 0; i < len; i++)
        if (strcmp(groups[i], g) == 0)
            return true;
    return false;
}

/* Dev test/change plan gains symbol-closure-derived proof groups. A tiny
 * codeindex fixture with a cross-file call edge
 * core/modules/net/src/download.c -> core/modules/net/src/tor_integration.c:
 * changing the Tor file (path group "test_tor") must additionally surface
 * download.c's groups ("download"...) via the closure, without dropping the
 * path floor. */
static int test_change_plan_closure(void)
{
    int failures = 0;
    char fixture[PATH_MAX], absent[PATH_MAX];
    if (snprintf(fixture, sizeof(fixture), "test-tmp/dp_closure_%ld",
                 (long)getpid()) >= (int)sizeof(fixture) ||
        snprintf(absent, sizeof(absent), "test-tmp/dp_closure_absent_%ld",
                 (long)getpid()) >= (int)sizeof(absent))
        return 1;
    TEST("dev platform: change plan unions symbol-closure groups onto the path floor") {
        const char *leaf_files[] = {
            "tests/harness/src/test_file_controller.c",
        };
        struct zcl_devloop_plan leaf_plan;
        ASSERT(zcl_devloop_plan_files(leaf_files, 1, &leaf_plan));
        ASSERT(leaf_plan.path_groups_len == 1);
        ASSERT(dp_group_in(leaf_plan.path_groups,
                           leaf_plan.path_groups_len,
                           "test_file_controller"));

        ASSERT(test_rm_rf_recursive(fixture) == 0 || errno == ENOENT);
        /* tor_integration.c defines the changed leaf; download.c's function
         * calls it, so download.c is in the reverse-caller closure. Both paths
         * match distinct agent_impact rules ("test_tor" vs
         * "download ..."). */
        ASSERT(dp_mk_write(fixture, "core/modules/net/src/tor_integration.c",
                           "/* tor fixture */\n"
                           "#include \"net/clp.h\"\n"
                           "int tor_leaf(int x) { return x + 1; }\n"));
        ASSERT(dp_mk_write(fixture, "core/modules/net/src/download.c",
                           "/* download fixture */\n"
                           "#include \"net/clp.h\"\n"
                           "int dl_top(int x) { return tor_leaf(x) * 2; }\n"));
        ASSERT(dp_mk_write(fixture,
                           "tests/harness/src/test_file_controller.c",
                           "/* semantic test leaf fixture */\n"
                           "#include \"net/clp.h\"\n"
                           "int test_dev_platform(void) { return tor_leaf(1); }\n"));
        ASSERT(dp_mk_write(fixture, "core/modules/net/include/net/clp.h",
                           "#ifndef NET_CLP_H\n#define NET_CLP_H\n"
                           "int tor_leaf(int x);\nint dl_top(int x);\n#endif\n"));
        ASSERT(dp_mk_write(fixture, "build/obj/tor_integration.d",
                           "build/obj/tor_integration.o: "
                           "core/modules/net/src/tor_integration.c "
                           "core/modules/net/include/net/clp.h\n"));
        ASSERT(dp_mk_write(fixture, "build/obj/download.d",
                           "build/obj/download.o: core/modules/net/src/download.c "
                           "core/modules/net/include/net/clp.h\n"));
        ASSERT(dp_mk_write(fixture,
                           "build/obj/test_dev_platform.d",
                           "build/obj/test_dev_platform.o: "
                           "tests/harness/src/test_dev_platform.c "
                           "core/modules/net/include/net/clp.h\n"));

        const char *files[] = { "core/modules/net/src/tor_integration.c" };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan));

        /* Floor: the path glob alone maps the changed file to "test_tor". */
        ASSERT(dp_group_in(plan.path_groups, plan.path_groups_len,
                           "test_tor"));
        /* "download" is NOT reachable by path glob from the tor file. */
        ASSERT(!dp_group_in(plan.path_groups, plan.path_groups_len, "download"));

        ASSERT(zcl_devloop_plan_add_closure(fixture, files, 1, &plan));
        ASSERT(plan.closure_attempted);
        ASSERT(!plan.closure_truncated);
        /* Closure surfaces download.c's group set as an ADDITION. */
        ASSERT(dp_group_in(plan.closure_groups, plan.closure_groups_len,
                           "download"));
        ASSERT(dp_group_in(plan.closure_groups, plan.closure_groups_len,
                           "test_file_controller"));
        ASSERT(!dp_group_in(plan.closure_groups, plan.closure_groups_len,
                            "blog"));
        /* Additive only: the path floor is never dropped, and a closure group
         * is never also duplicated into the path set. */
        ASSERT(dp_group_in(plan.path_groups, plan.path_groups_len,
                           "test_tor"));
        ASSERT(!dp_group_in(plan.closure_groups, plan.closure_groups_len,
                            "test_tor"));

        /* Fallback: an unavailable index (empty root, no sources) leaves the
         * path floor intact and adds nothing — never a partial/huge plan. */
        struct zcl_devloop_plan plan2;
        ASSERT(zcl_devloop_plan_files(files, 1, &plan2));
        ASSERT(zcl_devloop_plan_add_closure(absent,
                                            files, 1, &plan2));
        ASSERT(plan2.closure_attempted);
        ASSERT(plan2.closure_groups_len == 0);
        ASSERT(dp_group_in(plan2.path_groups, plan2.path_groups_len,
                           "test_tor"));

        /* JSON surface carries both group sets + the truncation flag. */
        char body[16384];
        size_t n = zcl_devloop_plan_json_closure(fixture, files, 1, body,
                                                 sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        struct json_value root = {0};
        ASSERT(json_read(&root, body, n));
        ASSERT(json_get(&root, "path_groups") != NULL);
        ASSERT(json_get(&root, "closure_groups") != NULL);
        ASSERT(strstr(body, "\"closure_truncated\":false") != NULL);
        ASSERT(strstr(body, "download") != NULL);
        json_free(&root);

        ASSERT(test_rm_rf_recursive(fixture) == 0 || errno == ENOENT);
        PASS();
    } _test_next:;
    return failures;
}

static int test_core_classification(void)
{
    int failures = 0;
    TEST("dev platform: sealed core is classified sealed + heaviest-proof") {
        struct zcl_devloop_plan plan;

        /* A file under core/ is sealed AND consensus_risk (heaviest proof),
         * routed reload — never hotswap. */
        const char *core[] = { "core/consensus/src/check_block.c" };
        ASSERT(zcl_devloop_plan_files(core, 1, &plan));
        ASSERT(plan.sealed_core);
        ASSERT(plan.consensus_risk);
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD);

        /* core/math is sealed too — broader than the legacy consensus_risk
         * prefix list, which never named it. */
        const char *math[] = { "core/math/src/uint256.c" };
        ASSERT(zcl_devloop_plan_files(math, 1, &plan));
        ASSERT(plan.sealed_core);
        ASSERT(plan.consensus_risk);

        /* Validation lives beneath core/, so it is sealed and selects the
         * heaviest proof. Watcher classification never grants publication
         * authority. */
        const char *val[] = { "core/modules/validation/src/sighash.c" };
        ASSERT(zcl_devloop_plan_files(val, 1, &plan));
        ASSERT(plan.sealed_core);
        ASSERT(plan.consensus_risk);
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD);
        PASS();
    } _test_next:;
    return failures;
}

static int test_watcher_publication_containment(void)
{
    int failures = 0;
    TEST("dev platform: watchers verify by default and auto is island-only") {
        ASSERT(zcl_devloop_default_watch_publish_mode() ==
               ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
        ASSERT(zcl_devloop_publication_target_port_supported(18252));
        ASSERT(!zcl_devloop_publication_target_port_supported(29352));
        ASSERT(!zcl_devloop_publish_mode_applies(
            ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY));
        ASSERT(zcl_devloop_publish_mode_applies(ZCL_DEVLOOP_PUBLISH_APPLY));
        ASSERT(strcmp(zcl_devloop_publish_mode_name(
                          ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY),
                      "verify") == 0);
        ASSERT(strcmp(zcl_devloop_publish_mode_name(ZCL_DEVLOOP_PUBLISH_APPLY),
                      "auto") == 0);
        ASSERT(zcl_devloop_publish_mode_name(
                   (enum zcl_devloop_publish_mode)99) == NULL);
        ASSERT(strcmp(zcl_devloop_watcher_freshness(false, false, false),
                      "watcher_not_running") == 0);
        ASSERT(strcmp(zcl_devloop_watcher_freshness(true, false, false),
                      "watcher_starting") == 0);
        ASSERT(strcmp(zcl_devloop_watcher_freshness(true, true, false),
                      "runtime_starting") == 0);
        ASSERT(strcmp(zcl_devloop_watcher_freshness(true, true, true), "current")
               == 0);
        ASSERT(strcmp(zcl_devloop_watcher_next_action(
                          false, false, false,
                          ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY),
                      "z23-dev dev begin")
               == 0);
        ASSERT(strcmp(zcl_devloop_watcher_next_action(
                          true, false, false,
                          ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY),
                      "z23-dev dev loop status") == 0);
        ASSERT(strcmp(zcl_devloop_watcher_next_action(
                          true, true, true,
                          ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY),
                      "edit one C23 file")
               == 0);
        ASSERT(strcmp(zcl_devloop_watcher_next_action(
                          true, true, false, ZCL_DEVLOOP_PUBLISH_APPLY),
                      "start or wait for the isolated dev node on RPC 18252, then rerun z23-dev dev loop status")
               == 0);
        ASSERT(strcmp(zcl_devloop_watcher_next_action(
                          true, true, true, ZCL_DEVLOOP_PUBLISH_APPLY),
                      "edit one C23 file")
               == 0);

        char why_not_live[512], next_command[256];
        zcl_devloop_hotswap_guidance(
            "rejected", "resident_probe",
            "cannot read RPC auth cookie at /tmp/dev/.cookie",
            why_not_live, sizeof(why_not_live),
            next_command, sizeof(next_command));
        ASSERT(strcmp(why_not_live,
                      "cannot read RPC auth cookie at /tmp/dev/.cookie") == 0);
        ASSERT(strcmp(next_command,
                      "z23-dev dev generation current") == 0);
        zcl_devloop_hotswap_guidance(
            "rejected", "compile", "candidate did not compile",
            why_not_live, sizeof(why_not_live),
            next_command, sizeof(next_command));
        ASSERT(strcmp(why_not_live, "candidate did not compile") == 0);
        ASSERT(strcmp(next_command,
                      "z23-dev dev diagnose latest") == 0);
        zcl_devloop_hotswap_guidance(
            "rejected", "resident_probe",
            "service ABI changed; select DEV_RESTART",
            why_not_live, sizeof(why_not_live),
            next_command, sizeof(next_command));
        ASSERT(strcmp(next_command,
                      "make -j\"$(getconf _NPROCESSORS_ONLN)\" dev-bin") == 0);
        zcl_devloop_hotswap_guidance(
            "passed", "resident_commit", "",
            why_not_live, sizeof(why_not_live),
            next_command, sizeof(next_command));
        ASSERT(why_not_live[0] == '\0');
        ASSERT(strcmp(next_command,
            "keep editing; the resident authority owns the next module epoch")
            == 0);
        struct json_value resident_error;
        json_init(&resident_error);
        ASSERT(json_read(&resident_error,
            "{\"error\":{\"code\":-32603,\"message\":\"cannot read RPC auth cookie at /tmp/dev/.cookie\"}}",
            strlen("{\"error\":{\"code\":-32603,\"message\":\"cannot read RPC auth cookie at /tmp/dev/.cookie\"}}")));
        ASSERT(zcl_devloop_hotswap_response_error(
            &resident_error, why_not_live, sizeof(why_not_live)));
        ASSERT(strcmp(why_not_live,
                      "cannot read RPC auth cookie at /tmp/dev/.cookie") == 0);
        json_free(&resident_error);

        char lock_path[ZCL_DEVLOOP_PATH_MAX];
        ASSERT(zcl_devloop_watch_lock_path("/tmp/zcl-wt-main", lock_path,
                                           sizeof(lock_path)));
        ASSERT(strcmp(lock_path,
                      "/tmp/zcl-wt-main/.cache/zcl-dev-watch.lock") == 0);
        char other_lock[ZCL_DEVLOOP_PATH_MAX];
        ASSERT(zcl_devloop_watch_lock_path("/tmp/zcl-wt-2", other_lock,
                                           sizeof(other_lock)));
        ASSERT(strcmp(lock_path, other_lock) != 0);
        ASSERT(!zcl_devloop_watch_lock_path(NULL, lock_path,
                                            sizeof(lock_path)));

        /* APPLY is meaningful only to the separate resident island fast path.
         * The generic cycle remains contained for ordinary reload, consensus,
         * and sealed-core edits. */
        const char *hot[] = { "engine/controllers/src/status_native_handlers.c" };
        const char *reload[] = { "engine/services/src/node_health_service.c" };
        const char *consensus[] = { "core/modules/validation/src/sighash.c" };
        const char *sealed[] = { "core/consensus/src/check_block.c" };
        struct zcl_devloop_plan plan;
        ASSERT(zcl_devloop_plan_files(hot, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_HOTSWAP);
        ASSERT(hotswap_source_is_swappable(hot[0]));
        ASSERT(!hotswap_source_is_swappable(reload[0]));
        ASSERT(!zcl_devloop_publish_mode_applies(
            zcl_devloop_default_watch_publish_mode()));
        ASSERT(zcl_devloop_plan_files(reload, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD && !plan.consensus_risk);
        ASSERT(!zcl_devloop_publish_mode_applies(
            zcl_devloop_default_watch_publish_mode()));
        ASSERT(zcl_devloop_plan_files(consensus, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD && plan.consensus_risk &&
               plan.sealed_core);
        ASSERT(!zcl_devloop_publish_mode_applies(
            zcl_devloop_default_watch_publish_mode()));
        ASSERT(zcl_devloop_plan_files(sealed, 1, &plan));
        ASSERT(plan.action == ZCL_DEVLOOP_RELOAD && plan.consensus_risk &&
               plan.sealed_core);
        ASSERT(!zcl_devloop_publish_mode_applies(
            zcl_devloop_default_watch_publish_mode()));

        PASS();
    } _test_next:;
    return failures;
}

static int test_core_refusal_envelope(void)
{
    int failures = 0;
    TEST("dev platform: refusal envelope names paths + elevated procedure") {
        /* Mixed set: only the sealed member appears in "paths". */
        const char *mixed[] = {
            "core/consensus/src/check_block.c", "docs/notes.md"
        };
        char body[4096];
        size_t n = zcl_devloop_refusal_json(mixed, 2, body, sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));

        struct json_value root = {0};
        ASSERT(json_read(&root, body, n));
        ASSERT(strcmp(json_get_str(json_get(&root, "schema")),
                      "zcl.dev_cycle.v1") == 0);
        ASSERT(strcmp(json_get_str(json_get(&root, "status")),
                      "refused") == 0);
        ASSERT(strcmp(json_get_str(json_get(&root, "reason")),
                      "sealed_consensus_core") == 0);
        ASSERT(strcmp(json_get_str(json_get(&root, "why_not_live")),
                      "sealed consensus core requires the unseal ritual "
                      "and elevated proof procedure") == 0);
        ASSERT(strcmp(json_get_str(json_get(&root, "manifest")),
                      "core/MANIFEST.sha3") == 0);
        ASSERT(strcmp(json_get_str(json_get(&root, "law")),
                      "docs/CONSENSUS_PARITY_DOCTRINE.md") == 0);
        /* Sealed != frozen: the unseal command + elevated procedure must be
         * present so an agent is never dead-ended. */
        ASSERT(strstr(json_get_str(json_get(&root, "unseal")),
                      "make core-unseal") != NULL);
        ASSERT(strstr(json_get_str(json_get(&root, "elevated_procedure")),
                      "copy-prove") != NULL);
        json_free(&root);

        /* "paths" carries the sealed file, not the doc. */
        ASSERT(strstr(body, "core/consensus/src/check_block.c") != NULL);
        ASSERT(strstr(body, "docs/notes.md") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_core_refusal_cycle(void)
{
    int failures = 0;
    TEST("dev platform: every engine selector preserves apply containment") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "core_refusal", "notoken");
        char *saved_home = getenv("HOME");
        saved_home = saved_home ? strdup(saved_home) : NULL;
        platform_environment_set("HOME", dir, 1);

        const char *original_selector = getenv("ZCL_DEV_NATIVE_ACTIVATION");
        char *saved_selector = original_selector ? strdup(original_selector) : NULL;
        ASSERT(!original_selector || saved_selector);
        const char *selectors[] = {NULL, "", "0", "1", "true", "yes", "invalid"};
        const char *markers[] = {".zclassic-c23-dev/agent-deploy.json",
                                 ".local/lib/zclassic23-dev/current"};
        for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++)
            ASSERT(dp_mk_write(dir, markers[i], "unchanged fixture\n"));

        const char *core[] = { "core/consensus/src/check_block.c" };
        /* Publication containment precedes the Core-unseal boundary. */
        ASSERT(!zcl_devloop_unseal_token_present(dir));
        for (size_t i = 0; i < sizeof(selectors) / sizeof(selectors[0]); i++) {
            if (selectors[i])
                ASSERT(platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", selectors[i], 1) == 0);
            else
                ASSERT(dp_environment_unset("ZCL_DEV_NATIVE_ACTIVATION") == 0);
            int rc = zcl_devloop_run_cycle(dir, core, 1);
            ASSERT(rc == 3);  /* blocked before any publication */

            /* The refusal is persisted as the zcl.dev_cycle.v1 verdict. */
            char verdict[4096];
            size_t vn = read_native_cycle(dir, verdict, sizeof(verdict));
            ASSERT(vn > 0);
            struct json_value v = {0};
            ASSERT(json_read(&v, verdict, vn));
            ASSERT(strcmp(json_get_str(json_get(&v, "status")), "blocked") == 0);
            ASSERT(strcmp(json_get_str(json_get(&v, "phase")),
                          "publication_contained") == 0);
            json_free(&v);
            for (size_t m = 0; m < sizeof(markers) / sizeof(markers[0]); m++) {
                char path[1024], content[64] = {0};
                snprintf(path, sizeof(path), "%s/%s", dir, markers[m]);
                FILE *marker = fopen(path, "r");
                ASSERT(marker != NULL);
                size_t n = fread(content, 1, sizeof(content) - 1, marker);
                ASSERT(fclose(marker) == 0);
                ASSERT(n == strlen("unchanged fixture\n"));
                ASSERT(strcmp(content, "unchanged fixture\n") == 0);
            }
        }

        if (saved_selector) {
            platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", saved_selector, 1);
            free(saved_selector);
        } else {
            dp_environment_unset("ZCL_DEV_NATIVE_ACTIVATION");
        }

        if (saved_home) {
            platform_environment_set("HOME", saved_home, 1);
            free(saved_home);
        } else {
            dp_environment_unset("HOME");
        }
        test_rm_rf_recursive(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_core_refusal_token(void)
{
    int failures = 0;
    TEST("dev platform: an unseal token is not publication authority") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "core_refusal", "token");
        char *saved_home = getenv("HOME");
        saved_home = saved_home ? strdup(saved_home) : NULL;
        platform_environment_set("HOME", dir, 1);

        /* Mint the one-shot token the owner ritual writes. */
        char tok[1024];
        snprintf(tok, sizeof(tok), "%s/.core-unseal-token", dir);
        FILE *tf = fopen(tok, "w");
        ASSERT(tf != NULL);
        if (tf) { fputs("unsealed test\n", tf); fclose(tf); }
        ASSERT(zcl_devloop_unseal_token_present(dir));

        const char *core[] = { "core/consensus/src/check_block.c" };
        int rc = zcl_devloop_run_cycle(dir, core, 1);
        ASSERT(rc == 3);

        char verdict[4096];
        size_t vn = read_native_cycle(dir, verdict, sizeof(verdict));
        ASSERT(vn > 0);
        struct json_value v = {0};
        ASSERT(json_read(&v, verdict, vn));
        ASSERT(strcmp(json_get_str(json_get(&v, "status")), "blocked") == 0);
        ASSERT(strcmp(json_get_str(json_get(&v, "phase")),
                      "publication_contained") == 0);
        json_free(&v);

        if (saved_home) {
            platform_environment_set("HOME", saved_home, 1);
            free(saved_home);
        } else {
            dp_environment_unset("HOME");
        }
        test_rm_rf_recursive(dir);
        PASS();
    } _test_next:;

    return failures;
}

static int test_public_app_abi(void)
{
    int failures = 0;
    TEST("dev platform: Core validates public app ABI fail-closed") {
        char why[256];
        struct zcl_app_manifest_v1 manifest = valid_manifest();
        ASSERT(zcl_app_manifest_v1_validate(
            &manifest, ZCL_APP_CAP_WEB_ROUTES, "build", why, sizeof(why)));

        manifest.required_capabilities |= ZCL_APP_CAP_WALLET_REQUESTS;
        ASSERT(!zcl_app_manifest_v1_validate(
            &manifest, ZCL_APP_CAP_WEB_ROUTES, "build", why, sizeof(why)));
        ASSERT(strstr(why, "capability") != NULL);

        manifest = valid_manifest();
        manifest.state_schema_version = 1;
        manifest.required_capabilities |= ZCL_APP_CAP_RESIDENT_STATE;
        ASSERT(!zcl_app_manifest_v1_validate(
            &manifest,
            ZCL_APP_CAP_WEB_ROUTES | ZCL_APP_CAP_RESIDENT_STATE,
            "build", why, sizeof(why)));
        ASSERT(strstr(why, "migration") != NULL);

        static const struct zcl_app_topic_v1 duplicate_topics[] = {
            { sizeof(struct zcl_app_topic_v1), "social.events.v1", 1, 1024 },
            { sizeof(struct zcl_app_topic_v1), "social.events.v1", 1, 2048 },
        };
        manifest = valid_manifest();
        manifest.topics = duplicate_topics;
        manifest.topic_count = 2;
        ASSERT(!zcl_app_manifest_v1_validate(
            &manifest, ZCL_APP_CAP_WEB_ROUTES, "build", why, sizeof(why)));
        ASSERT(strstr(why, "duplicate app topic") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_app_runtime_transaction(void)
{
    int failures = 0;
    TEST("dev platform: host-owned app generation and migration commit atomically") {
        struct zcl_app_host_v1 host = {
            .struct_size = sizeof(host),
            .abi_version = ZCL_APP_HOST_ABI_V1,
            .capabilities = ZCL_APP_CAP_WEB_ROUTES |
                            ZCL_APP_CAP_RESIDENT_STATE,
            .state_open = app_state_open,
            .state_read = app_state_read,
            .state_write = app_state_write,
        };
        char why[192];
        struct zcl_app_runtime_v1 *runtime = zcl_app_runtime_v1_create(
            &host, host.capabilities, "build", why, sizeof(why));
        ASSERT(runtime != NULL);

        struct zcl_app_manifest_v1 stateless = valid_manifest();
        struct zcl_app_activation_receipt_v1 receipt;
        ASSERT(zcl_app_runtime_v1_activate(runtime, &stateless, &receipt));
        ASSERT(receipt.ok && !receipt.rolled_back);
        ASSERT_EQ(receipt.generation, (uint64_t)1);

        static const struct zcl_app_migration_v1 to_v1 = {
            .struct_size = sizeof(struct zcl_app_migration_v1),
            .from_schema = 0,
            .to_schema = 1,
            .prepare = app_migration_prepare,
            .commit = app_migration_commit,
            .abort = app_migration_abort,
        };
        struct zcl_app_manifest_v1 stateful_v1 = valid_manifest();
        stateful_v1.state_schema_version = 1;
        stateful_v1.required_capabilities |= ZCL_APP_CAP_RESIDENT_STATE;
        stateful_v1.migration = &to_v1;
        g_app_prepare_calls = g_app_commit_calls = g_app_abort_calls = 0;
        g_app_commit_fail = false;
        ASSERT(zcl_app_runtime_v1_activate(runtime, &stateful_v1, &receipt));
        ASSERT(receipt.migration_prepared && receipt.migration_committed);
        ASSERT_EQ(receipt.generation, (uint64_t)2);
        ASSERT_EQ(g_app_prepare_calls, 1);
        ASSERT_EQ(g_app_commit_calls, 1);
        ASSERT_EQ(g_app_abort_calls, 0);

        static const struct zcl_app_migration_v1 to_v2 = {
            .struct_size = sizeof(struct zcl_app_migration_v1),
            .from_schema = 1,
            .to_schema = 2,
            .prepare = app_migration_prepare,
            .commit = app_migration_commit,
            .abort = app_migration_abort,
        };
        struct zcl_app_manifest_v1 rejected_v2 = valid_manifest();
        rejected_v2.state_schema_version = 2;
        rejected_v2.required_capabilities |= ZCL_APP_CAP_RESIDENT_STATE;
        rejected_v2.migration = &to_v2;
        g_app_commit_fail = true;
        ASSERT(!zcl_app_runtime_v1_activate(runtime, &rejected_v2, &receipt));
        ASSERT(receipt.rolled_back && !receipt.ok);
        ASSERT_STR_EQ(receipt.phase, "migration_commit");
        ASSERT_EQ(g_app_abort_calls, 1);
        uint64_t generation = 0;
        uint32_t schema = 0;
        ASSERT(zcl_app_runtime_v1_active(runtime, &generation, &schema) ==
               &stateful_v1);
        ASSERT_EQ(generation, (uint64_t)2);
        ASSERT_EQ(schema, (uint32_t)1);

        ASSERT(!zcl_app_runtime_v1_activate(runtime, &stateless, &receipt));
        ASSERT_STR_EQ(receipt.phase, "migration");
        ASSERT(zcl_app_runtime_v1_active(runtime, &generation, &schema) ==
               &stateful_v1);
        zcl_app_runtime_v1_destroy(runtime);
        PASS();
    } _test_next:;
    return failures;
}

static int test_app_definition_compiler(void)
{
    int failures = 0;
    TEST("dev platform: strict compiler accepts Blog, Social, and Yardsale catalog") {
        struct zcl_app_definition_v1 blog, social, yardsale;
        struct zcl_result result =
            zcl_app_definition_load_v1(".", "blog", &blog);
        ASSERT(result.ok);
        ASSERT(blog.struct_size == sizeof(blog));
        ASSERT(blog.definition_version == ZCL_APP_DEFINITION_V1);
        ASSERT(strcmp(blog.app_id, "blog") == 0);
        ASSERT(strcmp(blog.display_name, "ZClassic Blog") == 0);
        ASSERT(strcmp(blog.app_version, "0.1.0") == 0);
        ASSERT(blog.resource_count == 2);
        ASSERT(blog.topic_count == 1);
        ASSERT(strcmp(blog.topics[0].name, "blog.posts.v1") == 0);
        ASSERT(blog.topics[0].wire_version == 1);
        ASSERT(blog.topics[0].max_event_bytes == 20000);
        ASSERT(blog.mount_count == 1);
        ASSERT(strcmp(blog.mounts[0].path, "/blog") == 0);
        ASSERT(blog.onion_declared && blog.onion_enabled);
        ASSERT(blog.znam_declared && strcmp(blog.znam, "blog") == 0);
        ASSERT(blog.state_schema_declared && blog.state_schema_version == 1);
        ASSERT(blog.simulation_count == 0);
        ASSERT((blog.required_capabilities & ZCL_APP_CAP_SIGNED_EVENTS) != 0);

        result = zcl_app_definition_load_v1(".", "social", &social);
        ASSERT(result.ok);
        ASSERT(strcmp(social.app_id, "social") == 0);
        ASSERT(social.resource_count == 4);
        ASSERT(social.topic_count == 1);
        ASSERT(strcmp(social.topics[0].name, "social.events.v1") == 0);
        ASSERT(social.mount_count == 1);
        ASSERT(strcmp(social.mounts[0].path, "/") == 0);
        ASSERT(social.simulation_count == 4);

        result = zcl_app_definition_load_v1(".", "yardsale", &yardsale);
        ASSERT(result.ok);
        ASSERT(strcmp(yardsale.app_id, "yardsale") == 0);
        ASSERT(strcmp(yardsale.display_name, "ZClassic Yardsale") == 0);
        ASSERT(yardsale.resource_count == 1);
        ASSERT(strcmp(yardsale.resources[0].name, "ads") == 0);
        ASSERT(yardsale.topic_count == 1);
        ASSERT(strcmp(yardsale.topics[0].name, "yardsale.ads.v1") == 0);
        ASSERT(yardsale.topics[0].wire_version == 1);
        ASSERT(yardsale.topics[0].max_event_bytes == 4096);
        ASSERT(yardsale.mount_count == 1);
        ASSERT(strcmp(yardsale.mounts[0].path, "/yardsale") == 0);
        ASSERT(yardsale.onion_declared && yardsale.onion_enabled);
        ASSERT(yardsale.znam_declared &&
               strcmp(yardsale.znam, "yardsale") == 0);
        ASSERT(yardsale.state_schema_declared &&
               yardsale.state_schema_version == 1);
        ASSERT(yardsale.simulation_count == 0);
        ASSERT((yardsale.required_capabilities &
                (ZCL_APP_CAP_CHAIN_READ | ZCL_APP_CAP_RESIDENT_STATE |
                 ZCL_APP_CAP_WEB_ROUTES | ZCL_APP_CAP_ONION_BINDING |
                 ZCL_APP_CAP_ZNAM_BINDING | ZCL_APP_CAP_P2P_TOPICS |
                 ZCL_APP_CAP_WALLET_REQUESTS)) ==
               (ZCL_APP_CAP_CHAIN_READ | ZCL_APP_CAP_RESIDENT_STATE |
                ZCL_APP_CAP_WEB_ROUTES | ZCL_APP_CAP_ONION_BINDING |
                ZCL_APP_CAP_ZNAM_BINDING | ZCL_APP_CAP_P2P_TOPICS |
                ZCL_APP_CAP_WALLET_REQUESTS));

        struct zcl_app_definition_catalog_v1 catalog;
        ASSERT(zcl_app_definition_builtin_count_v1() == 3);
        ASSERT(strcmp(zcl_app_definition_builtin_id_v1(0), "blog") == 0);
        ASSERT(strcmp(zcl_app_definition_builtin_id_v1(1), "social") == 0);
        ASSERT(strcmp(zcl_app_definition_builtin_id_v1(2), "yardsale") == 0);
        ASSERT(zcl_app_definition_builtin_id_v1(3) == NULL);
        ASSERT(zcl_app_definition_builtin_v1("blog"));
        ASSERT(zcl_app_definition_builtin_v1("yardsale"));
        ASSERT(!zcl_app_definition_builtin_v1("Blog"));
        ASSERT(!zcl_app_definition_builtin_v1("missing"));
        result = zcl_app_definition_builtin_catalog_compile_v1(".", &catalog);
        ASSERT(result.ok);
        ASSERT(catalog.struct_size == sizeof(catalog));
        ASSERT(catalog.catalog_version == ZCL_APP_DEFINITION_V1);
        ASSERT(catalog.app_count == 3);
        ASSERT(strcmp(catalog.apps[0].app_id, "blog") == 0);
        ASSERT(strcmp(catalog.apps[1].app_id, "social") == 0);
        ASSERT(strcmp(catalog.apps[2].app_id, "yardsale") == 0);

        static const char *const duplicate_ids[] = { "blog", "blog" };
        memset(&catalog, 0xa5, sizeof(catalog));
        result = zcl_app_definition_catalog_compile_v1(
            ".", duplicate_ids,
            sizeof(duplicate_ids) / sizeof(duplicate_ids[0]), &catalog);
        ASSERT(!result.ok);
        ASSERT(strstr(result.message, "duplicate catalog app id") != NULL);
        ASSERT(catalog.struct_size == 0 && catalog.app_count == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_strict_dev_app_producers(void)
{
    int failures = 0;
    TEST("dev platform: app describe and plan consume strict definitions only") {
        char body[8192];
        size_t n = zcl_devloop_app_describe_json(
            ".", "blog", body, sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        struct json_value doc = {0};
        ASSERT(json_read(&doc, body, n));
        ASSERT(strcmp(json_get_str(json_get(&doc, "status")), "ok") == 0);
        ASSERT(strcmp(json_get_str(json_get(&doc, "app_id")), "blog") == 0);
        ASSERT(strcmp(json_get_str(json_get(&doc, "display_name")),
                      "ZClassic Blog") == 0);
        ASSERT(strcmp(json_get_str(json_get(&doc, "compiler")),
                      "strict-bounded-v1") == 0);
        ASSERT(strcmp(json_get_str(json_get(&doc, "authority")),
                      "definition-only") == 0);
        const struct json_value *topics = json_get(&doc, "topics");
        ASSERT(topics && topics->type == JSON_ARR && topics->num_children == 1);
        ASSERT(strcmp(json_get_str(json_get(&topics->children[0], "name")),
                      "blog.posts.v1") == 0);
        ASSERT(strstr(body, "signed_events") != NULL);
        ASSERT(strstr(body, "runtime_authority") != NULL);
        json_free(&doc);

        n = zcl_devloop_app_plan_json(
            ".", "blog", "comments", body, sizeof(body));
        ASSERT(n > 0 && n < sizeof(body));
        memset(&doc, 0, sizeof(doc));
        ASSERT(json_read(&doc, body, n));
        ASSERT(strcmp(json_get_str(json_get(&doc, "mode")),
                      "preview-only") == 0);
        const struct json_value *writes = json_get(&doc, "writes");
        ASSERT(writes && writes->type == JSON_BOOL && !writes->val.b);
        ASSERT(strstr(body, "engine/models/src/comments.c") != NULL);
        ASSERT(strstr(body, "apps/blog/models/comments.c") == NULL);
        ASSERT(strstr(body, "writes and publishes nothing") != NULL);
        ASSERT(strstr(body, "dev app scaffold blog comments") != NULL);
        json_free(&doc);

        /* The strict compiler requires a real, valid app.def before
         * producing a description or even a preview-only resource plan. */
        ASSERT(zcl_devloop_app_describe_json(
            ".", "Blog", body, sizeof(body)) == 0);
        ASSERT(zcl_devloop_app_plan_json(
            ".", "missing", "posts", body, sizeof(body)) == 0);
        ASSERT(zcl_devloop_app_plan_json(
            ".", "blog", "Bad-Resource", body, sizeof(body)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_app_definition_hostile_fixtures(void)
{
    int failures = 0;
    TEST("dev platform: strict app compiler rejects hostile definitions") {
        static const struct {
            const char *name;
            const char *source;
            const char *error;
        } fixtures[] = {
            {
                "unknown directive",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n"
                "ZCL_APP_FUTURE(\"x\")\n",
                "unknown directive",
            },
            {
                "duplicate singleton",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n",
                "duplicate ZCL_APP",
            },
            {
                "malformed mount",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(WEB_ROUTES)\n"
                "ZCL_APP_WEB_MOUNT(\"/bad/../route\")\n",
                "invalid web mount",
            },
            {
                "missing mount capability",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n"
                "ZCL_APP_WEB_MOUNT(\"/fixture\")\n",
                "web mounts require WEB_ROUTES",
            },
            {
                "capability without mount",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(WEB_ROUTES)\n",
                "lacks a web mount",
            },
            {
                "duplicate mount",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(WEB_ROUTES)\n"
                "ZCL_APP_WEB_MOUNT(\"/fixture\")\n"
                "ZCL_APP_WEB_MOUNT(\"/fixture\")\n",
                "duplicate web mount",
            },
            {
                "duplicate topic",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(SIGNED_EVENTS)\n"
                "ZCL_APP_CAPABILITY(P2P_TOPICS)\n"
                "ZCL_APP_TOPIC(\"fixture.events.v1\", 1, 1024)\n"
                "ZCL_APP_TOPIC(\"fixture.events.v1\", 1, 2048)\n",
                "duplicate topic",
            },
            {
                "too many resources",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_RESOURCE(\"r00\")\nZCL_APP_RESOURCE(\"r01\")\n"
                "ZCL_APP_RESOURCE(\"r02\")\nZCL_APP_RESOURCE(\"r03\")\n"
                "ZCL_APP_RESOURCE(\"r04\")\nZCL_APP_RESOURCE(\"r05\")\n"
                "ZCL_APP_RESOURCE(\"r06\")\nZCL_APP_RESOURCE(\"r07\")\n"
                "ZCL_APP_RESOURCE(\"r08\")\nZCL_APP_RESOURCE(\"r09\")\n"
                "ZCL_APP_RESOURCE(\"r10\")\nZCL_APP_RESOURCE(\"r11\")\n"
                "ZCL_APP_RESOURCE(\"r12\")\nZCL_APP_RESOURCE(\"r13\")\n"
                "ZCL_APP_RESOURCE(\"r14\")\nZCL_APP_RESOURCE(\"r15\")\n"
                "ZCL_APP_RESOURCE(\"r16\")\n",
                "too many resources",
            },
            {
                "trailing junk",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\");\n",
                "trailing junk",
            },
            {
                "unknown capability",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(RAW_SOCKET)\n",
                "unknown capability",
            },
            {
                "duplicate capability",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n",
                "duplicate capability",
            },
            {
                "conflicting onion capability",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(WEB_ROUTES)\n"
                "ZCL_APP_CAPABILITY(ONION_BINDING)\n"
                "ZCL_APP_WEB_MOUNT(\"/fixture\")\n"
                "ZCL_APP_ONION(false)\n",
                "conflicts with disabled binding",
            },
            {
                "oversized topic event",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(SIGNED_EVENTS)\n"
                "ZCL_APP_CAPABILITY(P2P_TOPICS)\n"
                "ZCL_APP_TOPIC(\"fixture.events.v1\", 1, 65537)\n",
                "invalid topic declaration",
            },
            {
                "leading zero",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(SIGNED_EVENTS)\n"
                "ZCL_APP_CAPABILITY(P2P_TOPICS)\n"
                "ZCL_APP_TOPIC(\"fixture.events.v1\", 01, 1024)\n",
                "leading zero",
            },
            {
                "malformed declared id",
                "ZCL_APP(\"Fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n",
                "invalid app id",
            },
            {
                "malformed version",
                "ZCL_APP(\"fixture\", \"Fixture\", \"01.0.0\")\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n",
                "invalid semantic version",
            },
            {
                "unterminated comment",
                "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
                "ZCL_APP_CAPABILITY(CHAIN_READ)\n/* never closed",
                "unterminated comment",
            },
        };

        for (size_t i = 0; i < sizeof(fixtures) / sizeof(fixtures[0]); i++) {
            struct zcl_app_definition_v1 definition;
            memset(&definition, 0xa5, sizeof(definition));
            struct zcl_result result = zcl_app_definition_parse_v1(
                "fixture", fixtures[i].source, strlen(fixtures[i].source),
                &definition);
            ASSERT(!result.ok);
            ASSERT(strstr(result.message, fixtures[i].error) != NULL);
            ASSERT(definition.struct_size == 0);
        }

        static const char valid[] =
            "ZCL_APP(\"fixture\", \"Fixture\", \"1.0.0\")\n"
            "ZCL_APP_CAPABILITY(CHAIN_READ)\n";
        struct zcl_app_definition_v1 definition;
        struct zcl_result result = zcl_app_definition_parse_v1(
            "../fixture", valid, sizeof(valid) - 1, &definition);
        ASSERT(!result.ok);
        ASSERT(strstr(result.message, "path id") != NULL);
        ASSERT(definition.struct_size == 0);

        char unterminated_id[ZCL_APP_ID_MAX + 1];
        memset(unterminated_id, 'a', sizeof(unterminated_id));
        result = zcl_app_definition_parse_v1(
            unterminated_id, valid, sizeof(valid) - 1, &definition);
        ASSERT(!result.ok);
        ASSERT(strstr(result.message, "path id") != NULL);
        ASSERT(definition.struct_size == 0);

        static const char embedded_nul[] = {
            'Z','C','L','_','A','P','P','(', '"','f','i','x','t','u','r','e','"',
            ',', '"','F','i','x','t','u','r','e','"', ',', '"','1','.','0','.',
            '0','"',')','\n','\0','X'
        };
        result = zcl_app_definition_parse_v1(
            "fixture", embedded_nul, sizeof(embedded_nul), &definition);
        ASSERT(!result.ok);
        ASSERT(strstr(result.message, "embedded NUL") != NULL);
        ASSERT(definition.struct_size == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_signed_app_events(void)
{
    int failures = 0;
    struct wallet *wallet = NULL;
    struct zcl_app_event_signing_binding_v1 *binding = NULL;
    bool wallet_ready = false;
    TEST("dev platform: Core wallet signs canonical scoped App events") {
        static const uint8_t payload[] = "hello zclassic23";
        static const uint8_t expected_event_id[32] = {
            0xd2, 0xbf, 0x68, 0xe3, 0x05, 0xf1, 0xe5, 0x8a,
            0x02, 0xb0, 0x09, 0x43, 0x23, 0xd8, 0xfd, 0x8a,
            0xca, 0x29, 0x76, 0xe8, 0xa6, 0xdd, 0xaf, 0xe8,
            0x7a, 0x34, 0x59, 0x9d, 0xe3, 0xe4, 0xe3, 0xf8,
        };
        static const uint8_t high_s_signature[] = {
            0x30, 0x45, 0x02, 0x20, 0x2c, 0x27, 0x65, 0xc3,
            0x93, 0x17, 0xd3, 0x3a, 0xb0, 0x6e, 0x69, 0x6c,
            0x0a, 0x93, 0x4a, 0xff, 0xb0, 0xe6, 0x6b, 0xa5,
            0x2e, 0x80, 0x0f, 0xd6, 0x85, 0x3f, 0x8f, 0x10,
            0x5d, 0xd0, 0xe1, 0xb4, 0x02, 0x21, 0x00, 0x84,
            0xea, 0x62, 0x50, 0x59, 0x89, 0x60, 0x7a, 0x6b,
            0xe6, 0x27, 0x7d, 0xe7, 0x7e, 0x71, 0xf6, 0x54,
            0xd7, 0x30, 0x67, 0xe4, 0xc6, 0xe8, 0x71, 0x8d,
            0x55, 0x50, 0x71, 0xf1, 0xa6, 0xe9, 0x00,
        };
        struct privkey key;
        privkey_init(&key);
        key.vch[31] = 1;
        key.fValid = true;
        key.fCompressed = true;
        struct pubkey pubkey;
        ASSERT(privkey_get_pubkey(&key, &pubkey));
        struct key_id key_id = pubkey_get_id(&pubkey);

        wallet = zcl_calloc(1, sizeof(*wallet), "test_app_event_wallet");
        ASSERT(wallet != NULL);
        wallet_init(wallet);
        wallet_ready = true;
        ASSERT(wallet_import_key(wallet, &key));
        size_t wallet_tx_count = wallet->num_wallet_tx;
        size_t wallet_spent_count = wallet->num_spent;

        struct zcl_app_event_scope_v1 scope = test_social_scope();
        struct zcl_app_event_binding_test_spec_v1 binding_spec;
        memset(&binding_spec, 0, sizeof(binding_spec));
        binding_spec.struct_size = sizeof(binding_spec);
        binding_spec.operation = ZCL_APP_WALLET_OP_SIGN_EVENT_V1;
        binding_spec.app_generation = 7;
        binding_spec.grant_revision = 3;
        memset(binding_spec.grant_id, 0x11, sizeof(binding_spec.grant_id));
        memset(binding_spec.manifest_digest, 0x22,
               sizeof(binding_spec.manifest_digest));
        binding_spec.scope = scope;
        memcpy(binding_spec.author_key_id, key_id.id.data,
               sizeof(binding_spec.author_key_id));
        binding_spec.grant_active = true;
        struct zcl_app_event_intent_v1 intent =
            test_social_intent(payload, sizeof(payload) - 1);
        struct zcl_app_signed_event_v1 event;
        char why[256];

        ASSERT(zcl_app_event_signing_binding_v1_test_create(
            &binding_spec, &binding, why, sizeof(why)));

        ASSERT(zcl_app_signed_event_v1_sign_wallet(
            &intent, binding, wallet, &event, why, sizeof(why)));
        ASSERT(zcl_app_signed_event_v1_verify(
            &event, &scope, why, sizeof(why)));
        ASSERT(event.signature_len > 0 &&
               event.signature_len <= ZCL_APP_EVENT_SIGNATURE_MAX);
        ASSERT(memcmp(event.event_id, expected_event_id,
                      sizeof(expected_event_id)) == 0);

        uint8_t canonical[256];
        size_t canonical_len = 0;
        ASSERT(zcl_app_signed_event_v1_canonical_unsigned(
            &event, canonical, sizeof(canonical), &canonical_len,
            why, sizeof(why)));
        ASSERT(canonical_len == 187);
        ASSERT(canonical[0] == 1 && canonical[1] == 0 &&
               canonical[2] == 0 && canonical[3] == 0);
        ASSERT(canonical[36] == 6 && canonical[37] == 0);
        size_t required = 0;
        ASSERT(!zcl_app_signed_event_v1_canonical_unsigned(
            &event, NULL, 0, &required, why, sizeof(why)));
        ASSERT(required == canonical_len);

        struct zcl_app_signed_event_v1 replay;
        ASSERT(zcl_app_signed_event_v1_sign_wallet(
            &intent, binding, wallet, &replay,
            why, sizeof(why)));
        ASSERT(replay.signature_len == event.signature_len);
        ASSERT(memcmp(replay.signature, event.signature,
                      event.signature_len) == 0);
        ASSERT(memcmp(replay.event_id, event.event_id,
                      sizeof(event.event_id)) == 0);

        static const uint8_t tampered_payload[] = "jello zclassic23";
        struct zcl_app_signed_event_v1 bad = event;
        bad.payload.data = tampered_payload;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.app_id[0] = 'S';
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.topic[0] = 'x';
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.chain_id[0] ^= 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.author_key_id[0] ^= 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.author_pubkey[8] ^= 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.kind++;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.created_at++;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.sequence = 2;
        bad.previous_event_id[0] = 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.signature[bad.signature_len - 1] ^= 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.signature_len = ZCL_APP_EVENT_SIGNATURE_MAX + 1u;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        memset(bad.signature, 0, sizeof(bad.signature));
        memcpy(bad.signature, high_s_signature, sizeof(high_s_signature));
        bad.signature_len = sizeof(high_s_signature);
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        ASSERT(event.signature_len < sizeof(event.signature));
        bad = event;
        bad.signature[event.signature_len] = 1;
        ASSERT(zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.event_id[0] ^= 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.previous_event_id[0] = 1;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.payload.len = ZCL_APP_EVENT_PAYLOAD_MAX + 1u;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));
        bad = event;
        bad.payload.data = NULL;
        ASSERT(!zcl_app_signed_event_v1_verify(
            &bad, &scope, why, sizeof(why)));

        struct zcl_app_signed_event_v1 zero_event = {0};
        struct zcl_app_signed_event_v1 denied = event;
        struct zcl_app_event_signing_binding_v1 *denied_binding = NULL;
        struct zcl_app_event_binding_test_spec_v1 denied_spec = binding_spec;
        denied_spec.grant_active = false;
        ASSERT(!zcl_app_event_signing_binding_v1_test_create(
            &denied_spec, &denied_binding, why, sizeof(why)));
        ASSERT(denied_binding == NULL);
        ASSERT(!zcl_app_signed_event_v1_sign_wallet(
            &intent, NULL, wallet, &denied, why, sizeof(why)));
        ASSERT(memcmp(&denied, &zero_event, sizeof(denied)) == 0);

        struct zcl_app_event_binding_test_spec_v1 wrong_spec = binding_spec;
        wrong_spec.author_key_id[0] ^= 1;
        struct zcl_app_event_signing_binding_v1 *wrong_binding = NULL;
        ASSERT(zcl_app_event_signing_binding_v1_test_create(
            &wrong_spec, &wrong_binding, why, sizeof(why)));
        denied = event;
        ASSERT(!zcl_app_signed_event_v1_sign_wallet(
            &intent, wrong_binding, wallet, &denied, why, sizeof(why)));
        ASSERT(memcmp(&denied, &zero_event, sizeof(denied)) == 0);
        zcl_app_event_signing_binding_v1_test_destroy(wrong_binding);

        struct zcl_app_event_scope_v1 small_scope = scope;
        small_scope.max_event_bytes = (uint32_t)(canonical_len + 2 +
            event.signature_len);
        struct zcl_app_event_binding_test_spec_v1 small_spec = binding_spec;
        small_spec.scope = small_scope;
        struct zcl_app_event_signing_binding_v1 *small_binding = NULL;
        ASSERT(zcl_app_event_signing_binding_v1_test_create(
            &small_spec, &small_binding, why, sizeof(why)));
        denied = event;
        ASSERT(zcl_app_signed_event_v1_sign_wallet(
            &intent, small_binding, wallet, &denied, why, sizeof(why)));
        ASSERT(zcl_app_signed_event_v1_verify(
            &denied, &small_scope, why, sizeof(why)));
        zcl_app_event_signing_binding_v1_test_destroy(small_binding);
        small_scope.max_event_bytes--;
        small_spec.scope = small_scope;
        small_binding = NULL;
        ASSERT(zcl_app_event_signing_binding_v1_test_create(
            &small_spec, &small_binding, why, sizeof(why)));
        denied = event;
        ASSERT(!zcl_app_signed_event_v1_sign_wallet(
            &intent, small_binding, wallet, &denied, why, sizeof(why)));
        ASSERT(memcmp(&denied, &zero_event, sizeof(denied)) == 0);
        zcl_app_event_signing_binding_v1_test_destroy(small_binding);

        struct zcl_app_event_scope_v1 malformed_scope = scope;
        memset(malformed_scope.app_id, 'x', sizeof(malformed_scope.app_id));
        struct zcl_app_event_binding_test_spec_v1 malformed_spec = binding_spec;
        malformed_spec.scope = malformed_scope;
        struct zcl_app_event_signing_binding_v1 *malformed_binding = NULL;
        ASSERT(!zcl_app_event_signing_binding_v1_test_create(
            &malformed_spec, &malformed_binding, why, sizeof(why)));
        ASSERT(malformed_binding == NULL);

        uint8_t failed_id[32];
        memset(failed_id, 0xff, sizeof(failed_id));
        bad = event;
        bad.version = 0;
        ASSERT(!zcl_app_signed_event_v1_id(
            &bad, failed_id, why, sizeof(why)));
        uint8_t zero_id[32] = {0};
        ASSERT(memcmp(failed_id, zero_id, sizeof(failed_id)) == 0);
        ASSERT(wallet->num_wallet_tx == wallet_tx_count);
        ASSERT(wallet->num_spent == wallet_spent_count);
        PASS();
    } _test_next:;
    if (wallet) {
        if (wallet_ready)
            wallet_free(wallet);
        free(wallet);
    }
    zcl_app_event_signing_binding_v1_test_destroy(binding);
    return failures;
}

static int test_social_sim(void)
{
    int failures = 0;
    TEST("dev platform: social censorship proof is deterministic") {
        const uint64_t seed = UINT64_C(0x534f4349414c0001);
        struct zcl_social_sim_report a, b;
        ASSERT(zcl_social_app_sim_run(seed, &a));
        ASSERT(zcl_social_app_sim_run(seed, &b));
        ASSERT(a.censorship_bypassed);
        ASSERT(a.partition_rejoin_converged);
        ASSERT(a.late_joiner_caught_up);
        ASSERT(a.invalid_signature_rejected);
        ASSERT(a.real_secp256k1_verified);
        ASSERT(a.tampered_payload_rejected);
        ASSERT(a.wrong_author_rejected);
        ASSERT(a.forged_event_id_distinct);
        ASSERT(a.transcript == b.transcript);
        ASSERT(a.deliveries == b.deliveries);
        PASS();
    } _test_next:;
    return failures;
}

/* Native activation engine wiring (devloop_cycle.c / native_dev_command.c).
 * The retained dev.vcs.revert relink seam is ZCL_DEV_BUILD-only
 * (it execs `make`/`systemctl`), so this build
 * (-DZCL_TESTING, no ZCL_DEV_BUILD -- see test_core_refusal_token() above)
 * cannot reach it. What is reachable is its pure glue
 * (declared in devloop.h, defined in devloop_cycle.c under
 * `ZCL_DEV_BUILD || ZCL_TESTING`): the ZCL_DEV_NATIVE_ACTIVATION switch, the
 * dev-lane request builder, and the result mapper. The switch selects
 * retained machinery only; public publication entrypoints remain
 * contained for every value. */
static int test_native_activation_switch(void)
{
    int failures = 0;
    TEST("dev platform: retained native engine selector defaults OFF") {
        char *saved = getenv("ZCL_DEV_NATIVE_ACTIVATION");
        saved = saved ? strdup(saved) : NULL;

        dp_environment_unset("ZCL_DEV_NATIVE_ACTIVATION");
        ASSERT(!dev_activation_native_enabled());

        platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", "", 1);
        ASSERT(!dev_activation_native_enabled());

        platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", "0", 1);
        ASSERT(!dev_activation_native_enabled());

        platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", "nah", 1);
        ASSERT(!dev_activation_native_enabled());

        platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", "1", 1);
        ASSERT(dev_activation_native_enabled());

        platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", "true", 1);
        ASSERT(dev_activation_native_enabled());

        platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", "yes", 1);
        ASSERT(dev_activation_native_enabled());

        if (saved) {
            platform_environment_set("ZCL_DEV_NATIVE_ACTIVATION", saved, 1);
            free(saved);
        } else {
            dp_environment_unset("ZCL_DEV_NATIVE_ACTIVATION");
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_activation_request_builder(void)
{
    int failures = 0;
    TEST("dev platform: dev_activation_request_from_cycle builds dev-lane defaults") {
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "native_activation", "request");
        char *saved_home = getenv("HOME");
        saved_home = saved_home ? strdup(saved_home) : NULL;
        char *saved_gen_root = getenv("ZCL_DEV_GENERATION_ROOT");
        saved_gen_root = saved_gen_root ? strdup(saved_gen_root) : NULL;
        dp_environment_unset("ZCL_DEV_GENERATION_ROOT");
        platform_environment_set("HOME", dir, 1);

        struct dev_activation_cycle_request creq;
        ASSERT(dev_activation_request_from_cycle("/repo", "abc1234", &creq));
        ASSERT(strcmp(creq.req.repo_root, "/repo") == 0);
        ASSERT(strcmp(creq.req.artifact_path,
                      "/repo/build/bin/zclassic23-dev") == 0);
        ASSERT(strcmp(creq.req.build_commit, "abc1234") == 0);
        ASSERT(strcmp(creq.req.build_type, "fast") == 0);
        ASSERT(strcmp(creq.req.unit, "zcl23-dev.service") == 0);
        ASSERT(creq.req.rpcport == 18252);
        ASSERT(creq.req.mode == DEV_ACTIVATION_MODE_ACTIVATE);
        char want_datadir[1024], want_gen_root[1024];
        snprintf(want_datadir, sizeof(want_datadir), "%s/.zclassic-c23-dev", dir);
        snprintf(want_gen_root, sizeof(want_gen_root),
                "%s/.local/lib/zclassic23-dev", dir);
        ASSERT(strcmp(creq.req.datadir, want_datadir) == 0);
        ASSERT(strcmp(creq.req.gen_root, want_gen_root) == 0);

        /* ZCL_DEV_GENERATION_ROOT overrides the default, same as
         * deploy-dev-lane.sh and native_dev_command.c:dev_generation_root(). */
        platform_environment_set("ZCL_DEV_GENERATION_ROOT", "/custom/gen-root", 1);
        ASSERT(dev_activation_request_from_cycle("/repo", "abc1234", &creq));
        ASSERT(strcmp(creq.req.gen_root, "/custom/gen-root") == 0);
        dp_environment_unset("ZCL_DEV_GENERATION_ROOT");

        /* build_commit may be empty (the vcs.vcs.revert seam's use) but not
         * NULL; repo_root/out must not be NULL either. */
        ASSERT(dev_activation_request_from_cycle("/repo", "", &creq));
        ASSERT(creq.req.build_commit[0] == '\0');
        ASSERT(!dev_activation_request_from_cycle(NULL, "abc1234", &creq));
        ASSERT(!dev_activation_request_from_cycle("/repo", NULL, &creq));
        ASSERT(!dev_activation_request_from_cycle("/repo", "abc1234", NULL));

        dp_environment_unset("HOME");
        ASSERT(!dev_activation_request_from_cycle("/repo", "abc1234", &creq));

        if (saved_home) {
            platform_environment_set("HOME", saved_home, 1);
            free(saved_home);
        } else {
            dp_environment_unset("HOME");
        }
        if (saved_gen_root) {
            platform_environment_set("ZCL_DEV_GENERATION_ROOT", saved_gen_root, 1);
            free(saved_gen_root);
        } else {
            dp_environment_unset("ZCL_DEV_GENERATION_ROOT");
        }
        test_rm_rf_recursive(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_activation_result_mapping(void)
{
    int failures = 0;
    TEST("dev platform: dev_activation_map_result maps status/capsule/generation") {
        struct dev_activation_result r = {0};
        r.status = DEV_ACTIVATION_OK;
        snprintf(r.candidate_sha256, sizeof(r.candidate_sha256),
                "%064x", 0);
        struct dev_activation_cycle_outcome out;
        dev_activation_map_result(&r, &out);
        ASSERT(out.ok);
        ASSERT(out.capsule[0] == '\0');
        ASSERT(strcmp(out.generation_hex, r.candidate_sha256) == 0);

        memset(&r, 0, sizeof(r));
        r.status = DEV_ACTIVATION_E_PREFLIGHT;
        snprintf(r.failure_capsule, sizeof(r.failure_capsule),
                "candidate preflight failed");
        dev_activation_map_result(&r, &out);
        ASSERT(!out.ok);
        ASSERT(strcmp(out.capsule, "candidate preflight failed") == 0);

        /* When failure_capsule is empty, verify_detail is the fallback. */
        memset(&r, 0, sizeof(r));
        r.status = DEV_ACTIVATION_E_ACTIVATE;
        snprintf(r.verify_detail, sizeof(r.verify_detail),
                "activation probe did not become ready");
        dev_activation_map_result(&r, &out);
        ASSERT(!out.ok);
        ASSERT(strcmp(out.capsule, "activation probe did not become ready") == 0);

        /* NULL result -> zeroed, never-ok outcome, never a crash. */
        dev_activation_map_result(NULL, &out);
        ASSERT(!out.ok);
        ASSERT(out.capsule[0] == '\0');
        ASSERT(out.generation_hex[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

bool dev_activation_selector_string(const char *blob, size_t len,
                                     char *out, size_t out_sz);

static int test_activation_selector_records(void)
{
    int failures = 0;
    TEST("dev platform: activation selector refuses hidden or malformed suffixes") {
        static const char good[] = "{\"generation\":\"gen-a\"}";
        char body[256], out[80];
        for (unsigned row = 0; row < 7; row++) {
            memcpy(body, good, sizeof(good));
            size_t len = sizeof(good) - 1;
            if (row == 1) body[len++] = '\n';
            if (row == 2) { body[len++] = 0; body[len++] = 'x'; }
            if (row == 3) body[len++] = 'x';
            if (row == 4) len--;
            if (row == 5) { memset(body + len, ' ', sizeof(body) - len); len = sizeof(body); }
            if (row == 6) {
                static const char array[] = "[{\"generation\":\"gen-a\"}]";
                memcpy(body, array, sizeof(array)); len = sizeof(array) - 1;
            }
            memset(out, 'x', sizeof(out));
            bool ok = dev_activation_selector_string(body, len, out, sizeof(out));
            ASSERT(ok == (row < 2));
            ASSERT((row < 2) ? strcmp(out, "gen-a") == 0 : out[0] == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_activation_mapping_and_selector_records(void)
{
    return test_native_activation_result_mapping() + test_activation_selector_records();
}

static int test_watch_start_wait_reply(void)
{
    int failures = 0;
    TEST("dev platform: starting lock with a live watcher is blocked, dead pid fails") {
        /* Fresh-start wait: a live watcher that holds the lock in `starting`
         * is BLOCKED/WATCH_STARTING (retryable). A dead pid is still
         * WATCH_START_FAILED — the lock was never acquired. */
        struct zcl_dev_watch_start_wait_reply starting =
            zcl_native_dev_watch_start_wait_classify(
                4242, false, true, (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY,
                (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
        ASSERT(starting.status == (int)ZCL_COMMAND_STATUS_BLOCKED);
        ASSERT(starting.exit_code == (int)ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT(starting.retryable);
        ASSERT(strcmp(starting.code, "WATCH_STARTING") == 0);
        ASSERT(strcmp(starting.message,
                      "watcher did not finish source reconciliation within "
                      "5 seconds") == 0);
        struct zcl_dev_watch_start_wait_reply dead =
            zcl_native_dev_watch_start_wait_classify(
                4242, false, false, (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY,
                (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
        ASSERT(dead.status == (int)ZCL_COMMAND_STATUS_FAILED);
        ASSERT(dead.exit_code == (int)ZCL_COMMAND_EXIT_FAILED);
        ASSERT(dead.retryable);
        ASSERT(strcmp(dead.code, "WATCH_START_FAILED") == 0);
        ASSERT(strcmp(dead.message,
                      "watcher did not acquire its singleton lock") == 0);
        struct zcl_dev_watch_start_wait_reply pid1 =
            zcl_native_dev_watch_start_wait_classify(
                1, false, true, (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY,
                (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
        ASSERT(strcmp(pid1.code, "WATCH_START_FAILED") == 0);
        struct zcl_dev_watch_start_wait_reply mismatch =
            zcl_native_dev_watch_start_wait_classify(
                4242, false, true, (int)ZCL_DEVLOOP_PUBLISH_APPLY,
                (int)ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
        ASSERT(strcmp(mismatch.code, "WATCH_START_FAILED") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_watch_relevance(void)
{
    int failures = 0;
    TEST("dev platform: watcher ignores transient lint fixtures, keeps real edits") {
        /* Transient `_*fixture*` .c files written by lint tests must not fire a reload cycle. */
        static const char *const fixtures[] = {
            "app/_lint_gate_fixture_tmp.c",
            "app/_node_db_exec_lint_fixture_probe_tmp.c",
            "app/_e10_offshape_fixture_probe_tmp.c",
            "engine/controllers/src/_coins_lookup_guard_fixture_tmp.c",
            "engine/jobs/src/_e5_stage_fixture_tmp_stage.c",
            "engine/modules/storage/src/_e4_pure_fixture_projection.c",
            "contexts/wallet/domain/src/_domain_purity_fixture_tmp.c",
        };
        for (size_t i = 0; i < sizeof(fixtures) / sizeof(fixtures[0]); i++)
            ASSERT(!zcl_devloop_path_is_relevant(fixtures[i]));

        /* Real edits — including the genuine fixture SOURCES under
         * tests/harness/fixtures/ (no leading underscore) — must still fire. */
        static const char *const real[] = {
            "engine/reducer/jobs/src/stage_repair_reducer_frontier_coin.c",
            "core/consensus/src/check_block.c",
            "tools/dev/devloop_watch.c",
            "tests/harness/fixtures/raw_sqlite_step_fixture.c",
            "docs/agent/HANDOFF.md",
            "Makefile",
            "cognition/controllers/include/controllers/agent_impact_rules.def",
        };
        for (size_t i = 0; i < sizeof(real) / sizeof(real[0]); i++)
            ASSERT(zcl_devloop_path_is_relevant(real[i]));

        /* Editor temp / build / vcs noise stays filtered. */
        ASSERT(!zcl_devloop_path_is_relevant("engine/services/src/foo.c~"));
        ASSERT(!zcl_devloop_path_is_relevant("build/bin/zclassic23"));
        ASSERT(!zcl_devloop_path_is_relevant(".git/index"));
        ASSERT(!zcl_devloop_path_is_relevant(""));
        ASSERT(!zcl_devloop_path_is_relevant(NULL));
        /* Reading/compiling source may update atime and emit IN_ATTRIB. That
         * is not a save and must never recursively cancel the active epoch. */
        ASSERT(!zcl_devloop_watch_event_is_mutation(IN_ATTRIB));
        ASSERT(zcl_devloop_watch_event_is_mutation(IN_CLOSE_WRITE));
        ASSERT(zcl_devloop_watch_event_is_mutation(IN_MOVED_TO));
        ASSERT(zcl_devloop_watch_event_is_mutation(IN_DELETE));
        /* A cancelled focused test can leave its dot-prefixed scratch
         * directory briefly visible at the checkout root. Directory noise
         * the recursive watcher never enters must not synthesize a Makefile
         * change and supersede the exact source epoch being proved. */
        ASSERT(zcl_devloop_watch_dir_is_ignored(".zcl_test_api"));
        ASSERT(zcl_devloop_watch_dir_is_ignored("test-tmp"));
        ASSERT(zcl_devloop_watch_dir_is_ignored("build"));
        ASSERT(!zcl_devloop_watch_dir_is_ignored("app"));
        ASSERT(!zcl_devloop_watch_dir_is_ignored("lib"));
        PASS();
    } _test_next:;
    return failures;
}

static void fill_hex(char out[65], char digit)
{
    memset(out, digit, 64);
    out[64] = 0;
}

/* The whole fixture below is POSIX process-and-locking semantics: fork(2)/
 * waitpid(2) concurrent writers, O_CLOEXEC, and AT_FDCWD/utimensat. It is
 * exercised only on POSIX; it is never expected to run on Windows, only to
 * stay syntactically valid there (mingw ships none of the above). */
#if !defined(_WIN32)
static bool failure_record_path(char out[PATH_MAX], const char *home,
                                const struct zcl_dev_failure_record *record,
                                const char *leaf)
{
    int n = snprintf(
        out, PATH_MAX,
        "%s/.local/state/zclassic23-dev/workspaces/%s/failures/%s/%s",
        home, record->workspace_id, record->failure_id, leaf);
    return n > 0 && n < PATH_MAX;
}

#define FS_REQUIRE(expr)                                                     \
    do {                                                                     \
        if (!(expr)) {                                                       \
            fprintf(stderr, "failure-store fixture failed at %s:%d: %s\n", \
                    __FILE__, __LINE__, #expr);                              \
            goto cleanup;                                                    \
        }                                                                    \
    } while (0)

static bool dp_failure_store_workspaces(const char *home, char *repo1,
                                        char *repo2, char *repo3)
{
    if (snprintf(repo1, PATH_MAX, "%s/repo1", home) <= 0 ||
        snprintf(repo2, PATH_MAX, "%s/repo2", home) <= 0 ||
        snprintf(repo3, PATH_MAX, "%s/repo3", home) <= 0 ||
        mkdir(repo1, 0700) != 0 || mkdir(repo2, 0700) != 0 ||
        mkdir(repo3, 0700) != 0 || platform_environment_set("HOME", home, 1) != 0)
        return false;
    return true;
}

    static const char cycle[] =
        "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
        "\"status\":\"passed\",\"action\":\"check\","
        "\"reason\":\"fixture\",\"phase\":\"verify\","
        "\"runtime_published\":false,\"elapsed_ms\":1,\"files\":[]}";
    static const char cycle_impact[] =
        "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
        "\"status\":\"impact_ready\",\"action\":\"reflex\","
        "\"reason\":\"fixture\",\"phase\":\"IMPACT_READY\","
        "\"runtime_published\":false,\"elapsed_ms\":2,\"files\":[]}";
    static const char cycle_compile[] =
        "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
        "\"status\":\"compile_green\",\"action\":\"reflex\","
        "\"reason\":\"fixture\",\"phase\":\"COMPILE_GREEN\","
        "\"runtime_published\":false,\"elapsed_ms\":3,\"files\":[]}";

static bool dp_failure_store_records(const char *repo1, const char *repo2,
                                     char *state_dir_out,
                                     struct zcl_dev_failure_record *record_out)
{
    char state_dir[PATH_MAX];
    char source[65], mutation1[65], mutation2[65], execution1[65],
         execution2[65], why[192] = {0};
    fill_hex(source, 'a');
    fill_hex(mutation1, 'b');
    fill_hex(mutation2, 'd');
    fill_hex(execution1, 'c');
    fill_hex(execution2, 'e');

    struct zcl_dev_failure_record record, readback;
    FS_REQUIRE(zcl_dev_failure_read_latest(repo1, &readback, why,
                                           sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_ABSENT);
    FS_REQUIRE(zcl_devloop_workspace_state_dir(repo1, state_dir,
                                               sizeof(state_dir)));
    FS_REQUIRE(access(state_dir, F_OK) != 0); /* reads create no state */

    char normalized[ZCL_DEV_FAILURE_ERROR_MAX], pinned[65];
    FS_REQUIRE(zcl_dev_failure_normalize_error(
        " \tfoo.c:1: error: bad   token \r\nignored",
        normalized));
    FS_REQUIRE(strcmp(normalized, "foo.c:1: error: bad token") == 0);
    FS_REQUIRE(zcl_dev_failure_compute_id(
        source, "verify.compile", "foo.c:1: error: bad", pinned));
    FS_REQUIRE(strcmp(
        pinned,
        "be4309e5f776d702bf96a5ed6d36b5be1dfd559176bb7b767860ffd00af14b37")
        == 0);

    const char *error = "foo.c:12:5: error: bad token";
    const char *capsule =
        "first_error=foo.c:12:5: error: bad token\n\"quoted\"\\tail";
    FS_REQUIRE(zcl_dev_failure_record_failure(
        repo1, source, mutation1, execution1, "verify.compile", error,
        capsule, "dev.ff", &record, why, sizeof(why)));
    FS_REQUIRE(record.repeat_count == 1);
    FS_REQUIRE(strcmp(record.first_source_mutation, mutation1) == 0);
    FS_REQUIRE(strcmp(record.first_execution_id, execution1) == 0);
    FS_REQUIRE(strcmp(record.retry_command, "dev.ff") == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo1, record.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_FOUND);
    FS_REQUIRE(strcmp(readback.record_digest, record.record_digest) == 0);
    FS_REQUIRE(zcl_dev_failure_match_latest(
        repo1, source, mutation1, execution1, "verify.compile", &readback,
        why, sizeof(why)));
    FS_REQUIRE(!zcl_dev_failure_match_latest(
        repo1, source, mutation2, execution1, "verify.compile", &readback,
        why, sizeof(why)) && why[0] == 0);
    FS_REQUIRE(!zcl_dev_failure_note_coalesced(
        repo1, record.failure_id, source, mutation2, execution1,
        "verify.compile", &readback, why, sizeof(why)));
    FS_REQUIRE(zcl_dev_failure_note_coalesced(
        repo1, record.failure_id, source, mutation1, execution1,
        "verify.compile", &readback, why, sizeof(why)));
    FS_REQUIRE(readback.repeat_count == 2);

    struct zcl_dev_failure_record observed;
    FS_REQUIRE(zcl_dev_failure_record_failure(
        repo1, source, mutation2, execution2, "verify.compile", error,
        capsule, "dev.ff", &observed, why, sizeof(why)));
    FS_REQUIRE(strcmp(observed.failure_id, record.failure_id) == 0);
    FS_REQUIRE(observed.repeat_count == 3);
    FS_REQUIRE(strcmp(observed.first_source_mutation, mutation1) == 0);
    FS_REQUIRE(strcmp(observed.first_execution_id, execution1) == 0);
    FS_REQUIRE(zcl_dev_failure_match_latest(
        repo1, source, mutation2, execution2, "verify.compile", &readback,
        why, sizeof(why)));

    pid_t children[8];
    for (size_t i = 0; i < 8; i++) {
        children[i] = fork();
        FS_REQUIRE(children[i] >= 0);
        if (children[i] == 0) {
            struct zcl_dev_failure_record child_record;
            char child_why[128] = {0};
            bool child_ok = zcl_dev_failure_note_coalesced(
                repo1, record.failure_id, source, mutation2, execution2,
                "verify.compile", &child_record, child_why,
                sizeof(child_why));
            _exit(child_ok ? 0 : 90);
        }
    }
    for (size_t i = 0; i < 8; i++) {
        int status = 0;
        FS_REQUIRE(waitpid(children[i], &status, 0) == children[i]);
        FS_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    FS_REQUIRE(zcl_dev_failure_read(repo1, record.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_FOUND);
    FS_REQUIRE(readback.repeat_count == 11);
    FS_REQUIRE(zcl_dev_failure_read_latest(repo2, &readback, why,
                                           sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_ABSENT);

    memcpy(state_dir_out, state_dir, sizeof(state_dir));
    *record_out = record;
    return true;
cleanup:
    return false;
}

    /* Cycle verdicts share the exact worktree scope and distinguish absent,
     * found, and invalid sealed state. */
static bool dp_failure_store_cycle_capture(const char *repo1,
                                           const char *repo2,
                                           const char *state_dir, char *path_out,
                                           char *sealed_out,
                                           size_t *sealed_cycle_len_out,
                                           int64_t *first_epoch_out)
{
    char why[192] = {0};
    char path[PATH_MAX];
    char sealed_cycle_record[32768];
    FS_REQUIRE(zcl_devloop_cycle_state_write(
        repo1, cycle, sizeof(cycle) - 1, why, sizeof(why)));
    char cycle_out[4096];
    size_t cycle_len = 0;
    int64_t cycle_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len, &cycle_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(cycle_len == sizeof(cycle) - 1 &&
               memcmp(cycle_out, cycle, cycle_len) == 0 && cycle_epoch > 0);
    int64_t first_cycle_epoch = cycle_epoch;
    cycle_len = 0;
    cycle_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_read_after(
        repo1, 0, cycle_out, sizeof(cycle_out), &cycle_len, &cycle_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(cycle_epoch == first_cycle_epoch &&
               cycle_len == sizeof(cycle) - 1 &&
               memcmp(cycle_out, cycle, cycle_len) == 0);
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo2, cycle_out, sizeof(cycle_out), &cycle_len, &cycle_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_ABSENT);

    FS_REQUIRE(snprintf(path, sizeof(path), "%s/native-cycle.json",
                        state_dir) > 0);
    FILE *cycle_file = fopen(path, "r");
    FS_REQUIRE(cycle_file != NULL);
    size_t sealed_cycle_len =
        fread(sealed_cycle_record, 1, sizeof(sealed_cycle_record), cycle_file);
    FS_REQUIRE(!ferror(cycle_file) && fclose(cycle_file) == 0 &&
               sealed_cycle_len > 0 &&
               sealed_cycle_len < sizeof(sealed_cycle_record));
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    FS_REQUIRE(fd >= 0 && pwrite(fd, "X", 1, 0) == 1 && close(fd) == 0);
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len, &cycle_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_INVALID);
    FS_REQUIRE(!zcl_devloop_cycle_state_write(
        repo1, cycle, sizeof(cycle) - 1, why, sizeof(why)));

    memcpy(path_out, path, sizeof(path));
    memcpy(sealed_out, sealed_cycle_record, sealed_cycle_len);
    *sealed_cycle_len_out = sealed_cycle_len;
    *first_epoch_out = first_cycle_epoch;
    return true;
cleanup:
    return false;
}

static bool dp_failure_store_cycle_restore(const char *repo1, char *path,
                                           const char *sealed_cycle_record,
                                           size_t sealed_cycle_len,
                                           int64_t first_cycle_epoch,
                                           int64_t *second_epoch_out,
                                           int64_t *third_epoch_out)
{
    char why[192] = {0};
    char cycle_out[4096];
    size_t cycle_len = 0;
    int64_t cycle_epoch = 0;
    FILE *cycle_file = NULL;
    /* Publication fails closed on corrupt current state. Physical restoration
     * of the exact prior sealed generation recovers without lowering epoch. */
    cycle_file = fopen(path, "w");
    FS_REQUIRE(cycle_file != NULL &&
               fwrite(sealed_cycle_record, 1, sealed_cycle_len, cycle_file) ==
                   sealed_cycle_len &&
               fflush(cycle_file) == 0 && fsync(fileno(cycle_file)) == 0 &&
               fclose(cycle_file) == 0);
    int64_t restored_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len, &restored_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(restored_epoch == first_cycle_epoch);
    FS_REQUIRE(zcl_devloop_cycle_stream_reset(
        repo1, restored_epoch, why, sizeof(why)));
    int64_t second_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_stream_publish(
        repo1, cycle_impact, sizeof(cycle_impact) - 1, &second_epoch,
        why, sizeof(why)));
    FS_REQUIRE(second_epoch == restored_epoch + 1);
    int64_t still_durable_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len, &still_durable_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(still_durable_epoch == restored_epoch);
    /* The volatile bounded stream is observable before its durable journal
     * consumer runs; this is the latency firewall's load-bearing property. */
    FS_REQUIRE(zcl_devloop_cycle_state_read_after(
        repo1, first_cycle_epoch, cycle_out, sizeof(cycle_out), &cycle_len,
        &cycle_epoch, why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(cycle_epoch == second_epoch &&
               cycle_len == sizeof(cycle_impact) - 1 &&
               memcmp(cycle_out, cycle_impact, cycle_len) == 0);

    int64_t third_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_stream_publish(
        repo1, cycle_compile, sizeof(cycle_compile) - 1, &third_epoch,
        why, sizeof(why)));
    FS_REQUIRE(zcl_devloop_cycle_state_read_after(
        repo1, second_epoch, cycle_out, sizeof(cycle_out), &cycle_len,
        &third_epoch, why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(third_epoch == second_epoch + 1 &&
               cycle_len == sizeof(cycle_compile) - 1 &&
               memcmp(cycle_out, cycle_compile, cycle_len) == 0);
    /* One post-feedback flush seals every earlier volatile event in order;
     * callers never have to move epoch numbers or bodies by hand. */
    FS_REQUIRE(zcl_devloop_cycle_stream_flush_through(
        repo1, third_epoch, why, sizeof(why)));
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len, &still_durable_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(still_durable_epoch == third_epoch);

    /* Restarting the resident stream at its durable anchor must discard every
     * unjournaled slot from the prior generation, even when the ring file was
     * already at its final size. */
    pid_t stream_child = fork();
    FS_REQUIRE(stream_child >= 0);
    if (stream_child == 0) {
        char child_why[128] = {0};
        int64_t child_epoch = 0;
        platform_sleep_ms(20);
        bool child_ok = zcl_devloop_cycle_stream_publish(
            repo1, cycle_impact, sizeof(cycle_impact) - 1, &child_epoch,
            child_why, sizeof(child_why));
        _exit(child_ok ? 0 : 92);
    }
    int64_t abandoned_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_wait_after(
        repo1, third_epoch, 1000, cycle_out, sizeof(cycle_out), &cycle_len,
        &abandoned_epoch, why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    int stream_status = 0;
    FS_REQUIRE(waitpid(stream_child, &stream_status, 0) == stream_child);
    FS_REQUIRE(WIFEXITED(stream_status) && WEXITSTATUS(stream_status) == 0);
    FS_REQUIRE(abandoned_epoch == third_epoch + 1);
    FS_REQUIRE(zcl_devloop_cycle_stream_reset(
        repo1, third_epoch, why, sizeof(why)));
    FS_REQUIRE(zcl_devloop_cycle_state_read_after(
        repo1, third_epoch, cycle_out, sizeof(cycle_out), &cycle_len,
        &cycle_epoch, why, sizeof(why)) == ZCL_DEVLOOP_STATE_ABSENT);

    /* Inode timestamp changes are not wait authority. */
    struct timespec times[2] = {
        { .tv_sec = 1, .tv_nsec = 0 }, { .tv_sec = 1, .tv_nsec = 0 }
    };
    FS_REQUIRE(utimensat(AT_FDCWD, path, times, 0) == 0);
    int64_t timestamp_tamper_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len,
        &timestamp_tamper_epoch, why, sizeof(why)) ==
               ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(timestamp_tamper_epoch == third_epoch);

    *second_epoch_out = second_epoch;
    *third_epoch_out = third_epoch;
    return true;
cleanup:
    return false;
}

static bool dp_failure_store_concurrent(const char *repo1,
                                        const char *state_dir,
                                        int64_t first_cycle_epoch,
                                        int64_t second_epoch,
                                        int64_t third_epoch)
{
    char why[192] = {0};
    char cycle_out[4096];
    size_t cycle_len = 0;
    int64_t cycle_epoch = 0;
    int fd;
    /* Concurrent writers serialize through the workspace capability lock. */
    pid_t cycle_children[8];
    for (size_t i = 0; i < 8; i++) {
        cycle_children[i] = fork();
        FS_REQUIRE(cycle_children[i] >= 0);
        if (cycle_children[i] == 0) {
            char child_why[128] = {0};
            bool child_ok = zcl_devloop_cycle_state_write(
                repo1, cycle, sizeof(cycle) - 1, child_why,
                sizeof(child_why));
            _exit(child_ok ? 0 : 91);
        }
    }
    for (size_t i = 0; i < 8; i++) {
        int status = 0;
        FS_REQUIRE(waitpid(cycle_children[i], &status, 0) ==
                   cycle_children[i]);
        FS_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    int64_t concurrent_epoch = 0;
    FS_REQUIRE(zcl_devloop_cycle_state_read(
        repo1, cycle_out, sizeof(cycle_out), &cycle_len, &concurrent_epoch,
        why, sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND);
    FS_REQUIRE(concurrent_epoch == third_epoch + 8);

    /* The first-newer contract never jumps over a damaged sealed event. */
    char event_path[PATH_MAX];
    FS_REQUIRE(snprintf(event_path, sizeof(event_path),
                        "%s/cycle-events/%020lld.json", state_dir,
                        (long long)second_epoch) > 0);
    fd = open(event_path, O_WRONLY | O_CLOEXEC);
    FS_REQUIRE(fd >= 0 && pwrite(fd, "X", 1, 0) == 1 && close(fd) == 0);
    FS_REQUIRE(zcl_devloop_cycle_state_read_after(
        repo1, first_cycle_epoch, cycle_out, sizeof(cycle_out), &cycle_len,
        &cycle_epoch, why, sizeof(why)) == ZCL_DEVLOOP_STATE_INVALID);
    FS_REQUIRE(strcmp(why, "cycle_event_integrity_invalid") == 0);
    return true;
cleanup:
    return false;
}

static bool dp_failure_store_seal_observations(
    const char *home, const char *repo1, const char *repo2,
    struct zcl_dev_failure_record record)
{
    char why[192] = {0};
    char source[65], mutation1[65], execution1[65];
    struct zcl_dev_failure_record readback;
    char path[PATH_MAX];
    int fd;
    fill_hex(source, 'a');
    fill_hex(mutation1, 'b');
    fill_hex(execution1, 'c');
    const char *error = "foo.c:12:5: error: bad token";
    const char *capsule =
        "first_error=foo.c:12:5: error: bad token\n\"quoted\"\\tail";
    /* A syntactically valid-looking counter edit still breaks its SHA3 seal. */
    FS_REQUIRE(failure_record_path(path, home, &record,
                                   "observations.json"));
    char observation_body[1024];
    FILE *observation_file = fopen(path, "r");
    FS_REQUIRE(observation_file != NULL);
    size_t observation_len = fread(observation_body, 1,
                                   sizeof(observation_body) - 1,
                                   observation_file);
    FS_REQUIRE(!ferror(observation_file) && fclose(observation_file) == 0 &&
               observation_len > 0);
    observation_body[observation_len] = 0;
    char *count_value = strstr(observation_body, "\"count\":11");
    FS_REQUIRE(count_value != NULL);
    fd = open(path, O_WRONLY | O_CLOEXEC);
    off_t count_digit = (off_t)(count_value - observation_body) +
                        (off_t)strlen("\"count\":1");
    FS_REQUIRE(fd >= 0 && pwrite(fd, "2", 1, count_digit) == 1 &&
               close(fd) == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo1, record.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_INVALID);

    /* A second workspace proves private-mode, hardlink, and symlink rejection
     * without relying on the now-intentionally-corrupt first record. */
    struct zcl_dev_failure_record record2;
    FS_REQUIRE(zcl_dev_failure_record_failure(
        repo2, source, mutation1, execution1, "verify.compile", error,
        capsule, "dev.ff", &record2, why, sizeof(why)));
    FS_REQUIRE(failure_record_path(path, home, &record2, "base.json"));
    FS_REQUIRE(chmod(path, 0644) == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo2, record2.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_INVALID);
    FS_REQUIRE(chmod(path, 0600) == 0);
    char alias[PATH_MAX];
    FS_REQUIRE(snprintf(alias, sizeof(alias), "%s.hardlink", path) > 0);
    FS_REQUIRE(link(path, alias) == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo2, record2.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_INVALID);
    FS_REQUIRE(unlink(alias) == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo2, record2.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_FOUND);
    FS_REQUIRE(unlink(path) == 0 && symlink("/etc/passwd", path) == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo2, record2.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_INVALID);
    return true;
cleanup:
    return false;
}

static bool dp_failure_store_third_workspace(const char *home,
                                             const char *repo3)
{
    char why[192] = {0};
    char source[65], mutation1[65], execution1[65];
    struct zcl_dev_failure_record readback;
    char path[PATH_MAX];
    int fd;
    fill_hex(source, 'a');
    fill_hex(mutation1, 'b');
    fill_hex(execution1, 'c');
    const char *error = "foo.c:12:5: error: bad token";
    const char *capsule =
        "first_error=foo.c:12:5: error: bad token\n\"quoted\"\\tail";
    /* Third workspace: an unsealed extra JSON field is rejected. */
    struct zcl_dev_failure_record record3;
    FS_REQUIRE(zcl_dev_failure_record_failure(
        repo3, source, mutation1, execution1, "verify.compile", error,
        capsule, "dev.ff", &record3, why, sizeof(why)));
    FS_REQUIRE(failure_record_path(path, home, &record3, "base.json"));
    char json_body[4096];
    FILE *f = fopen(path, "r");
    FS_REQUIRE(f != NULL);
    size_t json_len = fread(json_body, 1, sizeof(json_body) - 1, f);
    FS_REQUIRE(!ferror(f) && fclose(f) == 0 && json_len > 2);
    while (json_len > 0 &&
           (json_body[json_len - 1] == '\n' ||
            json_body[json_len - 1] == '\r'))
        json_len--;
    FS_REQUIRE(json_len > 0 && json_body[json_len - 1] == '}');
    json_len--;
    static const char extra[] = ",\"unsealed_extra\":true}\n";
    FS_REQUIRE(json_len + sizeof(extra) < sizeof(json_body));
    memcpy(json_body + json_len, extra, sizeof(extra) - 1);
    json_len += sizeof(extra) - 1;
    fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    FS_REQUIRE(fd >= 0 &&
               write(fd, json_body, json_len) == (ssize_t)json_len &&
               fsync(fd) == 0 && close(fd) == 0);
    FS_REQUIRE(zcl_dev_failure_read(repo3, record3.failure_id, &readback,
                                    why, sizeof(why)) ==
               ZCL_DEV_FAILURE_LOOKUP_INVALID);
    return true;
cleanup:
    return false;
}

static bool run_failure_store_fixture(void)
{
    bool ok = false;
    char home[PATH_MAX], repo1[PATH_MAX], repo2[PATH_MAX], repo3[PATH_MAX];
    char state_dir[PATH_MAX], path[PATH_MAX];
    char sealed_cycle_record[32768];
    size_t sealed_cycle_len = 0;
    int64_t first_cycle_epoch = 0, second_epoch = 0, third_epoch = 0;
    struct zcl_dev_failure_record record;
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    if (getenv("HOME") && !saved_home)
        return false;
    test_make_tmpdir(home, sizeof(home), "dev_platform", "failure_store");
    if (!dp_failure_store_workspaces(home, repo1, repo2, repo3))
        goto cleanup;
    if (!dp_failure_store_records(repo1, repo2, state_dir, &record))
        goto cleanup;
    if (!dp_failure_store_cycle_capture(repo1, repo2, state_dir, path,
                                        sealed_cycle_record, &sealed_cycle_len,
                                        &first_cycle_epoch))
        goto cleanup;
    if (!dp_failure_store_cycle_restore(repo1, path, sealed_cycle_record,
                                        sealed_cycle_len, first_cycle_epoch,
                                        &second_epoch, &third_epoch))
        goto cleanup;
    if (!dp_failure_store_concurrent(repo1, state_dir, first_cycle_epoch,
                                     second_epoch, third_epoch))
        goto cleanup;
    if (!dp_failure_store_seal_observations(home, repo1, repo2, record))
        goto cleanup;
    if (!dp_failure_store_third_workspace(home, repo3))
        goto cleanup;
    ok = true;

cleanup:
    if (saved_home) {
        (void)platform_environment_set("HOME", saved_home, 1);
        free(saved_home);
    } else
        (void)dp_environment_unset("HOME");
    test_rm_rf_recursive(home);
#undef FS_REQUIRE
    return ok;
}
#else
static bool run_failure_store_fixture(void)
{
    /* Not exercised on Windows: fork/waitpid concurrency and flock-style
     * locking below have no Windows equivalent in this fixture. */
    return true;
}
#endif /* !defined(_WIN32) */

static int test_failure_store(void)
{
    int failures = 0;
    TEST("dev platform: failure receipts are scoped, sealed, concurrent, and fail closed") {
        ASSERT(run_failure_store_fixture());
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
static bool seal_batch_copy_file(const char *from, const char *to)
{
    char body[32768];
    FILE *in = fopen(from, "r");
    if (!in)
        return false;
    size_t len = fread(body, 1, sizeof(body), in);
    bool ok = !ferror(in) && len > 0 && len < sizeof(body);
    if (fclose(in) != 0 || !ok)
        return false;
    int fd = open(to, O_WRONLY | O_TRUNC | O_CLOEXEC);
    ok = fd >= 0 && write(fd, body, len) == (ssize_t)len && fsync(fd) == 0;
    if (fd >= 0 && close(fd) != 0)
        ok = false;
    return ok;
}

static int64_t seal_batch_pointer_epoch(const char *repo)
{
    char out[4096], why[192] = {0};
    size_t len = 0;
    int64_t epoch = -1;
    if (zcl_devloop_cycle_state_read(repo, out, sizeof(out), &len, &epoch,
                                     why, sizeof(why)) !=
        ZCL_DEVLOOP_STATE_FOUND)
        return -1;
    return epoch;
}

#define SB_CHECK(expr)                                                       \
    do {                                                                     \
        if (!(expr)) {                                                       \
            fprintf(stderr, "seal-batch fixture failed at %s:%d: %s\n",     \
                    __FILE__, __LINE__, #expr);                              \
            return false;                                                    \
        }                                                                    \
    } while (0)

static bool seal_batch_event_path(const char *state_dir, int64_t epoch,
                                  char out[PATH_MAX])
{
    int n = snprintf(out, PATH_MAX, "%s/cycle-events/%020lld.json",
                     state_dir, (long long)epoch);
    return n > 0 && n < PATH_MAX;
}

static const char g_seal_batch_event[] =
    "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
    "\"status\":\"impact_ready\",\"action\":\"reflex\","
    "\"reason\":\"fixture\",\"phase\":\"IMPACT_READY\","
    "\"runtime_published\":false,\"elapsed_ms\":2,\"files\":[]}";

/* One flush journals three ring events and moves the latest pointer once;
 * a second heal is a no-op. */
static bool seal_batch_flush(const char *repo, const char *state_dir,
                             int64_t epochs[4])
{
    static const char anchor[] =
        "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
        "\"status\":\"passed\",\"action\":\"check\","
        "\"reason\":\"fixture\",\"phase\":\"verify\","
        "\"runtime_published\":false,\"elapsed_ms\":1,\"files\":[]}";
    char why[192] = {0}, event_path[PATH_MAX];
    /* No state yet: healing creates nothing and succeeds. */
    SB_CHECK(zcl_devloop_cycle_state_heal(repo, why, sizeof(why)) &&
             access(state_dir, F_OK) != 0);
    SB_CHECK(zcl_devloop_cycle_state_write(repo, anchor, sizeof(anchor) - 1,
                                           why, sizeof(why)));
    int64_t base = seal_batch_pointer_epoch(repo);
    SB_CHECK(base > 0 &&
             zcl_devloop_cycle_stream_reset(repo, base, why, sizeof(why)));
    for (int64_t i = 0; i < 3; i++)
        SB_CHECK(zcl_devloop_cycle_stream_publish(
                     repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
                     &epochs[i], why, sizeof(why)) &&
                 epochs[i] == base + 1 + i);
    SB_CHECK(zcl_devloop_cycle_stream_flush_through(repo, epochs[2], why,
                                                    sizeof(why)));
    for (size_t i = 0; i < 3; i++)
        SB_CHECK(seal_batch_event_path(state_dir, epochs[i], event_path) &&
                 access(event_path, F_OK) == 0);
    SB_CHECK(seal_batch_pointer_epoch(repo) == epochs[2]);
    SB_CHECK(zcl_devloop_cycle_state_heal(repo, why, sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == epochs[2]);
    return true;
}

/* A flusher killed after journaling the batch's first event leaves the
 * pointer on that event. Healing adopts the verified tail, and inside a live
 * stream the next flush heals first so its epoch does not collide. */
static bool seal_batch_heal(const char *repo, const char *state_dir,
                            const char *pointer, int64_t epochs[4])
{
    char why[192] = {0}, event_path[PATH_MAX];
    SB_CHECK(seal_batch_event_path(state_dir, epochs[0], event_path) &&
             seal_batch_copy_file(event_path, pointer) &&
             seal_batch_pointer_epoch(repo) == epochs[0]);
    SB_CHECK(zcl_devloop_cycle_state_heal(repo, why, sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == epochs[2]);
    SB_CHECK(seal_batch_copy_file(event_path, pointer) &&
             seal_batch_pointer_epoch(repo) == epochs[0]);
    SB_CHECK(zcl_devloop_cycle_stream_publish(
                 repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
                 &epochs[3], why, sizeof(why)) &&
             epochs[3] == epochs[2] + 1);
    SB_CHECK(zcl_devloop_cycle_stream_flush_through(repo, epochs[3], why,
                                                    sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == epochs[3]);
    return true;
}

/* A damaged tail event is never adopted: healing and flushing refuse and
 * the pointer stays where it was. */
static bool seal_batch_damaged_tail(const char *repo, const char *state_dir,
                                    const char *pointer,
                                    const int64_t epochs[4])
{
    char why[192] = {0}, event_path[PATH_MAX];
    SB_CHECK(seal_batch_event_path(state_dir, epochs[2], event_path) &&
             seal_batch_copy_file(event_path, pointer) &&
             seal_batch_pointer_epoch(repo) == epochs[2]);
    SB_CHECK(seal_batch_event_path(state_dir, epochs[3], event_path));
    int fd = open(event_path, O_WRONLY | O_CLOEXEC);
    SB_CHECK(fd >= 0 && pwrite(fd, "X", 1, 0) == 1 && close(fd) == 0);
    SB_CHECK(!zcl_devloop_cycle_state_heal(repo, why, sizeof(why)) &&
             strcmp(why, "cycle_state_heal_failed") == 0);
    SB_CHECK(!zcl_devloop_cycle_stream_flush_through(repo, epochs[3], why,
                                                     sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == epochs[2]);
    return true;
}

/* Publishes two ring events and forks a flusher that dies halfway through
 * writing the second one's journal record. */
static pid_t seal_batch_torn_flusher(const char *repo, int64_t base,
                                     int64_t next[2])
{
    char why[192] = {0};
    for (int i = 0; i < 2; i++)
        if (!zcl_devloop_cycle_stream_publish(
                repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
                &next[i], why, sizeof(why)) ||
            next[i] != base + 1 + i)
            return -1;
    pid_t flusher = fork();
    if (flusher == 0) {
        /* Record 1 journals next[0]; record 2 is next[1]'s, torn midway. */
        zcl_devloop_cycle_stream_test_kill_in_write(2);
        _exit(zcl_devloop_cycle_stream_flush_through(repo, next[1], why,
                                                     sizeof(why)) ? 0 : 1);
    }
    return flusher;
}

/* A flusher killed halfway through writing a journal record leaves no file
 * under that record's final name (records are staged, then renamed whole),
 * so the next heal and flush continue the journal instead of refusing a
 * torn tail. An ordinary heal does not scan the directory for the dead
 * writer's staging file; the next watcher restart sweeps it and seals the
 * ring event the flusher did not reach. */
static bool seal_batch_torn_write(const char *repo, const char *state_dir)
{
    char why[192] = {0}, event_path[PATH_MAX], staged[PATH_MAX];
    int64_t next[2] = {0}, durable = 0;
    int64_t base = seal_batch_pointer_epoch(repo);
    pid_t flusher = seal_batch_torn_flusher(repo, base, next);
    int status = 0;
    SB_CHECK(flusher > 0 && waitpid(flusher, &status, 0) == flusher &&
             WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    SB_CHECK(seal_batch_event_path(state_dir, next[0], event_path) &&
             access(event_path, F_OK) == 0);
    SB_CHECK(seal_batch_event_path(state_dir, next[1], event_path) &&
             access(event_path, F_OK) != 0 && errno == ENOENT);
    SB_CHECK(snprintf(staged, sizeof(staged),
                      "%s/cycle-events/.cycle.%ld.0.tmp", state_dir,
                      (long)flusher) > 0 &&
             access(staged, F_OK) == 0);
    SB_CHECK(seal_batch_pointer_epoch(repo) == base);
    SB_CHECK(zcl_devloop_cycle_state_heal(repo, why, sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == next[0]);
    SB_CHECK(access(staged, F_OK) == 0);
    SB_CHECK(zcl_devloop_cycle_stream_restart(repo, &durable, why,
                                              sizeof(why)) &&
             why[0] == 0 && durable == next[1] &&
             seal_batch_pointer_epoch(repo) == next[1] &&
             access(event_path, F_OK) == 0);
    SB_CHECK(access(staged, F_OK) != 0 && errno == ENOENT);
    return true;
}

/* On a filesystem without a no-replace rename (NFS, eCryptfs, some FUSE
 * mounts report EINVAL), journal records are published by link() then
 * unlink(): the batch still seals, each event keeps a single link, and no
 * staging file is left behind. */
static bool seal_batch_link_fallback(const char *repo, const char *state_dir)
{
    char why[192] = {0}, event_path[PATH_MAX], staged[PATH_MAX];
    int64_t epochs[2] = {0};
    struct stat st;
    zcl_devloop_cycle_stream_test_force_link(true);
    bool published = true;
    for (int i = 0; i < 2 && published; i++)
        published = zcl_devloop_cycle_stream_publish(
            repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
            &epochs[i], why, sizeof(why));
    bool sealed = published && zcl_devloop_cycle_stream_flush_through(
                                   repo, epochs[1], why, sizeof(why));
    zcl_devloop_cycle_stream_test_force_link(false);
    if (!sealed)
        fprintf(stderr, "link-fallback seal: %s\n", why);
    SB_CHECK(sealed && seal_batch_pointer_epoch(repo) == epochs[1]);
    for (int i = 0; i < 2; i++)
        SB_CHECK(seal_batch_event_path(state_dir, epochs[i], event_path) &&
                 stat(event_path, &st) == 0 && st.st_nlink == 1);
    SB_CHECK(snprintf(staged, sizeof(staged),
                      "%s/cycle-events/.cycle.%ld.0.tmp", state_dir,
                      (long)getpid()) > 0 &&
             access(staged, F_OK) != 0 && errno == ENOENT);
    return true;
}

/* A restart that finds an intact ring tail the journal cannot take (here a
 * read-only event directory, as ENOSPC or EIO would be) refuses and leaves
 * the ring untouched; once the journal can take it, the restart seals it. */
static bool seal_batch_restart_refusal(const char *repo, const char *state_dir)
{
    char why[192] = {0}, events_dir[PATH_MAX];
    int64_t tail = seal_batch_pointer_epoch(repo), epoch = 0;
    int64_t latest = 0, durable = 0;
    if (geteuid() == 0)
        return true; /* root writes through a read-only directory mode */
    for (int i = 0; i < 2; i++)
        SB_CHECK(zcl_devloop_cycle_stream_publish(
            repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
            &epoch, why, sizeof(why)));
    SB_CHECK(snprintf(events_dir, sizeof(events_dir), "%s/cycle-events",
                      state_dir) > 0 &&
             chmod(events_dir, 0500) == 0);
    bool refused = !zcl_devloop_cycle_stream_restart(repo, &durable, why,
                                                     sizeof(why));
    SB_CHECK(chmod(events_dir, 0700) == 0);
    if (!refused || !strstr(why, "cycle_stream_restart_tail_unsealed:"))
        fprintf(stderr, "restart over an unwritable journal: %s\n", why);
    SB_CHECK(refused && strstr(why, "cycle_stream_restart_tail_unsealed:"));
    SB_CHECK(zcl_devloop_cycle_stream_marks(repo, &latest, &durable) &&
             latest == tail + 2 && durable == tail &&
             seal_batch_pointer_epoch(repo) == tail);
    SB_CHECK(zcl_devloop_cycle_stream_restart(repo, &durable, why,
                                              sizeof(why)) &&
             why[0] == 0 && durable == tail + 2 &&
             seal_batch_pointer_epoch(repo) == tail + 2);
    return true;
}

/* A ring tail already overwritten (more events than slots since the journal
 * tail) cannot be sealed: the restart gives it up, continues after the
 * journal tail, and names the lost epoch range. */
static bool seal_batch_restart_loss(const char *repo)
{
    char why[192] = {0}, want[128];
    int64_t tail = seal_batch_pointer_epoch(repo), epoch = 0, durable = 0;
    int64_t latest = 0;
    for (int i = 0; i < 70; i++)
        SB_CHECK(zcl_devloop_cycle_stream_publish(
            repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
            &epoch, why, sizeof(why)));
    SB_CHECK(snprintf(want, sizeof(want),
                      "cycle_stream_restart_tail_lost:epochs=%lld..%lld:"
                      "cycle_stream_flush_range_evicted",
                      (long long)(tail + 1), (long long)(tail + 70)) > 0);
    bool restarted = zcl_devloop_cycle_stream_restart(repo, &durable, why,
                                                      sizeof(why));
    if (!restarted || strcmp(why, want) != 0)
        fprintf(stderr, "restart over an evicted tail: %s\n", why);
    SB_CHECK(restarted && strcmp(why, want) == 0 && durable == tail);
    SB_CHECK(zcl_devloop_cycle_stream_marks(repo, &latest, &durable) &&
             latest == tail && durable == tail &&
             seal_batch_pointer_epoch(repo) == tail);
    return true;
}

/* With no live ring, a direct journal write heals first: a writer killed
 * between link() and unlink() left the tail event with a second link and the
 * pointer behind it, and the write still takes the next epoch. */
static bool seal_batch_linked_direct(const char *repo, const char *state_dir,
                                     const char *pointer)
{
    char why[192] = {0}, event_path[PATH_MAX], staged[PATH_MAX];
    char previous[PATH_MAX], ring[PATH_MAX];
    int64_t tail = seal_batch_pointer_epoch(repo);
    struct stat st;
    SB_CHECK(tail > 1 && seal_batch_event_path(state_dir, tail, event_path) &&
             snprintf(staged, sizeof(staged),
                      "%s/cycle-events/.cycle.4243.0.tmp", state_dir) > 0 &&
             link(event_path, staged) == 0);
    SB_CHECK(seal_batch_event_path(state_dir, tail - 1, previous) &&
             seal_batch_copy_file(previous, pointer) &&
             snprintf(ring, sizeof(ring), "%s/native-events.ring",
                      state_dir) > 0 &&
             unlink(ring) == 0);
    bool written = zcl_devloop_cycle_state_write(
        repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1, why,
        sizeof(why));
    if (!written)
        fprintf(stderr, "direct write over a linked tail: %s\n", why);
    SB_CHECK(written && seal_batch_pointer_epoch(repo) == tail + 1 &&
             access(staged, F_OK) != 0 && stat(event_path, &st) == 0 &&
             st.st_nlink == 1);
    return true;
}

/* A record published with link() then unlink() and killed between the two
 * leaves the sealed tail event with a second link under a staging name,
 * which the single-link check refuses. The next heal sweeps the staging
 * name under the cycle lock and the journal continues. */
static bool seal_batch_linked_tail(const char *repo, const char *state_dir,
                                   const char *pointer)
{
    char why[192] = {0}, event_path[PATH_MAX], staged[PATH_MAX];
    char previous[PATH_MAX];
    char out[4096];
    size_t len = 0;
    int64_t tail = seal_batch_pointer_epoch(repo), epoch = 0;
    struct stat st;
    SB_CHECK(tail > 0 && seal_batch_event_path(state_dir, tail, event_path) &&
             snprintf(staged, sizeof(staged),
                      "%s/cycle-events/.cycle.4242.0.tmp", state_dir) > 0 &&
             link(event_path, staged) == 0 && stat(event_path, &st) == 0 &&
             st.st_nlink == 2);
    /* The kill also came before the batch moved the pointer. */
    SB_CHECK(seal_batch_event_path(state_dir, tail - 1, previous) &&
             seal_batch_copy_file(previous, pointer) &&
             seal_batch_pointer_epoch(repo) == tail - 1);
    SB_CHECK(zcl_devloop_cycle_state_read_after(
                 repo, tail - 1, out, sizeof(out), &len, &epoch, why,
                 sizeof(why)) == ZCL_DEVLOOP_STATE_INVALID);
    SB_CHECK(zcl_devloop_cycle_state_heal(repo, why, sizeof(why)) &&
             access(staged, F_OK) != 0 && stat(event_path, &st) == 0 &&
             st.st_nlink == 1 && seal_batch_pointer_epoch(repo) == tail);
    SB_CHECK(zcl_devloop_cycle_stream_publish(
                 repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
                 &epoch, why, sizeof(why)) &&
             epoch == tail + 1 &&
             zcl_devloop_cycle_stream_flush_through(repo, epoch, why,
                                                    sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == epoch);
    return true;
}

/* The journal lifecycle in one workspace: batch, heal, a linked tail, then a
 * damaged tail. */
static bool seal_batch_chain(const char *repo, const char *state_dir,
                             const char *pointer, int64_t epochs[4])
{
    return seal_batch_heal(repo, state_dir, pointer, epochs) &&
           seal_batch_linked_tail(repo, state_dir, pointer) &&
           seal_batch_damaged_tail(repo, state_dir, pointer, epochs);
}

static bool seal_batch_link_step(const char *repo, const char *state_dir,
                                 const char *pointer, int64_t epochs[4])
{
    (void)pointer;
    (void)epochs;
    return seal_batch_link_fallback(repo, state_dir);
}

static bool seal_batch_torn_step(const char *repo, const char *state_dir,
                                 const char *pointer, int64_t epochs[4])
{
    (void)pointer;
    (void)epochs;
    return seal_batch_torn_write(repo, state_dir);
}

static bool seal_batch_refusal_step(const char *repo, const char *state_dir,
                                    const char *pointer, int64_t epochs[4])
{
    (void)pointer;
    (void)epochs;
    return seal_batch_restart_refusal(repo, state_dir);
}

static bool seal_batch_loss_step(const char *repo, const char *state_dir,
                                 const char *pointer, int64_t epochs[4])
{
    (void)state_dir;
    (void)pointer;
    (void)epochs;
    return seal_batch_restart_loss(repo);
}

static bool seal_batch_direct_step(const char *repo, const char *state_dir,
                                   const char *pointer, int64_t epochs[4])
{
    (void)epochs;
    return seal_batch_linked_direct(repo, state_dir, pointer);
}

typedef bool (*seal_batch_step_fn)(const char *repo, const char *state_dir,
                                   const char *pointer, int64_t epochs[4]);

/* Runs `step` in a fresh workspace (its own HOME) seeded by one flush batch,
 * so each property is checked, and fails, on its own. */
static bool seal_batch_in_workspace(const char *name, seal_batch_step_fn step)
{
    char home[PATH_MAX], repo[PATH_MAX], state_dir[PATH_MAX];
    char pointer[PATH_MAX];
    int64_t epochs[4] = {0};
    test_make_tmpdir(home, sizeof(home), "dev_platform", name);
    bool ok = snprintf(repo, sizeof(repo), "%s/repo", home) > 0 &&
              mkdir(repo, 0700) == 0 &&
              platform_environment_set("HOME", home, 1) == 0 &&
              zcl_devloop_workspace_state_dir(repo, state_dir,
                                              sizeof(state_dir)) &&
              snprintf(pointer, sizeof(pointer), "%s/native-cycle.json",
                       state_dir) > 0 &&
              seal_batch_flush(repo, state_dir, epochs) &&
              step(repo, state_dir, pointer, epochs);
    test_rm_rf_recursive(home);
    return ok;
}

static bool run_cycle_seal_batch_fixture(void)
{
    static const struct {
        const char *name;
        seal_batch_step_fn step;
    } steps[] = {
        {"cycle_seal_batch", seal_batch_chain},
        {"cycle_seal_link", seal_batch_link_step},
        {"cycle_seal_torn", seal_batch_torn_step},
        {"cycle_seal_refusal", seal_batch_refusal_step},
        {"cycle_seal_loss", seal_batch_loss_step},
        {"cycle_seal_direct", seal_batch_direct_step},
    };
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    if (getenv("HOME") && !saved_home)
        return false;
    bool ok = true;
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++)
        if (!seal_batch_in_workspace(steps[i].name, steps[i].step))
            ok = false;
    if (saved_home) {
        (void)platform_environment_set("HOME", saved_home, 1);
        free(saved_home);
    } else
        (void)dp_environment_unset("HOME");
    return ok;
}
#undef SB_CHECK
#else
static bool run_cycle_seal_batch_fixture(void)
{
    return true; /* The journal fixture paths and modes are POSIX. */
}
#endif /* !defined(_WIN32) */

static int test_cycle_seal_batch(void)
{
    int failures = 0;
    TEST("dev platform: a journal flush batch moves the pointer once and heals a lagging pointer") {
        ASSERT(run_cycle_seal_batch_fixture());
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
#define DW_CHECK(expr)                                                       \
    do {                                                                     \
        if (!(expr)) {                                                       \
            fprintf(stderr, "drive-wait fixture failed at %s:%d: %s\n",     \
                    __FILE__, __LINE__, #expr);                              \
            return false;                                                    \
        }                                                                    \
    } while (0)

/* Hold the seal lock until explicit release; the runner bounds liveness. */
static pid_t drive_wait_lock_holder(const char *state_dir, int ready[2],
                                    int release[2])
{
    pid_t child = fork();
    if (child != 0)
        return child;
    if (close(ready[0]) != 0 || close(release[1]) != 0)
        _exit(1);
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/cycle-state.lock", state_dir);
    int fd = n > 0 && n < PATH_MAX ? open(path, O_RDWR | O_CLOEXEC) : -1;
    if (fd < 0 || flock(fd, LOCK_EX) != 0 || write(ready[1], "r", 1) != 1)
        _exit(1);
    char byte;
    ssize_t got;
    do { got = read(release[0], &byte, 1); } while (got < 0 && errno == EINTR);
    _exit(got == 1 && byte == 'x' ? 0 : 1);
}

static bool drive_wait_pipes(int ready[2], int release[2])
{
    if (pipe(ready) != 0)
        return false;
    if (pipe(release) != 0) {
        (void)close(ready[0]);
        (void)close(ready[1]);
        return false;
    }
    return true;
}

/* The child retains its readiness writer until exit. HUP observes retirement
 * without sleep polling; a failed observation kills and reaps the exact child. */
static bool drive_wait_retired(pid_t holder, int ready_fd, int expected)
{
    if (holder <= 0)
        return false;
    struct pollfd ready = {.fd = ready_fd, .events = POLLIN};
    int observed = poll(&ready, 1, 1000);
    bool retired = observed == 1 && (ready.revents & POLLHUP) != 0;
    if (!retired)
        (void)kill(holder, SIGKILL);
    int status = 0;
    pid_t reaped;
    do { reaped = waitpid(holder, &status, 0); }
    while (reaped < 0 && errno == EINTR);
    return retired && reaped == holder && WIFEXITED(status) &&
           WEXITSTATUS(status) == expected;
}

/* EOF must retire a holder with failure, rather than simulate x release. */
static bool drive_wait_holder_eof(const char *state_dir)
{
    int ready[2], release[2];
    if (!drive_wait_pipes(ready, release))
        return false;
    pid_t holder = drive_wait_lock_holder(state_dir, ready, release);
    (void)close(ready[1]);
    (void)close(release[0]);
    char byte = 0;
    bool held = holder > 0 && read(ready[0], &byte, 1) == 1 && byte == 'r';
    (void)close(release[1]);
    bool retired = drive_wait_retired(holder, ready[0], 1);
    (void)close(ready[0]);
    if (!held || !retired)
        fprintf(stderr, "drive-wait EOF: held=%d retired_status_1=%d\n",
                held, retired);
    return held && retired;
}

static struct {
    const clock_iface_t *saved;
    const char *repo;
    unsigned reads;
    bool late;
    bool published;
    int64_t epoch;
} g_drive_wait_clock;

/* The second clock read in wait_after follows its first ABSENT lookup.
 * Publication is gated by that production-path acknowledgment, not a sleep.
 * Advance time by 2100 ms to model preemption inside the wait. */
static int64_t drive_wait_clock_now(void *opaque)
{
    (void)opaque;
    ++g_drive_wait_clock.reads;
    if (g_drive_wait_clock.late && g_drive_wait_clock.reads == 2) {
        char why[192] = {0};
        g_drive_wait_clock.published = zcl_devloop_cycle_stream_publish(
            g_drive_wait_clock.repo, g_seal_batch_event,
            sizeof(g_seal_batch_event) - 1, &g_drive_wait_clock.epoch,
            why, sizeof(why));
        if (!g_drive_wait_clock.published)
            fprintf(stderr, "drive-wait publication refused: %s\n", why);
    }
    if (g_drive_wait_clock.reads == 1)
        return INT64_C(300000000); /* Virtual entry delay. */
    return g_drive_wait_clock.late && g_drive_wait_clock.reads == 2
        ? INT64_C(2400000000) : INT64_C(10300000000);
}

static int64_t drive_wait_clock_wall(void *opaque)
{
    (void)opaque;
    return 0;
}

static enum zcl_devloop_state_lookup drive_wait_lookup(
    const char *repo, int64_t after, int timeout_ms, bool late,
    char out[4096], size_t *len, int64_t *epoch, char why[192])
{
    static const clock_iface_t clock = {
        .now_monotonic_ns = drive_wait_clock_now,
        .now_wall_ms = drive_wait_clock_wall,
    };
    g_drive_wait_clock.saved = clock_default();
    g_drive_wait_clock.repo = repo;
    g_drive_wait_clock.reads = 0;
    g_drive_wait_clock.late = late;
    g_drive_wait_clock.published = false;
    g_drive_wait_clock.epoch = 0;
    clock_set_default(&clock);
    enum zcl_devloop_state_lookup got = zcl_devloop_cycle_state_wait_after(
        repo, after, timeout_ms, out, 4096, len, epoch, why, 192);
    clock_set_default(g_drive_wait_clock.saved);
    return got;
}

static bool drive_wait_found(const char *repo, int64_t after,
                             int64_t expect_epoch, bool late)
{
    char out[4096], why[192] = {0};
    size_t len = 0;
    int64_t epoch = 0;
    enum zcl_devloop_state_lookup got = drive_wait_lookup(
        repo, after, 10000, late, out, &len, &epoch, why);
    if (got == ZCL_DEVLOOP_STATE_FOUND && epoch == expect_epoch &&
        (!late || (g_drive_wait_clock.reads == 2 &&
                   g_drive_wait_clock.published &&
                   g_drive_wait_clock.epoch == expect_epoch)))
        return true;
    fprintf(stderr, "drive wait after=%lld: lookup=%d epoch=%lld "
                    "entered=%u published=%d why=%s\n",
            (long long)after, (int)got, (long long)epoch,
            late ? g_drive_wait_clock.reads : 0,
            late && g_drive_wait_clock.published, why);
    return false;
}

/* While a writer holds the cycle lock: an event already sealed out of the
 * ring and an event published later both reach the waiter at once, and an
 * absent event is an honest timeout rather than INVALID. */
static bool drive_wait_under_lock(const char *repo, int64_t sealed)
{
    char out[4096], why[192] = {0};
    size_t len = 0;
    int64_t epoch = 0;
    DW_CHECK(drive_wait_found(repo, sealed - 1, sealed, false));
    DW_CHECK(drive_wait_found(repo, sealed, sealed + 1, true));
    DW_CHECK(drive_wait_lookup(
                 repo, sealed + 1, 300, false, out, &len, &epoch, why)
                 == ZCL_DEVLOOP_STATE_ABSENT &&
             epoch == sealed + 1);
    return true;
}

/* A journal file the ring has not yet marked durable is a seal still in
 * progress: a waiter that cannot take the lock does not read it lock-free. */
static bool drive_wait_undurable(const char *repo, int64_t sealed)
{
    char out[4096], why[192] = {0};
    size_t len = 0;
    int64_t epoch = 0;
    DW_CHECK(drive_wait_lookup(
                 repo, sealed, 300, false, out, &len, &epoch, why)
                 == ZCL_DEVLOOP_STATE_ABSENT &&
             epoch == sealed);
    return true;
}

/* Runs `under` while another process holds the cycle lock exclusively. */
static bool drive_wait_with_lock(const char *repo, const char *state_dir,
                                 int64_t epoch,
                                 bool (*under)(const char *, int64_t))
{
    int ready[2] = {-1, -1}, release[2] = {-1, -1};
    DW_CHECK(drive_wait_pipes(ready, release));
    pid_t holder = drive_wait_lock_holder(state_dir, ready, release);
    bool ready_closed = close(ready[1]) == 0;
    (void)close(release[0]);
    char byte = 0;
    bool held = holder > 0 && ready_closed && read(ready[0], &byte, 1) == 1 &&
                byte == 'r';
    bool ok = held && under(repo, epoch);
    int status = 0;
    bool alive = holder > 0 && waitpid(holder, &status, WNOHANG) == 0;
    bool released = held && alive && write(release[1], "x", 1) == 1;
    (void)close(release[1]);
    bool retired = drive_wait_retired(holder, ready[0], 0);
    (void)close(ready[0]);
    return ok && alive && released && retired;
}

static bool drive_wait_fixture(const char *repo, const char *state_dir)
{
    char why[192] = {0};
    int64_t epoch = 0;
    DW_CHECK(zcl_devloop_cycle_state_write(
        repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1, why,
        sizeof(why)));
    int64_t base = seal_batch_pointer_epoch(repo);
    DW_CHECK(base > 0 &&
             zcl_devloop_cycle_stream_reset(repo, base, why, sizeof(why)));
    DW_CHECK(zcl_devloop_cycle_stream_publish(
                 repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1,
                 &epoch, why, sizeof(why)) &&
             zcl_devloop_cycle_stream_flush_through(repo, epoch, why,
                                                    sizeof(why)));
    DW_CHECK(drive_wait_holder_eof(state_dir));
    DW_CHECK(drive_wait_with_lock(repo, state_dir, epoch,
                                  drive_wait_under_lock));
    /* The late publisher left epoch + 1 in the ring. Seal it, then restart
     * the ring one epoch behind the journal: that file is not yet durable
     * as far as the ring knows. */
    DW_CHECK(zcl_devloop_cycle_stream_flush_through(repo, epoch + 1, why,
                                                    sizeof(why)) &&
             zcl_devloop_cycle_stream_reset(repo, epoch, why, sizeof(why)));
    return drive_wait_with_lock(repo, state_dir, epoch, drive_wait_undurable);
}

static bool run_drive_wait_fixture(void)
{
    char home[PATH_MAX], repo[PATH_MAX], state_dir[PATH_MAX];
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    if (getenv("HOME") && !saved_home)
        return false;
    test_make_tmpdir(home, sizeof(home), "dev_platform", "drive_wait_lock");
    bool ok = snprintf(repo, sizeof(repo), "%s/repo", home) > 0 &&
              mkdir(repo, 0700) == 0 &&
              platform_environment_set("HOME", home, 1) == 0 &&
              zcl_devloop_workspace_state_dir(repo, state_dir,
                                              sizeof(state_dir)) &&
              drive_wait_fixture(repo, state_dir);
    if (saved_home) {
        (void)platform_environment_set("HOME", saved_home, 1);
        free(saved_home);
    } else
        (void)dp_environment_unset("HOME");
    test_rm_rf_recursive(home);
    return ok;
}
#undef DW_CHECK
#else
static bool run_drive_wait_fixture(void)
{
    return true; /* flock and inotify waits are POSIX. */
}
#endif /* !defined(_WIN32) */

static int test_drive_wait_ignores_seal_lock(void)
{
    int failures = 0;
    TEST("dev platform: drive's event wait is never delayed by a writer holding the cycle lock") {
        ASSERT(run_drive_wait_fixture());
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
#define MW_CHECK(expr)                                                       \
    do {                                                                     \
        if (!(expr)) {                                                       \
            fprintf(stderr, "mirror-write fixture failed at %s:%d: %s\n",   \
                    __FILE__, __LINE__, #expr);                              \
            return false;                                                    \
        }                                                                    \
    } while (0)

#define MW_EVENTS 26

/* Reasons 0-2: ring events published before the writes; 3-12 and 13-22:
 * two concurrent ring publishers; 23-25: direct journal writes. */
static bool mirror_write_reason(size_t k, char reason[32])
{
    int r = k < 3 ? snprintf(reason, 32, "ring-%zu", k)
          : k < 23 ? snprintf(reason, 32, "pub%zu-%zu", (k - 3) / 10,
                              (k - 3) % 10)
                   : snprintf(reason, 32, "mirror-%zu", k - 23);
    return r > 0 && r < 32;
}

static bool mirror_write_event(size_t k, char body[512], size_t *len)
{
    char reason[32];
    int n = mirror_write_reason(k, reason) ? snprintf(
        body, 512,
        "{\"schema\":\"zcl.dev_cycle.v1\",\"producer\":\"test\","
        "\"status\":\"impact_ready\",\"action\":\"reflex\","
        "\"reason\":\"%s\",\"phase\":\"IMPACT_READY\","
        "\"runtime_published\":false,\"elapsed_ms\":2,\"files\":[]}",
        reason) : -1;
    *len = n > 0 ? (size_t)n : 0;
    return n > 0 && n < 512;
}

/* Publishes its ten ring events, pausing inside each epoch reservation. */
static pid_t mirror_write_publisher(const char *repo, size_t id)
{
    pid_t child = fork();
    if (child != 0)
        return child;
    zcl_devloop_cycle_stream_test_publish_pause_ms(2);
    for (size_t i = 0; i < 10; i++) {
        char body[512], why[192] = {0};
        size_t len = 0;
        int64_t epoch = 0;
        if (!mirror_write_event(3 + id * 10 + i, body, &len) ||
            !zcl_devloop_cycle_stream_publish(repo, body, len, &epoch, why,
                                              sizeof(why)))
            _exit(1);
    }
    _exit(0);
}

/* Journal epochs (base, tail] hold every event exactly once. */
static bool mirror_write_journal_agrees(const char *repo, int64_t base,
                                        int64_t tail)
{
    bool seen[MW_EVENTS] = {false};
    MW_CHECK(tail - base == MW_EVENTS);
    for (int64_t e = base + 1; e <= tail; e++) {
        char out[4096], why[192] = {0}, reason[32], key[48];
        size_t len = 0;
        int64_t epoch = 0;
        MW_CHECK(zcl_devloop_cycle_state_read_after(
                     repo, e - 1, out, sizeof(out), &len, &epoch, why,
                     sizeof(why)) == ZCL_DEVLOOP_STATE_FOUND &&
                 epoch == e);
        size_t matched = MW_EVENTS;
        for (size_t k = 0; k < MW_EVENTS; k++) {
            MW_CHECK(mirror_write_reason(k, reason));
            int n = snprintf(key, sizeof(key), "\"reason\":\"%s\"", reason);
            if (n > 0 && (size_t)n < sizeof(key) && strstr(out, key))
                matched = k;
        }
        MW_CHECK(matched < MW_EVENTS && !seen[matched]);
        seen[matched] = true;
    }
    return true;
}

/* An anchor event, then a ring restarted after it holding three unsealed
 * events. */
static bool mirror_write_seed(const char *repo, int64_t *base)
{
    char why[192] = {0}, body[512];
    size_t len = 0;
    int64_t epoch = 0;
    MW_CHECK(zcl_devloop_cycle_state_write(
        repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1, why,
        sizeof(why)));
    *base = seal_batch_pointer_epoch(repo);
    MW_CHECK(*base > 0 &&
             zcl_devloop_cycle_stream_reset(repo, *base, why, sizeof(why)));
    for (size_t k = 0; k < 3; k++)
        MW_CHECK(mirror_write_event(k, body, &len) &&
                 zcl_devloop_cycle_stream_publish(repo, body, len, &epoch,
                                                  why, sizeof(why)));
    return true;
}

/* The publication lock is uncontended in the common case. */
static bool mirror_write_publish_cost(const char *repo)
{
    char why[192] = {0};
    int64_t epoch = 0;
    int64_t started = platform_time_monotonic_us();
    for (int i = 0; i < 200; i++)
        MW_CHECK(zcl_devloop_cycle_stream_publish(
            repo, g_seal_batch_event, sizeof(g_seal_batch_event) - 1, &epoch,
            why, sizeof(why)));
    int64_t per_publish_us = (platform_time_monotonic_us() - started) / 200;
    fprintf(stderr, "ring publish under its lock: %lld us each\n",
            (long long)per_publish_us);
    MW_CHECK(per_publish_us < 5000);
    return true;
}

/* Direct journal writes while ring events are still unsealed and two other
 * processes publish: each write takes a ring epoch after the unsealed ones,
 * every event is journaled once, and ring and journal agree. */
static bool mirror_write_fixture(const char *repo)
{
    char why[192] = {0}, body[512];
    size_t len = 0;
    int64_t base = 0, latest = 0, durable = 0;
    MW_CHECK(mirror_write_seed(repo, &base));
    pid_t publishers[2] = {mirror_write_publisher(repo, 0),
                           mirror_write_publisher(repo, 1)};
    bool written = true;
    for (size_t k = 23; k < MW_EVENTS; k++)
        written = written && mirror_write_event(k, body, &len) &&
                  zcl_devloop_cycle_state_write(repo, body, len, why,
                                                sizeof(why));
    bool joined = true;
    for (int i = 0; i < 2; i++) {
        int status = 0;
        joined = joined && publishers[i] > 0 &&
                 waitpid(publishers[i], &status, 0) == publishers[i] &&
                 WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
    if (!written)
        fprintf(stderr, "mirror write refused: %s\n", why);
    MW_CHECK(written && joined);
    MW_CHECK(zcl_devloop_cycle_stream_marks(repo, &latest, &durable) &&
             latest == base + MW_EVENTS);
    MW_CHECK(zcl_devloop_cycle_stream_flush_through(repo, latest, why,
                                                    sizeof(why)) &&
             seal_batch_pointer_epoch(repo) == latest);
    MW_CHECK(mirror_write_journal_agrees(repo, base, latest));
    return mirror_write_publish_cost(repo);
}

static bool run_mirror_write_fixture(void)
{
    char home[PATH_MAX], repo[PATH_MAX];
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    if (getenv("HOME") && !saved_home)
        return false;
    test_make_tmpdir(home, sizeof(home), "dev_platform", "mirror_write");
    bool ok = snprintf(repo, sizeof(repo), "%s/repo", home) > 0 &&
              mkdir(repo, 0700) == 0 &&
              platform_environment_set("HOME", home, 1) == 0 &&
              mirror_write_fixture(repo);
    if (saved_home) {
        (void)platform_environment_set("HOME", saved_home, 1);
        free(saved_home);
    } else
        (void)dp_environment_unset("HOME");
    test_rm_rf_recursive(home);
    return ok;
}
#undef MW_CHECK
#else
static bool run_mirror_write_fixture(void)
{
    return true; /* Concurrent publishers are forked processes. */
}
#endif /* !defined(_WIN32) */

static int test_mirror_write_joins_ring(void)
{
    int failures = 0;
    TEST("dev platform: a direct journal write takes the ring's next epoch and never collides with unsealed ring events") {
        ASSERT(run_mirror_write_fixture());
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* The selftest runs in a fresh child, so "no child outlived the watcher"
 * cannot be confused with a resident helper an earlier case left running. */
static bool run_watch_sealer_isolated(const char *repo)
{
    int report[2];
    if (pipe(report) != 0)
        return false;
    pid_t child = fork();
    if (child == 0) {
        (void)close(report[0]);
        const char *broken = zcl_devloop_watch_sealer_selftest(repo);
        size_t len = broken ? strlen(broken) : 0;
        bool sent = !broken || write(report[1], broken, len) == (ssize_t)len;
        _exit(!broken && sent ? 0 : 1);
    }
    (void)close(report[1]);
    char broken[1024] = {0};
    ssize_t n = child > 0 ? read(report[0], broken, sizeof(broken) - 1) : -1;
    (void)close(report[0]);
    int status = 0;
    bool exited = child > 0 && waitpid(child, &status, 0) == child &&
                  WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (!exited)
        fprintf(stderr, "watch sealer selftest: %s (wait status %d)\n",
                n > 0 ? broken : "no report", status);
    return exited && n == 0;
}
#endif

static int test_watcher_journal_sealer(void)
{
    int failures = 0;
#if !defined(_WIN32)
    char home[PATH_MAX] = {0}, repo[PATH_MAX] = {0};
    const char *current_home = getenv("HOME");
    char *saved_home = current_home ? strdup(current_home) : NULL;
    TEST("dev platform: the watcher's journal sealer drains on stop, falls back inline, survives a crash and SIGTERM, and outlives a killed watcher safely") {
        ASSERT(!current_home || saved_home);
        test_make_tmpdir(home, sizeof(home), "dev_platform", "watch_sealer");
        int n = snprintf(repo, sizeof(repo), "%s/repo", home);
        ASSERT(n > 0 && (size_t)n < sizeof(repo));
        ASSERT(mkdir(repo, 0700) == 0);
        ASSERT(platform_environment_set("HOME", home, 1) == 0);
        ASSERT(run_watch_sealer_isolated(repo));
        PASS();
    } _test_next:;
    if (saved_home) {
        (void)platform_environment_set("HOME", saved_home, 1);
        free(saved_home);
    } else {
        (void)dp_environment_unset("HOME");
    }
    if (home[0])
        test_rm_rf_recursive(home);
#endif
    return failures;
}

/* A4: distill_first_error picks the first actionable line (compiler
 * ": error:" or test FAIL/Assertion/EXPECT) and falls back cleanly when no
 * pattern matches. Exercised via the thin zcl_devloop_distill_first_error
 * wrapper (the underlying function is static in devloop_cycle.c). */
static int test_distill_first_error(void)
{
    int failures = 0;
    TEST("dev platform: distill_first_error extracts the first actionable line") {
        char dst[256];

        /* A compiler ": error:" line is extracted, newline-stripped, even when
         * it is not the last line of output. */
        const char *compiler =
            "cc -c foo.c\n"
            "foo.c: In function 'bar':\n"
            "foo.c:12:5: error: 'x' undeclared (first use in this function)\n"
            "make: *** [foo.o] Error 1\n";
        ASSERT(zcl_devloop_distill_first_error(compiler, strlen(compiler),
                                               dst, sizeof(dst)));
        ASSERT(strcmp(dst,
            "foo.c:12:5: error: 'x' undeclared (first use in this function)")
            == 0);

        /* A test FAIL line is extracted. */
        const char *testfail =
            "running group vcs_devloop\n"
            "[dev-watch-selftest] FAIL: stage command order is wrong\n"
            "1 failure\n";
        ASSERT(zcl_devloop_distill_first_error(testfail, strlen(testfail),
                                               dst, sizeof(dst)));
        ASSERT(strcmp(dst,
            "[dev-watch-selftest] FAIL: stage command order is wrong") == 0);

        /* An Assertion line is extracted (the first actionable line wins over
         * a later error-looking line). */
        const char *assertion =
            "ok: sanity\n"
            "Assertion `n > 0 && n < sizeof(body)' failed.\n";
        ASSERT(zcl_devloop_distill_first_error(assertion, strlen(assertion),
                                               dst, sizeof(dst)));
        ASSERT(strcmp(dst, "Assertion `n > 0 && n < sizeof(body)' failed.")
            == 0);

        /* No matching pattern => false, dst emptied (caller falls back to the
         * tail). */
        const char *clean = "cc -c foo.c\nlink ok\nall good here\n";
        ASSERT(!zcl_devloop_distill_first_error(clean, strlen(clean),
                                                dst, sizeof(dst)));
        ASSERT(dst[0] == 0);

        /* Bounded copy: a long matching line is truncated to dstcap-1, never
         * overruns, always NUL-terminated. */
        char tiny[8];
        const char *longline = "src.c:1:1: error: this line is far too long\n";
        ASSERT(zcl_devloop_distill_first_error(longline, strlen(longline),
                                               tiny, sizeof(tiny)));
        ASSERT(strlen(tiny) == sizeof(tiny) - 1);

        /* Defensive: NULL / zero-cap inputs are rejected without a crash. */
        ASSERT(!zcl_devloop_distill_first_error(NULL, 0, dst, sizeof(dst)));
        ASSERT(!zcl_devloop_distill_first_error(compiler, strlen(compiler),
                                                dst, 0));

        struct zcl_devloop_process_result result;
        memset(&result, 0, sizeof(result));
        result.exit_code = 1;
        (void)snprintf(
            result.output, sizeof(result.output),
            "raw compiler output\n"
            "[agent-fast-ci] FIRST-ERROR[compile]: "
            "foo.c:12:5: error: bad token\n"
            "[agent-fast-ci] FAIL: rung compile failed (exit 2)\n");
        result.output_len = strlen(result.output);
        char classified[512];
        ASSERT(zcl_devloop_deterministic_compile_failure(
            &result, classified));
        ASSERT(strcmp(classified, "foo.c:12:5: error: bad token") == 0);

        (void)snprintf(
            result.output, sizeof(result.output),
            "source.c:9:1: error: literal says "
            "[agent-fast-ci] FIRST-ERROR[compile]: "
            "fake.c:1:1: error: fake\n");
        result.output_len = strlen(result.output);
        ASSERT(!zcl_devloop_deterministic_compile_failure(
            &result, classified)); /* marker is not at a line boundary */

        (void)snprintf(
            result.output, sizeof(result.output),
            "[agent-fast-ci] FIRST-ERROR[compile]: "
            "foo.c:12:5: error: Killed\n");
        result.output_len = strlen(result.output);
        ASSERT(!zcl_devloop_deterministic_compile_failure(
            &result, classified));
        result.timed_out = true;
        ASSERT(!zcl_devloop_deterministic_compile_failure(
            &result, classified));
        result.timed_out = false;
        result.term_signal = 9;
        ASSERT(!zcl_devloop_deterministic_compile_failure(
            &result, classified));
        PASS();
    } _test_next:;
    return failures;
}

/* Every island member of the owner TU must exist in the sandbox: the island
 * wrapper #includes each one, and a member it cannot stat fails the build
 * with "island member list is invalid or unwritable".
 * engine/composition/hotswap_islands.def is the authority for this list —
 * when a member is added there, add it here too, or this fixture breaks in a
 * way whose message points at the wrapper rather than at the sandbox. */
static const char *const g_dp_hotswap_cache_files[][2] = {
    { "Makefile", "# fixture\n" },
    { "engine/composition/hotswap_swappable.def", "/* fixture */\n" },
    { "engine/composition/hotswap_islands.def", "/* fixture */\n" },
    { "engine/composition/hotswap_services.def", "/* fixture */\n" },
    { "engine/composition/hotswap_shadow_owners.def", "/* fixture */\n" },
    { "engine/composition/hotfork_capsules.def", "/* fixture */\n" },
    { "engine/controllers/src/status_native_handlers.c",
      "int zcl_hotswap_fixture_owner(void) { return 1; }\n" },
    { "engine/controllers/src/status_native_helpers.c",
      "int zcl_hotswap_fixture_helper(void) { return 2; }\n" },
    { "engine/controllers/src/status_mutation_fixture.h",
      "#define ZCL_HOTSWAP_MUTATION_FIXTURE 1\n" },
    { "engine/controllers/src/status_brief_native_handler.c",
      "int zcl_hotswap_fixture_brief(void) { return 5; }\n" },
    { "contexts/commons/services/src/zcode_c23_corpus_service.c",
      "int zcl_hotswap_fixture_service(void) { return 3; }\n" },
    { "contexts/commons/services/src/zcode_c23_economics_service.c",
      "#include \"zcode_c23_economics_internal.h\"\n"
      "int zcl_hotswap_fixture_economics(void) { return 4; }\n" },
    { "contexts/commons/services/src/zcode_c23_economics_internal.h",
      "#define ZCL_ECONOMICS_FIXTURE 4\n" },
};

#if defined(__APPLE__)
#define DP_HOTSWAP_TEST_LINK_FLAGS \
    "-bundle -Wl,-undefined,dynamic_lookup -Wl,-dead_strip -Wl,-fixup_chains"
#else
#define DP_HOTSWAP_TEST_LINK_FLAGS \
    "-shared -nostartfiles -Wl,-Bsymbolic"
#endif

static bool dp_hotswap_cache_fixture_init(const char *root,
                                          const char *compiler_text)
{
    size_t files = sizeof(g_dp_hotswap_cache_files) /
                   sizeof(g_dp_hotswap_cache_files[0]);
    for (size_t i = 0; i < files; i++)
        if (!dp_mk_write(root, g_dp_hotswap_cache_files[i][0],
                         g_dp_hotswap_cache_files[i][1]))
            return false;
    /* The compiler lives in the checkout, as the real plan's zcc does, so
     * the action root the cache key binds spells it @root/tools/... */
    char canonical_root[PATH_MAX], compiler[PATH_MAX];
    if (!dp_mk_write(root, "tools/fake_cc.sh", compiler_text) ||
        !platform_directory_canonical_real(root, canonical_root,
                                           sizeof(canonical_root)) ||
        snprintf(compiler, sizeof(compiler), "%s/tools/fake_cc.sh",
                 canonical_root) >= (int)sizeof(compiler) ||
        chmod(compiler, 0700) != 0)
        return false;
    char flags[PATH_MAX * 2];
    int n = snprintf(
        flags, sizeof(flags),
        "CC=%s\n"
        "CXX=g++\n"
        "COMPILER_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "DEV_CFLAGS=-DZCL_DEV_BUILD -ffile-prefix-map=%s=/zclassic23\n"
        "HOTSWAP_MODULE_LDFLAGS=" DP_HOTSWAP_TEST_LINK_FLAGS "\n",
        compiler, canonical_root);
    return n > 0 && n < (int)sizeof(flags) &&
           dp_mk_write(root, "build/hotswap-fast/flags.env", flags);
}

/* A second checkout discovers its closure once, then reuses the exact
 * artifact immediately without requiring a second save -- and on the same
 * device as the cache, with no forced copy, it still gets a fresh
 * single-link file, never a hardlink into the shared cache: build/hotswap/
 * is a tree check-no-hardlink-seeding refuses to find a multiply-linked
 * file in. */
static bool dp_second_checkout_hit_is_single_link(
    const char *root_b, const char *owner,
    const struct zcl_devloop_hotswap_build_receipt *built,
    const struct stat *cache_st,
    struct zcl_devloop_hotswap_build_receipt *cross,
    struct zcl_devloop_process_result *process, char *why, size_t why_cap)
{
    if (!zcl_devloop_hotswap_build(root_b, owner, cross, process, why,
                                   why_cap) ||
        !cross->artifact_cache_hit || cross->compiler_processes != 1 ||
        cross->linker_processes != 0 ||
        strcmp(cross->artifact_cache_key, built->artifact_cache_key) != 0 ||
        strcmp(cross->artifact_sha256, built->artifact_sha256) != 0 ||
        strcmp(cross->candidate_object_sha256,
               built->candidate_object_sha256) != 0) {
        fprintf(stderr,
                "cross-checkout: hit=%d cc=%u ld=%u root=%s/%s miss=%s/%s\n",
                cross->artifact_cache_hit ? 1 : 0, cross->compiler_processes,
                cross->linker_processes, built->cache_key_action_root,
                cross->cache_key_action_root, built->cache_key_miss,
                cross->cache_key_miss);
        return false;
    }
    struct stat cross_st = {0};
    return stat(cross->artifact_path, &cross_st) == 0 &&
           cross_st.st_nlink == 1 &&
           (cross_st.st_dev != cache_st->st_dev ||
            cross_st.st_ino != cache_st->st_ino);
}

static bool dp_hotswap_fixture_paths(
    char root_a[PATH_MAX], char root_b[PATH_MAX],
    char cache_rel[PATH_MAX], char compiler_rel[PATH_MAX],
    char dep_path[PATH_MAX], char cache[PATH_MAX], char compiler[PATH_MAX])
{
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(root_a, PATH_MAX, "test-tmp/dev_hotswap_cache_a_%ld",
                 (long)getpid()) >= PATH_MAX ||
        snprintf(root_b, PATH_MAX, "test-tmp/dev_hotswap_cache_b_%ld",
                 (long)getpid()) >= PATH_MAX ||
        snprintf(cache_rel, PATH_MAX, "test-tmp/dev_hotswap_shared_cache_%ld",
                 (long)getpid()) >= PATH_MAX ||
        snprintf(compiler_rel, PATH_MAX, "test-tmp/dev_hotswap_fake_cc_%ld.sh",
                 (long)getpid()) >= PATH_MAX ||
        snprintf(dep_path, PATH_MAX,
                 "%s/build/hotswap-fast/engine_controllers_src_status_native_handlers.c.d",
                 root_b) >= PATH_MAX ||
        snprintf(cache, PATH_MAX, "%s/%s", cwd, cache_rel) >= PATH_MAX ||
        snprintf(compiler, PATH_MAX, "%s/%s", cwd, compiler_rel) >= PATH_MAX)
        return false;
    return true;
}

/* Remove root/rel; an absent file is already removed. */
static bool dp_ar_unlink_in(const char *root, const char *rel)
{
    char path[PATH_MAX];
    return snprintf(path, sizeof(path), "%s/%s", root, rel) <
               (int)sizeof(path) &&
           (unlink(path) == 0 || errno == ENOENT);
}

struct dp_fixture_env {
    bool had_cache, had_process, had_force_copy;
    char cache[PATH_MAX];
    char process[32];
    char force_copy[32];
};

static void dp_fixture_env_save(struct dp_fixture_env *env)
{
    const char *prior_cache = getenv("ZCL_DEV_ARTIFACT_CACHE");
    const char *prior_process = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    const char *prior_force_copy =
        getenv("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY");
    env->had_cache = prior_cache && prior_cache[0];
    env->had_process = prior_process && prior_process[0];
    env->had_force_copy = prior_force_copy && prior_force_copy[0];
    if (env->had_cache)
        (void)snprintf(env->cache, sizeof(env->cache), "%s", prior_cache);
    if (env->had_process)
        (void)snprintf(env->process, sizeof(env->process), "%s",
                       prior_process);
    if (env->had_force_copy)
        (void)snprintf(env->force_copy, sizeof(env->force_copy), "%s",
                       prior_force_copy);
}

static void dp_fixture_env_restore(const struct dp_fixture_env *env)
{
    if (env->had_cache)
        (void)platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", env->cache, 1);
    else
        (void)dp_environment_unset("ZCL_DEV_ARTIFACT_CACHE");
    if (env->had_process)
        (void)platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", env->process, 1);
    else
        (void)dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS");
    if (env->had_force_copy)
        (void)platform_environment_set("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY", env->force_copy, 1);
    else
        (void)dp_environment_unset("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY");
}

static bool dp_hotswap_fixture_prepare(const char *root_a, const char *root_b,
                                       const char *cache_rel,
                                       const char *compiler_rel,
                                       const char *cache,
                                       const char *fake_compiler)
{
    test_rm_rf_recursive(root_a);
    test_rm_rf_recursive(root_b);
    test_rm_rf_recursive(cache_rel);
    (void)unlink(compiler_rel);
    if (!dp_hotswap_cache_fixture_init(root_a, fake_compiler) ||
        !dp_hotswap_cache_fixture_init(root_b, fake_compiler) ||
        platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", cache, 1) != 0 ||
        platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0 ||
        platform_environment_set("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY", "1", 1) != 0)
        return false;
    return true;
}

static bool dp_hotswap_cold_publish(const char *root_a, const char *owner,
                                    struct zcl_devloop_hotswap_build_receipt *built,
                                    struct zcl_devloop_process_result *process,
                                    char *why, size_t why_cap)
{
    bool cold_build_ok = zcl_devloop_hotswap_build(root_a, owner, built, process,
                                                  why, why_cap);
    if (!cold_build_ok ||
        built->artifact_cache_hit || built->compiler_processes != 2 ||
        built->linker_processes != 1 || strlen(built->artifact_cache_key) != 64 ||
        strlen(built->candidate_object_sha256) != 64) {
        fprintf(stderr, "hotswap cold publish: build_ok=%d hit=%d cc=%u ld=%u key_len=%zu object_hash_len=%zu cache_miss=%.39s cache_action_root=%.64s action_cause=%.23s action_miss=%.39s action_detail=%.191s\n",
            cold_build_ok, built->artifact_cache_hit, built->compiler_processes,
            built->linker_processes, strlen(built->artifact_cache_key),
            strlen(built->candidate_object_sha256), built->cache_key_miss,
            built->cache_key_action_root, built->action_root_cause,
            built->action_root_miss, built->action_root_miss_detail);
        fprintf(stderr, "hotswap cold process: exit=%d signal=%d timeout=%d cancelled=%d output_len=%zu truncated=%d output=%.4096s\n",
            process->exit_code, process->term_signal, process->timed_out,
            process->cancelled, process->output_len, process->output_truncated,
            process->output);
        return false;
    }
    return true;
}

static bool dp_hotswap_cross_device_inode(const char *cache,
                                          struct zcl_devloop_hotswap_build_receipt *built,
                                          struct stat *cache_st_out)
{
    char cache_artifact[PATH_MAX];
    struct stat cache_st = {0}, published_st = {0};
    int cache_n = snprintf(cache_artifact, sizeof(cache_artifact),
                           "%s/hotswap-v1/%s.so", cache,
                           built->artifact_cache_key);
    int cache_stat_rc = cache_n < (int)sizeof(cache_artifact)
        ? stat(cache_artifact, &cache_st) : -1;
    int published_stat_rc = stat(built->artifact_path, &published_st);
    if (cache_n >= (int)sizeof(cache_artifact) || cache_stat_rc != 0 ||
        published_stat_rc != 0 ||
        (cache_st.st_dev == published_st.st_dev &&
         cache_st.st_ino == published_st.st_ino)) {
        fprintf(stderr,
                "cross-device proof cache=%s artifact=%s stat=%d/%d "
                "identity=%llu:%llu/%llu:%llu\n",
                cache_artifact, built->artifact_path, cache_stat_rc,
                published_stat_rc, (unsigned long long)cache_st.st_dev,
                (unsigned long long)cache_st.st_ino,
                (unsigned long long)published_st.st_dev,
                (unsigned long long)published_st.st_ino);
        return false;
    }
    if (dp_environment_unset("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY") != 0)
        return false;
    *cache_st_out = cache_st;
    return true;
}

static bool dp_hotswap_same_worktree(const char *root_a, const char *owner,
                                     struct zcl_devloop_hotswap_build_receipt *built,
                                     struct zcl_devloop_hotswap_build_receipt *hit,
                                     struct zcl_devloop_hotswap_build_receipt *edited,
                                     struct zcl_devloop_process_result *process,
                                     char *why, size_t why_cap)
{
    if (!zcl_devloop_hotswap_build(root_a, owner, hit, process,
                                   why, why_cap) ||
        !hit->artifact_cache_hit || hit->compiler_processes != 0 ||
        hit->linker_processes != 0 ||
        strcmp(hit->artifact_cache_key, built->artifact_cache_key) != 0 ||
        strcmp(hit->artifact_sha256, built->artifact_sha256) != 0 ||
        strcmp(hit->candidate_object_sha256,
               built->candidate_object_sha256) != 0)
        return false;

    if (!dp_mk_write(root_a,
                     "engine/controllers/src/status_native_handlers.c",
                     "int zcl_hotswap_fixture_owner(void) { return 9; }\n") ||
        !zcl_devloop_hotswap_build(root_a, owner, edited, process,
                                   why, why_cap) ||
        edited->artifact_cache_hit || edited->compiler_processes != 1 ||
        edited->linker_processes != 1 ||
        strcmp(edited->artifact_cache_key, built->artifact_cache_key) == 0)
        return false;
    return true;
}

static bool dp_hotswap_exact_revert(const char *root_a, const char *owner,
                                    struct zcl_devloop_hotswap_build_receipt *built,
                                    struct zcl_devloop_hotswap_build_receipt *reverted,
                                    struct zcl_devloop_process_result *process,
                                    char *why, size_t why_cap)
{
    if (!dp_mk_write(root_a,
                     "engine/controllers/src/status_native_handlers.c",
                     "int zcl_hotswap_fixture_owner(void) { return 1; }\n") ||
        !zcl_devloop_hotswap_build(root_a, owner, reverted, process,
                                   why, why_cap) ||
        !reverted->artifact_cache_hit || reverted->compiler_processes != 0 ||
        reverted->linker_processes != 0 ||
        strcmp(reverted->artifact_cache_key, built->artifact_cache_key) != 0)
        return false;

    return true;
}

static bool dp_hotswap_dependency_mutation(const char *root_b, const char *owner,
                                           const char *dep_path,
                                           struct zcl_devloop_hotswap_build_receipt *mutated,
                                           struct zcl_devloop_process_result *process,
                                           char *why, size_t why_cap)
{
    /* A dependency appearing between the discovery and verification compile
     * must refuse the cold activation and publish no module. */
    if (!dp_mk_write(root_b, owner,
                     "int zcl_hotswap_fixture_owner(void) { return 13; }\n") ||
        unlink(dep_path) != 0 ||
        !dp_mk_write(root_b, "build/hotswap-fast/mutate-deps", "1\n") ||
        zcl_devloop_hotswap_build(root_b, owner, mutated, process,
                                  why, why_cap) ||
        !dp_ar_unlink_in(root_b, "build/hotswap-fast/mutate-deps") ||
        mutated->compiler_processes != 2 || mutated->linker_processes != 0 ||
        strstr(why, "dependency closure size changed") == NULL)
        return false;

    return true;
}

static bool dp_hotswap_service_island(const char *root_a,
                                      struct zcl_devloop_hotswap_build_receipt *service_built,
                                      struct zcl_devloop_process_result *process,
                                      char *why, size_t why_cap)
{
    /* A pure service island compiles its owner directly; it has no command
     * unity-member list. */
    const char *service =
        "contexts/commons/services/src/zcode_c23_corpus_service.c";
    if (!zcl_devloop_hotswap_build(root_a, service, service_built, process,
                                   why, why_cap) ||
        service_built->compiler_processes != 2 ||
        service_built->linker_processes != 1 ||
        strcmp(service_built->source_tu, service) != 0)
        return false;

    return true;
}

static bool dp_hotswap_multi_file(const char *root_a,
                                  const char *economics_source,
                                  const char *economics_header,
                                  struct zcl_devloop_hotswap_build_receipt *batch_built,
                                  struct zcl_devloop_hotswap_build_receipt *batch_edited,
                                  struct zcl_devloop_process_result *process,
                                  char *why, size_t why_cap)
{
    if (!zcl_devloop_hotswap_build(root_a, economics_header, batch_built,
                                   process, why, why_cap) ||
        batch_built->compiler_processes != 2 ||
        batch_built->linker_processes != 1 ||
        strcmp(batch_built->source_tu, economics_source) != 0 ||
        !dp_mk_write(root_a, economics_source,
                     "#include \"zcode_c23_economics_internal.h\"\n"
                     "int zcl_hotswap_fixture_economics(void) { return 5; }\n") ||
        !dp_mk_write(root_a, economics_header,
                     "#define ZCL_ECONOMICS_FIXTURE 5\n") ||
        !zcl_devloop_hotswap_build(root_a, economics_header, batch_edited,
                                   process, why, why_cap) ||
        batch_edited->compiler_processes != 1 ||
        batch_edited->linker_processes != 1 ||
        strcmp(batch_edited->artifact_cache_key,
               batch_built->artifact_cache_key) == 0)
        return false;
    return true;
}

static bool dp_hotswap_multi_file_cross(const char *root_b,
                                        const char *economics_header,
                                        struct zcl_devloop_hotswap_build_receipt *batch_built,
                                        struct zcl_devloop_hotswap_build_receipt *batch_cross,
                                        struct zcl_devloop_process_result *process,
                                        char *why, size_t why_cap)
{
    if (!zcl_devloop_hotswap_build(root_b, economics_header, batch_cross,
                                   process, why, why_cap) ||
        !batch_cross->artifact_cache_hit ||
        batch_cross->compiler_processes != 1 ||
        batch_cross->linker_processes != 0 ||
        strcmp(batch_cross->artifact_cache_key,
               batch_built->artifact_cache_key) != 0 ||
        strcmp(batch_cross->artifact_sha256,
               batch_built->artifact_sha256) != 0)
        return false;
    return true;
}

static bool run_hotswap_artifact_cache_fixture(void)
{
    char root_a[PATH_MAX], root_b[PATH_MAX], cache_rel[PATH_MAX];
    char compiler_rel[PATH_MAX], dep_path[PATH_MAX];
    static const char fake_compiler[] =
        "#!/usr/bin/env bash\n"
        "set -eu\n"
        "case \" $* \" in *\" -E \"*|*\" -print-\"*|*\" -### \"*) exec cc \"$@\" ;; esac\n"
        "out= dep= source= compile=0\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    -o) out=$2; shift 2 ;;\n"
        "    -MF) dep=$2; shift 2 ;;\n"
        "    -c) compile=1; shift ;;\n"
        "    *.c) source=$1; shift ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "[ -n \"$out\" ]\n"
        "if [ \"$compile\" -eq 1 ]; then\n"
        "  extra=\n"
        "  if [ -f build/hotswap-fast/mutate-deps ]; then\n"
        "    count_file=build/hotswap-fast/mutation-compile-count\n"
        "    n=$(cat \"$count_file\" 2>/dev/null || echo 0); n=$((n + 1))\n"
        "    printf '%s\\n' \"$n\" >\"$count_file\"\n"
        "    if [ \"$n\" -ge 2 ]; then extra=' engine/controllers/src/status_mutation_fixture.h'; fi\n"
        "  fi\n"
        "  printf 'fixture-object-v1\\n' >\"$out\"\n"
        "  if [ \"$source\" = contexts/commons/services/src/zcode_c23_corpus_service.c ]; then\n"
        "    printf '%s: %s\\n' \"$out\" \"$source\" >\"$dep\"\n"
        "  elif [ \"$source\" = contexts/commons/services/src/zcode_c23_economics_service.c ]; then\n"
        "    printf '%s: %s contexts/commons/services/src/zcode_c23_economics_internal.h\\n' \"$out\" \"$source\" >\"$dep\"\n"
        "  else\n"
        "    printf '%s: engine/controllers/src/status_native_helpers.c engine/controllers/src/status_native_handlers.c%s\\n' \"$out\" \"$extra\" >\"$dep\"\n"
        "  fi\n"
        "else\n"
        "  printf 'fixture-module-v1\\n' >\"$out\"\n"
        "fi\n";
    bool ok = false;
    const char *stage = "setup";
    char why[256] = {0};
    char cache[PATH_MAX], compiler[PATH_MAX];
    struct dp_fixture_env env = {0};
    if (!dp_hotswap_fixture_paths(root_a, root_b, cache_rel, compiler_rel,
                                  dep_path, cache, compiler))
        return false;
    dp_fixture_env_save(&env);
    if (!dp_hotswap_fixture_prepare(root_a, root_b, cache_rel, compiler_rel,
                                    cache, fake_compiler))
        goto out;

    struct zcl_devloop_hotswap_build_receipt built = {0};
    struct zcl_devloop_hotswap_build_receipt hit = {0}, edited = {0};
    struct zcl_devloop_hotswap_build_receipt reverted = {0}, cross = {0};
    struct zcl_devloop_hotswap_build_receipt mutated = {0};
    struct zcl_devloop_hotswap_build_receipt service_built = {0};
    struct zcl_devloop_hotswap_build_receipt batch_built = {0};
    struct zcl_devloop_hotswap_build_receipt batch_edited = {0};
    struct zcl_devloop_hotswap_build_receipt batch_cross = {0};
    struct zcl_devloop_process_result process = {0};
    struct stat cache_st = {0};
    const char *owner = "engine/controllers/src/status_native_handlers.c";

    stage = "cold-first-publish";
    if (!dp_hotswap_cold_publish(root_a, owner, &built, &process, why,
                                 sizeof(why)))
        goto out;
    stage = "cross-device-inode-proof";
    if (!dp_hotswap_cross_device_inode(cache, &built, &cache_st))
        goto out;
    stage = "same-worktree-cache-hit";
    if (!dp_hotswap_same_worktree(root_a, owner, &built, &hit, &edited,
                                  &process, why, sizeof(why)))
        goto out;
    stage = "exact-revert";
    if (!dp_hotswap_exact_revert(root_a, owner, &built, &reverted, &process,
                                 why, sizeof(why)))
        goto out;
    stage = "cross-checkout-hit";
    if (!dp_second_checkout_hit_is_single_link(root_b, owner, &built, &cache_st,
                                               &cross, &process, why,
                                               sizeof(why)))
        goto out;
    stage = "cold-dependency-mutation";
    if (!dp_hotswap_dependency_mutation(root_b, owner, dep_path, &mutated,
                                        &process, why, sizeof(why)))
        goto out;
    stage = "service-island";
    if (!dp_hotswap_service_island(root_a, &service_built, &process, why,
                                   sizeof(why)))
        goto out;
    /* A source + private-header epoch maps back to one owner, compiles that
     * exact dependency closure once, and yields one candidate artifact. */
    const char *economics_source =
        "contexts/commons/services/src/zcode_c23_economics_service.c";
    const char *economics_header =
        "contexts/commons/services/src/zcode_c23_economics_internal.h";
    stage = "multi-file-island";
    if (!dp_hotswap_multi_file(root_a, economics_source, economics_header,
                               &batch_built, &batch_edited, &process, why,
                               sizeof(why)))
        goto out;
    if (!dp_hotswap_multi_file_cross(root_b, economics_header, &batch_built,
                                     &batch_cross, &process, why,
                                     sizeof(why)))
        goto out;
    ok = true;

out:
    (void)dp_ar_unlink_in(root_b, "build/hotswap-fast/mutate-deps");
    if (!ok)
        fprintf(stderr, "hotswap cache fixture failed at %s: %s\n", stage,
                why[0] ? why : "no build reason");
    dp_fixture_env_restore(&env);
    test_rm_rf_recursive(root_a);
    test_rm_rf_recursive(root_b);
    test_rm_rf_recursive(cache_rel);
    (void)unlink(compiler_rel);
    return ok;
}

/* ---- `dev hotswap probe` source form: selection and build half ----------
 *
 * The probe half needs dlopen, which this binary does not carry (the service
 * probe is a release stub here), so the fixture proves what runs before it:
 * the exactly-one-of input rule and the build refusal that must hand the
 * compiler's own words back to the caller. */
static bool dp_probe_reply_is(const struct zcl_command_reply *reply,
                              const char *code, const char *phase,
                              const char *message_part)
{
    return strcmp(reply->error.code, code) == 0 &&
           strcmp(reply->error.phase, phase) == 0 &&
           strstr(reply->error.message, message_part) != NULL;
}

static bool dp_probe_select_one(const char *json, bool want_ok,
                                const char *message_part, bool names_both,
                                const char *want_so, const char *want_tu)
{
    struct zcl_command_reply reply;
    struct json_value input;
    const char *so_path = NULL, *source_tu = NULL, *source = NULL;
    const struct json_value *edits = NULL;
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.test.probe_select.v1");
    bool parsed = json_read(&input, json, strlen(json));
    bool got = parsed && zcl_native_hotswap_probe_select(
                             &input, &so_path, &source_tu, &source, &edits,
                             &reply);
    bool ok = parsed && got == want_ok;
    if (ok && want_ok)
        ok = (want_so ? so_path && !strcmp(so_path, want_so) : !so_path) &&
             (want_tu ? source_tu && !strcmp(source_tu, want_tu) : !source_tu);
    else if (ok)
        ok = dp_probe_reply_is(&reply, "HOTSWAP_BAD_INPUT", "validate",
                               message_part) &&
             (!names_both || (strstr(reply.error.message, "so_path") &&
                              strstr(reply.error.message, "source_tu")));
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

/* Both keys and neither key are refused naming both keys; a relative
 * so_path keeps its old message; each single key passes through. */
static bool dp_probe_select_fixture(void)
{
    return dp_probe_select_one(
               "{\"so_path\":\"/opt/x.so\",\"source_tu\":\"a.c\"}", false,
               "not both", true, NULL, NULL) &&
           dp_probe_select_one("{}", false, "is required", true, NULL, NULL) &&
           dp_probe_select_one("{\"so_path\":\"rel.so\"}", false,
                               "so_path (absolute) is required", false, NULL,
                               NULL) &&
           dp_probe_select_one("{\"so_path\":\"/opt/x.so\"}", true, NULL,
                               false, "/opt/x.so", NULL) &&
           dp_probe_select_one("{\"source_tu\":\"a.c\"}", true, NULL, false,
                               NULL, "a.c") &&
           dp_probe_select_one("{\"source_tu\":7}", false,
                               "source_tu must be a non-empty string", false,
                               NULL, NULL) &&
           dp_probe_select_one("{\"source_tu\":\"\"}", false,
                               "source_tu must be a non-empty string", false,
                               NULL, NULL) &&
           dp_probe_select_one("{\"source_tu\":null}", false,
                               "source_tu must be a non-empty string", false,
                               NULL, NULL) &&
           dp_probe_select_one("{\"so_path\":7}", false,
                               "so_path must be a non-empty string", false,
                               NULL, NULL);
}

#define DP_PROBE_SERVICE \
    "contexts/commons/services/src/zcode_c23_corpus_service.c"

/* An island member of the compiled-in table: never swappable alone, built
 * through its owner DP_PROBE_ISLAND. */
#define DP_PROBE_MEMBER "engine/controllers/src/status_native_helpers.c"

/* An island owner of the compiled-in table with the members the fixture
 * table carries: built through a unity wrapper. */
#define DP_PROBE_ISLAND "engine/controllers/src/status_native_handlers.c"

/* The on-disk fixture bytes of DP_PROBE_SERVICE, the same program with one
 * byte changed, and one that does not compile. GOOD embeds __FILE__, so the
 * artifact carries the spelling the compiler was given for its input: the
 * inline form's artifact can equal the path form's only when the materialized
 * copy is spelled and mapped onto the checkout path. The fixture's plan
 * carries production's `-g1 -gno-record-gcc-switches`, so the debug names are
 * compared too (the wrapper's own map is load-bearing only there) and the
 * extra maps stay out of DW_AT_producer as they do in a dev build. No
 * swappable TU embeds __FILE__ today; the first one that logs or asserts
 * would. */
#define DP_INLINE_GOOD \
    "const char *zcl_hotswap_fixture_file = __FILE__;\n" \
    "int zcl_hotswap_fixture_service(void) { return 3; }\n"
#define DP_INLINE_CHANGED \
    "const char *zcl_hotswap_fixture_file = __FILE__;\n" \
    "int zcl_hotswap_fixture_service(void) { return 4; }\n"
#define DP_INLINE_BROKEN \
    "int zcl_hotswap_fixture_service(void) { return }\n"

/* The on-disk fixture bytes of DP_PROBE_ISLAND, embedding __FILE__ too: the
 * path form's wrapper includes the owner by absolute path, which the plan's
 * own map rewrites, so the copy needs a shift of its own to land on it. */
#define DP_INLINE_ISLAND \
    "const char *zcl_hotswap_fixture_owner_file = __FILE__;\n" \
    "int zcl_hotswap_fixture_owner(void) { return 1; }\n"

/* A throwaway checkout whose compiler is a passthrough to the real cc. */
static bool dp_probe_fixture_init(const char *root, char canonical[PATH_MAX])
{
    char compiler[PATH_MAX], flags[PATH_MAX * 2];
    size_t files = sizeof(g_dp_hotswap_cache_files) /
                   sizeof(g_dp_hotswap_cache_files[0]);
    for (size_t i = 0; i < files; i++)
        if (!dp_mk_write(root, g_dp_hotswap_cache_files[i][0],
                         g_dp_hotswap_cache_files[i][1]))
            return false;
    /* The service and the island owner carry the bytes DP_INLINE_GOOD and
     * DP_INLINE_ISLAND stand in for. */
    return dp_mk_write(root, DP_PROBE_SERVICE, DP_INLINE_GOOD) &&
           dp_mk_write(root, DP_PROBE_ISLAND, DP_INLINE_ISLAND) &&
           dp_mk_write(root, "tools/fake_cc.sh",
                       "#!/bin/sh\nexec cc \"$@\"\n") &&
           platform_directory_canonical_real(root, canonical, PATH_MAX) &&
           snprintf(compiler, sizeof(compiler), "%s/tools/fake_cc.sh",
                    canonical) < (int)sizeof(compiler) &&
           chmod(compiler, 0700) == 0 &&
           snprintf(flags, sizeof(flags),
                    "CC=%s\nCXX=g++\nCOMPILER_ID=%064d\n"
                    "DEV_CFLAGS=-DZCL_DEV_BUILD -g1 -gno-record-gcc-switches "
                    "-ffile-prefix-map=%s=/zclassic23\n"
                    "HOTSWAP_MODULE_LDFLAGS=" DP_HOTSWAP_TEST_LINK_FLAGS "\n",
                    compiler, 0, canonical) < (int)sizeof(flags) &&
           dp_mk_write(root, "build/hotswap-fast/flags.env", flags);
}

/* Keep the refusal and compiler output together, bounded to one log line. */
static void dp_probe_build_failure(
    const struct zcl_command_reply *reply,
    const struct zcl_devloop_hotswap_build_receipt *receipt)
{
    const char *stage = json_get_str(json_get(&reply->data, "stage"));
    const char *output = json_get_str(json_get(&reply->data, "build_output"));
    const char *message = reply->error.message;
    /* Failed builds carry the requested source in the reply, not the receipt. */
    const char *source = receipt->source_tu[0] ? receipt->source_tu :
                         json_get_str(json_get(&reply->data, "built_from"));
    char error[301];
    (void)snprintf(error, sizeof(error), "%s%s%s",
                   message[0] ? message : "incomplete receipt",
                   output[0] ? ": " : "", output);
    for (size_t i = 0; error[i]; i++)
        if (error[i] == '\n' || error[i] == '\r')
            error[i] = ' ';
    fprintf(stderr,
            "dev_platform: hotswap probe build step 'case_builds' failed: "
            "stage=%s error=%s compile_us=%lld link_us=%lld artifact_len=%zu source_tu=%s\n",
            stage[0] ? stage : "receipt", error,
            (long long)receipt->compile_us, (long long)receipt->link_us,
            strlen(receipt->artifact_sha256), source);
}

/* A body that compiles: the receipt carries the digest and the costs. */
static bool dp_probe_case_builds(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.probe_build.v1");
    bool built = zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE,
                                                 NULL, &receipt, &reply);
    if (!(built && strlen(receipt.artifact_sha256) == 64 &&
          receipt.compile_us > 0 && receipt.link_us > 0 &&
          strcmp(receipt.source_tu, DP_PROBE_SERVICE) == 0))
        dp_probe_build_failure(&reply, &receipt);
    zcl_command_reply_free(&reply);
    return built && strlen(receipt.artifact_sha256) == 64 &&
           receipt.compile_us > 0 && receipt.link_us > 0 &&
           strcmp(receipt.source_tu, DP_PROBE_SERVICE) == 0;
}

/* The reply data, serialized and read back, still names the stage and the
 * source and carries a compiler diagnostic line. */
static bool dp_probe_diagnostic_json(const struct zcl_command_reply *reply)
{
    char output[8192];
    size_t n = json_write(&reply->data, output, sizeof(output));
    struct json_value again;
    json_init(&again);
    bool ok = n > 0 && n < sizeof(output) && json_read(&again, output, n) &&
              strcmp(json_get_str(json_get(&again, "stage")), "build") == 0 &&
              strcmp(json_get_str(json_get(&again, "built_from")),
                     DP_PROBE_SERVICE) == 0 &&
              strstr(json_get_str(json_get(&again, "build_output")),
                     "error") != NULL &&
              /* Observed: the compiler prefixes each diagnostic with the
               * source path, so the broken fixture's basename is present. */
              strstr(json_get_str(json_get(&again, "build_output")),
                     strrchr(DP_PROBE_SERVICE, '/') + 1) != NULL;
    json_free(&again);
    return ok;
}

/* One row on its own: a named file that is not the scratch copy, a line, a
 * column, a known severity and words. */
static bool dp_diag_row_valid(const struct json_value *row)
{
    const char *file = json_get_str(json_get(row, "file"));
    const char *severity = json_get_str(json_get(row, "severity"));
    const char *message = json_get_str(json_get(row, "message"));
    bool known = strcmp(severity, "error") == 0 ||
                 strcmp(severity, "warning") == 0 ||
                 strcmp(severity, "note") == 0;
    return file[0] && json_get_int(json_get(row, "line")) >= 1 &&
           json_get_int(json_get(row, "col")) >= 0 && known && message[0] &&
           strstr(file, "build/hotswap-fast/") == NULL;
}

/* One row of a refusal whose prose is whole: valid, and words build_output
 * carries too. */
static bool dp_diag_row_ok(const struct json_value *row, const char *output)
{
    return dp_diag_row_valid(row) &&
           strstr(output, json_get_str(json_get(row, "message"))) != NULL;
}

/* The structured diagnostics of a refused build: `diagnostics` on the data
 * (and the same rows on failure_facts), one per compiler diagnostic, each
 * {file, line, col, severity, message} with words build_output carries too,
 * none naming the scratch copy, the first naming the broken file's line 1;
 * and every row naming the file carries line_text, the text of the line it
 * names as compiled (the broken fixture's one line, for the first). Prints
 * the first row that disagrees. */
static bool dp_diag_rows_ok(const struct json_value *data,
                            const char *want_file)
{
    const struct json_value *rows = json_get(data, "diagnostics");
    const char *output = json_get_str(json_get(data, "build_output"));
    if (!rows || rows->type != JSON_ARR || rows->num_children == 0 ||
        !output[0]) {
        fprintf(stderr,
                "dev_platform: refusal data carries no diagnostics rows\n");
        return false;
    }
    for (size_t i = 0; i < rows->num_children; i++) {
        const struct json_value *row = &rows->children[i];
        const char *file = json_get_str(json_get(row, "file"));
        if (!dp_diag_row_ok(row, output) ||
            (strcmp(file, want_file) == 0 &&
             json_get_str(json_get(row, "line_text"))[0] == '\0')) {
            fprintf(stderr,
                    "dev_platform: diagnostic row %zu disagrees: file=%s "
                    "line=%lld col=%lld severity=%s message=%.120s\n",
                    i, json_get_str(json_get(row, "file")),
                    (long long)json_get_int(json_get(row, "line")),
                    (long long)json_get_int(json_get(row, "col")),
                    json_get_str(json_get(row, "severity")),
                    json_get_str(json_get(row, "message")));
            return false;
        }
    }
    const struct json_value *first = &rows->children[0];
    int64_t line = json_get_int(json_get(first, "line"));
    const char *line_text = json_get_str(json_get(first, "line_text"));
    if (strcmp(json_get_str(json_get(first, "file")), want_file) != 0 ||
        line != 1) {
        fprintf(stderr,
                "dev_platform: first diagnostic is %s:%lld, wanted %s:1\n",
                json_get_str(json_get(first, "file")), (long long)line,
                want_file);
        return false;
    }
    /* Both fixtures break the same line: the text is the compiled line,
     * from the checkout's file or from the bytes sent, without its newline. */
    if (strcmp(line_text, "int zcl_hotswap_fixture_service(void) { return }") !=
        0) {
        fprintf(stderr,
                "dev_platform: first diagnostic's line_text is %.120s, wanted "
                "the broken line as compiled\n",
                line_text);
        return false;
    }
    return true;
}

/* A body that does not compile: refused at stage build, and the compiler's
 * own diagnostic is in the reply data as valid JSON. */
static bool dp_probe_case_diagnostic(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    if (!dp_mk_write(canonical, DP_PROBE_SERVICE,
                     "int zcl_hotswap_fixture_service(void) { return }\n"))
        return false;
    zcl_command_reply_init(&reply, "zcl.test.probe_build.v1");
    bool refused =
        !zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE, NULL, &receipt,
                                         &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build", "") &&
        reply.error.message[0] && dp_probe_diagnostic_json(&reply);
    zcl_command_reply_free(&reply);
    return refused;
}

/* A refusal that fits whole states no clip: no diagnostics_elided, and the
 * prose not truncated. */
static bool dp_facts_whole_ok(const struct json_value *data)
{
    return json_get(data, "diagnostics_elided") == NULL &&
           !json_get_bool(json_get(data, "build_output_truncated"));
}

/* The same refusal as rows: the path form compiles the checkout's file by
 * its relative name, so the diagnostic's file is that name; the refusal fits
 * whole, so it states no clip. */
static bool dp_probe_case_diag_facts(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    if (!dp_mk_write(canonical, DP_PROBE_SERVICE,
                     "int zcl_hotswap_fixture_service(void) { return }\n"))
        return false;
    zcl_command_reply_init(&reply, "zcl.test.probe_diag_facts.v1");
    bool rows =
        !zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE, NULL,
                                         &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build", "") &&
        dp_diag_rows_ok(&reply.data, DP_PROBE_SERVICE) &&
        dp_facts_whole_ok(&reply.data) &&
        dp_diag_rows_ok(json_get(&reply.data, "failure_facts"),
                        DP_PROBE_SERVICE) &&
        dp_facts_whole_ok(json_get(&reply.data, "failure_facts"));
    zcl_command_reply_free(&reply);
    return rows;
}

/* Twenty single-error lines, each a complete declaration naming a symbol
 * of its own: the compiler folds repeated identical messages, so the
 * fixture's errors must differ to count. The fixture of the cap. */
static bool dp_diag_cap_body(char *body, size_t size)
{
    size_t used = 0;
    for (int i = 0; i < 20 && used < size; i++) {
        int n = snprintf(body + used, size - used, "int a%d = b%d;\n", i, i);
        if (n < 0 || (size_t)n >= size - used)
            return false;
        used += (size_t)n;
    }
    return true;
}

/* The rows of the twenty-line body's refusal: the first diagnostics in the
 * compiler's order, row i naming line i+1 of the file with its text. */
static bool dp_cap_rows_ok(const struct json_value *rows)
{
    for (size_t i = 0; i < rows->num_children; i++) {
        const struct json_value *row = &rows->children[i];
        if (!dp_diag_row_valid(row) ||
            strcmp(json_get_str(json_get(row, "file")), DP_PROBE_SERVICE) != 0 ||
            json_get_int(json_get(row, "line")) != (int64_t)i + 1 ||
            !json_get_str(json_get(row, "line_text"))[0])
            return false;
    }
    return true;
}

/* The facts of a refusal clipped to its envelope: the first diagnostics as
 * rows, the rest exactly counted in diagnostics_elided — twenty between
 * them — the prose clipped and said to be, carrying the first row's words
 * and keeping at least HOTSWAP_OUTPUT_FLOOR of the compiler's text: here
 * the floor is the only reason it does (without it the seventh row is
 * taken and the prose drops to one line). Prints the disagreement. */
static bool dp_clipped_facts_ok(const struct json_value *facts)
{
    const struct json_value *rows = json_get(facts, "diagnostics");
    const char *output = json_get_str(json_get(facts, "build_output"));
    const char *first =
        rows && rows->num_children
            ? json_get_str(json_get(&rows->children[0], "message"))
            : NULL;
    size_t kept = rows && rows->type == JSON_ARR ? rows->num_children : 0;
    int64_t elided = json_get_int(json_get(facts, "diagnostics_elided"));
    bool truncated = json_get_bool(json_get(facts, "build_output_truncated"));
    bool ok = kept >= 1 && kept < 20 && elided == (int64_t)(20 - kept) &&
              truncated && output &&
              strlen(output) >= HOTSWAP_OUTPUT_FLOOR && dp_cap_rows_ok(rows) &&
              first && strstr(output, first) != NULL;
    if (!ok)
        fprintf(stderr,
                "dev_platform: clipped refusal facts: kept=%zu elided=%lld "
                "truncated=%d prose_bytes=%zu (want kept+elided=20, clipped, "
                "prose >= %u)\n",
                kept, (long long)elided, (int)truncated,
                output ? strlen(output) : 0, (unsigned)HOTSWAP_OUTPUT_FLOOR);
    return ok;
}

/* The probe handler's own path for a document naming source_tu, as far as a
 * refusal goes: the select rule, then the build, whose failure fills the
 * reply (the dev-only half after a successful build is never reached). The
 * harness links no ZCL_DEV_BUILD handler column, so the registry is given
 * this one; what is under test is its envelope around the refusal, which
 * the real handler composes to the request's own budget. */
static void dp_probe_refusal_handler(const struct zcl_command_request *request,
                                     struct zcl_command_reply *reply)
{
    const char *so_path = NULL, *source_tu = NULL, *source = NULL;
    const struct json_value *edits = NULL;
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    if (!zcl_native_hotswap_probe_select(request->input, &so_path,
                                         &source_tu, &source, &edits, reply))
        return;
    (void)zcl_native_hotswap_build_source_within(zcl_native_source_root(request),
                                                 source_tu, NULL, &receipt,
                                                 reply, request->budget_bytes);
}

/* More diagnostics than the refused reply can hold: a body with twenty
 * broken lines is refused, and the refusal DELIVERS — the registry writes it
 * within ZCL_COMMAND_ERROR_BUDGET, one byte more being
 * RESPONSE_BUDGET_EXCEEDED, no refusal at all — with the rows that fit and
 * every clip stated. Drives the leaf through the registry as the CLI does,
 * from the document up. Pins the budget three ways: at the default
 * contract; the envelope's fixed parts, measured, inside
 * BUILD_ENVELOPE_RESERVE; and at a smaller contract the caller asked for,
 * where the facts are composed to it and the refusal still delivers. */
/* The cap fixture's refusal at `budget` (0: the default contract), read
 * into `envelope`: a BLOCKED HOTSWAP_REFUSED reply within the budget. */
static bool dp_diag_budget_envelope(const struct zcl_command_registry *local,
                                    const struct zcl_command_spec *spec,
                                    const struct zcl_command_context *ctx,
                                    const struct json_value *input,
                                    size_t budget, struct json_value *envelope,
                                    char *wire, size_t *n,
                                    enum zcl_command_exit *exit_code)
{
    *n = zcl_command_registry_execute_json(
        local, spec, ctx, input, false, spec->path, "normal", budget, 0,
        NULL, wire, ZCL_COMMAND_ERROR_BUDGET + 1, exit_code);
    return *n > 0 && *n <= (budget ? budget : ZCL_COMMAND_ERROR_BUDGET) &&
           *exit_code == ZCL_COMMAND_EXIT_BLOCKED &&
           json_read(envelope, wire, *n) &&
           strcmp(json_get_str(json_get(json_get(envelope, "error"), "code")),
                  "HOTSWAP_REFUSED") == 0;
}

/* At the default contract: the facts clipped, and the envelope's fixed
 * parts measured inside BUILD_ENVELOPE_RESERVE: all the registry wrote
 * around the facts and their key. A bounded session adds its authority
 * evidence, 40 bytes escaped six ways at worst, beside the exempt line. */
static bool dp_diag_budget_default(const struct zcl_command_registry *local,
                                   const struct zcl_command_spec *spec,
                                   const struct zcl_command_context *ctx,
                                   const struct json_value *input,
                                   size_t *fixed, size_t *kept)
{
    struct json_value envelope;
    char wire[ZCL_COMMAND_ERROR_BUDGET + 1];
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_OK;
    size_t n = 0;
    const struct json_value *facts;
    json_init(&envelope);
    bool ok = dp_diag_budget_envelope(local, spec, ctx, input, 0, &envelope,
                                      wire, &n, &exit_code) &&
              dp_clipped_facts_ok(
                  json_get(json_get(&envelope, "error"), "facts"));
    if (ok) {
        facts = json_get(json_get(&envelope, "error"), "facts");
        *fixed = n - json_write(facts, NULL, 0) - strlen("\"facts\":");
        *kept = json_get(facts, "diagnostics")->num_children;
        ok = *fixed + 256u <= BUILD_ENVELOPE_RESERVE;
    }
    if (!ok)
        fprintf(stderr,
                "dev_platform: clipped refusal wire: n=%zu exit=%d fixed=%zu "
                "(want a BLOCKED refusal within %u bytes, fixed parts "
                "under %u): %.400s\n",
                n, (int)exit_code, *fixed,
                (unsigned)ZCL_COMMAND_ERROR_BUDGET,
                (unsigned)BUILD_ENVELOPE_RESERVE, n ? wire : "");
    json_free(&envelope);
    return ok;
}

/* The facts of a refusal composed to a 2048-byte contract: delivered with
 * fewer rows than the default kept, the rest still counted, and the output
 * at least the floor. */
static bool dp_diag_budget_small_ok(const struct json_value *envelope,
                                    size_t kept, size_t *small_kept)
{
    const struct json_value *facts =
        json_get(json_get(envelope, "error"), "facts");
    const struct json_value *rows = json_get(facts, "diagnostics");
    const char *output = json_get_str(json_get(facts, "build_output"));
    int64_t elided = json_get_int(json_get(facts, "diagnostics_elided"));
    *small_kept = rows ? rows->num_children : 0;
    return rows && rows->type == JSON_ARR && *small_kept < kept &&
           *small_kept + (size_t)elided == 20 &&
           json_get_bool(json_get(facts, "build_output_truncated")) &&
           output && strlen(output) >= HOTSWAP_OUTPUT_FLOOR;
}

/* A contract the caller lowered: the registry would refuse the whole
 * reply over it (exit RESPONSE_BUDGET_EXCEEDED); composed to it, the
 * refusal delivers. */
static bool dp_diag_budget_small(const struct zcl_command_registry *local,
                                 const struct zcl_command_spec *spec,
                                 const struct zcl_command_context *ctx,
                                 const struct json_value *input, size_t kept,
                                 size_t *small_kept)
{
    struct json_value envelope;
    char wire[ZCL_COMMAND_ERROR_BUDGET + 1];
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_OK;
    size_t n = 0;
    json_init(&envelope);
    bool ok = dp_diag_budget_envelope(local, spec, ctx, input, 2048,
                                      &envelope, wire, &n, &exit_code) &&
              dp_diag_budget_small_ok(&envelope, kept, small_kept);
    if (!ok)
        fprintf(stderr,
                "dev_platform: refusal at a 2048-byte contract: n=%zu exit=%d "
                "rows=%zu (want delivered, fewer than %zu rows, the rest "
                "counted): %.400s\n",
                n, (int)exit_code, *small_kept, kept, n ? wire : "");
    json_free(&envelope);
    return ok;
}

static bool dp_probe_case_diag_budget(const char *canonical)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *probe =
        zcl_command_registry_find(reg, "dev.hotswap.probe", NULL);
    struct zcl_command_spec spec = {0};
    if (probe)
        spec = *probe;
    spec.handler = dp_probe_refusal_handler;
    struct zcl_command_registry local = {&spec, 1};
    struct zcl_command_context ctx = {
        .registry = reg,
        .source_root = canonical,
        .operator_lane = "dev",
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        .dev_build = true,
    };
    struct json_value input;
    char body[1024];
    const char *doc = "{\"source_tu\":\"" DP_PROBE_SERVICE "\"}";
    size_t kept = 0, small_kept = 0, fixed = 0;
    json_init(&input);
    bool ok = probe && dp_diag_cap_body(body, sizeof(body)) &&
              dp_mk_write(canonical, DP_PROBE_SERVICE, body) &&
              json_read(&input, doc, strlen(doc));
    if (ok)
        ok = dp_diag_budget_default(&local, &spec, &ctx, &input, &fixed, &kept);
    if (ok)
        ok = dp_diag_budget_small(&local, &spec, &ctx, &input, kept,
                                  &small_kept);
    if (ok)
        printf("dev_platform: refusal envelope fixed parts %zu bytes; a "
               "2048-byte contract keeps %zu of %zu rows\n",
               fixed, small_kept, kept);
    json_free(&input);
    return ok;
}

/* A row that fits but cannot be pushed — an allocation fault at the push —
 * is never passed off as elided. The refusal composer is given a compiler
 * result of its own: twenty errors, as the cap fixture's. With the fault
 * armed at each growth of the JSON arrays in turn, the refusal either
 * attaches no facts (the composition failed and said so) or attaches the
 * compiler's rows in order — row i names line i+1, the rest exactly counted.
 * Prints the first nth growth at which it does neither, and how many fired
 * inside the composition. Every armed growth here refuses; the rows-in-order
 * arm is what would catch a refusal passed off as complete. */
/* Twenty errors as the cap fixture's, as a compiler result that exited 1;
 * the body they name into `text`. */
static bool dp_push_fault_process(struct zcl_devloop_process_result *process,
                                  char text[1024])
{
    size_t used = 0;
    bool ok = dp_diag_cap_body(text, 1024);
    for (int i = 0; ok && i < 20; i++) {
        int n = snprintf(process->output + used,
                         sizeof(process->output) - used,
                         DP_PROBE_SERVICE ":%d:10: error: 'b%d' undeclared "
                         "(first use in this function)\n",
                         i + 1, i);
        if (n < 0 || (size_t)n >= sizeof(process->output) - used)
            ok = false;
        else
            used += (size_t)n;
    }
    process->exit_code = 1;
    process->output_len = used;
    return ok;
}

/* One refusal under a fault: no facts (the composition failed and said
 * so), or the compiler's rows in order with the rest exactly counted. */
static bool dp_push_fault_reply_ok(const struct zcl_command_reply *reply)
{
    const struct json_value *facts = json_get(&reply->data, "failure_facts");
    const struct json_value *rows =
        facts ? json_get(facts, "diagnostics") : NULL;
    if (!facts)
        return true;
    return rows && dp_cap_rows_ok(rows) &&
           json_get_int(json_get(facts, "diagnostics_elided")) ==
               (int64_t)(20 - rows->num_children);
}

static bool dp_probe_case_diag_push_fault(void)
{
    char text[1024];
    struct zcl_devloop_process_result process = {0};
    bool ok = dp_push_fault_process(&process, text);
    unsigned fired = 0, bad = 0;
    for (unsigned n = 1; ok && bad == 0 && n <= 512; n++) {
        struct zcl_command_reply reply;
        uint64_t before = zcl_alloc_failure_count();
        zcl_alloc_fault_fail_nth("json_children", n);
        zcl_command_reply_init(&reply, "zcl.test.probe_fault.v1");
        zcl_native_hotswap_build_refusal_reply(
            &reply, DP_PROBE_SERVICE, "<inline>",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "", &process, text, strlen(text), 0);
        bool hit = zcl_alloc_failure_count() != before;
        bool ordered = hit && dp_push_fault_reply_ok(&reply);
        zcl_alloc_fault_clear();
        zcl_command_reply_free(&reply);
        if (!hit)
            break;
        fired++;
        if (!ordered)
            bad = n;
    }
    if (bad)
        fprintf(stderr, "dev_platform: refusal at array growth %u of %u kept "
                "rows out of the compiler's order or miscounted the rest\n",
                bad, fired);
    printf("dev_platform: refusal push faults: %u array growths, each "
           "refusing or keeping the compiler's order\n", fired);
    return ok && fired > 0 && bad == 0;
}

/* One error whose message is a long run of two-byte characters, as a
 * compiler result that exited 1: a line no contract's facts can hold
 * whole. */
static bool dp_diag_cut_process(struct zcl_devloop_process_result *process)
{
    size_t used = 0;
    int n = snprintf(process->output, sizeof(process->output),
                     DP_PROBE_SERVICE
                     ":3:1: error: static assertion failed: \"");
    if (n < 0 || (size_t)n >= sizeof(process->output))
        return false;
    used = (size_t)n;
    for (int i = 0; i < 600 && used + 3 < sizeof(process->output); i++) {
        process->output[used++] = (char)0xC3;
        process->output[used++] = (char)0xA9;
    }
    process->output[used++] = '"';
    process->output[used++] = '\n';
    process->exit_code = 1;
    process->output_len = used;
    return true;
}

/* A compiler line longer than the room the facts leave is cut inside the
 * line. The cut must not split a character: the reply on the wire would not
 * be UTF-8, and a strict reader would hold none of it. The composer is
 * given the long line and the contract is swept byte by byte, so both
 * sides of every character are cut at where the band reaches. Prints the
 * first contract whose cut broke a character, and the band's width. */
static bool dp_probe_case_diag_cut(void)
{
    struct zcl_devloop_process_result process = {0};
    const char text[] = "int f(void)\n{\n    _Static_assert(0, \"e\");\n}\n";
    bool ok = dp_diag_cut_process(&process);
    size_t delivered = 0, midline = 0, broken_at = 0;
    for (size_t budget = 512; ok && budget <= ZCL_COMMAND_ERROR_BUDGET;
         budget++) {
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.probe_cut.v1");
        zcl_native_hotswap_build_refusal_reply(
            &reply, DP_PROBE_SERVICE, "<inline>",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "", &process, text, strlen(text), budget);
        const struct json_value *facts = json_get(&reply.data, "failure_facts");
        const char *output =
            facts ? json_get_str(json_get(facts, "build_output")) : NULL;
        if (facts) {
            delivered++;
            if (json_get_bool(json_get(facts, "build_output_truncated")) &&
                output && !strchr(output, '\n')) {
                midline++;
                if (!broken_at && !zutf8_validate_n(output, strlen(output)))
                    broken_at = budget;
            }
        }
        zcl_command_reply_free(&reply);
    }
    if (broken_at)
        fprintf(stderr, "dev_platform: refusal cut inside a character at a "
                        "%zu-byte contract\n",
                broken_at);
    printf("dev_platform: refusal cut: %zu contracts deliver the facts, %zu "
           "cut inside the line\n",
           delivered, midline);
    return ok && midline >= 2 && broken_at == 0;
}

/* A source outside the allowlist gets the builder's own refusal. */
static bool dp_probe_case_allowlist(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.probe_build.v1");
    bool refused =
        !zcl_native_hotswap_build_source(canonical, "tools/engine_unit.c",
                                         NULL, &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build",
                          "outside the compiled swappable allowlist");
    zcl_command_reply_free(&reply);
    return refused;
}

/* Set a child-inherited variable for one scope and put the exact prior value
 * back (or unset it); a value that does not fit the save slot is refused. */
struct dp_env_scope {
    const char *name;
    char saved[PATH_MAX];
    bool had;
    bool set;
};

static bool dp_env_scope_set(struct dp_env_scope *s, const char *name,
                             const char *value)
{
    const char *prior = getenv(name);
    s->name = name;
    s->had = prior != NULL;
    s->set = false;
    if (s->had && snprintf(s->saved, sizeof(s->saved), "%s", prior) >=
                      (int)sizeof(s->saved))
        return false;
    s->set = platform_environment_set(name, value, 1) == 0;
    return s->set;
}

/* Unset a child-inherited variable for one scope; the prior value, or its
 * absence, is saved the same way and put back by dp_env_scope_restore. */
static bool dp_env_scope_unset(struct dp_env_scope *s, const char *name)
{
    const char *prior = getenv(name);
    s->name = name;
    s->had = prior != NULL;
    s->set = false;
    if (s->had && snprintf(s->saved, sizeof(s->saved), "%s", prior) >=
                      (int)sizeof(s->saved))
        return false;
    s->set = dp_environment_unset(name) == 0;
    return s->set;
}

static bool dp_env_scope_restore(const struct dp_env_scope *s)
{
    if (!s->set)
        return true;
    if ((s->had ? platform_environment_set(s->name, s->saved, 1)
                : dp_environment_unset(s->name)) != 0)
        return false;
    const char *now = getenv(s->name);
    return s->had ? (now && !strcmp(now, s->saved)) : now == NULL;
}

/* Remove a fixture tree and report whether it is really gone; the remover's
 * own status is not trusted (it fails on a path that never existed). */
static bool dp_rm_gone(const char *path)
{
    (void)test_rm_rf_recursive(path);
    return access(path, F_OK) != 0 && errno == ENOENT;
}

/* The two variables the probe build cases run under; each scope restores
 * exactly, whatever the cases do. */
static bool dp_probe_env_scopes(struct dp_env_scope *cache_env,
                                struct dp_env_scope *proc_env, const char *cache)
{
    return dp_env_scope_set(cache_env, "ZCL_DEV_ARTIFACT_CACHE", cache) &&
           dp_env_scope_set(proc_env, "ZCL_DEVLOOP_TEST_PROCESS", "1");
}

static bool dp_probe_build_cases(const char *root, const char *cache)
{
    char canonical[PATH_MAX];
    struct dp_env_scope cache_env = {0}, proc_env = {0};
    const char *failed = NULL;
    if (!dp_probe_env_scopes(&cache_env, &proc_env, cache))
        failed = "environment";
    else if (!dp_probe_fixture_init(root, canonical))
        failed = "fixture_init";
    else if (!dp_probe_case_builds(canonical))
        failed = "case_builds";
    else if (!dp_probe_case_diagnostic(canonical))
        failed = "case_diagnostic";
    else if (!dp_probe_case_diag_facts(canonical))
        failed = "case_diag_facts";
    else if (!dp_probe_case_diag_budget(canonical))
        failed = "case_diag_budget";
    else if (!dp_probe_case_diag_push_fault())
        failed = "case_diag_push_fault";
    else if (!dp_probe_case_diag_cut())
        failed = "case_diag_cut";
    else if (!dp_probe_case_allowlist(canonical))
        failed = "case_allowlist";
    if (failed)
        fprintf(stderr, "dev_platform: hotswap probe build step '%s' failed\n",
                failed);
    bool ok = failed == NULL;
    /* Both scopes restore exactly, whatever the cases did. */
    bool restored = dp_env_scope_restore(&proc_env);
    bool cache_back = dp_env_scope_restore(&cache_env);
    if (!restored || !cache_back)
        fprintf(stderr,
                "dev_platform: hotswap probe build environment not restored\n");
    return cache_back && restored && ok;
}

static bool dp_probe_build_fixture(void)
{
    char root[PATH_MAX], cache_rel[PATH_MAX], cwd[PATH_MAX], cache[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(root, sizeof(root), "test-tmp/dev_probe_source_%ld",
                 (long)getpid()) >= (int)sizeof(root) ||
        snprintf(cache_rel, sizeof(cache_rel),
                 "test-tmp/dev_probe_source_cache_%ld",
                 (long)getpid()) >= (int)sizeof(cache_rel) ||
        snprintf(cache, sizeof(cache), "%s/%s", cwd, cache_rel) >=
            (int)sizeof(cache))
        return false;
    if (!dp_rm_gone(root) || !dp_rm_gone(cache_rel)) {
        fprintf(stderr, "dev_platform: stale hotswap probe tree not removed\n");
        return false;
    }
    bool ok = dp_probe_build_cases(root, cache);
    bool root_gone = dp_rm_gone(root);
    bool cache_gone = dp_rm_gone(cache_rel);
    if (!root_gone || !cache_gone)
        fprintf(stderr, "dev_platform: hotswap probe fixture tree not removed\n");
    return ok && root_gone && cache_gone;
}

/* ---- `dev hotswap probe` inline source form ---------------------------------
 *
 * `source` stands in for the on-disk bytes of source_tu: the allowlist and
 * the module identity still come from source_tu, the bytes are materialized
 * under the build scratch by their own digest, and the artifact cache key
 * binds that digest. The cases go through the handler's build seam, as the
 * probe does. */

static void dp_sha256_text(const char *text, char out[65])
{
    struct sha256_ctx ctx;
    unsigned char digest[32];
    sha256_init(&ctx);
    sha256_write(&ctx, (const unsigned char *)text, strlen(text));
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
}

/* Key membership over the spec's CSV, so `source` never matches a key that
 * merely ends in it. */
static bool dp_key_allowed(const struct zcl_command_spec *spec, const char *key)
{
    char csv[512], want[64];
    if (!spec || !spec->input_keys)
        return false;
    snprintf(csv, sizeof(csv), ",%s,", spec->input_keys);
    snprintf(want, sizeof(want), ",%s,", key);
    return strstr(csv, want) != NULL;
}

/* The checkout copy of the service is still the fixture the cases started
 * from: inline bytes never reach it. */
static bool dp_inline_checkout_unchanged(const char *canonical)
{
    char path[PATH_MAX], text[256];
    if (snprintf(path, sizeof(path), "%s/%s", canonical, DP_PROBE_SERVICE) >=
        (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t n = fread(text, 1, sizeof(text) - 1u, f);
    bool whole = n < sizeof(text) - 1u && fgetc(f) == EOF;
    fclose(f);
    text[n] = '\0';
    return whole && strcmp(text, DP_INLINE_GOOD) == 0;
}

/* One build of source_tu through the handler seam; `source` NULL is the path
 * form. */
static bool dp_inline_build(const char *canonical, const char *source_tu,
                            const char *source,
                            struct zcl_devloop_hotswap_build_receipt *receipt)
{
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.inline_build.v1");
    bool built = zcl_native_hotswap_build_source(canonical, source_tu, source,
                                                 receipt, &reply);
    if (!built)
        dp_probe_build_failure(&reply, receipt);
    zcl_command_reply_free(&reply);
    return built;
}

/* The identity half of the probe reply for an inline build: built_from
 * "<inline>", the digest of the bytes, the artifact path and sha, and one
 * next action, dev.hotswap.apply of that path. */
static bool dp_inline_reply_ok(struct zcl_command_reply *reply,
                               const char *want_sha, const char *disk_sha,
                               const struct zcl_devloop_hotswap_build_receipt *same)
{
    char out[8192];
    struct json_value again;
    zcl_native_hotswap_build_reply_attach(reply, DP_PROBE_SERVICE,
                                          DP_INLINE_GOOD, same);
    size_t n = json_write(&reply->data, out, sizeof(out));
    json_init(&again);
    bool ok = n > 0 && n < sizeof(out) && json_read(&again, out, n) &&
              strcmp(json_get_str(json_get(&again, "built_from")),
                     "<inline>") == 0 &&
              strcmp(json_get_str(json_get(&again, "source_sha256")),
                     want_sha) == 0 &&
              strcmp(json_get_str(json_get(&again, "artifact_path")),
                     same->artifact_path) == 0 &&
              strcmp(json_get_str(json_get(&again, "artifact_sha256")),
                     disk_sha) == 0 &&
              json_get_int(json_get(&again, "compile_us")) >= 0 &&
              reply->next_count == 1 &&
              strcmp(reply->next[0].command, "dev.hotswap.apply") == 0 &&
              strstr(reply->next[0].input_json, same->artifact_path) != NULL;
    json_free(&again);
    return ok;
}

/* Bytes identical to the checkout build the path form's artifact under a
 * key of their own; the receipt binds their digest and the checkout is
 * untouched. */
static bool dp_inline_case_same(
    const char *canonical,
    const struct zcl_devloop_hotswap_build_receipt *disk,
    struct zcl_devloop_hotswap_build_receipt *same)
{
    struct zcl_command_reply reply;
    char want[65];
    dp_sha256_text(DP_INLINE_GOOD, want);
    zcl_command_reply_init(&reply, "zcl.test.inline_same.v1");
    bool ok = zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE,
                                              DP_INLINE_GOOD, same, &reply);
    if (!ok)
        dp_probe_build_failure(&reply, same);
    ok = ok && strcmp(same->source_sha256, want) == 0 &&
         strcmp(same->source_tu, DP_PROBE_SERVICE) == 0 &&
         strcmp(same->artifact_sha256, disk->artifact_sha256) == 0 &&
         strcmp(same->artifact_cache_key, disk->artifact_cache_key) != 0 &&
         !same->artifact_cache_hit && dp_inline_checkout_unchanged(canonical);
    if (ok)
        ok = dp_inline_reply_ok(&reply, want, disk->artifact_sha256, same);
    zcl_command_reply_free(&reply);
    return ok;
}

/* One changed byte is another artifact under another key, a miss on the
 * identical bytes' entry; the identical bytes again hit their own entry. The
 * changed build's receipt is left in `other` for the edits cases, which must
 * reach the same artifact from the checkout's bytes plus an edit. */
static bool dp_inline_case_changed(
    const char *canonical,
    const struct zcl_devloop_hotswap_build_receipt *same,
    struct zcl_devloop_hotswap_build_receipt *other)
{
    struct zcl_devloop_hotswap_build_receipt again = {0};
    char want[65];
    dp_sha256_text(DP_INLINE_CHANGED, want);
    if (!dp_inline_build(canonical, DP_PROBE_SERVICE, DP_INLINE_CHANGED,
                         other) ||
        !dp_inline_build(canonical, DP_PROBE_SERVICE, DP_INLINE_GOOD, &again))
        return false;
    return strcmp(other->source_sha256, want) == 0 &&
           strcmp(other->artifact_sha256, same->artifact_sha256) != 0 &&
           strcmp(other->artifact_cache_key, same->artifact_cache_key) != 0 &&
           !other->artifact_cache_hit && again.artifact_cache_hit &&
           strcmp(again.artifact_cache_key, same->artifact_cache_key) == 0 &&
           strcmp(again.artifact_sha256, same->artifact_sha256) == 0 &&
           dp_inline_checkout_unchanged(canonical);
}

/* Compose `edits` over the checkout's DP_PROBE_SERVICE through the handler's
 * seam; `text` is NULL when it refused. */
static bool dp_edits_compose(const char *canonical, const char *edits,
                             char **text, size_t *text_len,
                             struct zcl_command_reply *reply)
{
    struct json_value doc;
    json_init(&doc);
    bool ok = json_read(&doc, edits, strlen(edits)) &&
              zcl_native_hotswap_edits_compose_at(canonical, DP_PROBE_SERVICE,
                                                   &doc, text, text_len,
                                                   reply);
    json_free(&doc);
    return ok;
}

/* The edits that turn the checkout's bytes into DP_INLINE_CHANGED: the one
 * byte that differs, bare and anchored to its line. Either composes the
 * same bytes `source` would have carried, and the build of them is the
 * build of DP_INLINE_CHANGED: the same digest, artifact, key and a hit on
 * its cache entry. */
static bool dp_edits_case_same(
    const char *canonical,
    const struct zcl_devloop_hotswap_build_receipt *other)
{
    static const char *const docs[] = {
        "[{\"find\":\"return 3;\",\"replace\":\"return 4;\"}]",
        "[{\"line\":2,\"find\":\"return 3;\",\"replace\":\"return 4;\"}]",
    };
    char want[65];
    dp_sha256_text(DP_INLINE_CHANGED, want);
    for (size_t i = 0; i < sizeof(docs) / sizeof(docs[0]); i++) {
        struct zcl_devloop_hotswap_build_receipt receipt = {0};
        struct zcl_command_reply reply;
        char *text = NULL;
        size_t text_len = 0;
        zcl_command_reply_init(&reply, "zcl.test.edits_same.v1");
        bool ok = dp_edits_compose(canonical, docs[i], &text, &text_len,
                                   &reply);
        if (ok) {
            ok = text_len == strlen(DP_INLINE_CHANGED) &&
                 strcmp(text, DP_INLINE_CHANGED) == 0 &&
                 dp_inline_build(canonical, DP_PROBE_SERVICE, text, &receipt);
            free(text);
        }
        if (!ok)
            dp_probe_build_failure(&reply, &receipt);
        zcl_command_reply_free(&reply);
        if (!ok)
            return false;
        if (strcmp(receipt.source_sha256, want) != 0 ||
            strcmp(receipt.artifact_sha256, other->artifact_sha256) != 0 ||
            strcmp(receipt.artifact_cache_key, other->artifact_cache_key) !=
                0 ||
            !receipt.artifact_cache_hit) {
            fprintf(stderr, "dev_platform: hotswap edits build is not the "
                            "inline build of the same bytes\n");
            return false;
        }
    }
    return dp_inline_checkout_unchanged(canonical);
}

/* The edits stage's scalar facts on one object: stage, file, the digest of
 * the bytes searched, the edit, its count and reason, and `line` when
 * anchored. */
static bool dp_edits_scalars_ok(const struct json_value *f,
                                const char *base_sha, size_t edit,
                                size_t occurrences, const char *reason,
                                size_t anchor)
{
    return f && f->type == JSON_OBJ &&
           strcmp(json_get_str(json_get(f, "stage")), "edits") == 0 &&
           strcmp(json_get_str(json_get(f, "source_tu")), DP_PROBE_SERVICE) == 0 &&
           strcmp(json_get_str(json_get(f, "base_sha256")), base_sha) == 0 &&
           json_get_int(json_get(f, "edit")) == (int64_t)edit &&
           json_get_int(json_get(f, "occurrences")) == (int64_t)occurrences &&
           strcmp(json_get_str(json_get(f, "reason")), reason) == 0 &&
           json_get_int(json_get(f, "line")) == (int64_t)anchor;
}

/* `lines` on the object is exactly `want_lines` (0-terminated). */
static bool dp_edits_lines_ok(const struct json_value *f,
                              const size_t *want_lines)
{
    const struct json_value *lines = json_get(f, "lines");
    size_t n = 0;
    while (want_lines[n])
        n++;
    if (!lines || lines->type != JSON_ARR || lines->num_children != n)
        return false;
    for (size_t j = 0; j < n; j++)
        if (json_get_int(&lines->children[j]) != (int64_t)want_lines[j])
            return false;
    return true;
}

/* One object's facts agree with the wants; `lines` only when given. */
static bool dp_edits_facts_ok(const struct json_value *f, const char *base_sha,
                              size_t edit, size_t occurrences,
                              const char *reason, size_t anchor,
                              const size_t *want_lines)
{
    return dp_edits_scalars_ok(f, base_sha, edit, occurrences, reason,
                               anchor) &&
           (!want_lines || dp_edits_lines_ok(f, want_lines));
}

/* One refused composition: nothing is composed (`*text` stays NULL and the
 * length 0), the reply is HOTSWAP_BAD_INPUT at stage edits naming the edit,
 * its facts flat and in failure_facts agree with the wants, and the
 * checkout is untouched. */
static bool dp_edits_case_refused(const char *canonical, const char *edits,
                                  size_t edit, size_t occurrences,
                                  const char *reason, size_t anchor,
                                  const size_t *want_lines)
{
    struct zcl_command_reply reply;
    char *text = (char *)&reply;
    size_t text_len = 1;
    char base_sha[65];
    dp_sha256_text(DP_INLINE_GOOD, base_sha);
    zcl_command_reply_init(&reply, "zcl.test.edits_refused.v1");
    bool ok = !dp_edits_compose(canonical, edits, &text, &text_len, &reply) &&
              text == NULL && text_len == 0 &&
              dp_probe_reply_is(&reply, "HOTSWAP_BAD_INPUT", "edits",
                                "edits[") &&
              dp_edits_facts_ok(&reply.data, base_sha, edit, occurrences,
                                reason, anchor, want_lines) &&
              dp_edits_facts_ok(json_get(&reply.data, "failure_facts"), base_sha,
                                edit, occurrences, reason, anchor, want_lines) &&
              dp_inline_checkout_unchanged(canonical);
    if (!ok)
        fprintf(stderr, "dev_platform: hotswap edits refusal %s: reply "
                        "disagrees\n",
                edits);
    zcl_command_reply_free(&reply);
    return ok;
}

/* The edits stage's refusals, each from the checkout's own bytes: a find
 * that occurs nowhere (the second edit, so the first composed); one that
 * occurs twice, both lines named; one anchored to the wrong line, refused
 * as a drift naming where it is; and one that occurs nowhere though
 * anchored. (A replace past the bound needs a 256 KiB source and is the
 * pure group's case.) */
static bool dp_edits_cases_refusals(const char *canonical)
{
    static const size_t two[] = { 1, 2, 0 };
    static const size_t line2[] = { 2, 0 };
    return dp_edits_case_refused(
               canonical,
               "[{\"find\":\"return 3;\",\"replace\":\"x\"},"
               "{\"find\":\"return 5;\",\"replace\":\"x\"}]",
               1, 0, "absent", 0, NULL) &&
           dp_edits_case_refused(
               canonical,
               "[{\"find\":\"zcl_hotswap_fixture_\",\"replace\":\"x\"}]",
               0, 2, "ambiguous", 0, two) &&
           dp_edits_case_refused(
               canonical,
               "[{\"line\":1,\"find\":\"return 3;\",\"replace\":\"x\"}]",
               0, 1, "drift", 1, line2) &&
           dp_edits_case_refused(
               canonical,
               "[{\"line\":1,\"find\":\"return 5;\",\"replace\":\"x\"}]",
               0, 0, "absent", 1, NULL);
}

/* The refusal sentence's "..." stands for lines past those it names, not
 * for occurrences past those: six occurrences on six lines name four and
 * say more; three on one line name that line and say nothing more. The
 * composer's out-parameters are cleared on every refusal, here from
 * values a caller had no reason to clear. The checkout's bytes go back. */
/* One refusal of the sentence's composer, its out-parameters seeded from
 * values a caller had no reason to clear: both come back cleared. The
 * reply is the caller's to read until released. */
static bool dp_edits_sentence_refusal(const char *canonical, const char *doc,
                                      struct zcl_command_reply *reply)
{
    char *text = (char *)reply;
    size_t text_len = 9;
    return !dp_edits_compose(canonical, doc, &text, &text_len, reply) &&
           text == NULL && text_len == 0;
}

static bool dp_edits_case_sentence(const char *canonical)
{
    static const struct {
        const char *body, *doc, *names, *not_names;
    } steps[] = {
        { "x\nx\nx\nx\nx\nx\n", "[{\"find\":\"x\",\"replace\":\"y\"}]",
          "(lines 1, 2, 3, 4, ...)", NULL },
        { "x x x\n", "[{\"find\":\"x\",\"replace\":\"y\"}]", "(lines 1); ",
          "..." },
        { DP_INLINE_GOOD, "[{\"find\":\"x\"}]", NULL, NULL },
    };
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(steps) / sizeof(steps[0]); i++) {
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.edits_sentence.v1");
        ok = dp_mk_write(canonical, DP_PROBE_SERVICE, steps[i].body) &&
             dp_edits_sentence_refusal(canonical, steps[i].doc, &reply) &&
             (!steps[i].names ||
              strstr(reply.error.message, steps[i].names) != NULL) &&
             (!steps[i].not_names ||
              strstr(reply.error.message, steps[i].not_names) == NULL);
        zcl_command_reply_free(&reply);
    }
    ok = ok && dp_inline_checkout_unchanged(canonical);
    if (!ok)
        fprintf(stderr, "dev_platform: edits refusal sentence or out-parameters "
                        "disagree\n");
    return ok;
}

/* A valid edits document selects source_tu and the edits array, and nothing
 * else. */
static bool dp_probe_select_edits_valid(void)
{
    struct zcl_command_reply reply;
    struct json_value input;
    const char *so_path = NULL, *source_tu = NULL, *source = NULL;
    const struct json_value *edits = NULL;
    const char *doc =
        "{\"edits\":[{\"line\":2,\"find\":\"a\",\"replace\":\"b\"}],"
        "\"source_tu\":\"a.c\"}";
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.test.probe_select.v1");
    bool ok = json_read(&input, doc, strlen(doc)) &&
              zcl_native_hotswap_probe_select(&input, &so_path, &source_tu,
                                              &source, &edits, &reply) &&
              !so_path && source_tu && strcmp(source_tu, "a.c") == 0 &&
              !source && edits && edits->type == JSON_ARR &&
              edits->num_children == 1;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

/* `edits` rides only with source_tu: never alone, beside so_path, or with
 * source; an island member is refused as for source, naming its owner. */
static bool dp_probe_select_edits_placement(void)
{
    return dp_probe_select_one(
               "{\"edits\":[{\"find\":\"a\",\"replace\":\"b\"}]}", false,
               "give source_tu with them", true, NULL, NULL) &&
           dp_probe_select_one(
               "{\"edits\":[{\"find\":\"a\",\"replace\":\"b\"}],"
               "\"so_path\":\"/opt/x.so\"}",
               false, "give source_tu with them", true, NULL, NULL) &&
           dp_probe_select_one(
               "{\"edits\":[{\"find\":\"a\",\"replace\":\"b\"}],"
               "\"source\":\"int x;\",\"source_tu\":\"a.c\"}",
               false, "send source or edits, not both", false, NULL, NULL) &&
           dp_probe_select_one("{\"edits\":[{\"find\":\"a\",\"replace\":\"b\"}],"
                               "\"source_tu\":\"" DP_PROBE_MEMBER "\"}",
                               false, "is built through that owner", false, NULL,
                               NULL);
}

/* The document's shape is the handler's to refuse, naming the document or
 * the edit. */
static bool dp_probe_select_edits_shape(void)
{
    return dp_probe_select_one(
               "{\"edits\":\"x\",\"source_tu\":\"a.c\"}", false,
               "edits must be an array of 1 to 32 objects", false, NULL,
               NULL) &&
           dp_probe_select_one(
               "{\"edits\":[],\"source_tu\":\"a.c\"}", false,
               "edits must be an array of 1 to 32 objects", false, NULL,
               NULL) &&
           dp_probe_select_one(
               "{\"edits\":[{\"find\":\"a\"}],\"source_tu\":\"a.c\"}", false,
               "edits[0]: find (non-empty string, at most 4096 bytes) and "
               "replace (string, at most 16384 bytes) are required",
               false, NULL, NULL) &&
           dp_probe_select_one(
               "{\"edits\":[{\"find\":\"a\",\"replace\":\"b\",\"line\":0}],"
               "\"source_tu\":\"a.c\"}",
               false, "line (1-based) is optional", false, NULL, NULL);
}

/* `edits` rides only with source_tu, never beside source or so_path; its
 * shape is the handler's to refuse, naming the edit or the document; an
 * island member is refused as for source. */
static bool dp_probe_select_edits(void)
{
    return dp_probe_select_edits_valid() &&
           dp_probe_select_edits_placement() &&
           dp_probe_select_edits_shape();
}

/* `source` rides only with source_tu: alone, or beside so_path, it is
 * refused at validate naming source_tu, before anything is built; beside
 * source_tu it passes through. */
/* An island owner is built through a unity wrapper that includes its members
 * and, by absolute path, the owner. The path form's include is rewritten by
 * the plan's own map; the inline form's wrapper includes the copy, so its
 * shift must land the recorded names on the same spelling. Identical bytes
 * then give the path form's artifact, under a key of their own, from a
 * wrapper of their own under the digest directory. */
static bool dp_inline_case_wrapped(
    const char *canonical,
    const struct zcl_devloop_hotswap_build_receipt *disk,
    struct zcl_devloop_hotswap_build_receipt *same)
{
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.inline_wrapped.v1");
    bool built = zcl_native_hotswap_build_source(
        canonical, DP_PROBE_ISLAND, DP_INLINE_ISLAND, same, &reply);
    if (!built)
        dp_probe_build_failure(&reply, same);
    char wrapper[PATH_MAX];
    struct stat st;
    bool ok = built && strcmp(same->source_tu, DP_PROBE_ISLAND) == 0 &&
              strcmp(same->artifact_sha256, disk->artifact_sha256) == 0 &&
              strcmp(same->artifact_cache_key, disk->artifact_cache_key) != 0 &&
              !same->artifact_cache_hit &&
              snprintf(wrapper, sizeof(wrapper),
                       "%s/build/hotswap-fast/%s/"
                       "engine_controllers_src_status_native_handlers.c.island.c",
                       canonical, same->source_sha256) < (int)sizeof(wrapper) &&
              stat(wrapper, &st) == 0 && S_ISREG(st.st_mode);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool dp_probe_select_inline(void)
{
    struct zcl_command_reply reply;
    struct json_value input;
    const char *so_path = NULL, *source_tu = NULL, *source = NULL;
    const struct json_value *edits = NULL;
    const char *doc = "{\"source\":\"int x;\",\"source_tu\":\"a.c\"}";
    json_init(&input);
    zcl_command_reply_init(&reply, "zcl.test.probe_select.v1");
    bool ok = json_read(&input, doc, strlen(doc)) &&
              zcl_native_hotswap_probe_select(&input, &so_path, &source_tu,
                                              &source, &edits, &reply) &&
              !so_path && source_tu && strcmp(source_tu, "a.c") == 0 &&
              source && strcmp(source, "int x;") == 0 && !edits;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return
        dp_probe_select_one("{\"source\":\"int x;\"}", false, "source_tu",
                            true, NULL, NULL) &&
        dp_probe_select_one(
            "{\"source\":\"int x;\",\"so_path\":\"/opt/x.so\"}", false,
            "source_tu", true, NULL, NULL) &&
        dp_probe_select_one(
            "{\"source\":\"int x;\",\"source_tu\":\"a.c\","
            "\"so_path\":\"/opt/x.so\"}",
            false, "not both", true, NULL, NULL) &&
        dp_probe_select_one("{\"source\":7}", false,
                            "source must be a non-empty string", false, NULL,
                            NULL) &&
        dp_probe_select_one("{\"source\":\"\"}", false,
                            "source must be a non-empty string", false, NULL,
                            NULL) &&
        dp_probe_select_one("{\"source\":null}", false,
                            "source must be a non-empty string", false, NULL,
                            NULL) &&
        /* An island member is built through its owner, so bytes for it are
         * refused at validate, naming the owner to send instead. */
        dp_probe_select_one("{\"source\":\"int x;\",\"source_tu\":\"" DP_PROBE_MEMBER
                            "\"}",
                            false, "is built through that owner", false, NULL,
                            NULL) &&
        ok;
}

/* The allowlist still comes from source_tu: good bytes cannot build a TU
 * outside it, and nothing is bound. The receipt arrives filled with a
 * sentinel, as an uninitialized caller's would: the builder zeroes it before
 * anything can refuse, so a refusal never reports a digest it never computed. */
static bool dp_inline_case_allowlist(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt;
    struct zcl_command_reply reply;
    memset(&receipt, 0xA5, sizeof(receipt));
    zcl_command_reply_init(&reply, "zcl.test.inline_allowlist.v1");
    bool refused =
        !zcl_native_hotswap_build_source(canonical, "tools/engine_unit.c",
                                         DP_INLINE_GOOD, &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build",
                          "outside the compiled swappable allowlist") &&
        receipt.source_sha256[0] == '\0' &&
        receipt.artifact_sha256[0] == '\0' &&
        receipt.source_tu[0] == '\0' &&
        json_get(&reply.data, "source_sha256") == NULL;
    zcl_command_reply_free(&reply);
    return refused;
}

/* Inline bytes stand in for source_tu itself. An island member is built
 * through its owner, whose unity source still includes the real file, so
 * bytes for it are refused at the build seam, naming the owner, and nothing
 * is bound. */
static bool dp_inline_case_member(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.inline_member.v1");
    bool refused =
        !zcl_native_hotswap_build_source(canonical, DP_PROBE_MEMBER,
                                         DP_INLINE_GOOD, &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build", "island owner") &&
        receipt.source_sha256[0] == '\0' &&
        receipt.artifact_sha256[0] == '\0';
    zcl_command_reply_free(&reply);
    return refused;
}

/* Empty bytes refuse at the build seam itself, the last line behind the
 * registry's own refusal, and bind nothing. */
static bool dp_inline_case_empty(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.inline_empty.v1");
    bool refused =
        !zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE, "",
                                         &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build",
                          "inline source is empty") &&
        receipt.source_sha256[0] == '\0' &&
        receipt.artifact_sha256[0] == '\0' &&
        dp_inline_checkout_unchanged(canonical);
    zcl_command_reply_free(&reply);
    return refused;
}

/* The compiler's words name the file it read. For inline bytes the rewrite
 * must point them at source_tu, never at the copy under the digest dir. */
static bool dp_inline_diagnostic_names_source(const char *output,
                                              const char *want)
{
    char materialized[512];
    (void)snprintf(materialized, sizeof(materialized),
                   "build/hotswap-fast/%s/%s", want, DP_PROBE_SERVICE);
    return output && strstr(output, DP_PROBE_SERVICE ":") != NULL &&
           strstr(output, materialized) == NULL;
}

/* A refused build's facts as the envelope exports them: the failure_facts
 * object names the stage, what was built, the digest of the bytes, the
 * compiler's exit code and its words. */
static bool dp_inline_facts_ok(const struct json_value *data, const char *want)
{
    const struct json_value *facts = json_get(data, "failure_facts");
    const char *output = json_get_str(json_get(facts, "build_output"));
    return facts && facts->type == JSON_OBJ &&
           strcmp(json_get_str(json_get(facts, "stage")), "build") == 0 &&
           strcmp(json_get_str(json_get(facts, "built_from")), "<inline>") ==
               0 &&
           strcmp(json_get_str(json_get(facts, "source_sha256")), want) == 0 &&
           json_get_int(json_get(facts, "build_exit_code")) != 0 &&
           output[0] && strstr(output, "error") != NULL;
}

/* Bytes that do not compile are refused at stage build with the compiler's
 * own words, named by their digest, flat and in failure_facts, and never
 * reach the checkout. */
static bool dp_inline_case_diagnostic(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    char want[65];
    dp_sha256_text(DP_INLINE_BROKEN, want);
    zcl_command_reply_init(&reply, "zcl.test.inline_diagnostic.v1");
    const char *output = NULL;
    bool refused =
        !zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE,
                                         DP_INLINE_BROKEN, &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build", "") &&
        strcmp(json_get_str(json_get(&reply.data, "built_from")),
               "<inline>") == 0 &&
        strcmp(json_get_str(json_get(&reply.data, "source_sha256")), want) ==
            0 &&
        (output = json_get_str(json_get(&reply.data, "build_output"))) != NULL &&
        strstr(output, "error") != NULL &&
        dp_inline_facts_ok(&reply.data, want) &&
        receipt.artifact_sha256[0] == '\0' &&
        dp_inline_checkout_unchanged(canonical);
    if (refused && !dp_inline_diagnostic_names_source(output, want)) {
        fprintf(stderr, "dev_platform: hotswap inline diagnostic names the "
                        "scratch copy: %.200s\n", output);
        refused = false;
    }
    zcl_command_reply_free(&reply);
    return refused;
}

/* The inline form's refusal as rows: the compiler read the scratch copy, and
 * every row still names the source_tu the bytes stand in for, flat and in
 * failure_facts alike. */
static bool dp_inline_case_diag_facts(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt receipt = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.inline_diag_facts.v1");
    bool rows =
        !zcl_native_hotswap_build_source(canonical, DP_PROBE_SERVICE,
                                         DP_INLINE_BROKEN, &receipt, &reply) &&
        dp_probe_reply_is(&reply, "HOTSWAP_REFUSED", "build", "") &&
        dp_diag_rows_ok(&reply.data, DP_PROBE_SERVICE) &&
        dp_diag_rows_ok(json_get(&reply.data, "failure_facts"),
                        DP_PROBE_SERVICE) &&
        dp_inline_checkout_unchanged(canonical);
    if (!rows)
        fprintf(stderr, "dev_platform: hotswap inline diagnostic rows name "
                        "the wrong file\n");
    zcl_command_reply_free(&reply);
    return rows;
}

/* The refusals: good bytes cannot build a TU outside the allowlist, nor an
 * island member; empty bytes and bytes that do not compile are refused at
 * the build seam; and nothing is ever written to the checkout. */
static bool dp_inline_refusal_cases(const char *canonical)
{
    if (!dp_inline_case_allowlist(canonical)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_allowlist' failed\n");
        return false;
    }
    if (!dp_inline_case_member(canonical)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_member' failed\n");
        return false;
    }
    if (!dp_inline_case_empty(canonical)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_empty' failed\n");
        return false;
    }
    if (!dp_inline_case_diagnostic(canonical)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_diagnostic' failed\n");
        return false;
    }
    if (!dp_inline_case_diag_facts(canonical)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_diag_facts' failed\n");
        return false;
    }
    return true;
}

/* An island owner, through its wrapper, both forms; prints the failed step. */
static bool dp_inline_island_cases(const char *canonical)
{
    struct zcl_devloop_hotswap_build_receipt disk = {0}, same = {0};
    if (!dp_inline_build(canonical, DP_PROBE_ISLAND, NULL, &disk)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_island_disk' failed\n");
        return false;
    }
    if (!dp_inline_case_wrapped(canonical, &disk, &same)) {
        fprintf(stderr, "dev_platform: hotswap inline build step 'case_wrapped' failed\n");
        return false;
    }
    return true;
}

/* The edits cases, once dp_inline_case_changed has left the changed build's
 * receipt in `other`: the step that failed, or NULL. Under the inline cases'
 * environment. */
static const char *dp_edits_build_cases(
    const char *canonical,
    const struct zcl_devloop_hotswap_build_receipt *other)
{
    if (!dp_edits_case_same(canonical, other))
        return "edits_same";
    if (!dp_edits_cases_refusals(canonical))
        return "edits_refusals";
    if (!dp_edits_case_sentence(canonical))
        return "edits_sentence";
    if (!dp_probe_select_edits())
        return "select_edits";
    return NULL;
}

/* The steps after the changed build: edits over the checkout's bytes, then
 * an island owner through its wrapper, both forms, the refusals, and the
 * select. The step that failed, or NULL. */
static const char *dp_inline_tail_cases(
    const char *canonical,
    const struct zcl_devloop_hotswap_build_receipt *other)
{
    const char *failed = dp_edits_build_cases(canonical, other);
    if (failed)
        return failed;
    if (!dp_inline_island_cases(canonical))
        return "island";
    if (!dp_inline_refusal_cases(canonical))
        return "refusals";
    if (!dp_probe_select_inline())
        return "select";
    return NULL;
}

static bool dp_inline_build_cases(const char *root, const char *cache)
{
    char canonical[PATH_MAX];
    struct zcl_devloop_hotswap_build_receipt disk = {0}, same = {0},
                                               other = {0};
    struct dp_env_scope cache_env = {0}, proc_env = {0};
    const char *failed = NULL;
    if (!dp_env_scope_set(&cache_env, "ZCL_DEV_ARTIFACT_CACHE", cache) ||
        !dp_env_scope_set(&proc_env, "ZCL_DEVLOOP_TEST_PROCESS", "1"))
        failed = "environment";
    else if (!dp_probe_fixture_init(root, canonical))
        failed = "fixture_init";
    /* The path form first, on the fixture's own bytes. */
    else if (!dp_inline_build(canonical, DP_PROBE_SERVICE, NULL, &disk))
        failed = "case_disk";
    else if (!dp_inline_case_same(canonical, &disk, &same))
        failed = "case_same";
    else if (!dp_inline_case_changed(canonical, &same, &other))
        failed = "case_changed";
    /* Then edits over the checkout's bytes reach the changed build itself,
     * and the rest follows. */
    else
        failed = dp_inline_tail_cases(canonical, &other);
    if (failed)
        fprintf(stderr, "dev_platform: hotswap inline build step '%s' failed\n",
                failed);
    bool ok = failed == NULL;
    bool restored = dp_env_scope_restore(&proc_env);
    bool cache_back = dp_env_scope_restore(&cache_env);
    if (!restored || !cache_back)
        fprintf(stderr,
                "dev_platform: hotswap inline build environment not restored\n");
    return cache_back && restored && ok;
}

static bool dp_inline_build_fixture(void)
{
    char root[PATH_MAX], cache_rel[PATH_MAX], cwd[PATH_MAX], cache[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(root, sizeof(root), "test-tmp/dev_inline_source_%ld",
                 (long)getpid()) >= (int)sizeof(root) ||
        snprintf(cache_rel, sizeof(cache_rel),
                 "test-tmp/dev_inline_source_cache_%ld",
                 (long)getpid()) >= (int)sizeof(cache_rel) ||
        snprintf(cache, sizeof(cache), "%s/%s", cwd, cache_rel) >=
            (int)sizeof(cache))
        return false;
    if (!dp_rm_gone(root) || !dp_rm_gone(cache_rel)) {
        fprintf(stderr, "dev_platform: stale hotswap inline tree not removed\n");
        return false;
    }
    bool ok = dp_inline_build_cases(root, cache);
    bool root_gone = dp_rm_gone(root);
    bool cache_gone = dp_rm_gone(cache_rel);
    if (!root_gone || !cache_gone)
        fprintf(stderr, "dev_platform: hotswap inline fixture tree not removed\n");
    return ok && root_gone && cache_gone;
}

static int test_hotswap_inline_source(void)
{
    int failures = 0;
    TEST("dev platform: hotswap inline source builds the path form's artifact from bytes, keyed by their digest, without touching the checkout") {
        ASSERT(dp_inline_build_fixture());
        PASS();
    } _test_next:;
    return failures;
}

/* The registry's own verdict on one probe document, before any dispatch:
 * the rule every transport passes. True when validation refuses it and
 * names `message_part`. */
static bool dp_probe_input_refused(const char *doc, const char *message_part)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *probe =
        zcl_command_registry_find(reg, "dev.hotswap.probe", NULL);
    struct json_value input;
    char why[256];
    json_init(&input);
    bool ok = probe && json_read(&input, doc, strlen(doc)) &&
              !zcl_command_registry_input_validate(probe, &input, why,
                                                   sizeof(why)) &&
              strstr(why, message_part) != NULL;
    json_free(&input);
    return ok;
}

/* A probe document whose source is `n` bytes of x. */
static char *dp_probe_doc_with_source(size_t n)
{
    char *doc = zcl_malloc(n + 64, "dev_platform.inline.gate");
    if (!doc)
        return NULL;
    size_t at = (size_t)snprintf(doc, n + 64,
                                 "{\"source_tu\":\"a.c\",\"source\":\"");
    memset(doc + at, 'x', n);
    snprintf(doc + at + n, 16, "\"}");
    return doc;
}

/* A probe document whose edits are `n` objects of a find and a replace. */
static char *dp_probe_doc_with_edits(size_t n)
{
    static const char item[] = "{\"find\":\"a\",\"replace\":\"b\"}";
    char *doc = zcl_malloc(n * (sizeof(item) + 1) + 64,
                           "dev_platform.edits.gate");
    if (!doc)
        return NULL;
    size_t at = (size_t)snprintf(doc, 64, "{\"source_tu\":\"a.c\",\"edits\":[");
    for (size_t i = 0; i < n; i++) {
        if (i)
            doc[at++] = ',';
        memcpy(doc + at, item, sizeof(item) - 1);
        at += sizeof(item) - 1;
    }
    memcpy(doc + at, "]}", 3);
    return doc;
}

/* The frame the registry gives the probe leaf, totalled key by key the way
 * command_registry_input_budget.c documents it: braces and NUL, then each
 * key's name, quotes, colon and comma, and its value's bound — the
 * registry's string max, or for edits 32 objects of the header's bounds
 * charged six escape bytes each plus the per-object overhead. Held exact by
 * the gate, so the kernel's mirror of the edits bounds cannot drift from
 * tools/command/source_edits.h in either direction. */
static size_t dp_probe_budget_want(const struct zcl_command_spec *probe)
{
    size_t want = 3;
    const char *csv = probe->input_keys;
    while (csv && *csv) {
        const char *end = strchr(csv, ',');
        size_t len = end ? (size_t)(end - csv) : strlen(csv);
        char key[32];
        size_t value = 2u + ZCL_COMMAND_INPUT_STR_MAX;
        if (len < sizeof(key)) {
            memcpy(key, csv, len);
            key[len] = 0;
            value = 2u + zcl_command_registry_input_str_max(key);
        }
        if (len == 5 && memcmp(csv, "edits", 5) == 0)
            value = 2u + SOURCE_EDITS_MAX_ITEMS *
                    (6u * (SOURCE_EDIT_FIND_MAX + SOURCE_EDIT_REPLACE_MAX) +
                     64u);
        want += len + 4u + value;
        if (!end)
            break;
        csv = end + 1;
    }
    return want;
}

static int test_hotswap_inline_registry_gate(void)
{
    int failures = 0;
    TEST("dev platform: the registry admits source to dev.hotswap.probe at exactly LAB_SRC_MAX and edits as 1..32 objects, and refuses the rest before any handler") {
        const struct zcl_command_registry *reg = zcl_command_catalog();
        const struct zcl_command_spec *probe =
            zcl_command_registry_find(reg, "dev.hotswap.probe", NULL);
        const struct zcl_command_spec *apply =
            zcl_command_registry_find(reg, "dev.hotswap.apply", NULL);
        struct json_value input;
        char why[256];
        ASSERT(probe && apply);
        ASSERT_EQ(zcl_command_registry_input_str_max("source"), LAB_SRC_MAX);
        ASSERT(dp_key_allowed(probe, "source"));
        ASSERT(!dp_key_allowed(apply, "source"));
        /* Not a string, or an empty one: refused by name. */
        ASSERT(dp_probe_input_refused(
            "{\"source_tu\":\"a.c\",\"source\":\"\"}",
            "invalid type or range for input key 'source'"));
        ASSERT(dp_probe_input_refused(
            "{\"source_tu\":\"a.c\",\"source\":7}",
            "invalid type or range for input key 'source'"));
        /* Exactly LAB_SRC_MAX bytes are admitted; one more is refused naming
         * the limit. Neither document reaches the (dev-only) handler. */
        char *doc = dp_probe_doc_with_source(LAB_SRC_MAX);
        ASSERT(doc != NULL);
        if (doc) {
            const struct zcl_command_spec *spec = probe;
            json_init(&input);
            ASSERT(spec && json_read(&input, doc, strlen(doc)));
            ASSERT(zcl_command_registry_input_validate(spec, &input, why,
                                                        sizeof(why)));
            json_free(&input);
            free(doc);
        }
        doc = dp_probe_doc_with_source(LAB_SRC_MAX + 1);
        ASSERT(doc != NULL);
        if (doc) {
            ASSERT(dp_probe_input_refused(doc, "over its"));
            free(doc);
        }
        /* edits: a key of the probe alone. The registry checks the array
         * and its count (1..32 objects) and no more: each object's find,
         * replace and line are the handler's to refuse, naming the edit. */
        ASSERT(dp_key_allowed(probe, "edits"));
        ASSERT(!dp_key_allowed(apply, "edits"));
        ASSERT(dp_probe_input_refused(
            "{\"edits\":\"x\",\"source_tu\":\"a.c\"}",
            "invalid type or range for input key 'edits'"));
        ASSERT(dp_probe_input_refused(
            "{\"edits\":[1],\"source_tu\":\"a.c\"}",
            "invalid type or range for input key 'edits'"));
        ASSERT(dp_probe_input_refused(
            "{\"edits\":[],\"source_tu\":\"a.c\"}",
            "invalid type or range for input key 'edits'"));
        char *edits = dp_probe_doc_with_edits(SOURCE_EDITS_MAX_ITEMS);
        ASSERT(edits != NULL);
        if (edits) {
            json_init(&input);
            ASSERT(json_read(&input, edits, strlen(edits)));
            ASSERT(zcl_command_registry_input_validate(probe, &input, why,
                                                        sizeof(why)));
            json_free(&input);
            free(edits);
        }
        edits = dp_probe_doc_with_edits(SOURCE_EDITS_MAX_ITEMS + 1);
        ASSERT(edits != NULL);
        if (edits) {
            ASSERT(dp_probe_input_refused(
                edits, "invalid type or range for input key 'edits'"));
            free(edits);
        }
        /* And the leaf's frame is exactly the key-by-key total: the edits
         * mirror in the kernel is these header numbers, no more, no less. */
        ASSERT_EQ(zcl_command_registry_input_budget_bytes(probe),
                  dp_probe_budget_want(probe));
        PASS();
    } _test_next:;
    return failures;
}

/* Capture the real failed build after saving stderr, restoring it before any
 * assertion or readback, as in the boot bundle fetch capture fixture. */
static bool dp_probe_capture_failure(const char *canonical, char *out, size_t cap)
{
    FILE *capture = tmpfile();
    if (!capture)
        return false;
    int saved = dup(STDERR_FILENO);
    if (saved < 0) {
        fclose(capture);
        return false;
    }
    fflush(stderr);
    if (dup2(fileno(capture), STDERR_FILENO) < 0) {
        close(saved);
        fclose(capture);
        return false;
    }
    bool refused = !dp_probe_case_builds(canonical);
    bool flushed = fflush(stderr) == 0;
    bool restored = dup2(saved, STDERR_FILENO) >= 0;
    bool closed = close(saved) == 0;
    rewind(capture);
    size_t n = fread(out, 1, cap - 1, capture);
    out[n] = '\0';
    bool complete = !ferror(capture) && fgetc(capture) == EOF;
    bool file_closed = fclose(capture) == 0;
    return refused && flushed && restored && closed && complete && file_closed;
}

static bool dp_probe_failure_capture_fixture(char *out, size_t cap)
{
    char root[PATH_MAX], cache_rel[PATH_MAX], cwd[PATH_MAX], cache[PATH_MAX];
    char canonical[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(root, sizeof(root), "test-tmp/dev_probe_log_%ld",
                 (long)getpid()) >= (int)sizeof(root) ||
        snprintf(cache_rel, sizeof(cache_rel), "test-tmp/dev_probe_log_cache_%ld",
                 (long)getpid()) >= (int)sizeof(cache_rel) ||
        snprintf(cache, sizeof(cache), "%s/%s", cwd, cache_rel) >=
            (int)sizeof(cache))
        return false;
    if (!dp_rm_gone(root) || !dp_rm_gone(cache_rel))
        return false;
    struct dp_env_scope cache_env = {0}, proc_env = {0};
    bool armed = dp_env_scope_set(&cache_env, "ZCL_DEV_ARTIFACT_CACHE", cache) &&
                 dp_env_scope_set(&proc_env, "ZCL_DEVLOOP_TEST_PROCESS", "1");
    bool ok = armed && dp_probe_fixture_init(root, canonical) &&
              dp_mk_write(canonical, "tools/fake_cc.sh",
                          "#!/bin/sh\nprintf 'probe compiler failure\\nsecond line\\n' >&2\nexit 1\n") &&
              dp_probe_capture_failure(canonical, out, cap);
    bool proc_back = dp_env_scope_restore(&proc_env);
    bool cache_back = dp_env_scope_restore(&cache_env);
    bool root_gone = dp_rm_gone(root);
    bool cache_gone = dp_rm_gone(cache_rel);
    return ok && proc_back && cache_back && root_gone && cache_gone;
}


/* ---- `dev hotswap probe` source form, end to end through the built dev
 * binary -------------------------------------------------------------------
 *
 * The probe half needs dlopen, which this test binary does not carry (the
 * service probe is a release stub here), so the whole command runs as a child
 * process, the way test_engine runs the engine-unit binary.  The fixture
 * checkout holds a copy of one real service island; its compile plan points
 * at the real headers.  Nothing here touches a datadir or the real cache. */
#define DP_PROBE_E2E_BIN "build/bin/z23-dev"
#define DP_PROBE_E2E_TU \
    "contexts/commons/services/src/zcode_passport_view_service.c"
#define DP_PROBE_E2E_ANSWER "zcode passport plan\""
/* Deadline for one end-to-end probe child, in ms (ten minutes). */
#define DP_PROBE_E2E_DEADLINE_MS 600000

/* Copy the real island into the fixture; when `tamper`, change one byte of an
 * answer its frozen known-answer vector checks. */
static bool dp_probe_e2e_source(const char *root, bool tamper)
{
    static char src[32768];
    FILE *f = fopen(DP_PROBE_E2E_TU, "rb");
    if (!f)
        return false;
    size_t n = fread(src, 1, sizeof(src) - 1, f);
    bool whole = feof(f) && !ferror(f);
    (void)fclose(f);
    src[n] = '\0';
    char *answer = strstr(src, DP_PROBE_E2E_ANSWER);
    if (!whole || n == 0 || !answer)
        return false;
    if (tamper)
        answer[strlen(DP_PROBE_E2E_ANSWER) - 2] = 'o'; /* plan -> plao */
    return dp_mk_write(root, DP_PROBE_E2E_TU, src);
}

static bool dp_probe_e2e_root(const char *root, const char *cwd, bool tamper)
{
    char flags[PATH_MAX * 3];
    size_t files = sizeof(g_dp_hotswap_cache_files) /
                   sizeof(g_dp_hotswap_cache_files[0]);
    for (size_t i = 0; i < files; i++)
        if (!dp_mk_write(root, g_dp_hotswap_cache_files[i][0],
                         g_dp_hotswap_cache_files[i][1]))
            return false;
    return snprintf(flags, sizeof(flags),
                    "CC=cc\nCXX=g++\nCOMPILER_ID=%064d\n"
                    "DEV_CFLAGS=-std=c23 -DZCL_DEV_BUILD -fPIC "
                    "-ffile-prefix-map=%s/%s=/zclassic23 "
                    "-I%s/contexts/commons/services/include "
                    "-I%s/engine/modules/hotswap/include\n"
                    "HOTSWAP_MODULE_LDFLAGS=" DP_HOTSWAP_TEST_LINK_FLAGS "\n",
                    0, cwd, root, cwd, cwd) < (int)sizeof(flags) &&
           dp_mk_write(root, "build/hotswap-fast/flags.env", flags) &&
           dp_probe_e2e_source(root, tamper);
}

/* Put each scope back on its own, so one failed restore never skips another. */
static bool dp_probe_e2e_restore(struct dp_env_scope *src,
                                 struct dp_env_scope *cache,
                                 struct dp_env_scope *proc)
{
    bool src_back = dp_env_scope_restore(src);
    bool cache_back = dp_env_scope_restore(cache);
    bool proc_back = dp_env_scope_restore(proc);
    return src_back && cache_back && proc_back;
}

/* Name the one reason the child produced no run to read. */
static void dp_probe_e2e_explain(bool armed, bool restored, bool timed_out,
                                 int rc)
{
    if (!armed)
        fprintf(stderr, "dev_platform: e2e environment not armed\n");
    else if (!restored)
        fprintf(stderr, "dev_platform: e2e environment not restored\n");
    else if (timed_out)
        fprintf(stderr, "dev_platform: e2e child exceeded %d ms\n",
                DP_PROBE_E2E_DEADLINE_MS);
    else if (rc < 0)
        fprintf(stderr, "dev_platform: e2e child did not start\n");
}

/* The one reply must be complete: non-empty, inside the buffer, and parsed. */
static bool dp_probe_e2e_read(struct json_value *reply, const char *text,
                              size_t cap)
{
    size_t n = strlen(text);
    bool ok = n > 0 && n < cap - 1 && json_read(reply, text, n);
    if (!ok)
        fprintf(stderr,
                "dev_platform: e2e reply incomplete or unparsable (%zu bytes)\n",
                n);
    return ok;
}

/* Run the dev binary on the fixture with no shell: argv, a deadline, the real
 * exit status.  The child runs without ZCL_DEVLOOP_TEST_PROCESS, so its result
 * never depends on the caller's environment. */
static bool dp_probe_e2e_run(const char *cwd, const char *root,
                             const char *cache, const char *datadir,
                             int *exit_code, struct json_value *reply,
                             char *text, size_t text_cap)
{
    char src_abs[PATH_MAX], cache_abs[PATH_MAX], dd_arg[PATH_MAX + 16];
    char input[256];
    text[0] = '\0';
    struct dp_env_scope src_env = {0}, cache_env = {0}, proc_env = {0};
    bool timed_out = false;
    if (snprintf(src_abs, sizeof(src_abs), "%s/%s", cwd, root) >=
            (int)sizeof(src_abs) ||
        snprintf(cache_abs, sizeof(cache_abs), "%s/%s", cwd, cache) >=
            (int)sizeof(cache_abs) ||
        snprintf(dd_arg, sizeof(dd_arg), "-datadir=%s/%s", cwd, datadir) >=
            (int)sizeof(dd_arg) ||
        snprintf(input, sizeof(input), "--input={\"source_tu\":\"%s\"}",
                 DP_PROBE_E2E_TU) >= (int)sizeof(input)) {
        fprintf(stderr, "dev_platform: e2e argument exceeds its buffer\n");
        return false;
    }
    const char *const argv[] = {DP_PROBE_E2E_BIN, dd_arg, "dev", "hotswap",
                                "probe", input, NULL};
    bool armed = dp_env_scope_set(&src_env, "ZCL_DEV_SOURCE_ROOT", src_abs) &&
                 dp_env_scope_set(&cache_env, "ZCL_DEV_ARTIFACT_CACHE",
                                  cache_abs) &&
                 dp_env_scope_unset(&proc_env, "ZCL_DEVLOOP_TEST_PROCESS");
    int rc = armed ? zcl_spawn_capture_observed(argv, text, text_cap,
                                                DP_PROBE_E2E_DEADLINE_MS,
                                                &timed_out)
                   : -1;
    bool restored = dp_probe_e2e_restore(&src_env, &cache_env, &proc_env);
    *exit_code = rc;
    json_init(reply);
    bool ran = armed && restored && !timed_out && rc >= 0;
    if (!ran) {
        dp_probe_e2e_explain(armed, restored, timed_out, rc);
        return false;
    }
    return dp_probe_e2e_read(reply, text, text_cap);
}

static bool dp_probe_e2e_is_hex64(const char *s)
{
    return s && strlen(s) == 64 && strspn(s, "0123456789abcdef") == 64;
}

/* T1: a correct island is built and probed to stage verified.  Each helper
 * returns the name of the first check that failed, or NULL. */
static const char *dp_probe_e2e_identity_check(const struct json_value *data)
{
    if (strcmp(json_get_str(json_get(data, "stage")), "verified") != 0)
        return "stage";
    if (strcmp(json_get_str(json_get(data, "service_id")),
               "zcode.passport.view.v1") != 0 ||
        strcmp(json_get_str(json_get(data, "built_from")),
               DP_PROBE_E2E_TU) != 0)
        return "identity";
    if (!dp_probe_e2e_is_hex64(json_get_str(json_get(data, "artifact_sha256"))))
        return "hash";
    return NULL;
}

static const char *dp_probe_e2e_verified_check(const struct json_value *reply)
{
    const struct json_value *data = json_get(reply, "data");
    if (!json_get_bool(json_get(reply, "ok")) || !data)
        return "ok flag";
    const char *bad = dp_probe_e2e_identity_check(data);
    if (bad)
        return bad;
    if (!json_get(data, "compile_us") || !json_get(data, "link_us") ||
        json_get_int(json_get(data, "compile_us")) <= 0 ||
        json_get_int(json_get(data, "link_us")) <= 0)
        return "costs";
    if (json_get(data, "artifact_cache_hit") == NULL ||
        json_get_bool(json_get(data, "artifact_cache_hit")))
        return "cache flag";
    return NULL;
}

/* T2: one changed answer byte is refused with the frozen test's own text. */
static const char *dp_probe_e2e_refused_check(const struct json_value *reply)
{
    const struct json_value *error = json_get(reply, "error");
    if (json_get_bool(json_get(reply, "ok")) || !error)
        return "ok flag";
    if (!strstr(json_get_str(json_get(error, "message")),
                "frozen Passport presentation vector 0 failed"))
        return "error text";
    return NULL;
}

/* The first failing check for the case, exit status first; NULL when the
 * reply is what the case requires. */
#if defined(__APPLE__)
static const char *dp_probe_e2e_service_unavailable(int rc,
                                                   const struct json_value *reply)
{
    if (rc != ZCL_COMMAND_EXIT_BLOCKED) return "Darwin service refusal exit";
    const struct json_value *error = json_get(reply, "error");
    if (json_get_bool(json_get(reply, "ok")) || !error) return "Darwin service refusal envelope";
    const char *code = json_get_str(json_get(error, "code"));
    const char *phase = json_get_str(json_get(error, "phase"));
    const char *message = json_get_str(json_get(error, "message"));
    if (!code || strcmp(code, "HOTSWAP_SERVICE_UNAVAILABLE") != 0)
        return "Darwin service refusal code";
    if (!phase || strcmp(phase, "platform") != 0) return "Darwin service refusal phase";
    if (!message || strcmp(message,
            "Darwin service-image probing is unavailable; use DEV_RESTART") != 0)
        return "Darwin service refusal action";
    const struct json_value *mutated = json_get(error, "mutated");
    if (!mutated || mutated->type != JSON_BOOL || mutated->val.b)
        return "Darwin service refusal mutation";
    return NULL;
}
#endif
static const char *dp_probe_e2e_first_failure(bool tamper, int rc,
                                              const struct json_value *reply)
{
#if defined(__APPLE__)
    /* Both source variants must refuse before a service image is mapped;
     * this is not a successful or failed Passport known-answer probe. */
    (void)tamper;
    return dp_probe_e2e_service_unavailable(rc, reply);
#endif
    if (tamper ? rc == 0 : rc != 0)
        return "exit status";
    return tamper ? dp_probe_e2e_refused_check(reply)
                  : dp_probe_e2e_verified_check(reply);
}

static bool dp_probe_e2e_case(const char *cwd, const char *tag, bool tamper)
{
    char root[PATH_MAX], cache[PATH_MAX], datadir[PATH_MAX];
    (void)snprintf(root, sizeof(root), "test-tmp/dev_probe_e2e_%s_%ld", tag,
                   (long)getpid());
    (void)snprintf(cache, sizeof(cache), "%s_cache", root);
    (void)snprintf(datadir, sizeof(datadir), "%s_dd", root);
    if (!platform_directory_ensure("test-tmp", 0755)) {
        fprintf(stderr, "dev_platform: e2e probe parent test-tmp not created\n");
        return false;
    }
    if (!dp_rm_gone(root) || !dp_rm_gone(cache) || !dp_rm_gone(datadir)) {
        fprintf(stderr, "dev_platform: stale e2e probe tree not removed (%s)\n",
                root);
        return false;
    }
    struct json_value reply;
    static char text[16384];
    int rc = -1;
    json_init(&reply);
    text[0] = '\0';
    bool ran = platform_directory_create(datadir, 0700) == 0 &&
               dp_probe_e2e_root(root, cwd, tamper) &&
               dp_probe_e2e_run(cwd, root, cache, datadir, &rc, &reply, text,
                                sizeof(text));
    const char *failed =
        ran ? dp_probe_e2e_first_failure(tamper, rc, &reply) : "run";
    if (failed)
        fprintf(stderr,
                "dev_platform: e2e %s case check '%s' failed: exit %d, "
                "reply %s\n", tag, failed, rc, text);
    bool ok = !failed;
    json_free(&reply);
    bool root_gone = dp_rm_gone(root);
    bool cache_gone = dp_rm_gone(cache);
    bool cleaned = dp_rm_gone(datadir) && root_gone && cache_gone;
    if (!cleaned)
        fprintf(stderr, "dev_platform: e2e probe fixture tree not removed (%s)\n",
                root);
    return ok && cleaned;
}

/* Fail closed: a tree without the built dev binary or the island source has
 * observed nothing, so the acceptance must not pass there. */
static bool dp_probe_e2e_fixture(void)
{
    char cwd[PATH_MAX];
    if (access(DP_PROBE_E2E_BIN, X_OK) != 0 ||
        access(DP_PROBE_E2E_TU, R_OK) != 0) {
        printf("dev_platform: FAIL (" DP_PROBE_E2E_BIN
               " or the island source is absent): probe source_tu "
               "end to end not observed\n");
        return false;
    }
    return getcwd(cwd, sizeof(cwd)) &&
           dp_probe_e2e_case(cwd, "good", false) &&
           dp_probe_e2e_case(cwd, "bad", true);
}
/* ---- the cache key binds the action root (F1-F3 falsification) ---------
 *
 * A real compiler (behind a wrapper script so its bytes can change at the
 * same path) builds one service owner whose object encodes every input the
 * v1 key missed. Each change below MUST miss, and the object it rebuilds
 * MUST equal a fresh independent build (empty cache, no baseline) of the
 * same tree; reverting it MUST hit the original entry again. Controls: an
 * edit reverted to identical bytes and the same tree in a second worktree
 * hit. A hit anywhere a change was pending fails the fixture. */

#define DP_AR_OWNER "contexts/commons/services/src/zcode_c23_economics_service.c"
#define DP_AR_BASELINE \
    "build/hotswap-fast/contexts_commons_services_src_zcode_c23_economics_service.c.d"

static const char g_dp_ar_source[] =
    "#include \"fx_value.h\"\n"
    "#include \"fx_types.h\"\n"
    "#include \"fx_gen.h\"\n"
    "#if __has_include(\"fx_optional.h\")\n"
    "#include \"fx_optional.h\"\n"
    "#endif\n"
    "#ifndef FX_OPTIONAL\n#define FX_OPTIONAL 0\n#endif\n"
    "#ifndef ZCL_FX_FLAG\n#define ZCL_FX_FLAG 0\n#endif\n"
    "#ifndef ZCL_FX_WRAP\n#define ZCL_FX_WRAP 0\n#endif\n"
    "int zcl_hotswap_fixture_economics(void);\n"
    "int zcl_hotswap_fixture_economics(void)\n"
    "{\n"
    "    struct fx_pair p = { 1, 2 };\n"
    "    return FX_GEN * 100000 + p.first * 10000 + FX_VALUE * 1000 +\n"
    "           FX_OPTIONAL * 100 + ZCL_FX_FLAG * 10 + ZCL_FX_WRAP;\n"
    "}\n";
static const char g_dp_ar_types[] = "struct fx_pair { int first; int second; };\n";
static const char g_dp_ar_value[] = "#define FX_VALUE 2\n";
/* A generated input: under build/, like every header a build step writes. */
static const char g_dp_ar_gen[] = "#define FX_GEN 4\n";
/* Each wrapper records the exact environment its compile was started with
 * (a driver query from the key derivation passes no -MF and records
 * nothing). */
#define DP_AR_CC_ENV \
    "case \" $* \" in *\" -MF \"*) [ -r /proc/$$/environ ] && " \
    "tr '\\0' '\\n' </proc/$$/environ >build/fx-cc.env;; esac\n"
static const char g_dp_ar_cc_v1[] = "#!/bin/sh\n" DP_AR_CC_ENV
                                    "exec cc \"$@\"\n";
static const char g_dp_ar_cc_v2[] = "#!/bin/sh\n" DP_AR_CC_ENV
                                    "exec cc -DZCL_FX_WRAP=1 \"$@\"\n";

struct dp_ar_fx {
    char root_a[PATH_MAX], root_b[PATH_MAX];
    char cache_rel[PATH_MAX], cache[PATH_MAX];
    char fresh_rel[PATH_MAX], fresh[PATH_MAX];
    char base_key[65], base_object[65];
    unsigned fresh_n;
    char why[256];
};

static int64_t dp_ar_cpu_us(void)
{
    struct rusage self = {0}, kids = {0};
    (void)getrusage(RUSAGE_SELF, &self);
    (void)getrusage(RUSAGE_CHILDREN, &kids);
    const struct timeval *tv[] = { &self.ru_utime, &self.ru_stime,
                                   &kids.ru_utime, &kids.ru_stime };
    int64_t us = 0;
    for (size_t i = 0; i < sizeof(tv) / sizeof(tv[0]); i++)
        us += (int64_t)tv[i]->tv_sec * 1000000 + tv[i]->tv_usec;
    return us;
}

/* The compiler wrapper lives in the checkout, as the real plan's zcc does:
 * the action root spells it @root/tools/fx-cc.sh in every worktree. */
static bool dp_ar_write_cc(const char *root, const char *text)
{
    char path[PATH_MAX];
    return snprintf(path, sizeof(path), "%s/tools/fx-cc.sh", root) <
               (int)sizeof(path) &&
           dp_mk_write(root, "tools/fx-cc.sh", text) && chmod(path, 0700) == 0;
}

static bool dp_ar_flags(const char *root, const char *extra)
{
    char canonical[PATH_MAX], flags[PATH_MAX * 3];
    if (!platform_directory_canonical_real(root, canonical, sizeof(canonical)))
        return false;
    int n = snprintf(
        flags, sizeof(flags),
        "CC=%s/tools/fx-cc.sh\nCXX=g++\n"
        "COMPILER_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "DEV_CFLAGS=-DZCL_DEV_BUILD -std=c23 -O1 -Iinc_early -Iinc_late "
        "-Ibuild/fx-gen "
        "-ffile-prefix-map=%s=/zclassic23%s\n"
        "HOTSWAP_MODULE_LDFLAGS=" DP_HOTSWAP_TEST_LINK_FLAGS "\n",
        canonical, canonical, extra);
    return n > 0 && n < (int)sizeof(flags) &&
           dp_mk_write(root, "build/hotswap-fast/flags.env", flags);
}

static bool dp_ar_init(const char *root)
{
    static const char *const defs[] = {
        "engine/composition/hotswap_swappable.def",
        "engine/composition/hotswap_islands.def",
        "engine/composition/hotswap_services.def",
        "engine/composition/hotswap_shadow_owners.def",
        "engine/composition/hotfork_capsules.def",
    };
    char early[PATH_MAX];
    bool ok = dp_mk_write(root, "Makefile", "# fixture\n") &&
              dp_mk_write(root, DP_AR_OWNER, g_dp_ar_source) &&
              dp_mk_write(root, "inc_late/fx_value.h", g_dp_ar_value) &&
              dp_mk_write(root, "inc_late/fx_types.h", g_dp_ar_types) &&
              dp_mk_write(root, "build/fx-gen/fx_gen.h", g_dp_ar_gen) &&
              snprintf(early, sizeof(early), "%s/inc_early", root) <
                  (int)sizeof(early) &&
              platform_directory_create(early, 0755) == 0;
    for (size_t i = 0; ok && i < sizeof(defs) / sizeof(defs[0]); i++)
        ok = dp_mk_write(root, defs[i], "/* fixture */\n");
    return ok && dp_ar_write_cc(root, g_dp_ar_cc_v1) &&
           dp_ar_flags(root, "");
}

static bool dp_ar_paths(struct dp_ar_fx *fx)
{
    char cwd[PATH_MAX];
    long pid = (long)getpid();
    return getcwd(cwd, sizeof(cwd)) &&
           snprintf(fx->root_a, PATH_MAX, "test-tmp/dev_hotswap_ar_a_%ld",
                    pid) < PATH_MAX &&
           snprintf(fx->root_b, PATH_MAX, "test-tmp/dev_hotswap_ar_b_%ld",
                    pid) < PATH_MAX &&
           snprintf(fx->cache_rel, PATH_MAX, "test-tmp/dev_hotswap_ar_cache_%ld",
                    pid) < PATH_MAX &&
           snprintf(fx->fresh_rel, PATH_MAX, "test-tmp/dev_hotswap_ar_fresh_%ld",
                    pid) < PATH_MAX &&
           snprintf(fx->cache, PATH_MAX, "%s/%s", cwd, fx->cache_rel) <
               PATH_MAX &&
           snprintf(fx->fresh, PATH_MAX, "%s/%s", cwd, fx->fresh_rel) <
               PATH_MAX;
}

/* One save. The first save after the include topology moved refuses (the
 * compiled closure is not the keyed baseline; nothing is published) and the
 * next save builds: at most two attempts, every attempt's hit reported. */
static bool dp_ar_save(struct dp_ar_fx *fx, const char *root,
                       struct zcl_devloop_hotswap_build_receipt *out,
                       bool *any_hit, int *attempts)
{
    struct zcl_devloop_process_result process = {0};
    for (int i = 0; i < 2; i++) {
        memset(out, 0, sizeof(*out));
        fx->why[0] = '\0';
        bool ok = zcl_devloop_hotswap_build(root, DP_AR_OWNER, out, &process,
                                            fx->why, sizeof(fx->why));
        *any_hit |= out->artifact_cache_hit;
        (*attempts)++;
        if (ok)
            return true;
        if (!strstr(fx->why, "dependency closure size changed") &&
            !strstr(fx->why, "dependency baseline learned new input"))
            return false;
    }
    return false;
}

/* The same tree built from nothing: an empty cache and no baseline. */
static bool dp_ar_fresh(struct dp_ar_fx *fx, char object[65])
{
    char dir[PATH_MAX], baseline[PATH_MAX];
    struct zcl_devloop_hotswap_build_receipt r = {0};
    bool hit = false;
    int attempts = 0;
    if (snprintf(dir, sizeof(dir), "%s_%u", fx->fresh, fx->fresh_n++) >=
            (int)sizeof(dir) ||
        snprintf(baseline, sizeof(baseline), "%s/%s", fx->root_a,
                 DP_AR_BASELINE) >= (int)sizeof(baseline) ||
        platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", dir, 1) != 0)
        return false;
    (void)unlink(baseline);
    bool ok = dp_ar_save(fx, fx->root_a, &r, &hit, &attempts) && !hit &&
              attempts == 1 && r.compiler_processes == 2;
    if (!ok)
        fprintf(stderr, "hotswap fresh: attempts=%d hit=%d cc=%u why=%s\n",
                attempts, hit, r.compiler_processes, fx->why);
    (void)snprintf(object, 65, "%s", r.candidate_object_sha256);
    return platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", fx->cache, 1) ==
               0 && ok;
}

static uint64_t dp_ar_reused_bytes(const struct dp_ar_fx *fx, const char *key)
{
    static const char *const ext[] = { "o", "so" };
    uint64_t bytes = 0;
    for (size_t i = 0; i < 2; i++) {
        char path[PATH_MAX];
        struct stat st;
        if (snprintf(path, sizeof(path), "%s/hotswap-v1/%s.%s", fx->cache, key,
                     ext[i]) < (int)sizeof(path) && stat(path, &st) == 0)
            bytes += (uint64_t)st.st_size;
    }
    return bytes;
}

static void dp_ar_report(const struct dp_ar_fx *fx, const char *step,
                         const struct zcl_devloop_hotswap_build_receipt *r,
                         int attempts, int64_t wall_us, int64_t cpu_us)
{
    printf("    cache: step=%s hit=%d attempts=%d keyed=%d cc=%u ld=%u "
           "key_us=%lld build_us=%lld wall_us=%lld cpu_us=%lld "
           "reused_bytes=%llu miss=%s\n",
           step, r->artifact_cache_hit ? 1 : 0, attempts,
           r->cache_key_action_root[0] ? 1 : 0, r->compiler_processes,
           r->linker_processes, (long long)r->cache_key_us,
           (long long)r->total_us, (long long)wall_us, (long long)cpu_us,
           (unsigned long long)(r->artifact_cache_hit
                                    ? dp_ar_reused_bytes(fx,
                                                         r->artifact_cache_key)
                                     : 0),
           r->cache_key_miss[0] ? r->cache_key_miss : "-");
}

static bool dp_ar_measured_save(struct dp_ar_fx *fx, const char *root,
                                const char *step,
                                struct zcl_devloop_hotswap_build_receipt *r,
                                bool *any_hit)
{
    int attempts = 0;
    int64_t wall = platform_time_monotonic_us(), cpu = dp_ar_cpu_us();
    bool ok = dp_ar_save(fx, root, r, any_hit, &attempts);
    dp_ar_report(fx, step, r, attempts, platform_time_monotonic_us() - wall,
                 dp_ar_cpu_us() - cpu);
    return ok;
}

struct dp_ar_step {
    const char *name;
    const char *rel;     /* file the change writes (NULL: none) */
    const char *changed; /* its changed text (NULL: the file appears) */
    const char *base;    /* its original text (NULL: the file is removed) */
    const char *flags;   /* extra DEV_CFLAGS (NULL: unchanged) */
    const char *cc;      /* wrapper text (NULL: unchanged) */
};

static bool dp_ar_set(struct dp_ar_fx *fx, const struct dp_ar_step *st,
                      bool changed)
{
    if (st->flags)
        return dp_ar_flags(fx->root_a, changed ? st->flags : "");
    if (st->cc)
        return dp_ar_write_cc(fx->root_a, changed ? st->cc : g_dp_ar_cc_v1);
    const char *text = changed ? st->changed : st->base;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/%s", fx->root_a, st->rel) >=
        (int)sizeof(path))
        return false;
    if (text)
        return dp_mk_write(fx->root_a, st->rel, text);
    return unlink(path) == 0;
}

/* The change misses with a moved key and rebuilds exactly the object an
 * independent fresh build makes. */
static bool dp_ar_change(struct dp_ar_fx *fx, const struct dp_ar_step *st)
{
    struct zcl_devloop_hotswap_build_receipt r = {0};
    bool hit = false;
    char fresh[65] = {0};
    bool saved = dp_ar_set(fx, st, true) &&
                 dp_ar_measured_save(fx, fx->root_a, st->name, &r, &hit);
    bool moved = saved && !hit && r.cache_key_action_root[0] &&
                 strcmp(r.artifact_cache_key, fx->base_key) != 0 &&
                 strcmp(r.candidate_object_sha256, fx->base_object) != 0;
    bool ok = moved && dp_ar_fresh(fx, fresh) &&
              strcmp(fresh, r.candidate_object_sha256) == 0;
    printf("    falsify: %s miss=%s object=%.12s fresh=%.12s -> %s\n",
           st->name, hit ? "NO" : "yes", r.candidate_object_sha256, fresh,
           ok ? "PASS" : "FAIL");
    return ok;
}

/* The revert hits the original entry. */
static bool dp_ar_revert(struct dp_ar_fx *fx, const struct dp_ar_step *st)
{
    struct zcl_devloop_hotswap_build_receipt r = {0};
    bool hit = false;
    char label[96];
    (void)snprintf(label, sizeof(label), "%s-revert", st->name);
    bool ok = dp_ar_set(fx, st, false) &&
              dp_ar_measured_save(fx, fx->root_a, label, &r, &hit) &&
              r.artifact_cache_hit &&
              strcmp(r.artifact_cache_key, fx->base_key) == 0 &&
              strcmp(r.candidate_object_sha256, fx->base_object) == 0;
    printf("    control: %s hit=%s -> %s\n", label,
           r.artifact_cache_hit ? "yes" : "NO", ok ? "PASS" : "FAIL");
    return ok;
}

static bool dp_ar_falsify(struct dp_ar_fx *fx, const struct dp_ar_step *st)
{
    return dp_ar_change(fx, st) && dp_ar_revert(fx, st);
}

static const struct dp_ar_step g_dp_ar_steps[] = {
    { "F2-optional-header-appears", "inc_late/fx_optional.h",
      "#define FX_OPTIONAL 1\n", NULL, NULL, NULL },
    { "F3-same-name-earlier-in-I", "inc_early/fx_value.h",
      "#define FX_VALUE 3\n", NULL, NULL, NULL },
    { "public-struct-field-change", "inc_late/fx_types.h",
      "struct fx_pair { int second; int first; };\n", g_dp_ar_types, NULL,
      NULL },
    { "macro-value-change", "inc_late/fx_value.h", "#define FX_VALUE 5\n",
      g_dp_ar_value, NULL, NULL },
    { "F1-added-D-flag", NULL, NULL, NULL, " -DZCL_FX_FLAG=1", NULL },
    { "compiler-bytes-same-path", NULL, NULL, NULL, NULL, g_dp_ar_cc_v2 },
    { "generated-input-change", "build/fx-gen/fx_gen.h", "#define FX_GEN 6\n",
      g_dp_ar_gen, NULL, NULL },
};

/* Base build, then an unchanged save that runs no compiler or linker. */
static bool dp_ar_cold_then_unchanged(struct dp_ar_fx *fx)
{
    struct zcl_devloop_hotswap_build_receipt r = {0};
    bool hit = false;
    bool saved = dp_ar_measured_save(fx, fx->root_a, "cold", &r, &hit);
    if (!saved || hit || !r.cache_key_action_root[0] ||
        r.compiler_processes != 2) {
        fprintf(stderr, "hotswap action-root key: cold save=%d hit=%d keyed=%d cc=%u miss=%s\n",
                saved, hit, !!r.cache_key_action_root[0], r.compiler_processes,
                r.cache_key_miss[0] ? r.cache_key_miss : "-");
        return false;
    }
    (void)snprintf(fx->base_key, sizeof(fx->base_key), "%s",
                   r.artifact_cache_key);
    (void)snprintf(fx->base_object, sizeof(fx->base_object), "%s",
                   r.candidate_object_sha256);
    bool ok = dp_ar_measured_save(fx, fx->root_a, "unchanged", &r, &hit) &&
              r.artifact_cache_hit && r.compiler_processes == 0 &&
              r.linker_processes == 0;
    if (!ok)
        fprintf(stderr, "hotswap action-root key: unchanged hit=%d cc=%u ld=%u\n",
                r.artifact_cache_hit, r.compiler_processes, r.linker_processes);
    return ok;
}

/* A private-body edit misses; reverted to identical bytes it hits. */
static bool dp_ar_private_edit(struct dp_ar_fx *fx)
{
    struct zcl_devloop_hotswap_build_receipt r = {0};
    bool hit = false;
    char edited[sizeof(g_dp_ar_source) + 8];
    (void)snprintf(edited, sizeof(edited), "%s", g_dp_ar_source);
    char *body = strstr(edited, "ZCL_FX_WRAP;");
    if (!body)
        return false;
    memcpy(body, "ZCL_FX_WRAP+7;", 14);
    (void)snprintf(body + 14, sizeof(edited) - (size_t)(body - edited) - 14,
                   "\n}\n");
    bool missed = dp_mk_write(fx->root_a, DP_AR_OWNER, edited) &&
                  dp_ar_measured_save(fx, fx->root_a, "private-edit", &r,
                                      &hit) &&
                  !hit && strcmp(r.artifact_cache_key, fx->base_key) != 0;
    bool ok = missed && dp_mk_write(fx->root_a, DP_AR_OWNER, g_dp_ar_source) &&
              dp_ar_measured_save(fx, fx->root_a, "private-edit-revert", &r,
                                  &hit) &&
              r.artifact_cache_hit &&
              strcmp(r.artifact_cache_key, fx->base_key) == 0;
    printf("    control: private-edit-revert hit=%s -> %s\n",
           r.artifact_cache_hit ? "yes" : "NO", ok ? "PASS" : "FAIL");
    return ok;
}

/* The same tree in a second worktree reuses the entry without linking. */
static bool dp_ar_second_worktree(struct dp_ar_fx *fx)
{
    struct zcl_devloop_hotswap_build_receipt r = {0};
    bool hit = false;
    bool ok = dp_ar_measured_save(fx, fx->root_b, "second-worktree", &r, &hit) &&
              r.artifact_cache_hit && r.compiler_processes == 1 &&
              r.linker_processes == 0 &&
              strcmp(r.artifact_cache_key, fx->base_key) == 0 &&
              strcmp(r.candidate_object_sha256, fx->base_object) == 0;
    printf("    control: second-worktree hit=%s -> %s\n",
           r.artifact_cache_hit ? "yes" : "NO", ok ? "PASS" : "FAIL");
    return ok;
}

static bool dp_ar_controls(struct dp_ar_fx *fx)
{
    return dp_ar_cold_then_unchanged(fx) && dp_ar_private_edit(fx) &&
           dp_ar_second_worktree(fx);
}

static bool dp_ar_env_passthrough(const char *entry, size_t name_len)
{
    static const char *const names[] = { "PATH", "HOME", "TMPDIR" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (strlen(names[i]) == name_len &&
            memcmp(names[i], entry, name_len) == 0)
            return true;
    return false;
}

/* The compile child saw only the environment the action root binds: the
 * allowlisted names and PATH, HOME, TMPDIR. Never the parent's own test
 * switches, nor the sentinel the fixture sets. Linux reads the record from
 * /proc; a host without it says SKIP. */
static bool dp_ar_child_env_bound(const struct dp_ar_fx *fx)
{
    char path[PATH_MAX], line[8192];
    if (snprintf(path, sizeof(path), "%s/build/fx-cc.env", fx->root_a) >=
        (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "r");
    if (!f) {
        bool proc = access("/proc/self/environ", R_OK) == 0;
        printf("    child-env: %s\n",
               proc ? "no record -> FAIL" : "no /proc -> SKIP");
        return !proc;
    }
    bool ok = true;
    size_t n = 0;
    while (fgets(line, sizeof(line), f)) {
        size_t name = strcspn(line, "=");
        if (!line[name])
            continue;
        n++;
        line[strcspn(line, "\n")] = '\0';
        if (vcs_action_v2_env_allowlisted(line, name) ||
            dp_ar_env_passthrough(line, name) ||
            zcl_action_root_env_cache_off(line))
            continue;
        printf("    child-env: unbound %.*s reached the compile\n",
               (int)name, line);
        ok = false;
    }
    fclose(f);
    printf("    child-env: %zu entries -> %s\n", n,
           ok && n ? "PASS" : "FAIL");
    return ok && n > 0;
}

static void dp_ar_cleanup(const struct dp_ar_fx *fx)
{
    test_rm_rf_recursive(fx->root_a);
    test_rm_rf_recursive(fx->root_b);
    test_rm_rf_recursive(fx->cache_rel);
    for (unsigned i = 0; i < fx->fresh_n; i++) {
        char dir[PATH_MAX];
        if (snprintf(dir, sizeof(dir), "%s_%u", fx->fresh_rel, i) <
            (int)sizeof(dir))
            test_rm_rf_recursive(dir);
    }
}

/* The two environment variables the fixture sets, restored afterwards. */
struct dp_ar_env {
    char cache[PATH_MAX];
    char process[32];
    bool had_cache, had_process;
};

static void dp_ar_env_save(struct dp_ar_env *e)
{
    const char *cache = getenv("ZCL_DEV_ARTIFACT_CACHE");
    const char *process = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    e->had_cache = cache && cache[0];
    e->had_process = process && process[0];
    (void)snprintf(e->cache, sizeof(e->cache), "%s", e->had_cache ? cache : "");
    (void)snprintf(e->process, sizeof(e->process), "%s",
                   e->had_process ? process : "");
}

static void dp_ar_env_restore(const struct dp_ar_env *e)
{
    if (e->had_cache)
        (void)platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", e->cache, 1);
    else
        (void)dp_environment_unset("ZCL_DEV_ARTIFACT_CACHE");
    if (e->had_process)
        (void)platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", e->process, 1);
    else
        (void)dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS");
}

static bool run_hotswap_action_root_key_fixture(void)
{
    struct dp_ar_fx fx = {0};
    struct dp_ar_env env;
    dp_ar_env_save(&env);
    if (!dp_ar_paths(&fx))
        return false;
    dp_ar_cleanup(&fx);
    bool ok = dp_ar_init(fx.root_a) && dp_ar_init(fx.root_b) &&
              platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", fx.cache, 1) ==
                  0 &&
              platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 &&
              platform_environment_set("ZCL_FX_CHILD_ENV_SENTINEL", "leak", 1) ==
                  0 &&
              dp_ar_controls(&fx);
    /* Checked beside the steps, not before them: each verdict prints. */
    bool env_bound = ok && dp_ar_child_env_bound(&fx);
    for (size_t i = 0;
         ok && i < sizeof(g_dp_ar_steps) / sizeof(g_dp_ar_steps[0]); i++)
        ok = dp_ar_falsify(&fx, &g_dp_ar_steps[i]);
    if (!ok)
        fprintf(stderr, "hotswap action-root key fixture failed: %s\n",
                fx.why[0] ? fx.why : "no build reason");
    (void)dp_environment_unset("ZCL_FX_CHILD_ENV_SENTINEL");
    ok = ok && env_bound;
    dp_ar_env_restore(&env);
    dp_ar_cleanup(&fx);
    return ok;
}

static bool dp_hf_copy_file(const char *src, const char *dst);

/* ---- the real zcc in the plan's driver command ------------------------- */

/* The plan names the in-tree compile cache (CC=<root>/build/bin/zcc cc) and
 * the driver resolves `as` from a fixture dir first on PATH. zcc keys its
 * toolchain on the cc driver's path, size and mtime only, so with its
 * cache on it would serve an object built by the old assembler. The keyed
 * child runs with ZCC_DISABLE=1: the new assembler runs. */
struct dp_zcc_fx {
    char root[PATH_MAX], abs[PATH_MAX], cache[PATH_MAX];
    char zcc_src[PATH_MAX], zcc[PATH_MAX], host_as[PATH_MAX];
    char path0[8192], home0[PATH_MAX];
    bool had_path, had_home;
};

/* The assembler the unmodified PATH resolves (never the fixture's). */
static bool dp_zcc_host_as(char out[PATH_MAX])
{
    const char *path = getenv("PATH");
    for (const char *p = path ? path : ""; *p;) {
        size_t n = strcspn(p, ":");
        if (n && p[0] == '/' &&
            snprintf(out, PATH_MAX, "%.*s/as", (int)n, p) < PATH_MAX &&
            access(out, X_OK) == 0)
            return true;
        p += n + (p[n] == ':');
    }
    return false;
}

/* v1 runs the host assembler; v2 defines one more symbol (new object
 * bytes) and appends a mark each time it runs. */
static bool dp_zcc_write_as(const struct dp_zcc_fx *z, bool v2)
{
    char text[3 * PATH_MAX], path[PATH_MAX];
    int n = v2 ? snprintf(text, sizeof(text),
                          "#!/bin/sh\nprintf x >>'%s/build/fx-as-v2.ran'\n"
                          "exec '%s' --defsym zcl_fx_as_v2=1 \"$@\"\n",
                          z->abs, z->host_as)
               : snprintf(text, sizeof(text), "#!/bin/sh\nexec '%s' \"$@\"\n",
                          z->host_as);
    return n > 0 && n < (int)sizeof(text) &&
           snprintf(path, sizeof(path), "%s/fx-bin/as", z->abs) <
               (int)sizeof(path) &&
           dp_mk_write(z->root, "fx-bin/as", text) && chmod(path, 0700) == 0;
}

static bool dp_zcc_flags(const struct dp_zcc_fx *z)
{
    char flags[PATH_MAX * 4];
#if defined(__APPLE__)
    static const char assembler_flags[] = " -fno-integrated-as";
#else
    static const char assembler_flags[] = "";
#endif
    int n = snprintf(
        flags, sizeof(flags),
        "CC=%s cc\nCXX=g++\n"
        "COMPILER_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "DEV_CFLAGS=-DZCL_DEV_BUILD -std=c23 -O1 -Iinc_early -Iinc_late "
        "-Ibuild/fx-gen -ffile-prefix-map=%s=/zclassic23%s\n"
        "HOTSWAP_MODULE_LDFLAGS=" DP_HOTSWAP_TEST_LINK_FLAGS "\n",
        z->zcc, z->abs, assembler_flags);
    return n > 0 && n < (int)sizeof(flags) &&
           dp_mk_write(z->root, "build/hotswap-fast/flags.env", flags);
}

static bool dp_zcc_paths(struct dp_zcc_fx *z)
{
    char cwd[PATH_MAX];
    long pid = (long)getpid();
    const char *path = getenv("PATH"), *home = getenv("HOME");
    z->had_path = path != NULL;
    z->had_home = home != NULL;
    return getcwd(cwd, sizeof(cwd)) &&
           snprintf(z->path0, sizeof(z->path0), "%s", path ? path : "") <
               (int)sizeof(z->path0) &&
           snprintf(z->home0, sizeof(z->home0), "%s", home ? home : "") <
               (int)sizeof(z->home0) &&
           snprintf(z->root, PATH_MAX, "test-tmp/dev_hotswap_zcc_%ld", pid) <
               PATH_MAX &&
           snprintf(z->cache, PATH_MAX, "%s/test-tmp/dev_hotswap_zcc_cache_%ld",
                    cwd, pid) < PATH_MAX &&
           snprintf(z->zcc_src, PATH_MAX, "%s/build/bin/zcc", cwd) < PATH_MAX;
}

/* The real zcc, copied into the fixture checkout where the plan names it
 * (<root>/build/bin/zcc), as the hot-swap plan does. */
static bool dp_zcc_install(struct dp_zcc_fx *z)
{
    char dir[PATH_MAX];
    return snprintf(dir, sizeof(dir), "%s/build/bin", z->abs) <
               (int)sizeof(dir) &&
           platform_directory_ensure(dir, 0755) &&
           snprintf(z->zcc, sizeof(z->zcc), "%s/zcc", dir) <
               (int)sizeof(z->zcc) &&
           dp_hf_copy_file(z->zcc_src, z->zcc) && chmod(z->zcc, 0700) == 0;
}

/* Fixture tree, the v1 assembler first on PATH, zcc's own store under the
 * fixture's HOME, and an empty artifact cache. */
static bool dp_zcc_init(struct dp_zcc_fx *z)
{
    char path[sizeof(z->path0) + PATH_MAX], home[PATH_MAX];
    if (access(z->zcc_src, X_OK) != 0 || !dp_zcc_host_as(z->host_as)) {
        printf("    zcc: no %s or no host assembler -> FAIL\n", z->zcc_src);
        return false;
    }
    return dp_ar_init(z->root) &&
           platform_directory_canonical_real(z->root, z->abs,
                                             sizeof(z->abs)) &&
           dp_mk_write(z->root, "build/fx-as-v2.ran", "") &&
           dp_zcc_install(z) && dp_zcc_flags(z) &&
           dp_zcc_write_as(z, false) &&
           snprintf(path, sizeof(path), "%s/fx-bin:%s", z->abs, z->path0) <
               (int)sizeof(path) &&
           snprintf(home, sizeof(home), "%s/home", z->abs) <
               (int)sizeof(home) &&
           platform_directory_create(home, 0700) == 0 &&
           platform_environment_set("PATH", path, 1) == 0 &&
           platform_environment_set("HOME", home, 1) == 0 &&
           platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", z->cache, 1) ==
               0 &&
           platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0;
}

static bool dp_zcc_save(struct dp_zcc_fx *z,
                        struct zcl_devloop_hotswap_build_receipt *r)
{
    struct dp_ar_fx fx = {0};
    bool hit = false;
    int attempts = 0;
    bool ok = dp_ar_save(&fx, z->root, r, &hit, &attempts);
    if (!ok || !r->cache_key_action_root[0])
        printf("    zcc: build ok=%d keyed=%d miss=%s why=%s\n", ok ? 1 : 0,
               r->cache_key_action_root[0] ? 1 : 0, r->cache_key_miss,
               fx.why);
    return ok;
}

static void dp_zcc_restore(const struct dp_zcc_fx *z)
{
    if (z->had_path)
        (void)platform_environment_set("PATH", z->path0, 1);
    if (z->had_home)
        (void)platform_environment_set("HOME", z->home0, 1);
    else
        (void)dp_environment_unset("HOME");
    test_rm_rf_recursive(z->root);
    test_rm_rf_recursive(z->cache);
}

static bool dp_zcc_marker_size(const struct dp_zcc_fx *z, bool nonempty)
{
    char path[PATH_MAX];
    struct stat st;
    return snprintf(path, sizeof(path), "%s/build/fx-as-v2.ran", z->abs) <
               (int)sizeof(path) &&
           stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
           (nonempty ? st.st_size > 0 : st.st_size == 0);
}

/* Cold build with the v1 assembler, then the v2 swap: both keyed. */
[[maybe_unused]] static bool dp_zcc_swap(struct dp_zcc_fx *z,
                        struct zcl_devloop_hotswap_build_receipt *r1,
                        struct zcl_devloop_hotswap_build_receipt *r2)
{
    return dp_zcc_init(z) && dp_zcc_save(z, r1) &&
           r1->cache_key_action_root[0] && dp_zcc_marker_size(z, false) &&
           dp_zcc_write_as(z, true) &&
           dp_zcc_save(z, r2) && r2->cache_key_action_root[0];
}

/* The root moved, the object was rebuilt (not served), and the new
 * assembler is what ran. */
[[maybe_unused]] static bool dp_zcc_verdict(const struct dp_zcc_fx *z,
                           const struct zcl_devloop_hotswap_build_receipt *r1,
                           const struct zcl_devloop_hotswap_build_receipt *r2)
{
    bool moved = strcmp(r1->cache_key_action_root,
                        r2->cache_key_action_root) != 0;
    bool rebuilt = !r2->artifact_cache_hit && r2->compiler_processes > 0 &&
                   strcmp(r1->candidate_object_sha256,
                          r2->candidate_object_sha256) != 0;
    bool ran = dp_zcc_marker_size(z, true);
    bool ok = moved && rebuilt && ran;
    printf("    zcc: assembler swap under %s cc: root_moved=%s "
           "object_rebuilt=%s new_as_ran=%s object=%.12s->%.12s -> %s\n",
           z->zcc, moved ? "yes" : "NO", rebuilt ? "yes" : "NO",
           ran ? "yes" : "NO", r1->candidate_object_sha256,
           r2->candidate_object_sha256, ok ? "PASS" : "FAIL");
    return ok;
}

static bool run_hotswap_action_root_zcc_fixture(void)
{
    struct dp_zcc_fx z = {0};
    struct dp_ar_env env;
    struct zcl_devloop_hotswap_build_receipt r1 = {0};
    dp_ar_env_save(&env);
    if (!dp_zcc_paths(&z))
        return false;
    test_rm_rf_recursive(z.root);
    test_rm_rf_recursive(z.cache);
#if defined(__APPLE__)
    /* External assembly is not admitted by the action-root argv schema.
     * Clang's integrated assembler would never execute a PATH `as` swap,
     * so Darwin must refuse a keyed/cacheable claim for this mode. */
    bool ok = dp_zcc_init(&z) && dp_zcc_save(&z, &r1) &&
              !r1.artifact_cache_hit && !r1.cache_key_action_root[0] &&
              strcmp(r1.cache_key_miss, "argv_unrecognised") == 0 &&
              r1.compiler_processes > 0;
    printf("    zcc: Darwin external assembler keyed=%s miss=%s cache_hit=%s -> %s\n",
           r1.cache_key_action_root[0] ? "yes" : "no", r1.cache_key_miss,
           r1.artifact_cache_hit ? "yes" : "no", ok ? "PASS" : "FAIL");
#else
    struct zcl_devloop_hotswap_build_receipt r2 = {0};
    bool built = dp_zcc_swap(&z, &r1, &r2);
    bool ok = dp_zcc_verdict(&z, &r1, &r2) && built;
#endif
    dp_ar_env_restore(&env);
    dp_zcc_restore(&z);
    return ok;
}

/* ---- zcc hits across sessions and descriptor-path outputs --------------- */

#if defined(__linux__)
/* The Makefile-driven epoch publisher writes through /proc/self/fd/N/<obj>.o,
 * and every agent session reaches zcc with its own session, job and shell
 * bookkeeping variables. None of those can change an object, so none may be
 * in the key: a repeat compile must be a HIT. A compiler-visible variable
 * (CPATH) must still miss. */
static bool dp_zcc_env_compile(const char *zcc, const char *cache,
                               const char *log, const char *src,
                               const char *out, int salt, const char *cpath)
{
    pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        char value[64];
        snprintf(value, sizeof(value), "session-%d", salt);
        (void)setenv("ZCC_DIR", cache, 1);
        (void)setenv("ZCC_LOG", log, 1);
        (void)unsetenv("ZCC_VERIFIED");
        (void)unsetenv("ZCC_STRICT");
        (void)unsetenv("ZCC_DISABLE");
        (void)unsetenv("ZCC_AUDIT");
        (void)setenv("ONLY", value, 1);
        (void)setenv("MAKEOVERRIDES", value, 1);
        (void)setenv("CLAUDE_CODE_SESSION_ID", value, 1);
        (void)setenv("CLAUDE_PID", value, 1);
        (void)setenv("INVOCATION_ID", value, 1);
        (void)setenv("DEVBUILD_ACTIVE", value, 1);
        (void)setenv("CODEX_TOOL_CALL_ID", value, 1);
        if (salt == 1)
            (void)unsetenv("DEVBUILD_CLASS");
        else
            (void)setenv("DEVBUILD_CLASS", "normal", 1);
        (void)setenv("SSH_CONNECTION", value, 1);
        (void)setenv("XDG_SESSION_ID", value, 1);
        (void)setenv("MEMORY_PRESSURE_WATCH", value, 1);
        (void)setenv("SYSTEMD_EXEC_PID", value, 1);
        (void)setenv("MANAGERPID", value, 1);
        if (salt == 1)
            (void)unsetenv("ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL");
        else
            (void)setenv("ZCL_TEST_PUBLIC_GUEST_IMAGE_KERNEL", value, 1);
        (void)setenv("SHLVL", value, 1);
        (void)setenv("OLDPWD", value, 1);
        (void)setenv("_", value, 1);
        if (cpath)
            (void)setenv("CPATH", cpath, 1);
        else
            (void)unsetenv("CPATH");
        execl(zcc, zcc, "cc", "-std=c23", "-O1", "-c", "-o", out, src,
              (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static int dp_zcc_log_hits(const char *log)
{
    FILE *f = fopen(log, "r");
    char line[512];
    int hits = 0;
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
        if (strncmp(line, "HIT", 3) == 0)
            hits++;
    (void)fclose(f);
    return hits;
}

/* Two compiles of one TU; the second changes the session variables (and
 * CPATH when cpath2 is set). Returns the HIT count, or -1 on a setup error. */
static int dp_zcc_env_scenario(const char *zcc, const char *root,
                               const char *tag, bool via_fd,
                               const char *cpath2)
{
    char cache[PATH_MAX], log[PATH_MAX], src[PATH_MAX], outdir[PATH_MAX];
    char out[PATH_MAX];
    int dirfd = -1, hits = -1;
    if (snprintf(cache, sizeof(cache), "%s/%s-cache", root, tag) >=
            (int)sizeof(cache) ||
        snprintf(log, sizeof(log), "%s/%s.log", root, tag) >=
            (int)sizeof(log) ||
        snprintf(src, sizeof(src), "%s/t.c", root) >= (int)sizeof(src) ||
        snprintf(outdir, sizeof(outdir), "%s/%s-out", root, tag) >=
            (int)sizeof(outdir) ||
        platform_directory_create(outdir, 0700) != 0)
        return -1;
    if (via_fd) {
        dirfd = open(outdir, O_RDONLY | O_DIRECTORY);
        if (dirfd < 0 ||
            snprintf(out, sizeof(out), "/proc/self/fd/%d/t.o", dirfd) >=
                (int)sizeof(out)) {
            if (dirfd >= 0)
                (void)close(dirfd);
            return -1;
        }
    } else if (snprintf(out, sizeof(out), "%s/t.o", outdir) >=
               (int)sizeof(out)) {
        return -1;
    }
    if (dp_zcc_env_compile(zcc, cache, log, src, out, 1, NULL) &&
        dp_zcc_env_compile(zcc, cache, log, src, out, 2, cpath2))
        hits = dp_zcc_log_hits(log);
    if (dirfd >= 0)
        (void)close(dirfd);
    return hits;
}

/* PWD stays in the key. Compile once with PWD naming the cwd and once with
 * PWD unset: the second must be a miss, or serve bytes identical to a fresh
 * uncached compile under that same environment. */
static bool dp_zcc_pwd_compile(const char *zcc, const char *cache,
                               const char *log, const char *src,
                               const char *out, bool set_pwd, bool disable)
{
    pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        char cwd[PATH_MAX];
        (void)setenv("ZCC_DIR", cache, 1);
        (void)setenv("ZCC_LOG", log, 1);
        (void)unsetenv("ZCC_VERIFIED");
        if (disable)
            (void)setenv("ZCC_DISABLE", "1", 1);
        else
            (void)unsetenv("ZCC_DISABLE");
        if (set_pwd && getcwd(cwd, sizeof(cwd)))
            (void)setenv("PWD", cwd, 1);
        else
            (void)unsetenv("PWD");
        execl(zcc, zcc, "cc", "-std=c23", "-O1", "-c", "-o", out, src,
              (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool dp_zcc_same_bytes(const char *a, const char *b)
{
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    bool same = fa && fb;
    while (same) {
        int ca = fgetc(fa), cb = fgetc(fb);
        same = ca == cb;
        if (ca == EOF || cb == EOF)
            break;
    }
    if (fa)
        (void)fclose(fa);
    if (fb)
        (void)fclose(fb);
    return same;
}

static bool dp_zcc_pwd_scenario(const char *zcc, const char *root,
                                const char *src)
{
    char cache[PATH_MAX], log[PATH_MAX], warm[PATH_MAX], fresh[PATH_MAX];
    char fcache[PATH_MAX];
    bool paths =
        snprintf(cache, sizeof(cache), "%s/pwd-cache", root) < PATH_MAX &&
        snprintf(fcache, sizeof(fcache), "%s/pwd-fresh-cache", root) <
            PATH_MAX &&
        snprintf(log, sizeof(log), "%s/pwd.log", root) < PATH_MAX &&
        snprintf(warm, sizeof(warm), "%s/pwd-warm.o", root) < PATH_MAX &&
        snprintf(fresh, sizeof(fresh), "%s/pwd-fresh.o", root) < PATH_MAX;
    bool ok = paths &&
        dp_zcc_pwd_compile(zcc, cache, log, src, warm, true, false) &&
        dp_zcc_pwd_compile(zcc, cache, log, src, warm, false, false) &&
        dp_zcc_pwd_compile(zcc, fcache, log, src, fresh, false, true);
    bool same = ok && dp_zcc_same_bytes(warm, fresh);
    int hits = ok ? dp_zcc_log_hits(log) : -1;
    printf("    zcc env: PWD set then unset hits=%d object_matches_fresh=%d "
           "-> %s\n", hits, same ? 1 : 0, same ? "PASS" : "FAIL");
    return same;
}

/* The fixture driver checks the actual child environment, then executes
 * the real compiler. Prefix lookalikes remain compiler-visible and keyed. */
static void dp_zcc_call_env(bool normal, int control)
{
    (void)setenv("CODEX_TOOL_CALL_ID", normal ? "call-two" : "call-one", 1);
    (void)setenv("CODEX_TOOL_CALL_ID_EXTRA",
                 control == 1 ? "second" : "first", 1);
    (void)setenv("CODEX_SESSION_ID",
                 control == 2 ? "session-two" : "session-one", 1);
    (void)setenv("CODEX_THREAD_ID",
                 control == 3 ? "thread-two" : "thread-one", 1);
}

static bool dp_zcc_class_compile(const char *zcc, const char *root,
                                  bool normal, const char *prefix, int control)
{
    pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        if (chdir(root) != 0)
            _exit(126);
        (void)setenv("ZCC_DIR", "cache", 1);
        (void)setenv("ZCC_LOG", "class.log", 1);
        (void)unsetenv("ZCC_DISABLE");
        (void)unsetenv("ZCC_VERIFIED");
        (void)unsetenv("ZCC_STRICT");
        (void)unsetenv("ZCC_AUDIT");
        if (normal)
            (void)setenv("DEVBUILD_CLASS", "normal", 1);
        else
            (void)unsetenv("DEVBUILD_CLASS");
        (void)setenv("DEVBUILD_CLASS_EXTRA", prefix, 1);
        dp_zcc_call_env(normal, control);
        execl(zcc, zcc, "./cc", "-std=c23", "-O1", "-MMD", "-MF",
              "class.d", "-MT", "class.o", "-c", "t.c", "-o", "class.o",
              (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool dp_zcc_class_paths(const char *root, char paths[6][PATH_MAX])
{
    static const char *const names[] = {
        "cc", "class.log", "class.o", "class.d", "saved.o", "saved.d"
    };
    for (size_t i = 0; i < 6; i++)
        if (snprintf(paths[i], PATH_MAX, "%s/%s", root, names[i]) >= PATH_MAX)
            return false;
    return dp_mk_write(root, "cc",
        "#!/bin/sh\n"
        "test \"${DEVBUILD_CLASS+x}\" != x || exit 91\n"
        "if test \"${CODEX_TOOL_CALL_ID+x}\" = x; then\n"
        "  echo 'zcc fixture: CODEX_TOOL_CALL_ID leaked to compiler' >&2\n"
        "  exit 93\n"
        "fi\n"
        "case $DEVBUILD_CLASS_EXTRA in first|second) ;; *) exit 92 ;; esac\n"
        "case $CODEX_TOOL_CALL_ID_EXTRA in first|second) ;; *) exit 94 ;; esac\n"
        "case $CODEX_SESSION_ID in session-one|session-two) ;; *) exit 95 ;; esac\n"
        "case $CODEX_THREAD_ID in thread-one|thread-two) ;; *) exit 96 ;; esac\n"
        "exec cc \"$@\"\n") && chmod(paths[0], 0700) == 0;
}

static bool dp_zcc_bound_controls(const char *zcc, const char *root,
                                   const char *log, int hits)
{
    static const char *const labels[] = {
        "DEVBUILD_CLASS_EXTRA", "CODEX_TOOL_CALL_ID_EXTRA",
        "CODEX_SESSION_ID", "CODEX_THREAD_ID"
    };
    for (int i = 0; i < 4; i++) {
        bool miss = dp_zcc_class_compile(zcc, root, true,
                                         i == 0 ? "second" : "first", i) &&
                    dp_zcc_log_hits(log) == hits;
        printf("    zcc env: %s visible and key-bound -> %s\n",
               labels[i], miss ? "PASS" : "FAIL");
        if (!miss)
            return false;
    }
    return true;
}

static bool dp_zcc_class_scenario(const char *zcc, const char *root)
{
    char p[6][PATH_MAX];
    bool ok = dp_zcc_class_paths(root, p) &&
        dp_zcc_class_compile(zcc, root, false, "first", 0) &&
        dp_hf_copy_file(p[2], p[4]) && dp_hf_copy_file(p[3], p[5]) &&
        dp_zcc_class_compile(zcc, root, true, "first", 0);
    int hits = ok ? dp_zcc_log_hits(p[1]) : -1;
    bool same = ok && dp_zcc_same_bytes(p[2], p[4]) &&
                dp_zcc_same_bytes(p[3], p[5]);
    bool prefix_miss = same && dp_zcc_bound_controls(zcc, root, p[1], hits);
    printf("    zcc class: absent->normal hits=%d equal_object_dep=%d "
           "prefix_miss=%d (want 1 1 1)\n", hits, same, prefix_miss);
    return hits == 1 && same && prefix_miss;
}

static bool dp_zcc_env_paths(char zcc[PATH_MAX], char root[PATH_MAX],
                             char src[PATH_MAX])
{
    char cwd[PATH_MAX];
    return getcwd(cwd, sizeof(cwd)) &&
           snprintf(zcc, PATH_MAX, "%s/build/bin/zcc", cwd) < PATH_MAX &&
           snprintf(root, PATH_MAX, "%s/test-tmp/zcc_env_hit_%ld", cwd,
                    (long)getpid()) < PATH_MAX &&
           snprintf(src, PATH_MAX, "%s/t.c", root) < PATH_MAX;
}

static bool dp_zcc_env_source(const char *root, const char *src)
{
    (void)platform_directory_create("test-tmp", 0700);
    if (platform_directory_create(root, 0700) != 0)
        return false;
    FILE *f = fopen(src, "w");
    if (!f)
        return false;
    bool wrote = fputs("int zcc_env_hit(void) { return 7; }\n", f) >= 0;
    return fclose(f) == 0 && wrote;
}
#endif

static bool run_zcc_session_env_hit_fixture(void)
{
#if defined(__linux__)
    char zcc[PATH_MAX], root[PATH_MAX], src[PATH_MAX];
    if (!dp_zcc_env_paths(zcc, root, src))
        return false;
    if (access(zcc, X_OK) != 0) {
        printf("    zcc env: no %s -> FAIL\n", zcc);
        return false;
    }
    test_rm_rf_recursive(root);
    if (!dp_zcc_env_source(root, src))
        return false;
    int plain = dp_zcc_env_scenario(zcc, root, "plain", false, NULL);
    int desc = dp_zcc_env_scenario(zcc, root, "fd", true, NULL);
    int cpath = dp_zcc_env_scenario(zcc, root, "cpath", false,
                                    "/nonexistent-zcc-include");
    bool child_ok = dp_zcc_class_scenario(zcc, root);
    bool ok = plain == 1 && desc == 1 && cpath == 0 &&
              dp_zcc_pwd_scenario(zcc, root, src) && child_ok;
    printf("    zcc env: repeat compile hits plain=%d descriptor=%d "
           "compiler-visible-change=%d (want 1 1 0) -> %s\n",
           plain, desc, cpath, ok ? "PASS" : "FAIL");
    test_rm_rf_recursive(root);
    return ok;
#else
    return true;
#endif
}

static FILE *dp_unity_fixture(void)
{
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "hotswap-unity");
    if (fd < 0)
        return NULL;
    FILE *stream = fdopen(fd, "w+b");
    if (!stream)
        (void)close(fd);
    if (unlink(path) != 0) {
        if (stream)
            (void)fclose(stream);
        return NULL;
    }
    return stream;
}

static bool dp_unity_output_matches(FILE *f, size_t includes)
{
    const char line[] = "#include \"./tools/jsonq.c\"\n";
    const char owner[] = "#include \"./tools/sqlq.c\"\n";
    char actual[sizeof(line) + sizeof(owner)];
    if (fseek(f, 0, SEEK_SET) != 0)
        return false;
    for (size_t i = 0; i < includes; i++) {
        const char *expected = i + 1 == includes ? owner : line;
        if (!fgets(actual, sizeof(actual), f) || strcmp(actual, expected) != 0)
            return false;
    }
    return fgetc(f) == EOF && !ferror(f);
}

static bool dp_unity_text_result(const char *members, bool accepted,
                                size_t includes)
{
    FILE *f = dp_unity_fixture();
    if (!f)
        return false;
    bool parsed = zcl_devloop_hotswap_unity_members(
        f, ".", members, "tools/sqlq.c");
    bool matched = dp_unity_output_matches(f, includes);
    int closed = fclose(f);
    return closed == 0 && parsed == accepted && matched;
}

static bool dp_unity_member_extent(size_t count, bool accepted)
{
    /* Every token resolves to a regular C source; repeats are legal. */
    const char member[] = "tools/jsonq.c ";
    char members[2048] = {0};
    if (count > (sizeof(members) - 1) / (sizeof(member) - 1))
        return false;
    for (size_t i = 0; i < count; i++)
        memcpy(members + i * (sizeof(member) - 1), member, sizeof(member) - 1);
    return dp_unity_text_result(members, accepted, accepted ? count + 1 : 0);
}

static bool dp_unity_byte_extent(size_t length, bool accepted)
{
    const char member[] = "tools/jsonq.c";
    char members[2049];
    if (length < sizeof(member) - 1 || length >= sizeof(members))
        return false;
    memset(members, ' ', length);
    memcpy(members, member, sizeof(member) - 1);
    members[length] = '\0';
    return dp_unity_text_result(members, accepted, accepted ? 2 : 0);
}

static bool dp_unity_long_refused(void)
{
    const char member[] = "tools/jsonq.c";
    char members[2048 + sizeof(member)];
    memset(members, ' ', sizeof(members));
    memcpy(members, member, sizeof(member) - 1);
    memcpy(members + 2048, member, sizeof(member));
    return dp_unity_text_result(members, false, 0);
}

static int test_hotswap_unity_extent(void)
{
    int failures = 0;
    TEST("hotswap unity: no silent member or byte truncation") {
        ASSERT(dp_unity_text_result("", false, 0));
        ASSERT(dp_unity_text_result(" \t\r\n", false, 0));
        ASSERT(dp_unity_member_extent(1, true));
        ASSERT(dp_unity_member_extent(63, true));
        ASSERT(dp_unity_member_extent(64, false));
        ASSERT(dp_unity_byte_extent(2047, true));
        ASSERT(dp_unity_byte_extent(2048, false));
        ASSERT(dp_unity_long_refused());
        PASS();
    } _test_next:;
    return failures;
}

static int test_hotswap_artifact_cache(void)
{
    int failures = 0;
    TEST("dev platform: resident artifacts are exact-input cached across edits and worktrees") {
        ASSERT(run_hotswap_artifact_cache_fixture());
        /* The key binds the action root: include topology, flag and
         * compiler changes miss; exact reverts and a second worktree hit. */
        ASSERT(run_hotswap_action_root_key_fixture());
        /* A real zcc in the driver command never serves a keyed compile:
         * a new assembler moves the root and rebuilds the object. */
        ASSERT(run_hotswap_action_root_zcc_fixture());
        /* A repeat compile is a HIT despite per-session environment. */
        ASSERT(run_zcc_session_env_hit_fixture());
        PASS();
    } _test_next:;
    return failures;
}

static int test_hotswap_probe_source(void)
{
    int failures = 0;
    TEST("dev platform: hotswap probe takes one of so_path or source_tu and refuses a failed build with the compiler output") {
        ASSERT(dp_probe_select_fixture());
        ASSERT(dp_probe_build_fixture());
        ASSERT(dp_probe_e2e_fixture());
        PASS();
    } _test_next:;
    return failures;
}

/* Parse a keyed, unsigned decimal without accepting signs or overflow. */
static bool dp_probe_log_number(const char *start, const char *key,
                                const char **end)
{
    size_t key_len = strlen(key);
    if (strncmp(start, key, key_len) != 0)
        return false;
    const char *digits = start + key_len;
    size_t len = strspn(digits, "0123456789");
    if (!len)
        return false;
    errno = 0;
    char *after;
    (void)strtoull(digits, &after, 10);
    if (errno == ERANGE || after != digits + len)
        return false;
    *end = after;
    return true;
}

static int test_hotswap_probe_build_failure_log(void)
{
    int failures = 0;
    char log[1024] = {0};
    const char *timing, *end;
    TEST("dev platform: hotswap probe reports a single-line build failure") {
        ASSERT(dp_probe_failure_capture_fixture(log, sizeof(log)));
        ASSERT(strstr(log, "dev_platform: hotswap probe build step 'case_builds' failed: "
                           "stage=build error=resident module compile failed: "
                           "probe compiler failure second line ") == log);
        timing = strstr(log, " compile_us=");
        ASSERT(timing != NULL);
        ASSERT(dp_probe_log_number(timing, " compile_us=", &end));
        ASSERT(strncmp(end, " link_us=0", strlen(" link_us=0")) == 0);
        end += strlen(" link_us=0");
        ASSERT(strncmp(end, " artifact_len=0", strlen(" artifact_len=0")) == 0);
        end += strlen(" artifact_len=0");
        ASSERT(strcmp(end, " source_tu=" DP_PROBE_SERVICE "\n") == 0);
        ASSERT(strchr(log, '\n') == log + strlen(log) - 1);
        ASSERT(strchr(log, '\r') == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* Mirror the catalog's exact selection, then split only the declared
 * integration-only groups. This fixture must assert the complete selected
 * set even when the owner group acquires new registered shards. */
static bool dp_expected_proof_groups(
    const struct zcl_devloop_plan *plan,
    char full[4096], char immediate[4096], char deferred[4096],
    uint32_t *total, uint32_t *now, uint32_t *later)
{
    const char *ids[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS];
    size_t id_count = 0;
    for (size_t i = 0; i < plan->path_groups_len; i++)
        ids[id_count++] = plan->path_groups[i];
    for (size_t i = 0; i < plan->closure_groups_len; i++)
        ids[id_count++] = plan->closure_groups[i];
    char selected[64][ZCL_TEST_GROUP_FULL_MAX];
    bool truncated = false;
    size_t count = zcl_test_group_expand_plan(
        ids, id_count, selected, 64, &truncated);
    if (count == SIZE_MAX || count == 0 || truncated)
        return false;
    full[0] = immediate[0] = deferred[0] = 0;
    *total = *now = *later = 0;
    for (size_t i = 0; i < count; i++) {
        bool integration = zcl_test_group_is_integration_only(selected[i]);
        char *tier = integration ? deferred : immediate;
        size_t full_used = strlen(full), tier_used = strlen(tier);
        int a = snprintf(full + full_used, 4096 - full_used, "%s%s",
                         full_used ? "," : "", selected[i]);
        int b = snprintf(tier + tier_used, 4096 - tier_used, "%s%s",
                         tier_used ? "," : "", selected[i]);
        if (a <= 0 || (size_t)a >= 4096 - full_used ||
            b <= 0 || (size_t)b >= 4096 - tier_used)
            return false;
        (*total)++;
        if (integration) (*later)++;
        else (*now)++;
    }
    return *now <= 32;
}

static uint32_t dp_restart_complete_links(uint32_t attempted)
{
#if defined(__APPLE__)
    return attempted;
#else
    (void)attempted;
    return 0;
#endif
}

static bool dp_restart_first_receipt_ok(
    const struct zcl_devloop_restart_build_receipt *receipt)
{
    return receipt->candidate_probe_passed &&
           receipt->changed_sources == 1 &&
           !receipt->artifact_cache_hit &&
           receipt->compiler_processes == 2 &&
           receipt->linker_processes == 1 &&
           receipt->complete_graph_linker_processes == dp_restart_complete_links(receipt->linker_processes) &&
           receipt->probe_processes == 1 &&
           receipt->source_guard_captures == 2;
}

static bool dp_restart_first_identity_ok(
    const struct zcl_devloop_restart_build_receipt *receipt)
{
    return receipt->compile_startup_us > 0 &&
           receipt->compile_body_us > 0 &&
           receipt->link_startup_us > 0 &&
           receipt->link_body_us > 0 &&
           receipt->probe_startup_us > 0 &&
           receipt->probe_body_us > 0 &&
           strcmp(receipt->probe, "discover.help") == 0 &&
           receipt->source_identity_overlay &&
           strlen(receipt->source_cas_sha3) == 64 &&
           strlen(receipt->artifact_sha256) == 64 &&
           strlen(receipt->artifact_cache_key) == 64;
}

/* A candidate that runs the complete path floor of a closure too wide to
 * enumerate reports exactly that: group_count of groups_selected, bounded
 * deferral, no complete proof, and the executed bytes by hash and inode. */
static bool dp_partial_receipt_shaped(
    const struct zcl_devloop_restart_proof_receipt *proof)
{
    bool counted = proof->groups_selected == zcl_test_group_catalog_count() &&
        proof->group_count > 0 && proof->group_count <= 32 &&
        proof->deferred_group_count ==
            proof->groups_selected - proof->group_count &&
        proof->deferred_groups[0] == 0 &&
        proof->deferred_groups_sha256[0] == 0;
    bool floor_only = strstr(proof->groups, "test_dev_platform") &&
        !strstr(proof->groups, "test_wallet");
    bool bound = strlen(proof->artifact_sha256) == 64 &&
        proof->artifact_ino != 0;
    return counted && floor_only && bound;
}

static bool dp_restart_partial_floor_ok(const char *root,
                                        const char *const *changed,
                                        const struct zcl_devloop_plan *plan,
                                        char *why, size_t why_len)
{
    struct zcl_devloop_plan universal = *plan;
    universal.closure_universal = true;
    struct zcl_devloop_restart_proof_receipt proof = {0};
    struct zcl_devloop_process_result process = {0};
    bool ok = zcl_devloop_restart_prove_immediate(
        root, changed, 1, &universal, &proof, &process, why, why_len);
    bool shaped = ok && proof.immediate_proof_complete &&
        !proof.proof_complete && proof.bounded_proof_deferred &&
        dp_partial_receipt_shaped(&proof);
    if (!shaped)
        fprintf(stderr, "partial floor: ok=%d bounded=%d run=%u selected=%u "
                "deferred=%u\n", ok, proof.bounded_proof_deferred,
                proof.group_count, proof.groups_selected,
                proof.deferred_group_count);
    return shaped;
}

struct dp_probe_watch {
    char marker[PATH_MAX];
    char source[PATH_MAX];
};

/* The watcher's poll: new filesystem activity arrives once the focused probe
 * is running. A supersede poll also writes the newer save first. */
static bool dp_probe_cancel_poll(void *opaque)
{
    const struct dp_probe_watch *watch = opaque;
    if (access(watch->marker, F_OK) != 0)
        return false;
    if (watch->source[0]) {
        FILE *f = fopen(watch->source, "w");
        if (f) {
            (void)fputs("int restart_fixture(void) { return 13; }\n", f);
            (void)fclose(f);
        }
    }
    return true;
}

static bool dp_pid_gone(long pid)
{
    for (int i = 0; i < 300; i++) {
        if (kill((pid_t)pid, 0) != 0 && errno == ESRCH)
            return true;
        struct timespec pause = { .tv_sec = 0, .tv_nsec = 10000000L };
        (void)nanosleep(&pause, NULL); /* real-clock: init reaps a killed session member asynchronously; the kernel offers no fake-clock seam */
    }
    return false;
}

/* Every process the probe started — the candidate, its hook, and the hook's
 * own background child — is gone once the cancelled probe returns. */
static bool dp_probe_left_no_children(const char *marker)
{
    FILE *f = fopen(marker, "r");
    long hook = 0, child = 0;
    bool read = f && fscanf(f, "%ld %ld", &hook, &child) == 2;
    if (f) (void)fclose(f);
    bool gone = read && hook > 1 && child > 1 && dp_pid_gone(hook) &&
        dp_pid_gone(child);
    if (!gone)
        fprintf(stderr, "probe children: read=%d hook=%ld child=%ld\n",
                read, hook, child);
    return gone;
}

/* hook and marker are absolute; an empty dir keeps dp_mk_write from
 * prefixing them. */
static bool dp_probe_hook_write(const char *hook, const char *marker)
{
    char body[PATH_MAX * 2 + 256];
    int n = snprintf(body, sizeof(body),
                     "#!/usr/bin/env bash\n"
                     "sleep 30 &\n"
                     "printf '%%s %%s\\n' \"$$\" \"$!\" >'%s.tmp'\n"
                     "mv '%s.tmp' '%s'\n"
                     "wait\n", marker, marker, marker);
    return n > 0 && n < (int)sizeof(body) && dp_mk_write("", hook, body) &&
        chmod(hook, 0700) == 0;
}

static bool dp_probe_setup(const char *root, bool supersede,
                           char hook[PATH_MAX], struct dp_probe_watch *watch)
{
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(hook, PATH_MAX, "%s/test-tmp/dev_restart_probe_hook_%ld.sh",
                 cwd, (long)getpid()) >= PATH_MAX ||
        snprintf(watch->marker, sizeof(watch->marker),
                 "%s/test-tmp/dev_restart_probe_pids_%ld", cwd,
                 (long)getpid()) >= (int)sizeof(watch->marker))
        return false;
    if (supersede &&
        snprintf(watch->source, sizeof(watch->source),
                 "%s/%s/tools/dev/restart_fixture.c", cwd, root) >=
            (int)sizeof(watch->source))
        return false;
    (void)unlink(watch->marker);
    return dp_probe_hook_write(hook, watch->marker) &&
        platform_environment_set("ZCL_DEVLOOP_TEST_PROBE_HOOK", hook, 1) == 0;
}

/* Stop (or a newer save) mid-probe: the bounded probe is cancelled, never
 * reported, and reaps every descendant. */
static bool dp_restart_probe_cancel_ok(const char *root,
                                       const char *const *changed,
                                       const struct zcl_devloop_plan *plan,
                                       bool supersede, char *why,
                                       size_t why_len)
{
    char hook[PATH_MAX];
    struct dp_probe_watch watch = {0};
    if (!dp_probe_setup(root, supersede, hook, &watch))
        return false;
    struct zcl_devloop_restart_proof_receipt proof = {0};
    struct zcl_devloop_process_result process = {0};
    zcl_devloop_process_cancel_poll_set(dp_probe_cancel_poll, &watch);
    int64_t started = platform_time_monotonic_us();
    bool ran = zcl_devloop_restart_prove_immediate(
        root, changed, 1, plan, &proof, &process, why, why_len);
    int64_t elapsed_ms = (platform_time_monotonic_us() - started) / 1000;
    zcl_devloop_process_cancel_poll_clear();
    zcl_devloop_process_cancel_clear();
    (void)dp_environment_unset("ZCL_DEVLOOP_TEST_PROBE_HOOK");
    bool ok = !ran && process.cancelled && !proof.immediate_proof_complete &&
        !proof.proof_complete && elapsed_ms < 20000 &&
        dp_probe_left_no_children(watch.marker);
    if (!ok)
        fprintf(stderr, "probe cancel: ran=%d cancelled=%d elapsed=%lldms\n",
                ran, process.cancelled, (long long)elapsed_ms);
    (void)unlink(watch.marker);
    (void)unlink(hook);
    if (ok && supersede)
        ok = dp_mk_write(root, "tools/dev/restart_fixture.c",
                         "int restart_fixture(void) { return 7; }\n");
    return ok;
}

/* A focused verdict names the bytes it ran and claims no receipt authority. */
static bool dp_focused_event_bound(const struct json_value *doc,
                                   const char *want_phase)
{
    const char *bytes = json_get_str(json_get(doc, "probe_candidate_sha256"));
    const struct json_value *authority = json_get(doc, "receipt_authority");
    const char *scope = json_get_str(json_get(doc, "focused_scope"));
    int64_t run = json_get_int(json_get(doc, "groups_run"));
    int64_t immediate =
        json_get_int(json_get(doc, "groups_immediate_selected"));
    bool partial = strcmp(want_phase, "FOCUSED_PARTIAL") == 0;
    bool scoped = scope &&
        strcmp(scope, partial ? "partial" : "complete") == 0 &&
        run > 0 && (partial ? run < immediate : run == immediate);
    return bytes && strlen(bytes) == 64 && authority &&
        !json_get_bool(authority) && scoped;
}

static bool dp_restart_event_phase(const char *root, int event, int want,
                                   const char *want_phase)
{
    static char verdict[16384];
    size_t n = read_native_cycle(root, verdict, sizeof(verdict));
    struct json_value doc = {0};
    bool parsed = n > 0 && json_read(&doc, verdict, n);
    const char *phase = parsed ? json_get_str(json_get(&doc, "phase")) : NULL;
    bool focused = strncmp(want_phase, "FOCUSED_", 8) == 0;
    bool ok = event == want && phase && strcmp(phase, want_phase) == 0 &&
        !json_get_bool(json_get(&doc, "proof_complete")) &&
        !json_get_bool(json_get(&doc, "runtime_published")) &&
        (!focused || strcmp(want_phase, "FOCUSED_RED") == 0 ||
         dp_focused_event_bound(&doc, want_phase));
    if (!ok)
        fprintf(stderr, "restart event: event=%d phase=%s (want %d %s): %s\n",
                event, phase ? phase : "(none)", want, want_phase,
                parsed ? verdict : "(no verdict)");
    json_free(&doc);
    return ok;
}

/* Through the watcher's restart entry: a clean save earns its focused
 * verdict and still hands the conservative proof to the watcher; a save that
 * lands while the probe runs leaves no verdict for the obsolete epoch. */
/* One restart event whose probe runs `line` (a shell command) mid-run. */
static int dp_restart_event_with_hook(const char *root,
                                      const char *const *changed,
                                      const char *line)
{
    char cwd[PATH_MAX], hook[PATH_MAX], body[PATH_MAX * 2 + 128];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(hook, sizeof(hook), "%s/test-tmp/dev_restart_edit_hook_%ld.sh",
                 cwd, (long)getpid()) >= (int)sizeof(hook))
        return ZCL_DEVLOOP_RESTART_EVENT_ERROR;
    int n = snprintf(body, sizeof(body), "#!/usr/bin/env bash\ncd '%s/%s'\n%s\n",
                     cwd, root, line);
    if (n <= 0 || n >= (int)sizeof(body) || !dp_mk_write("", hook, body) ||
        chmod(hook, 0700) != 0 ||
        platform_environment_set("ZCL_DEVLOOP_TEST_PROBE_HOOK", hook, 1) != 0)
        return ZCL_DEVLOOP_RESTART_EVENT_ERROR;
    int event = zcl_devloop_restart_event(root, changed, 1,
                                          ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
    (void)dp_environment_unset("ZCL_DEVLOOP_TEST_PROBE_HOOK");
    (void)unlink(hook);
    zcl_devloop_process_cancel_clear();
    return event;
}

static const char *const k_dp_wide_callers[] = {
    "tools/command/native_dev_command.c",
    "tools/dev/devloop_hotswap_build.c",
    "contexts/commons/services/src/zcode_lane_service.c",
    "contexts/commons/services/src/package_lifecycle_store.c",
    "contexts/commons/controllers/src/metaverse_site_controller.c",
    "tools/command/native_zcode_task_transport_command.c",
    "engine/composition/src/boot_msg_callbacks.c",
    "contexts/market/controllers/src/shop_native_fulfill.c",
};

/* Reverse callers owned by wide proof rules push the immediate selection
 * past the resident bound: the event runs only the path floor and says so. */
static bool dp_restart_event_partial_ok(const char *root,
                                        const char *const *changed)
{
    size_t count = sizeof(k_dp_wide_callers) / sizeof(k_dp_wide_callers[0]);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++)
        ok = dp_mk_write(root, k_dp_wide_callers[i],
                         "int restart_fixture(void);\n"
                         "int wide_caller(void) { return restart_fixture(); }\n");
    int event = ok ? zcl_devloop_restart_event(
        root, changed, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY)
                   : ZCL_DEVLOOP_RESTART_EVENT_ERROR;
    ok = ok && dp_restart_event_phase(root, event,
                                      ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING,
                                      "FOCUSED_PARTIAL");
    for (size_t i = 0; i < count; i++) {
        char path[PATH_MAX];
        if (snprintf(path, sizeof(path), "%s/%s", root, k_dp_wide_callers[i]) <
            (int)sizeof(path))
            (void)unlink(path);
    }
    /* The callers are gone; drop the index that still names them. */
    char index_dir[PATH_MAX];
    if (snprintf(index_dir, sizeof(index_dir), "%s/.codeindex", root) <
        (int)sizeof(index_dir))
        test_rm_rf_recursive(index_dir);
    return ok;
}

/* Through the watcher's restart entry: a wide save earns FOCUSED_PARTIAL, a
 * clean save FOCUSED_GREEN, both handing the conservative proof on; a save
 * during the probe terminates the epoch SUPERSEDED; a snapshot that cannot
 * be retaken leaves the epoch to the conservative proof. */
static bool dp_restart_event_verdicts_ok(const char *root,
                                         const char *const *changed)
{
    /* An earlier stage left restart_second.c owning .init_array; the
     * resident still links that overlay, so restore it first. */
    if (!dp_mk_write(root, "tools/dev/restart_second.c",
                     "int restart_second(void) { return 8; }\n"))
        return false;
    /* Every ending is checked even after a miss, so one run names them all. */
    bool partial = dp_restart_event_partial_ok(root, changed);
    int event = zcl_devloop_restart_event(root, changed, 1,
                                          ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
    bool green = dp_restart_event_phase(
        root, event, ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING, "FOCUSED_GREEN");
    event = dp_restart_event_with_hook(
        root, changed,
        "printf 'int restart_fixture(void) { return 13; }\\n' "
        ">tools/dev/restart_fixture.c");
    bool superseded = dp_restart_event_phase(
        root, event, ZCL_DEVLOOP_RESTART_EVENT_CANCELLED, "SUPERSEDED");
    bool reset = dp_mk_write(root, "tools/dev/restart_fixture.c",
                             "int restart_fixture(void) { return 7; }\n");
    event = dp_restart_event_with_hook(root, changed,
                                       "chmod 000 tools/dev/restart_second.c");
    char second[PATH_MAX];
    bool restored = snprintf(second, sizeof(second),
                             "%s/tools/dev/restart_second.c", root) <
                        (int)sizeof(second) &&
                    chmod(second, 0644) == 0;
    bool unjudged = dp_restart_event_phase(
        root, event, ZCL_DEVLOOP_RESTART_EVENT_FALLBACK_PENDING,
        "PROOF_PENDING");
    return partial && green && superseded && reset && unjudged && restored;
}

/* Fake epoch lanes: the shell and service handlers are scripted, and the
 * restart lane is either scripted or the real resident lane. */
struct dp_epoch_lane_log {
    int hotswap_result;
    int service_result;
    int restart_result;
    bool restart_complete;
    unsigned service_calls;
    unsigned restart_calls;
    char restart_files[4][ZCL_DEVLOOP_PATH_MAX];
    size_t restart_count;
};
static struct dp_epoch_lane_log g_dp_lanes;

static int dp_lane_hotfork(const char *root, const char *const *files,
                           size_t count, enum zcl_devloop_publish_mode mode)
{
    (void)root; (void)files; (void)count; (void)mode;
    return 0;
}

static int dp_lane_hotswap(const char *root, const char *const *files,
                           size_t count, enum zcl_devloop_publish_mode mode)
{
    (void)root; (void)files; (void)count; (void)mode;
    return g_dp_lanes.hotswap_result;
}

static int dp_lane_service(const char *root, const char *const *files,
                           size_t count)
{
    (void)root; (void)files; (void)count;
    g_dp_lanes.service_calls++;
    return g_dp_lanes.service_result;
}

static void dp_lane_record(const char *const *files, size_t count)
{
    g_dp_lanes.restart_calls++;
    g_dp_lanes.restart_count = count;
    for (size_t i = 0; i < count && i < 4; i++)
        (void)snprintf(g_dp_lanes.restart_files[i],
                       sizeof(g_dp_lanes.restart_files[i]), "%s", files[i]);
}

static int dp_lane_restart(const char *root, const char *const *files,
                           size_t count, enum zcl_devloop_publish_mode mode,
                           bool *focused_complete)
{
    (void)root; (void)mode;
    dp_lane_record(files, count);
    *focused_complete = g_dp_lanes.restart_complete;
    return g_dp_lanes.restart_result;
}

/* The real resident lane, recording the scope it was handed. */
static int dp_lane_restart_real(const char *root, const char *const *files,
                                size_t count,
                                enum zcl_devloop_publish_mode mode,
                                bool *focused_complete)
{
    dp_lane_record(files, count);
    return zcl_devloop_restart_event_proving(root, files, count, mode,
                                             focused_complete);
}

static const struct zcl_devloop_epoch_lanes k_dp_fake_lanes = {
    .hotfork = dp_lane_hotfork, .hotswap = dp_lane_hotswap,
    .service_contract = dp_lane_service, .restart = dp_lane_restart,
};

static const struct zcl_devloop_epoch_lanes k_dp_shell_real_lanes = {
    .hotfork = dp_lane_hotfork, .hotswap = dp_lane_hotswap,
    .service_contract = dp_lane_service, .restart = dp_lane_restart_real,
};

/* One scripted static-shell epoch; true when the restart lane saw exactly
 * `want` (in order) and the complete proof inherits that same scope. */
static bool dp_shell_epoch_scope(struct zcl_devloop_restart_source_set *set,
                                 const char *edited, bool complete,
                                 const char *const *want, size_t want_count)
{
    struct zcl_devloop_epoch_proof proof;
    const char *files[] = { edited };
    unsigned calls = g_dp_lanes.restart_calls;
    g_dp_lanes.restart_complete = complete;
    int fast = zcl_devloop_epoch_reflex(
        "fixture-root", files, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY, set,
        &k_dp_fake_lanes, &proof);
    bool ok = fast == ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING &&
        g_dp_lanes.restart_calls == calls + 1 &&
        g_dp_lanes.restart_count == want_count && proof.count == want_count;
    for (size_t i = 0; ok && i < want_count; i++)
        ok = strcmp(g_dp_lanes.restart_files[i], want[i]) == 0 &&
            strcmp(proof.files[i], want[i]) == 0;
    if (!ok)
        fprintf(stderr, "shell epoch %s: fast=%d calls=%u scope=%zu first=%s "
                "(want %zu %s)\n", edited, fast, g_dp_lanes.restart_calls,
                g_dp_lanes.restart_count, g_dp_lanes.restart_files[0],
                want_count, want_count ? want[0] : "");
    return ok;
}

static int test_shell_compiled_epoch_scope(void)
{
    int failures = 0;
    static const char one[] = "tools/dev/shell_owner_one.c";
    static const char two[] = "tools/dev/shell_owner_two.c";
    TEST("dev platform: a static-shell verdict covers exactly its unproven sources") {
        struct zcl_devloop_restart_source_set set = {0};
        memset(&g_dp_lanes, 0, sizeof(g_dp_lanes));
        g_dp_lanes.hotswap_result = ZCL_DEVLOOP_RESTART_EVENT_SHELL_COMPILED;
        g_dp_lanes.service_result = 1;
        g_dp_lanes.restart_result = ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING;
        /* COMPILE_ONLY is not the last reply: the restart lane runs the
         * edited owner and the service-contract handler never decides. */
        const char *only_one[] = { one };
        ASSERT(dp_shell_epoch_scope(&set, one, true, only_one, 1));
        ASSERT(g_dp_lanes.service_calls == 0);
        /* The first owner was proven, so the second verdict is scoped to
         * the second owner alone. */
        const char *only_two[] = { two };
        ASSERT(dp_shell_epoch_scope(&set, two, true, only_two, 1));
        /* A partial verdict proves nothing: that owner stays in every later
         * shell verdict until a FOCUSED_GREEN executes it. */
        ASSERT(dp_shell_epoch_scope(&set, one, false, only_one, 1));
        const char *both[] = { one, two };
        ASSERT(dp_shell_epoch_scope(&set, two, true, both, 2));
        ASSERT(set.proven[0] && set.proven[1]);
        /* The restart lane declines: the old PROOF_PENDING, never a service
         * contract decision, and the declined owner stays unproven. */
        g_dp_lanes.restart_result = 0;
        ASSERT(dp_shell_epoch_scope(&set, one, true, only_one, 1));
        ASSERT(g_dp_lanes.service_calls == 0 && !set.proven[0]);
        g_dp_lanes.restart_result = ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING;
        /* A set that overflowed could hide an unproven save: no narrower
         * focused run, only the conservative PROOF_PENDING. */
        struct zcl_devloop_restart_source_set lost = set;
        lost.overflow = true;
        struct zcl_devloop_epoch_proof proof;
        const char *files[] = { two };
        unsigned calls = g_dp_lanes.restart_calls;
        ASSERT(zcl_devloop_epoch_reflex(
                   "fixture-root", files, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY,
                   &lost, &k_dp_fake_lanes, &proof) ==
               ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING);
        ASSERT(g_dp_lanes.restart_calls == calls && proof.count == 1 &&
               strcmp(proof.files[0], two) == 0);
        /* An ordinary restart epoch keeps the whole accumulated union. */
        g_dp_lanes.hotswap_result = 0;
        g_dp_lanes.service_result = 0;
        ASSERT(zcl_devloop_epoch_reflex(
                   "fixture-root", files, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY,
                   &set, &k_dp_fake_lanes, &proof) ==
               ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING);
        ASSERT(g_dp_lanes.service_calls == 1 && g_dp_lanes.restart_count == 2 &&
               proof.count == 2);
        PASS();
    } _test_next:;
    return failures;
}

static int test_shell_compiled_epoch_scope_header_invalidation(void)
{
    int failures = 0;
    static const char one[] = "tools/dev/shell_owner_one.c";
    static const char two[] = "tools/dev/shell_owner_two.c";
    TEST("dev platform: a relevant header edit clears every proven source "
        "before the next shell verdict") {
        struct zcl_devloop_restart_source_set hdr_set = {0};
        memset(&g_dp_lanes, 0, sizeof(g_dp_lanes));
        g_dp_lanes.hotswap_result = ZCL_DEVLOOP_RESTART_EVENT_SHELL_COMPILED;
        g_dp_lanes.service_result = 1;
        g_dp_lanes.restart_result = ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING;
        /* Prove the first owner through a static-shell epoch. */
        const char *only_one[] = { one };
        ASSERT(dp_shell_epoch_scope(&hdr_set, one, true, only_one, 1));
        ASSERT(hdr_set.proven[0]);
        /* Next epoch: a public header the first owner's translation unit
         * includes, with no hotswap-service owner mapping
         * (zcl_hotswap_service_source_for_path returns NULL); the first
         * owner must not stay marked proven over changed bytes. */
        static const char header[] = "tools/dev/devloop_shell_owner_shared.h";
        const char *hdr_files[] = { header };
        struct zcl_devloop_epoch_proof hdr_proof;
        g_dp_lanes.hotswap_result = 0;
        g_dp_lanes.service_result = 0;
        (void)zcl_devloop_epoch_reflex(
            "fixture-root", hdr_files, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY,
            &hdr_set, &k_dp_fake_lanes, &hdr_proof);
        /* A shell epoch for a second, unrelated owner must cover the first
         * owner again: the header could be included by its compilation
         * unit, so it cannot stay proven against bytes this epoch never
         * re-executed. */
        g_dp_lanes.hotswap_result = ZCL_DEVLOOP_RESTART_EVENT_SHELL_COMPILED;
        g_dp_lanes.service_result = 1;
        const char *both[] = { one, two };
        ASSERT(dp_shell_epoch_scope(&hdr_set, two, true, both, 2));
        PASS();
    } _test_next:;
    return failures;
}

/* A static-shell epoch through the real resident lane: after COMPILE_ONLY it
 * earns FOCUSED_GREEN from a candidate that linked the edited bytes, and a
 * newer save cancels the focused run with no process left behind. */
static bool dp_shell_reflex_green(const char *root,
                                  struct zcl_devloop_restart_source_set *set,
                                  const char *body, char cas[65])
{
    const char *files[] = { "tools/dev/restart_fixture.c" };
    struct zcl_devloop_epoch_proof proof;
    static char verdict[16384];
    if (!dp_mk_write(root, files[0], body))
        return false;
    int fast = zcl_devloop_epoch_reflex(
        root, files, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY, set,
        &k_dp_shell_real_lanes, &proof);
    bool ok = dp_restart_event_phase(
        root, fast, ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING, "FOCUSED_GREEN");
    size_t n = read_native_cycle(root, verdict, sizeof(verdict));
    struct json_value doc = {0};
    bool parsed = n > 0 && json_read(&doc, verdict, n);
    const struct json_value *receipt = json_get(&doc, "proof_receipt");
    const char *bound = parsed ? json_get_str(json_get(receipt,
                                                       "source_cas_sha3"))
                               : NULL;
    ok = ok && bound && strlen(bound) == 64 && set->count == 1 &&
        set->proven[0] && g_dp_lanes.service_calls == 0;
    if (ok)
        (void)snprintf(cas, 65, "%s", bound);
    json_free(&doc);
    /* The fake compiler copies source to object: the linked test object is
     * the edited bytes themselves. */
    char object[PATH_MAX], linked[256] = {0};
    FILE *f = snprintf(object, sizeof(object),
                       "%s/build/dev-loop/restart-test-objects/tools/dev/"
                       "restart_fixture.o", root) < (int)sizeof(object)
        ? fopen(object, "r") : NULL;
    size_t got = f ? fread(linked, 1, sizeof(linked) - 1, f) : 0;
    if (f) (void)fclose(f);
    return ok && got == strlen(body) && memcmp(linked, body, got) == 0;
}

static bool dp_shell_reflex_fixture_ok(const char *root)
{
    struct zcl_devloop_restart_source_set set = {0};
    memset(&g_dp_lanes, 0, sizeof(g_dp_lanes));
    g_dp_lanes.hotswap_result = ZCL_DEVLOOP_RESTART_EVENT_SHELL_COMPILED;
    g_dp_lanes.service_result = 1;
    char first[65] = {0}, second[65] = {0};
    bool green = dp_shell_reflex_green(
        root, &set, "int restart_fixture(void) { return 11; }\n", first) &&
        dp_shell_reflex_green(
            root, &set, "int restart_fixture(void) { return 12; }\n", second) &&
        strcmp(first, second) != 0;
    /* Supersession: a newer save lands while the focused probe runs. */
    char hook[PATH_MAX];
    struct dp_probe_watch watch = {0};
    bool setup = dp_mk_write(root, "tools/dev/restart_fixture.c",
                             "int restart_fixture(void) { return 7; }\n") &&
        dp_probe_setup(root, true, hook, &watch);
    const char *files[] = { "tools/dev/restart_fixture.c" };
    struct zcl_devloop_epoch_proof proof;
    zcl_devloop_process_cancel_poll_set(dp_probe_cancel_poll, &watch);
    int fast = setup ? zcl_devloop_epoch_reflex(
        root, files, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY, &set,
        &k_dp_shell_real_lanes, &proof) : ZCL_DEVLOOP_RESTART_EVENT_ERROR;
    zcl_devloop_process_cancel_poll_clear();
    zcl_devloop_process_cancel_clear();
    (void)dp_environment_unset("ZCL_DEVLOOP_TEST_PROBE_HOOK");
    bool cancelled = setup && fast == ZCL_DEVLOOP_RESTART_EVENT_CANCELLED &&
        dp_probe_left_no_children(watch.marker) && !set.proven[0];
    (void)unlink(watch.marker);
    (void)unlink(hook);
    bool reset = dp_mk_write(root, "tools/dev/restart_fixture.c",
                             "int restart_fixture(void) { return 7; }\n");
    if (!green || !cancelled)
        fprintf(stderr, "shell reflex: green=%d setup=%d fast=%d "
                "proven=%d\n", green, setup, fast, set.proven[0]);
    return green && cancelled && reset;
}

static bool dp_restart_focused_scope_ok(const char *root,
                                        const char *const *changed,
                                        const struct zcl_devloop_plan *plan,
                                        char *why, size_t why_len)
{
    return dp_restart_partial_floor_ok(root, changed, plan, why, why_len) &&
        dp_restart_probe_cancel_ok(root, changed, plan, false, why,
                                   why_len) &&
        dp_restart_probe_cancel_ok(root, changed, plan, true, why, why_len) &&
        dp_restart_event_verdicts_ok(root, changed) &&
        dp_shell_reflex_fixture_ok(root);
}

/* A born-red restart proof must fail, name the failing group and why it ran
 * first, and never claim completion. */
static bool dp_restart_red_names_group(
    const char *root, const char *const *changed,
    const struct zcl_devloop_plan *proof_plan,
    struct zcl_devloop_process_result *process, const char *reason,
    const char *expected_why)
{
    char why[256] = {0};
    struct zcl_devloop_restart_proof_receipt proof = {0};
    memset(process, 0, sizeof(*process));
    return !zcl_devloop_restart_prove(root, changed, 1, proof_plan, &proof,
                                      process, why, sizeof(why)) &&
        strcmp(proof.priority_group, "test_make_lint_gates") == 0 &&
        strcmp(proof.priority_reason, reason) == 0 &&
        strcmp(why, expected_why) == 0 &&
        proof.groups_failed == 2 &&
        !proof.immediate_proof_complete && !proof.proof_complete;
}

static bool dp_restart_proof_plan(const char *const *files, size_t count,
                                  struct zcl_devloop_plan *plan)
{
    if (!zcl_devloop_plan_files(files, count, plan))
        return false;
    for (size_t d = 0; d < ZCL_DEVLOOP_DIM__COUNT; d++)
        plan->dims[d].status = ZCL_DEVLOOP_DIM_NOT_APPLICABLE;
    return true;
}

/* A tooling edit whose mapped closure includes code_capsule carries the
 * epoch-generated clientversion overlay through a complete resident proof. */
static bool dp_restart_code_capsule_ok(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len)
{
    const char *code_changed[] = {
        "tools/command/native_code_command.c",
        "tools/dev/restart_fixture.c",
    };
    struct zcl_devloop_plan code_plan = {0};
    struct zcl_devloop_restart_proof_receipt proof = {0};
    memset(process, 0, sizeof(*process));
    return dp_restart_proof_plan(code_changed, 2, &code_plan) &&
        zcl_devloop_restart_prove(root, code_changed, 2, &code_plan, &proof,
                                  process, why, why_len) &&
        proof.proof_complete && proof.immediate_proof_complete &&
        !proof.integration_proof_deferred &&
        strstr(proof.groups, "test_code_capsule") &&
        proof.source_identity_overlay &&
        strlen(proof.source_cas_sha3) == 64 &&
        proof.compiler_processes == 3 && proof.linker_processes == 1 &&
        proof.test_processes == 2;
}

static bool dp_restart_input_closure_ok(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len);

/* restart_fixture.c's proof overlay from the code capsule proof is live and
 * verified; a proof of native_code_command.c alone must link
 * restart_fixture.o only through that verifying persistent overlay. The
 * object-input probe follows in the same step. */
static bool dp_restart_overlay_live_ok(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len, const char **stage)
{
    const char *native_only[] = { "tools/command/native_code_command.c" };
    struct zcl_devloop_plan native_plan = {0};
    struct zcl_devloop_restart_proof_receipt proof = {0};
    memset(process, 0, sizeof(*process));
    bool live = dp_restart_proof_plan(native_only, 1, &native_plan) &&
        zcl_devloop_restart_prove(root, native_only, 1, &native_plan, &proof,
                                  process, why, why_len) &&
        !proof.source_overlay_unresolved;
    if (!live)
        return false;
    *stage = "object input closure";
    return dp_restart_input_closure_ok(root, process, why, why_len);
}

/* Replace restart_fixture.c's proof-overlay marker with one whose recorded
 * hash no longer matches the source's bytes. The builder publishes markers
 * read-only (0444), so it is replaced the way a later writer would: unlink,
 * then create. */
static bool dp_restart_overlay_mark_stale(const char *root)
{
    static const char marker[] =
        "build/dev-loop/restart-test-objects/tools/dev/"
        "restart_fixture.o.source";
    char path[PATH_MAX];
    return snprintf(path, sizeof(path), "%s/%s", root, marker) <
            (int)sizeof(path) &&
        unlink(path) == 0 &&
        dp_mk_write(
            root, marker,
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc "
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n");
}

/* The persistent-overlay fallback fails closed: the overlay object and its
 * marker still exist (so this is not the ordinary never-overlaid case), but
 * the marker no longer verifies. The link drops that overlay (restart-base.o
 * already carries every base object), and the proof reports the drop and is
 * never complete. */
static bool dp_restart_overlay_stale_ok(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len)
{
    const char *native_only[] = { "tools/command/native_code_command.c" };
    struct zcl_devloop_plan native_plan = {0};
    struct zcl_devloop_restart_proof_receipt proof = {0};
    memset(process, 0, sizeof(*process));
    if (!dp_restart_proof_plan(native_only, 1, &native_plan) ||
        !dp_restart_overlay_mark_stale(root) ||
        platform_environment_set("ZCL_DEVLOOP_TEST_EXPECT_OVERLAY_DROPPED",
                                 "1", 1) != 0)
        return false;
    bool ok = zcl_devloop_restart_prove(root, native_only, 1, &native_plan,
                                        &proof, process, why, why_len);
    (void)dp_environment_unset("ZCL_DEVLOOP_TEST_EXPECT_OVERLAY_DROPPED");
    if (ok && proof.source_overlay_unresolved && !proof.proof_complete)
        return true;
    fprintf(stderr, "stale overlay proof: ok=%d unresolved=%d complete=%d "
            "exit=%d compile=%u link=%u output=%.*s\n",
            ok, proof.source_overlay_unresolved, proof.proof_complete,
            process->exit_code, proof.compiler_processes,
            proof.linker_processes, (int)process->output_len,
            process->output);
    return false;
}

static bool dp_env_load(const char *path, char *body, size_t cap)
{
    FILE *in = fopen(path, "r");
    size_t n = in ? fread(body, 1, cap - 1, in) : 0;
    bool ok = in && ferror(in) == 0 && feof(in);
    if (in)
        fclose(in);
    if (!ok)
        return false;
    body[n] = 0;
    return true;
}

static bool dp_env_splice(char *body, const char *key, const char *value,
                          const char *tmp, const char *path)
{
    char *line = strstr(body, key);
    char *end = line ? strchr(line, '\n') : NULL;
    bool ok = line && end && (line == body || line[-1] == '\n');
    FILE *out = ok ? fopen(tmp, "w") : NULL;
    ok = ok && out &&
         fwrite(body, 1, (size_t)(line - body), out) == (size_t)(line - body) &&
         fprintf(out, "%s%s\n", key, value) > 0 &&
         fputs(end + 1, out) >= 0 && fflush(out) == 0;
    if (out)
        fclose(out);
    ok = ok && rename(tmp, path) == 0;
    if (!ok)
        (void)unlink(tmp);
    return ok;
}

/* Replace one KEY=value line in the fixture restart plan. The file's new
 * stamp is what makes the resident reload it. */
static bool dp_env_replace_line(const char *root, const char *key,
                                const char *value)
{
    char path[PATH_MAX], tmp[PATH_MAX];
    char *body = zcl_calloc(65536, 1, "restart env");
    if (!body ||
        snprintf(path, sizeof(path), "%s/build/dev-loop/restart.env", root) >=
            (int)sizeof(path) ||
        snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) {
        free(body);
        return false;
    }
    bool ok = dp_env_load(path, body, 65536) &&
              dp_env_splice(body, key, value, tmp, path);
    free(body);
    return ok;
}

static bool dp_link_rsp_has(const char *root, const char *needle)
{
    char path[PATH_MAX], buf[8192];
    if (snprintf(path, sizeof(path), "%s/build/dev-loop/last-link.rsp",
                 root) >= (int)sizeof(path))
        return false;
    FILE *f = fopen(path, "r");
    size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    if (f) fclose(f);
    if (!n) return false;
    buf[n] = 0;
    return strstr(buf, needle) != NULL;
}

static bool dp_overlay_stamp(const char *root, const char *rel,
                             struct stat *st)
{
    char path[PATH_MAX];
    return snprintf(path, sizeof(path), "%s/%s", root, rel) <
               (int)sizeof(path) &&
           stat(path, st) == 0;
}

/* The selective-rebuild probe publishes restart_second's overlay and a link
 * artifact that includes it. Later stages still expect the original dev link
 * closure, so both are removed after the probe has observed them. */
static bool dp_restart_drop_probed_overlay(const char *root,
                                           const char *cache_key)
{
    static const char *const rels[] = {
        "build/dev-loop/restart-objects/tools/dev/restart_second.o",
        "build/dev-loop/restart-objects/tools/dev/restart_second.o.source",
        "build/dev-loop/restart-objects/tools/dev/restart_second.o.deps",
    };
    for (size_t i = 0; i < sizeof(rels) / sizeof(rels[0]); i++) {
        char path[PATH_MAX];
        if (snprintf(path, sizeof(path), "%s/%s", root, rels[i]) >=
                (int)sizeof(path))
            return false;
        if (unlink(path) != 0 && errno != ENOENT)
            return false;
    }
    const char *cache = getenv("ZCL_DEV_ARTIFACT_CACHE");
    if (!cache || cache[0] != '/' || !cache_key || strlen(cache_key) != 64)
        return false;
    const char *suffix[] = { "bin", "sha256", "lock" };
    for (size_t i = 0; i < 3; i++) {
        char path[PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/restart-v1/%s.%s", cache,
                         cache_key, suffix[i]);
        if (n <= 0 || n >= (int)sizeof(path))
            return false;
        if (unlink(path) != 0 && errno != ENOENT)
            return false;
    }
    return true;
}

static bool dp_restart_generation_keeps_overlay(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len, struct stat *before)
{
    static const char second_overlay[] =
        "build/dev-loop/restart-objects/tools/dev/restart_second.o";
    const char *second[] = { "tools/dev/restart_second.c" };
    struct zcl_devloop_restart_build_receipt receipt = {0};
    if (!dp_env_replace_line(
            root, "BASE_GENERATION=",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd") ||
        !zcl_devloop_restart_build(root, second, 1, &receipt, process, why,
                                   why_len) ||
        receipt.compiler_processes != 2 ||
        !dp_link_rsp_has(
            root,
            "build/dev-loop/restart-objects/tools/dev/restart_fixture.o") ||
        !dp_overlay_stamp(root, second_overlay, before))
        return false;
    return true;
}

static bool dp_restart_header_keeps_other(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len, const struct stat *before)
{
    static const char second_overlay[] =
        "build/dev-loop/restart-objects/tools/dev/restart_second.o";
    const char *fixture[] = { "tools/dev/restart_fixture.c" };
    struct zcl_devloop_restart_build_receipt receipt = {0};
    struct stat after = {0};
    if (!dp_mk_write(root, "tools/dev/restart_fixture.h", "v2\n"))
        return false;
    if (!zcl_devloop_restart_build(root, fixture, 1, &receipt, process, why,
                                   why_len) ||
        receipt.compiler_processes != 2 ||
        !dp_overlay_stamp(root, second_overlay, &after) ||
        before->st_mtime != after.st_mtime || before->st_ino != after.st_ino ||
        !dp_link_rsp_has(root, second_overlay))
        return false;
    return true;
}

static bool dp_restart_flag_refuses(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len, struct zcl_devloop_restart_proof_receipt *proof,
    bool *blocked)
{
    const char *native_only[] = { "tools/command/native_code_command.c" };
    struct zcl_devloop_plan native_plan = {0};
    if (!dp_env_replace_line(root, "TEST_CFLAGS=",
                             "-DZCL_TESTING -DINPUT_RULE=2") ||
        !dp_restart_proof_plan(native_only, 1, &native_plan))
        return false;
    memset(process, 0, sizeof(*process));
    *blocked = !zcl_devloop_restart_prove(root, native_only, 1, &native_plan,
                                          proof, process, why, why_len) &&
               proof->source_overlay_unresolved && !proof->proof_complete &&
               proof->compiler_processes == 2;
    return true;
}

static bool dp_restart_closure_restore(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len)
{
    static const char original_generation[] =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const char *fixture[] = { "tools/dev/restart_fixture.c" };
    struct zcl_devloop_restart_build_receipt receipt = {0};
    bool restored =
        dp_mk_write(root, "tools/dev/restart_fixture.h", "v1\n") &&
        dp_env_replace_line(root, "BASE_GENERATION=", original_generation) &&
        dp_env_replace_line(root, "TEST_CFLAGS=", "-DZCL_TESTING") &&
        zcl_devloop_restart_build(root, fixture, 1, &receipt, process, why,
                                  why_len);
    char probed_key[65] = {0};
    if (restored)
        (void)snprintf(probed_key, sizeof(probed_key), "%s",
                       receipt.artifact_cache_key);
    const char *refresh[] = {
        "tools/command/native_code_command.c",
        "tools/dev/restart_fixture.c",
    };
    struct zcl_devloop_plan refresh_plan = {0};
    struct zcl_devloop_restart_proof_receipt refreshed = {0};
    return restored && dp_restart_proof_plan(refresh, 2, &refresh_plan) &&
           zcl_devloop_restart_prove(root, refresh, 2, &refresh_plan,
                                     &refreshed, process, why, why_len) &&
           refreshed.proof_complete &&
           dp_restart_drop_probed_overlay(root, probed_key);
}

/* Whole-tree base generation is not an object input. A header edit rebuilds
 * the one translation unit that lists it and leaves the other overlay in
 * place. A flag edit refuses the old overlay, so a proof cannot complete
 * on objects whose inputs changed. */
static bool dp_restart_input_closure_ok(
    const char *root, struct zcl_devloop_process_result *process, char *why,
    size_t why_len)
{
    struct stat before = {0};
    struct zcl_devloop_restart_proof_receipt proof = {0};
    bool blocked = false;
    if (!dp_restart_generation_keeps_overlay(root, process, why, why_len,
                                             &before) ||
        !dp_restart_header_keeps_other(root, process, why, why_len, &before) ||
        !dp_restart_flag_refuses(root, process, why, why_len, &proof,
                                 &blocked))
        return false;
    bool restored = dp_restart_closure_restore(root, process, why, why_len);
    if (!blocked || !restored)
        fprintf(stderr, "input closure: blocked=%d restored=%d unresolved=%d "
                "complete=%d compile=%u why=%s\n",
                blocked, restored, proof.source_overlay_unresolved,
                proof.proof_complete, proof.compiler_processes, why);
    return blocked && restored;
}

static bool dp_has_heavy_groups(const char *groups)
{
    return strstr(groups, "test_make_lint_gates_heavy_02") != NULL &&
           strstr(groups, "test_make_lint_gates_heavy_03") != NULL;
}

static bool dp_restart_write_unit(const char *root, const char *source,
                                  const char *body, const char *header)
{
    return dp_mk_write(root, source, body) && dp_mk_write(root, header, "v1\n");
}

static bool dp_restart_failed_link_accounting(const char *root, const char *const *changed,
    struct zcl_devloop_restart_build_receipt *receipt,
    struct zcl_devloop_process_result *process, char *why, size_t why_len)
{
    if (!dp_env_replace_line(root, "DEV_LDFLAGS=", "-pthread -DZCL_RESTART_FAIL_LINK") ||
        zcl_devloop_restart_build(root, changed, 1, receipt, process, why, why_len) ||
        receipt->linker_processes != 1 ||
        receipt->complete_graph_linker_processes != dp_restart_complete_links(1) ||
        strcmp(why, "restart candidate link failed") != 0 ||
        !dp_env_replace_line(root, "DEV_LDFLAGS=", "-pthread")) return false;
    return true;
}

static bool dp_restart_cache_copy_distinct(const char *cache,
    const struct zcl_devloop_restart_build_receipt *receipt)
{
    char cache_artifact[PATH_MAX];
    struct stat cache_st = {0}, published_st = {0};
    int cache_n = snprintf(cache_artifact, sizeof(cache_artifact),
                           "%s/restart-v1/%s.bin", cache,
                           receipt->artifact_cache_key);
    if (cache_n <= 0 || cache_n >= (int)sizeof(cache_artifact) ||
        stat(cache_artifact, &cache_st) != 0 ||
        stat(receipt->artifact_path, &published_st) != 0 ||
        (cache_st.st_dev == published_st.st_dev &&
         cache_st.st_ino == published_st.st_ino)) {
        fprintf(stderr, "resident cache copy: artifact=%s cache=%s errno=%d "
                "cache_ino=%llu published_ino=%llu\n",
                receipt->artifact_path, cache_artifact, errno,
                (unsigned long long)cache_st.st_ino,
                (unsigned long long)published_st.st_ino);
        return false;
    }

    return true;
}

static bool dp_restart_mixed_source_build(const char *root,
    struct zcl_devloop_restart_build_receipt *receipt,
    struct zcl_devloop_process_result *process, char *why, size_t why_len)
{
    const char *runtime_and_test_changed[] = {
        "tools/dev/restart_fixture.c",
        "tests/harness/src/restart_test_only.c",
    };
    memset(receipt, 0, sizeof(*receipt));
    memset(process, 0, sizeof(*process));
    bool mixed_build_ok = zcl_devloop_restart_build(
        root, runtime_and_test_changed, 2, receipt, process, why, why_len);
    if (!mixed_build_ok ||
        !receipt->candidate_probe_passed || receipt->changed_sources != 2 ||
        receipt->compiler_processes != 2 || !receipt->artifact_cache_hit ||
        receipt->linker_processes != 0 || receipt->complete_graph_linker_processes != 0 || receipt->probe_processes != 1) {
        fprintf(stderr, "resident mixed build: ok=%d probe=%d changed=%u "
                "compile=%u hit=%d link=%u probe_process=%u\n",
                mixed_build_ok, receipt->candidate_probe_passed,
                receipt->changed_sources, receipt->compiler_processes,
                receipt->artifact_cache_hit, receipt->linker_processes,
                receipt->probe_processes);
        return false;
    }
    return true;
}

struct dp_rr_fx {
    char root[PATH_MAX], cache_rel[PATH_MAX], compiler_rel[PATH_MAX];
    const char *stage;
    char why[256];
    char cwd[PATH_MAX], cache[PATH_MAX], compiler[PATH_MAX], plan[PATH_MAX * 4];
    char saved_cache[PATH_MAX];
    char saved_process[32];
    char saved_force_copy[32];
    bool had_cache, had_process, had_force_copy;
    bool ok;
    const char *changed[1];
    struct zcl_devloop_restart_build_receipt receipt;
    struct zcl_devloop_process_result process;
    char first_build_key[65], first_build_hash[65];
    struct zcl_devloop_plan proof_plan;
    char expected_all[4096], expected_now[4096], expected_later[4096];
    uint32_t expected_total, expected_immediate, expected_deferred;
    struct zcl_devloop_restart_proof_receipt proof;
};

static bool dp_rr_paths(struct dp_rr_fx *f)
{
    return snprintf(f->root, sizeof(f->root), "test-tmp/dev_resident_restart_%ld",
                 (long)getpid()) < (int)sizeof(f->root) &&
        snprintf(f->cache_rel, sizeof(f->cache_rel),
                 "test-tmp/dev_restart_shared_cache_%ld", (long)getpid()) <
            (int)sizeof(f->cache_rel) &&
        snprintf(f->compiler_rel, sizeof(f->compiler_rel),
                 "test-tmp/dev_restart_fake_cc_%ld.sh", (long)getpid()) <
            (int)sizeof(f->compiler_rel);
}

static void dp_rr_save_env(struct dp_rr_fx *f)
{
    const char *prior_cache = getenv("ZCL_DEV_ARTIFACT_CACHE");
    const char *prior_process = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    const char *prior_force_copy =
        getenv("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY");
    f->had_cache = prior_cache && prior_cache[0];
    f->had_process = prior_process && prior_process[0];
    f->had_force_copy = prior_force_copy && prior_force_copy[0];
    if (f->had_cache)
        (void)snprintf(f->saved_cache, sizeof(f->saved_cache), "%s", prior_cache);
    if (f->had_process)
        (void)snprintf(f->saved_process, sizeof(f->saved_process), "%s",
                       prior_process);
    if (f->had_force_copy)
        (void)snprintf(f->saved_force_copy, sizeof(f->saved_force_copy), "%s",
                       prior_force_copy);
}

static bool dp_rr_setup_compiler(struct dp_rr_fx *f)
{
    static const char fake_compiler[] =
        "#!/usr/bin/env bash\n"
        "set -eu\n"
        "original_argv=(\"$@\")\n"
        "trap 'status=$?; printf \"restart fake compiler failed status=%s command=%s\\n\" \"$status\" \"$BASH_COMMAND\" >&2; printf \"argv: \" >&2; printf \"%q \" \"${original_argv[@]}\" >&2; printf \"\\n\" >&2; if [ -n \"${rsp:-}\" ] && [ -f \"$rsp\" ]; then printf \"response %s:\\n\" \"$rsp\" >&2; cat \"$rsp\" >&2; fi; exit \"$status\"' ERR\n"
        "fail_link=0\n"
        "out= dep= compile=0 rsp= source= base= allow=0 overlay_first=0 identity=0\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    -o) out=$2; shift 2 ;;\n"
        "    -MF) dep=$2; shift 2 ;;\n"
        "    -c) compile=1; shift ;;\n"
        "    @*) rsp=${1#@}; overlay_first=1; shift ;;\n"
        "    *restart-base.o) [ \"$overlay_first\" -eq 1 ]; base=$1; shift ;;\n"
        "    -Wl,--allow-multiple-definition) allow=1; shift ;;\n"
        "    -DZCL_RESTART_FAIL_LINK) fail_link=1; shift ;;\n"
        "    -DZCL_BUILD_SOURCE_ID=*) identity=$((identity+1)); shift ;;\n"
        "    -DZCL_BUILD_SOURCE_MUTATION=*) identity=$((identity+1)); shift ;;\n"
        "    -DZCL_BUILD_SOURCE_CAS_SHA3=*) identity=$((identity+1)); shift ;;\n"
        "    *.c) source=$1; shift ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "[ -n \"$out\" ]\n"
        "if [ \"$compile\" -eq 1 ]; then\n"
        "  [ -n \"$source\" ]\n"
        "  case \"$source\" in platform/modules/util/src/clientversion.c) [ \"$identity\" -eq 3 ];; esac\n"
        "  cp \"$source\" \"$out\"\n"
        "  hdr=${source%.c}.h\n"
        "  [ -f \"$hdr\" ]\n"
        "  printf '%s: %s %s\\n' \"$out\" \"$source\" \"$hdr\" >\"$dep\"\n"
        "else\n"
        "  [ -n \"$rsp\" ]\n"
        "  if [ \"$fail_link\" -eq 1 ]; then exit 7; fi\n"
#if defined(__APPLE__)
        "  [ -z \"$base\" ]\n"
        "  [ \"$allow\" -eq 0 ]\n"
        "  ! grep -q 'restart-base.o' \"$rsp\"\n"
#else
        "  [ -n \"$base\" ]\n"
        "  [ \"$allow\" -eq 1 ]\n"
#endif
        "  mkdir -p build/dev-loop\n"
        "  cp \"$rsp\" build/dev-loop/last-link.rsp\n"
        "  if grep -q 'restart-test-objects' \"$rsp\"; then\n"
#if defined(__APPLE__)
        "    grep -q '^build/test-obj/fixture/platform/modules/base/src/other.o$' \"$rsp\"\n"
#else
        "    case \"$base\" in *test-obj/fixture/restart-base.o) :;; *) exit 9;; esac\n"
#endif
        "    if [ \"${ZCL_DEVLOOP_TEST_EXPECT_OVERLAY_DROPPED:-0}\" = 1 ]; then\n"
        "      if grep -q 'build/dev-loop/restart-test-objects/tools/dev/restart_fixture.o' \"$rsp\"; then echo 'stale overlay linked:' >&2; cat \"$rsp\" >&2; exit 1; fi\n"
        "    else\n"
        "      grep -q 'build/dev-loop/restart-test-objects/tools/dev/restart_fixture.o' \"$rsp\"\n"
        "      ! grep -q 'build/test-obj/fixture/tools/dev/restart_fixture.o' \"$rsp\"\n"
        "    fi\n"
        "    grep -q 'build/dev-loop/restart-test-objects/platform/modules/util/src/clientversion.o' \"$rsp\"\n"
        "    ! grep -q 'build/test-obj/fixture/platform/modules/util/src/clientversion.o' \"$rsp\"\n"
        "    printf '#!/usr/bin/env bash\\nset -eu\\ngroups= cache=0 snapshot=0 changed=\\nfor arg in \"$@\"; do case \"$arg\" in --exact=*) groups=${arg#--exact=};; --cache) cache=1;; --cache-snapshot) snapshot=1;; --changed-source=*) changed=${arg#--changed-source=};; esac; done\\n[ -n \"$groups\" ]\\n[ \"$cache\" -eq 1 ]\\n[ \"$snapshot\" -eq 1 ]\\ncase \"$changed\" in tools/dev/restart_fixture.c|tools/command/native_code_command.c) : ;; *) exit 9 ;; esac\\n[ -z \"${ZCL_DEVLOOP_TEST_PROBE_HOOK:-}\" ] || \"$ZCL_DEVLOOP_TEST_PROBE_HOOK\"\\ncount=1\\nrest=$groups\\nwhile [ \"${rest#*,}\" != \"$rest\" ]; do count=$((count+1)); rest=${rest#*,}; done\\nran=$((count-1))\\nfailed=$ZCL_DEVLOOP_TEST_FAIL_GROUPS\\nprintf \"SUITE VERDICT mode=cached groups_total=921 groups_ran=%%s groups_cached=1 groups_gated=0 groups_failed=%%s self_skips=0\\\\n\" \"$ran\" \"$failed\"\\n[ \"$failed\" -eq 0 ]\\n' >\"$out\"\n"
        "  else\n"
#if defined(__APPLE__)
        "    grep -q '^build/dev-obj/fixture/platform/modules/base/src/other.o$' \"$rsp\"\n"
        "    grep -q 'tools/dev/restart_second.o$' \"$rsp\"\n"
        "    grep -q 'tools/command/native_code_command.o$' \"$rsp\"\n"
#else
        "    case \"$base\" in *dev-obj/fixture/restart-base.o) :;; *) exit 9;; esac\n"
#endif
        "    grep -q 'build/dev-loop/restart-objects/tools/dev/restart_fixture.o' \"$rsp\"\n"
        "    grep -q 'build/dev-loop/restart-objects/platform/modules/util/src/clientversion.o' \"$rsp\"\n"
        "    ! grep -q 'build/dev-obj/fixture/tools/dev/restart_fixture.o' \"$rsp\"\n"
        "    ! grep -q 'build/dev-obj/fixture/platform/modules/util/src/clientversion.o' \"$rsp\"\n"
#if !defined(__APPLE__)
        "    ! grep -q 'build/dev-obj/fixture/platform/modules/base/src/other.o' \"$rsp\"\n"
#endif
        "    printf '#!/usr/bin/env bash\\nexit 0\\n' >\"$out\"\n"
        "  fi\n"
        "  chmod 0700 \"$out\"\n"
        "fi\n";
    test_rm_rf_recursive(f->root);
    test_rm_rf_recursive(f->cache_rel);
    (void)unlink(f->compiler_rel);
    return getcwd(f->cwd, sizeof(f->cwd)) &&
        snprintf(f->cache, sizeof(f->cache), "%s/%s", f->cwd, f->cache_rel) <
            (int)sizeof(f->cache) &&
        snprintf(f->compiler, sizeof(f->compiler), "%s/%s", f->cwd, f->compiler_rel) <
            (int)sizeof(f->compiler) &&
        dp_mk_write(".", f->compiler_rel, fake_compiler) &&
        chmod(f->compiler_rel, 0700) == 0 &&
        dp_mk_write(f->root, "Makefile", "# fixture\n");
}

static bool dp_rr_setup_units(struct dp_rr_fx *f)
{
    return dp_restart_write_unit(f->root, "tools/dev/restart_fixture.c",
                               "int restart_fixture(void) { return 7; }\n",
                               "tools/dev/restart_fixture.h") &&
        dp_restart_write_unit(f->root, "tools/dev/restart_second.c",
                               "int restart_second(void) { return 8; }\n",
                               "tools/dev/restart_second.h") &&
        dp_restart_write_unit(
            f->root, "tests/harness/src/restart_test_only.c",
            "int restart_test_only(void) { return 9; }\n",
            "tests/harness/src/restart_test_only.h") &&
        dp_restart_write_unit(f->root, "tools/command/native_code_command.c",
                               "int native_code_fixture(void) { return 23; }\n",
                               "tools/command/native_code_command.h") &&
        dp_restart_write_unit(
            f->root, "platform/modules/util/src/clientversion.c",
            "const char *resident_identity_fixture(void) { return \"identity\"; }\n",
            "platform/modules/util/src/clientversion.h");
}

static bool dp_rr_setup_dev_objects(struct dp_rr_fx *f)
{
    return dp_mk_write(f->root,
                     "build/dev-obj/fixture/tools/dev/restart_fixture.o",
                     "old-object\n") &&
        dp_mk_write(f->root,
                     "build/dev-obj/fixture/tools/dev/restart_second.o",
                     "old-second-object\n") &&
        dp_mk_write(f->root,
                     "build/dev-obj/fixture/tools/command/native_code_command.o",
                     "old-code-object\n") &&
        dp_mk_write(f->root, "build/dev-obj/fixture/platform/modules/base/src/other.o",
                     "other-object\n") &&
        dp_mk_write(f->root, "build/dev-obj/fixture/platform/modules/util/src/clientversion.o",
                     "stale-dev-identity\n") &&
        dp_mk_write(f->root, "build/dev-obj/fixture/link-inputs.rsp",
                     "build/dev-obj/fixture/tools/dev/restart_fixture.o build/dev-obj/fixture/tools/dev/restart_second.o build/dev-obj/fixture/tools/command/native_code_command.o build/dev-obj/fixture/platform/modules/util/src/clientversion.o build/dev-obj/fixture/platform/modules/base/src/other.o\n") &&
        dp_mk_write(f->root, "build/dev-obj/fixture/restart-base.o",
                     "frozen-dev-base\n");
}

static bool dp_rr_setup_test_objects(struct dp_rr_fx *f)
{
    return dp_mk_write(f->root,
                     "build/test-obj/fixture/tools/dev/restart_fixture.o",
                     "old-test-object\n") &&
        dp_mk_write(f->root,
                     "build/test-obj/fixture/tools/command/native_code_command.o",
                     "old-test-code-object\n") &&
        dp_mk_write(f->root, "build/test-obj/fixture/platform/modules/base/src/other.o",
                     "other-test-object\n") &&
        dp_mk_write(f->root, "build/test-obj/fixture/platform/modules/util/src/clientversion.o",
                     "stale-test-identity\n") &&
        dp_mk_write(f->root, "build/test-obj/fixture/link-inputs.rsp",
                     "build/test-obj/fixture/tools/dev/restart_fixture.o build/test-obj/fixture/tools/command/native_code_command.o build/test-obj/fixture/platform/modules/util/src/clientversion.o build/test-obj/fixture/platform/modules/base/src/other.o\n") &&
        dp_mk_write(f->root, "build/test-obj/fixture/restart-base.o",
                     "frozen-test-base\n") &&
        platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", f->cache, 1) == 0;
}

static bool dp_rr_setup_plan(struct dp_rr_fx *f)
{
    int n = snprintf(
        f->plan, sizeof(f->plan),
        "CC=%s\n"
        "COMPILER_ID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "BASE_GENERATION=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
        "DEV_CFLAGS=-DZCL_DEV_BUILD\n"
        "DEV_LDFLAGS=-pthread\n"
        "DEV_LIBS=-lm\n"
        "DEV_OBJ_DIR=build/dev-obj/fixture\n"
        "DEV_LINK_RSP=build/dev-obj/fixture/link-inputs.rsp\n"
        "DEV_BASE_RELOC=build/dev-obj/fixture/restart-base.o\n"
        "TEST_CFLAGS=-DZCL_TESTING\n"
        "TEST_LDFLAGS=-pthread\n"
        "TEST_LIBS=-lm\n"
        "TEST_OBJ_DIR=build/test-obj/fixture\n"
        "TEST_LINK_RSP=build/test-obj/fixture/link-inputs.rsp\n"
        "TEST_BASE_RELOC=build/test-obj/fixture/restart-base.o\n",
        f->compiler);
    return n > 0 && n < (int)sizeof(f->plan) &&
        dp_mk_write(f->root, "build/dev-loop/restart.env", f->plan) &&
        platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 &&
        platform_environment_set("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY", "1", 1) == 0 &&
        platform_environment_set("ZCL_DEVLOOP_TEST_FAIL_GROUPS", "0", 1) == 0;
}

static bool dp_rr_setup(struct dp_rr_fx *f)
{
    return dp_rr_setup_compiler(f) && dp_rr_setup_units(f) &&
        dp_rr_setup_dev_objects(f) && dp_rr_setup_test_objects(f) &&
        dp_rr_setup_plan(f);
}

static bool dp_rr_first_build(struct dp_rr_fx *f)
{
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    struct zcl_devloop_process_result *process = &f->process;
    f->stage = "first candidate build";
    f->changed[0] = "tools/dev/restart_fixture.c";
    f->stage = "attempted failed link accounting";
    if (!dp_restart_failed_link_accounting(f->root, f->changed, receipt, process, f->why, sizeof(f->why))) return false;
    memset(receipt, 0, sizeof(*receipt)); memset(process, 0, sizeof(*process));
    f->stage = "first candidate build";
    bool first_build_ok = zcl_devloop_restart_build(
        f->root, f->changed, 1, receipt, process, f->why, sizeof(f->why));
    if (!first_build_ok || !dp_restart_first_receipt_ok(receipt) ||
        !dp_restart_first_identity_ok(receipt)) {
        fprintf(stderr, "resident first build process output (%zu bytes):\n%s\n",
                process->output_len, process->output);
        fprintf(stderr, "resident first build: ok=%d probe=%d changed=%u hit=%d "
                "compile=%u link=%u full_link=%u probe_process=%u guard=%u "
                "timing=%lld/%lld/%lld/%lld/%lld/%lld probe=%s overlay=%d "
                "hashlen=%zu/%zu/%zu\n",
                first_build_ok, receipt->candidate_probe_passed,
                receipt->changed_sources, receipt->artifact_cache_hit,
                receipt->compiler_processes, receipt->linker_processes,
                receipt->complete_graph_linker_processes, receipt->probe_processes,
                receipt->source_guard_captures,
                (long long)receipt->compile_startup_us,
                (long long)receipt->compile_body_us,
                (long long)receipt->link_startup_us,
                (long long)receipt->link_body_us,
                (long long)receipt->probe_startup_us,
                (long long)receipt->probe_body_us,
                receipt->probe, receipt->source_identity_overlay,
                strlen(receipt->source_cas_sha3),
                strlen(receipt->artifact_sha256),
                strlen(receipt->artifact_cache_key));
        return false;
    }
    f->stage = "first cache copy";
    return dp_restart_cache_copy_distinct(f->cache, receipt);
}

static bool dp_rr_mixed_build(struct dp_rr_fx *f)
{
    /* A test edit following a resident service publication carries both TUs
     * into the proof epoch. The runtime candidate compiles and links only the
     * service TU; the exact test candidate later compiles and links both with
     * TEST_CFLAGS, including APIs that exist only under ZCL_TESTING. */
    f->stage = "runtime and test changed";
    if (!dp_restart_mixed_source_build(f->root, &f->receipt, &f->process, f->why, sizeof(f->why))) return false;
    if (dp_environment_unset("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY") != 0)
        return false;
    (void)snprintf(f->first_build_key, sizeof(f->first_build_key), "%s",
                   f->receipt.artifact_cache_key);
    (void)snprintf(f->first_build_hash, sizeof(f->first_build_hash), "%s",
                   f->receipt.artifact_sha256);
    return true;
}

static bool dp_rr_complete_proof_a(struct dp_rr_fx *f)
{
    struct zcl_devloop_restart_proof_receipt *proof = &f->proof;
    return zcl_devloop_restart_prove(f->root, f->changed, 1, &f->proof_plan, proof,
                                   &f->process, f->why, sizeof(f->why)) &&
        proof->proof_complete && proof->immediate_proof_complete &&
        !proof->integration_proof_deferred && proof->deferred_group_count == 0 &&
        proof->group_count == f->expected_total &&
        strcmp(proof->groups, f->expected_all) == 0 &&
        proof->groups_ran + proof->groups_cached == f->expected_total &&
        proof->groups_cached == 1 &&
        proof->self_skips == 0 &&
        strstr(proof->groups, "test_dev_platform") &&
        dp_has_heavy_groups(proof->groups);
}

static bool dp_rr_complete_proof_b(const struct zcl_devloop_restart_proof_receipt *proof)
{
    return !proof->artifact_cache_hit && proof->compiler_processes == 2 &&
        proof->linker_processes == 1 &&
        proof->complete_graph_linker_processes == dp_restart_complete_links(proof->linker_processes) &&
        proof->test_processes == 2 && proof->source_guard_captures == 2 &&
        strcmp(proof->priority_group, "test_make_lint_gates") == 0 &&
        strcmp(proof->priority_reason, "direct_owner_invariant") == 0 &&
        proof->priority_test_us > 0 &&
        proof->selection_us > 0;
}

static bool dp_rr_complete_proof_c(const struct zcl_devloop_restart_proof_receipt *proof)
{
    return proof->compile_startup_us > 0 && proof->compile_body_us > 0 &&
        proof->link_startup_us > 0 && proof->link_body_us > 0 &&
        proof->test_startup_us > 0 && proof->test_body_us > 0 &&
        strlen(proof->artifact_sha256) == 64 &&
        strlen(proof->artifact_cache_key) == 64 &&
        proof->source_identity_overlay &&
        strlen(proof->source_cas_sha3) == 64 &&
        strlen(proof->groups_sha256) == 64;
}

static bool dp_rr_complete_proof(struct dp_rr_fx *f)
{
    f->stage = "complete resident proof";
    memset(&f->proof_plan, 0, sizeof(f->proof_plan));
    if (!zcl_devloop_plan_files(f->changed, 1, &f->proof_plan))
        return false;
    for (size_t d = 0; d < ZCL_DEVLOOP_DIM__COUNT; d++)
        f->proof_plan.dims[d].status = ZCL_DEVLOOP_DIM_NOT_APPLICABLE;
    if (!dp_expected_proof_groups(&f->proof_plan, f->expected_all, f->expected_now,
                                  f->expected_later, &f->expected_total,
                                  &f->expected_immediate, &f->expected_deferred))
        return false;
    memset(&f->proof, 0, sizeof(f->proof));
    return dp_rr_complete_proof_a(f) && dp_rr_complete_proof_b(&f->proof) &&
        dp_rr_complete_proof_c(&f->proof);
}

static bool dp_rr_red_proofs(struct dp_rr_fx *f)
{
    /* Born red: a real exact-group failure must not be collapsed into the
     * runner-accounting fallback. The next action needs the failing count. */
    f->stage = "born red proof";
    if (platform_environment_set("ZCL_DEVLOOP_TEST_FAIL_GROUPS", "2", 1) != 0)
        return false;
    if (!dp_restart_red_names_group(
            f->root, f->changed, &f->proof_plan, &f->process, "direct_owner_invariant",
            "failure-first direct owner group test_make_lint_gates failed"))
        return false;

    /* The failing group is now the remembered RED. Failing it again must
     * name it as previously failing, not repeat the direct-owner wording;
     * a stale previous_failure group must never read as a verdict on this
     * unrelated edit. */
    f->stage = "remembered red still failing";
    if (!dp_restart_red_names_group(
            f->root, f->changed, &f->proof_plan, &f->process, "previous_failure",
            "previously failing group test_make_lint_gates is still red "
            "(runs first until it passes)"))
        return false;
    return platform_environment_set("ZCL_DEVLOOP_TEST_FAIL_GROUPS", "0", 1) == 0;
}

static bool dp_rr_remembered_red(struct dp_rr_fx *f)
{
    /* The next edit for the same task executes the remembered RED before
     * default/catalog order. Passing it clears the warm scheduling hint; it
     * never substitutes for the complete affected batch that follows. */
    f->stage = "remembered red proof";
    memset(&f->proof, 0, sizeof(f->proof));
    memset(&f->process, 0, sizeof(f->process));
    return zcl_devloop_restart_prove(f->root, f->changed, 1, &f->proof_plan, &f->proof,
                                   &f->process, f->why, sizeof(f->why)) &&
        f->proof.proof_complete && f->proof.test_processes == 2 &&
        strcmp(f->proof.priority_group, "test_make_lint_gates") == 0 &&
        strcmp(f->proof.priority_reason, "previous_failure") == 0;
}

static bool dp_rr_overlay_proofs(struct dp_rr_fx *f)
{
    /* A tooling edit whose mapped closure includes code_capsule must carry
     * the epoch-generated clientversion overlay through a complete resident
     * proof. The second source keeps the fixture runner's bounded
     * changed-source probe deterministic. */
    f->stage = "code capsule overlay proof";
    if (!dp_restart_code_capsule_ok(f->root, &f->process, f->why, sizeof(f->why)))
        return false;
    f->stage = "stale persistent overlay resolves live";
    if (!dp_restart_overlay_live_ok(f->root, &f->process, f->why, sizeof(f->why), &f->stage))
        return false;
    f->stage = "stale persistent overlay fails closed";
    return dp_restart_overlay_stale_ok(f->root, &f->process, f->why, sizeof(f->why));
}

static bool dp_rr_immediate_a(struct dp_rr_fx *f)
{
    struct zcl_devloop_restart_proof_receipt *proof = &f->proof;
    return zcl_devloop_restart_prove_immediate(
            f->root, f->changed, 1, &f->proof_plan, proof, &f->process,
            f->why, sizeof(f->why)) &&
        !proof->proof_complete && proof->immediate_proof_complete &&
        proof->integration_proof_deferred &&
        proof->group_count == f->expected_immediate &&
        proof->deferred_group_count == f->expected_deferred &&
        strcmp(proof->groups, f->expected_now) == 0 &&
        strcmp(proof->deferred_groups, f->expected_later) == 0 &&
        proof->groups_ran + proof->groups_cached == f->expected_immediate;
}

static bool dp_rr_immediate_b(const struct zcl_devloop_restart_proof_receipt *proof)
{
    return proof->groups_cached == 1 &&
        proof->self_skips == 0 &&
        proof->artifact_cache_hit && proof->compiler_processes == 2 &&
        proof->linker_processes == 0 && proof->complete_graph_linker_processes == 0 &&
        !strstr(proof->groups, "test_make_lint_gates") &&
        dp_has_heavy_groups(proof->deferred_groups) &&
        strlen(proof->deferred_groups_sha256) == 64;
}

static bool dp_rr_immediate_proof(struct dp_rr_fx *f)
{
    f->stage = "immediate proof";
    memset(&f->proof, 0, sizeof(f->proof));
    memset(&f->process, 0, sizeof(f->process));
    return dp_rr_immediate_a(f) && dp_rr_immediate_b(&f->proof);
}

static bool dp_rr_exact_edit_revert(struct dp_rr_fx *f)
{
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    /* Exact, edit, and revert cycles compile the source for diagnostic
     * freshness, but only new complete-graph link inputs may invoke a linker. */
    f->stage = "exact edit revert build";
    memset(receipt, 0, sizeof(*receipt));
    if (!zcl_devloop_restart_build(f->root, f->changed, 1, receipt, &f->process,
                                   f->why, sizeof(f->why)) ||
        !receipt->artifact_cache_hit || receipt->compiler_processes != 2 ||
        receipt->linker_processes != 0 || receipt->complete_graph_linker_processes != 0 ||
        strcmp(receipt->artifact_cache_key, f->first_build_key) != 0 ||
        strcmp(receipt->artifact_sha256, f->first_build_hash) != 0) {
        fprintf(stderr,
                "exact edit revert: hit=%d compile=%u link=%u "
                "key_match=%d hash_match=%d why=%s\n",
                receipt->artifact_cache_hit, receipt->compiler_processes,
                receipt->linker_processes,
                strcmp(receipt->artifact_cache_key, f->first_build_key) == 0,
                strcmp(receipt->artifact_sha256, f->first_build_hash) == 0, f->why);
        return false;
    }
    return true;
}

static bool dp_rr_edit_build(struct dp_rr_fx *f)
{
    f->stage = "edit build";
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    f->stage = "edit build";
    f->why[0] = 0;
    if (!dp_mk_write(f->root, "tools/dev/restart_fixture.c",
                     "int restart_fixture(void) { return 9; }\n"))
        return false;
    memset(receipt, 0, sizeof(*receipt));
    bool built = zcl_devloop_restart_build(f->root, f->changed, 1, receipt, &f->process,
                                           f->why, sizeof(f->why));
    bool ok = built &&
        !receipt->artifact_cache_hit && receipt->compiler_processes == 2 &&
        receipt->linker_processes == 1 &&
        receipt->complete_graph_linker_processes == dp_restart_complete_links(receipt->linker_processes) &&
        strcmp(receipt->artifact_cache_key, f->first_build_key) != 0;
    if (!ok)
        fprintf(stderr, "edit build: built=%d hit=%d compile=%u link=%u complete_link=%u key_match=%d why=%s\n",
                built, receipt->artifact_cache_hit, receipt->compiler_processes, receipt->linker_processes,
                receipt->complete_graph_linker_processes,
                strcmp(receipt->artifact_cache_key, f->first_build_key) == 0, f->why);
    return ok;
}

static bool dp_rr_revert_build(struct dp_rr_fx *f)
{
    f->stage = "revert build";
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    f->stage = "revert build";
    f->why[0] = 0;
    if (!dp_mk_write(f->root, "tools/dev/restart_fixture.c",
                     "int restart_fixture(void) { return 7; }\n"))
        return false;
    memset(receipt, 0, sizeof(*receipt));
    bool built = zcl_devloop_restart_build(f->root, f->changed, 1, receipt, &f->process,
                                           f->why, sizeof(f->why));
    bool ok = built && receipt->artifact_cache_hit && receipt->compiler_processes == 2 &&
        receipt->linker_processes == 0 && receipt->complete_graph_linker_processes == 0 &&
        strcmp(receipt->artifact_cache_key, f->first_build_key) == 0 &&
        strcmp(receipt->artifact_sha256, f->first_build_hash) == 0;
    if (!ok)
        fprintf(stderr, "revert build: built=%d hit=%d compile=%u link=%u complete_link=%u key_match=%d hash_match=%d why=%s\n",
                built, receipt->artifact_cache_hit, receipt->compiler_processes, receipt->linker_processes,
                receipt->complete_graph_linker_processes,
                strcmp(receipt->artifact_cache_key, f->first_build_key) == 0,
                strcmp(receipt->artifact_sha256, f->first_build_hash) == 0, f->why);
    return ok;
}

/* The restart proof enumerates at most this many selected groups by name
 * (ZCL_DEVLOOP_RESTART_EXACT_GROUP_MAX); a wider
 * selection takes the count-only path-floor fallback. The named-deferral
 * contract below must therefore be exercised on a selection that is known to
 * fit, whatever the catalog has grown to: a fixed wallet+net closure sat just
 * under the cap and crossed it when unrelated wallet lanes added groups. */
#define DP_RR_EXACT_CAP ((size_t)ZCL_DEVLOOP_RESTART_EXACT_GROUP_MAX)

static size_t dp_rr_selected(const struct zcl_devloop_plan *plan)
{
    const char *ids[ZCL_DEVLOOP_MAX_PLAN_SELECTIONS];
    size_t n = 0;
    for (size_t i = 0; i < plan->path_groups_len; i++)
        ids[n++] = plan->path_groups[i];
    for (size_t i = 0; i < plan->closure_groups_len; i++)
        ids[n++] = plan->closure_groups[i];
    bool truncated = false;
    return zcl_test_group_expand_plan(ids, n, NULL, 0, &truncated);
}

/* Widen the closure with each family in turn while the whole selection stays
 * nameable. Returns how many families were taken. */
static size_t dp_rr_widen_within_cap(struct zcl_devloop_plan *plan,
                                     const char *const *families, size_t count)
{
    size_t taken = 0;
    plan->closure_groups_len = 0;
    for (size_t i = 0; i < count; i++) {
        (void)snprintf(plan->closure_groups[plan->closure_groups_len],
                       sizeof(plan->closure_groups[0]), "%s", families[i]);
        plan->closure_groups_len++;
        size_t selected = dp_rr_selected(plan);
        if (selected == SIZE_MAX || selected > DP_RR_EXACT_CAP) {
            plan->closure_groups_len--;
            continue;
        }
        taken++;
    }
    return taken;
}

static bool dp_rr_overwide_a(struct dp_rr_fx *f, const struct zcl_devloop_plan *overwide)
{
    struct zcl_devloop_restart_proof_receipt *proof = &f->proof;
    return zcl_devloop_restart_prove_immediate(
            f->root, f->changed, 1, overwide, proof, &f->process,
            f->why, sizeof(f->why)) &&
        proof->immediate_proof_complete && !proof->proof_complete &&
        proof->integration_proof_deferred && proof->bounded_proof_deferred &&
        proof->group_count != 0 && proof->group_count <= 32 &&
        proof->deferred_group_count != 0;
}

static bool dp_rr_overwide_b(const struct zcl_devloop_restart_proof_receipt *proof,
                             const char *const *families, size_t count)
{
    /* Every family the closure kept must be named as deferred and absent from
     * the immediate list; the families are the catalog's "test_<family>". */
    for (size_t i = 0; i < count; i++) {
        char name[64];
        (void)snprintf(name, sizeof(name), "test_%s", families[i]);
        if (strstr(proof->groups, name) || !strstr(proof->deferred_groups, name))
            return false;
    }
    return strstr(proof->groups, "test_dev_platform") &&
        proof->compiler_processes == 2 && proof->linker_processes == 0 && proof->complete_graph_linker_processes == 0 &&
        proof->test_processes == 1;
}

static bool dp_rr_overwide(struct dp_rr_fx *f)
{
    f->stage = "overwide proof receipt accounting";
    static const char *const families[] = {"wallet", "net"};
    struct zcl_devloop_plan overwide = f->proof_plan;
    size_t taken = dp_rr_widen_within_cap(&overwide, families, 2);
    /* The wallet family alone must always fit, else this fixture proves
     * nothing about named deferral. */
    if (taken == 0 || strcmp(overwide.closure_groups[0], "wallet") != 0) {
        (void)snprintf(f->why, sizeof(f->why),
                       "wallet closure no longer fits the %zu-group naming cap",
                       DP_RR_EXACT_CAP);
        return false;
    }
    memset(&f->proof, 0, sizeof(f->proof));
    memset(&f->process, 0, sizeof(f->process));
    if (!dp_rr_overwide_a(f, &overwide))
        return false;
    /* The kept families are the leading ones, in order. */
    bool named = dp_rr_overwide_b(&f->proof, families, overwide.closure_groups_len);
    if (!named)
        return false;
    /* Over the naming cap the proof must still select the path floor, defer
     * the rest by count only and never claim completion. The universal
     * closure is over the cap for any catalog larger than the cap. */
    struct zcl_devloop_plan universal = f->proof_plan;
    universal.closure_universal = true;
    memset(&f->proof, 0, sizeof(f->proof));
    memset(&f->process, 0, sizeof(f->process));
    return zcl_test_group_catalog_count() > DP_RR_EXACT_CAP &&
        zcl_devloop_restart_prove_immediate(
            f->root, f->changed, 1, &universal, &f->proof, &f->process,
            f->why, sizeof(f->why)) &&
        f->proof.immediate_proof_complete && !f->proof.proof_complete &&
        f->proof.bounded_proof_deferred && f->proof.deferred_groups[0] == 0 &&
        f->proof.group_count != 0 && f->proof.group_count <= 32 &&
        (size_t)f->proof.group_count + f->proof.deferred_group_count ==
            zcl_test_group_catalog_count() &&
        strstr(f->proof.groups, "test_dev_platform") &&
        f->proof.test_processes == 1;
}

static bool dp_rr_substituted(struct dp_rr_fx *f)
{
    f->stage = "substituted proof group";
    struct zcl_devloop_plan substituted = f->proof_plan;
    (void)snprintf(substituted.path_groups[0],
                   sizeof(substituted.path_groups[0]), "%s", "json");
    memset(&f->proof, 0, sizeof(f->proof));
    memset(&f->process, 0, sizeof(f->process));
    return !zcl_devloop_restart_prove(f->root, f->changed, 1, &substituted, &f->proof,
                                  &f->process, f->why, sizeof(f->why)) &&
        strcmp(f->why,
               "affected proof plan does not match the changed source set") == 0 &&
        f->proof.compiler_processes == 0 && f->proof.linker_processes == 0 && f->proof.complete_graph_linker_processes == 0 &&
        f->proof.test_processes == 0;
}

static bool dp_rr_second_build(struct dp_rr_fx *f)
{
    f->stage = "second edit build";
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    /* A later edit links both its new overlay and the prior source's still
     * exact overlay. The fake linker always requires the first overlay, so
     * this second call fails if the resident forgets earlier direct edits. */
    const char *second[] = { "tools/dev/restart_second.c" };
    memset(receipt, 0, sizeof(*receipt));
    return zcl_devloop_restart_build(f->root, second, 1, receipt, &f->process,
                                   f->why, sizeof(f->why)) &&
        receipt->candidate_probe_passed && receipt->compiler_processes == 2 &&
        receipt->linker_processes == 1 &&
        receipt->complete_graph_linker_processes == dp_restart_complete_links(receipt->linker_processes) &&
        receipt->probe_processes == 1;
}

static bool dp_rr_second_refused(struct dp_rr_fx *f)
{
    f->stage = "second edit refusal";
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    const char *second[] = { "tools/dev/restart_second.c" };
    if (!dp_mk_write(f->root, "tools/dev/restart_second.c",
                     "const char *restart_second(void) { return \".init_array\"; }\n"))
        return false;
    memset(receipt, 0, sizeof(*receipt));
    return !zcl_devloop_restart_build(f->root, second, 1, receipt, &f->process,
                                  f->why, sizeof(f->why)) &&
        strcmp(f->why,
               "overlay link input is missing, unreadable, or owns process initialization") == 0 &&
        receipt->compiler_processes == 2 && receipt->linker_processes == 0 && receipt->complete_graph_linker_processes == 0 &&
        receipt->complete_graph_linker_processes == dp_restart_complete_links(receipt->linker_processes) &&
        receipt->probe_processes == 0;
}

static bool dp_rr_forbidden(struct dp_rr_fx *f)
{
    f->stage = "forbidden input refusal";
    struct zcl_devloop_restart_build_receipt *receipt = &f->receipt;
    const char *forbidden[] = { "core/consensus/src/restart_fixture.c" };
    memset(receipt, 0, sizeof(*receipt));
    return !zcl_devloop_restart_build(f->root, forbidden, 1, receipt, &f->process,
                                  f->why, sizeof(f->why)) &&
        strcmp(f->why, "consensus-risk input is excluded from fast restart") == 0 &&
        receipt->compiler_processes == 0 && receipt->linker_processes == 0 && receipt->complete_graph_linker_processes == 0 &&
        receipt->probe_processes == 0;
}

static bool dp_rr_focused(struct dp_rr_fx *f)
{
    f->stage = "focused scope, stop and supersede";
    f->why[0] = 0;
    return dp_restart_focused_scope_ok(f->root, f->changed, &f->proof_plan, f->why,
                                     sizeof(f->why));
}

static bool dp_rr_stages_build(struct dp_rr_fx *f)
{
    return dp_rr_setup(f) && dp_rr_first_build(f) && dp_rr_mixed_build(f);
}

static bool dp_rr_stages_proof(struct dp_rr_fx *f)
{
    return dp_rr_complete_proof(f) && dp_rr_red_proofs(f) &&
        dp_rr_remembered_red(f) && dp_rr_overlay_proofs(f) &&
        dp_rr_immediate_proof(f);
}

static bool dp_rr_stages_edits(struct dp_rr_fx *f)
{
    return dp_rr_exact_edit_revert(f) && dp_rr_edit_build(f) &&
        dp_rr_revert_build(f) && dp_rr_overwide(f) && dp_rr_substituted(f) &&
        dp_rr_second_build(f) && dp_rr_second_refused(f) && dp_rr_forbidden(f);
}

static void dp_rr_restore_env(const char *name, bool had, const char *saved)
{
    if (had)
        (void)platform_environment_set(name, saved, 1);
    else
        (void)dp_environment_unset(name);
}

static void dp_rr_cleanup(struct dp_rr_fx *f)
{
    if (!f->ok)
        fprintf(stderr, "resident restart fixture failed at %s: %s\n",
                f->stage, f->why[0] ? f->why : "no build reason");
    (void)dp_environment_unset("ZCL_DEVLOOP_TEST_FAIL_GROUPS");
    dp_rr_restore_env("ZCL_DEV_ARTIFACT_CACHE", f->had_cache, f->saved_cache);
    dp_rr_restore_env("ZCL_DEVLOOP_TEST_PROCESS", f->had_process, f->saved_process);
    dp_rr_restore_env("ZCL_DEVLOOP_TEST_FORCE_CACHE_COPY", f->had_force_copy, f->saved_force_copy);
    test_rm_rf_recursive(f->root);
    test_rm_rf_recursive(f->cache_rel);
    (void)unlink(f->compiler_rel);
}

static bool dp_rr_split_plan(struct dp_rr_fx *f)
{
    char dev_plan[2048], test_plan[2048];
    f->stage = "split dev/test restart plan";
    int dn = snprintf(dev_plan, sizeof(dev_plan),
        "CC=%s\nCOMPILER_ID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "BASE_GENERATION=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
        "DEV_CFLAGS=-DZCL_DEV_BUILD\nDEV_LDFLAGS=-pthread\nDEV_LIBS=-lm\n"
        "DEV_OBJ_DIR=build/dev-obj/fixture\nDEV_LINK_RSP=build/dev-obj/fixture/link-inputs.rsp\n"
        "DEV_BASE_RELOC=build/dev-obj/fixture/restart-base.o\n", f->compiler);
    if (dn <= 0 || dn >= (int)sizeof(dev_plan) ||
        !dp_mk_write(f->root, "build/dev-loop/restart.env", dev_plan))
        return false;
    struct zcl_devloop_restart_build_receipt build = {0};
    struct zcl_devloop_restart_proof_receipt proof = {0};
    if (!zcl_devloop_restart_build(f->root, f->changed, 1, &build, &f->process,
                                   f->why, sizeof(f->why)))
        return false;
    if (zcl_devloop_restart_prove(f->root, f->changed, 1, &f->proof_plan,
                                  &proof, &f->process, f->why, sizeof(f->why)) ||
        strcmp(f->why, "restart test action plan absent; run make dev-proof-bundle") != 0)
        return false;
    int tn = snprintf(test_plan, sizeof(test_plan),
        "CC=%s\nCOMPILER_ID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "BASE_GENERATION=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n"
        "TEST_CFLAGS=-DZCL_TESTING\nTEST_LDFLAGS=-pthread\nTEST_LIBS=-lm\n"
        "TEST_OBJ_DIR=build/test-obj/fixture\nTEST_LINK_RSP=build/test-obj/fixture/link-inputs.rsp\n"
        "TEST_BASE_RELOC=build/test-obj/fixture/restart-base.o\n", f->compiler);
    if (tn <= 0 || tn >= (int)sizeof(test_plan) ||
        !dp_mk_write(f->root, "build/dev-loop/restart-test.env", test_plan))
        return false;
    memset(&proof, 0, sizeof(proof));
    if (zcl_devloop_restart_prove(f->root, f->changed, 1, &f->proof_plan,
                                  &proof, &f->process, f->why, sizeof(f->why)) ||
        strcmp(f->why, "restart test action plan does not match dev generation; run make dev-proof-bundle") != 0)
        return false;
    tn = snprintf(test_plan, sizeof(test_plan),
        "CC=%s\nCOMPILER_ID=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
        "BASE_GENERATION=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
        "TEST_CFLAGS=-DZCL_TESTING\nTEST_LDFLAGS=-pthread\nTEST_LIBS=-lm\n"
        "TEST_OBJ_DIR=build/test-obj/fixture\nTEST_LINK_RSP=build/test-obj/fixture/link-inputs.rsp\n"
        "TEST_BASE_RELOC=build/test-obj/fixture/restart-base.o\n", f->compiler);
    if (tn <= 0 || tn >= (int)sizeof(test_plan) ||
        !dp_mk_write(f->root, "build/dev-loop/restart-test.env", test_plan))
        return false;
    memset(&proof, 0, sizeof(proof));
    return zcl_devloop_restart_prove(f->root, f->changed, 1, &f->proof_plan,
                                     &proof, &f->process, f->why, sizeof(f->why));
}

static bool run_resident_restart_fixture(void)
{
    struct dp_rr_fx f = {0};
    f.stage = "fixture setup";
    if (!dp_rr_paths(&f))
        return false;
    dp_rr_save_env(&f);
    f.ok = dp_rr_stages_build(&f) && dp_rr_stages_proof(&f) &&
        dp_rr_stages_edits(&f) && dp_rr_focused(&f) && dp_rr_split_plan(&f);
    dp_rr_cleanup(&f);
    return f.ok;
}

static const char dp_restart_plan_fields[] =
    "COMPILER_ID="
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    "BASE_GENERATION="
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n"
    "DEV_CFLAGS=-DZCL_DEV_BUILD\nDEV_LDFLAGS=-pthread\nDEV_LIBS=-lm\n"
    "DEV_OBJ_DIR=build/objects\nDEV_LINK_RSP=build/objects/a\n"
    "DEV_BASE_RELOC=build/objects/a\nTEST_CFLAGS=-DZCL_TESTING\n"
    "TEST_LDFLAGS=-pthread\nTEST_LIBS=-lm\nTEST_OBJ_DIR=build/objects\n"
    "TEST_LINK_RSP=build/objects/a\nTEST_BASE_RELOC=build/objects/a";

struct dp_restart_plan_record_case {
    const char *name;
    const char *prefix;
    size_t prefix_size;
    size_t comment_size;
    bool malformed;
};

static bool dp_restart_plan_comment(FILE *f, size_t size)
{
    if (size == 0) return true;
    if (fputc('#', f) == EOF) return false;
    for (size_t i = 1; i < size; i++)
        if (fputc('x', f) == EOF) return false;
    return fputc('\n', f) != EOF;
}

static bool dp_restart_plan_write_bytes(
    const char *path, const struct dp_restart_plan_record_case *item)
{
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool written = dp_restart_plan_comment(f, item->comment_size) &&
        fwrite(item->prefix, 1, item->prefix_size, f) == item->prefix_size &&
        fwrite(dp_restart_plan_fields, 1, sizeof(dp_restart_plan_fields) - 1,
               f) == sizeof(dp_restart_plan_fields) - 1;
    int closed = fclose(f);
    return written && closed == 0;
}

static bool dp_restart_plan_prepare(
    const char *root, const struct dp_restart_plan_record_case *item)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/build/dev-loop/restart.env", root);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    if (!dp_mk_write(root, "Makefile", "# fixture\n")) return false;
    /* No object graph: accepted records stop before any compiler launch. */
    return dp_mk_write(root, "build/dev-loop/restart.env", "") &&
           dp_restart_plan_write_bytes(path, item);
}

static int test_restart_plan_hidden_suffix(void)
{
    int failures = 0;
    const char *changed[] = {"tools/dev/restart_fixture.c"};
    static const struct dp_restart_plan_record_case cases[] = {
        {"restart plan: hidden NUL in field", "CC=cc\0ignored\n",
         sizeof("CC=cc\0ignored\n") - 1, 0, true},
        /* RR_TEXT_MAX + 32 includes the C string terminator. */
        {"restart plan: overlong comment", "CC=cc\n", 6, 16416, true},
        {"restart plan: embedded CR", "CC=cc\rignored\n",
         sizeof("CC=cc\rignored\n") - 1, 0, true},
        {"restart plan: bounded final record without newline",
         "CC=cc\n", 6, 0, false},
        {"restart plan: CRLF record", "CC=cc\r\n", 7, 0, false},
        {"restart plan: maximum bounded comment", "CC=cc\n", 6, 16415, false},
        {"restart plan: hidden NUL in comment", "# note\0hidden\nCC=cc\n",
         sizeof("# note\0hidden\nCC=cc\n") - 1, 0, true},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char root[PATH_MAX] = {0};
        TEST(cases[i].name) {
            ASSERT(test_mkdtemp(root, sizeof(root), "restart_plan_bytes") != NULL);
            ASSERT(dp_restart_plan_prepare(root, &cases[i]));
            struct zcl_devloop_restart_build_receipt receipt = {0};
            struct zcl_devloop_process_result process = {0};
            char why[256] = {0};
            ASSERT(!zcl_devloop_restart_build(root, changed, 1, &receipt, &process,
                                            why, sizeof(why)));
            ASSERT_STR_EQ(why, cases[i].malformed
                ? "restart action plan has a malformed record"
                : "restart action plan incomplete or its object graph is absent");
            ASSERT(receipt.compiler_processes == 0);
            PASS();
        } _test_next:;
        if (root[0] && test_rm_rf_recursive(root) != 0) failures++;
    }
    return failures;
}

extern bool zcl_devloop_restart_arguments_test(char *text, const char **argv,
                                               size_t capacity, size_t *count);

static bool dp_restart_argument_refusals(void)
{
    const char *const malformed[] = {"cc 'unterminated", "cc \"unterminated", "cc trailing\\"};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); i++) {
        char text[128]; const char *argv[8]; size_t count = 0;
        snprintf(text, sizeof(text), "%s", malformed[i]);
        if (zcl_devloop_restart_arguments_test(text, argv, 8, &count)) return false;
    }
    char overflow[] = "cc one two"; const char *argv[3]; size_t count = 0;
    if (zcl_devloop_restart_arguments_test(overflow, argv, 3, &count)) return false;
    char literal[] = "cc '' '$HOME' \"a\\q\""; const char *words[8];
    return zcl_devloop_restart_arguments_test(literal, words, 8, &count) && count == 4 &&
        !strcmp(words[1], "") && !strcmp(words[2], "$HOME") && !strcmp(words[3], "a\\q");
}

static bool dp_restart_arguments_compile(const char *root)
{
    static const char source[] =
        "#include <string.h>\n#include \"quoted.h\"\n#include \"escaped.h\"\n"
        "int main(void) { return strcmp(ZCL_RESTART_STRING, \"14.0\") || "
        "strcmp(ZCL_RESTART_SPACE, \"quoted value\") || QUOTED != 7 || ESCAPED != 9; }\n";
    if (!dp_mk_write(root, "quoted space/quoted.h", "#define QUOTED 7\n") ||
        !dp_mk_write(root, "escaped space/escaped.h", "#define ESCAPED 9\n") ||
        !dp_mk_write(root, "probe.c", source)) return false;
    char command[PATH_MAX * 6], binary[PATH_MAX], output[4096];
    int n = snprintf(binary, sizeof(binary), "%s/probe", root);
    if (n < 0 || (size_t)n >= sizeof(binary)) return false;
    n = snprintf(command, sizeof(command),
        "cc -std=c23 -Wall -Wextra -Werror -pedantic "
        "-DZCL_RESTART_STRING=\\\"14.0\\\" -DZCL_RESTART_SPACE='\"quoted value\"' "
        "-I'%s/quoted space' -I%s/escaped\\ space '%s/probe.c' -o '%s'",
        root, root, root, binary);
    if (n < 0 || (size_t)n >= sizeof(command)) return false;
    const char *argv[32]; size_t count = 0; bool timed_out = false;
    if (!zcl_devloop_restart_arguments_test(command, argv, 32, &count) || !count)
        return false;
    int result = zcl_spawn_capture_observed(argv, output, sizeof(output), 30000, &timed_out);
    if (result != 0 || timed_out) {
        fprintf(stderr, "restart argument compiler result=%d timeout=%d output=%s\n",
                result, timed_out, output); return false;
    }
    const char *run[] = {binary, NULL};
    return zcl_spawn_capture_observed(run, output, sizeof(output), 30000, &timed_out) == 0 && !timed_out;
}

static int test_restart_argument_encoding(void)
{
    int failures = 0; char root[PATH_MAX] = {0};
    TEST("dev platform: native restart decodes quoted flags for the real compiler and refuses malformed argv") {
        ASSERT(dp_restart_argument_refusals());
        ASSERT(test_mkdtemp(root, sizeof(root), "restart_arguments") != NULL);
        ASSERT(dp_restart_arguments_compile(root));
        PASS();
    } _test_next:;
    if (root[0] && test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}

static int test_resident_restart_builder(void)
{
    int failures = 0;
    TEST("dev platform: resident restart builds and probes an isolated candidate without Make") {
        ASSERT(run_resident_restart_fixture());
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__APPLE__)
static int dp_darwin_open_executable(char executable[PATH_MAX])
{
    char unresolved[PATH_MAX];
    uint32_t unresolved_len = sizeof(unresolved);
    if (_NSGetExecutablePath(unresolved, &unresolved_len) != 0 ||
        realpath(unresolved, executable) == NULL)
        return -1;
    return open(executable, O_RDONLY | O_CLOEXEC);
}

static bool dp_darwin_source_record_ok(const char *executable, int fd)
{
    struct zcl_devloop_process_result result = {0};
    const char *argv[] = { executable, "--source-record", NULL };
    bool ok = zcl_devloop_process_run_fd(".", fd, argv, 30000, &result) &&
              result.exit_code == 0 && result.term_signal == 0 &&
              !result.timed_out && !result.cancelled &&
              result.output_len >= 131 && result.startup_us > 0;
    char source_id[65] = {0}, mutation_id[65] = {0}, extra = 0;
    int complete = 0;
    if (ok)
        ok = sscanf(result.output, "%64[0-9a-f] %d %64[0-9a-f] %c",
                    source_id, &complete, mutation_id, &extra) == 3 &&
             strlen(source_id) == 64 && strlen(mutation_id) == 64 &&
             complete == 1;
    return ok;
}

static bool run_darwin_attested_descriptor_fixture(void)
{
    const char *saved = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved_copy = saved ? strdup(saved) : NULL;
    if (saved && !saved_copy)
        return false;

    char executable[PATH_MAX];
    int fd = dp_darwin_open_executable(executable);
    bool ok = fd >= 0;
    if (ok && platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1)
                  != 0)
        ok = false;

    if (ok)
        ok = dp_darwin_source_record_ok(executable, fd);

    if (fd >= 0)
        close(fd);
    if (saved_copy) {
        if (platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", saved_copy,
                                     1) != 0)
            ok = false;
        free(saved_copy);
    } else if (dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS") != 0) {
        ok = false;
    }
    return ok;
}

static int test_darwin_attested_descriptor_process(void)
{
    int failures = 0;
    TEST("dev platform: Darwin executes the open Mach-O only after kernel CodeDirectory attestation") {
        ASSERT(run_darwin_attested_descriptor_fixture());
        PASS();
    } _test_next:;
    return failures;
}
#endif

struct dp_cancel_fixture {
    struct zcl_devloop_process_result result;
    struct zcl_devloop_process_result refused;
    int64_t now_ns;
    long pid;
    bool entered;
    bool ran;
    bool spawned;
    int refusal_errno;
};

static int64_t dp_cancel_clock_ns(void *opaque)
{
    struct dp_cancel_fixture *fixture = opaque;
    fixture->now_ns += INT64_C(10000000);
    return fixture->now_ns;
}

static int64_t dp_cancel_clock_wall_ms(void *opaque)
{
    (void)opaque;
    return 0;
}

static bool dp_cancel_observed(const struct dp_cancel_fixture *fixture)
{
    int status = 0;
    const struct zcl_devloop_process_result *result = &fixture->result;
    return fixture->entered && fixture->pid > 1 && result->cancelled &&
           !result->timed_out && result->term_signal == SIGTERM &&
           waitpid((pid_t)fixture->pid, &status, WNOHANG) == -1 &&
           errno == ECHILD;
}

static bool dp_cancel_active_child_poll(void *opaque)
{
    struct dp_cancel_fixture *fixture = opaque;
    if (fixture->entered)
        return true;
    char *end = NULL;
    errno = 0;
    long pid = strtol(fixture->result.output, &end, 10);
    /* A partial output drain is not evidence of the child's exact PID. */
    if (errno != 0 || pid <= 1 || *end != '\n')
        return false;
    fixture->pid = pid;
    fixture->entered = true;
    fixture->now_ns += INT64_C(9000000000);
    return true;
}

static bool dp_cancel_run_fixture(struct dp_cancel_fixture *fixture)
{
    char saved_copy[4096];
    const char *saved = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    bool had_saved = saved != NULL;
    if (saved) {
        size_t len = strlen(saved);
        if (len >= sizeof(saved_copy)) {
            fprintf(stderr, "dev platform: cancellation fixture environment too long\n");
            return false;
        }
        memcpy(saved_copy, saved, len + 1);
    }
    if (platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0) {
        perror("dev platform: enable cancellation fixture");
        return false;
    }
    const clock_iface_t *previous = clock_default();
    static clock_iface_t clock;
    clock = (clock_iface_t){dp_cancel_clock_ns, dp_cancel_clock_wall_ms, fixture};
    const char *argv[] = {"sh", "-c", "echo $$; exec sleep 30", NULL};
    zcl_devloop_process_cancel_clear();
    zcl_devloop_process_cancel_poll_set(dp_cancel_active_child_poll, fixture);
    clock_set_default(&clock);
    int64_t started = platform_time_monotonic_us();
    fixture->ran = zcl_devloop_process_run(".", argv, 60000, &fixture->result);
    int64_t elapsed_us = platform_time_monotonic_us() - started;
    zcl_devloop_process_cancel_poll_clear();
    zcl_devloop_process_cancel_clear();
    zcl_devloop_process_cancel_request();
    fixture->spawned = zcl_devloop_process_run(".", argv, 60000, &fixture->refused);
    fixture->refusal_errno = errno;
    zcl_devloop_process_cancel_clear();
    clock_set_default(previous);
    int restored = had_saved
        ? platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", saved_copy, 1)
        : dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS");
    if (restored != 0)
        perror("dev platform: restore cancellation fixture environment");
    printf("  dev platform: cancel virtual_elapsed_us=%lld "
           "injected_pause_us=%lld\n", (long long)elapsed_us,
           (long long)(fixture->entered ? 9000000 : 0));
    return restored == 0;
}

/* Run from the exact dev_platform group: shard partition validation alone
 * cannot distinguish an output-EOF regression. The child closes its output
 * and stays alive until two bounded waits have excluded that descriptor. */
struct dp_eof_fixture {
    int report[2], gate[2];
    unsigned stale, closed;
    bool budgets, released;
    char saved[2][4096];
    bool present[2];
    struct dp_cancel_fixture clock;
    struct zcl_devloop_process_result result;
};

static const char *const dp_eof_env[] = {
    "ZCL_DEVLOOP_TEST_PROCESS", "ZCL_DEVLOOP_TEST_WAIT_REPORT_FD"
};

static bool dp_eof_save_env(struct dp_eof_fixture *fixture)
{
    for (size_t i = 0; i < 2; i++) {
        const char *value = getenv(dp_eof_env[i]);
        fixture->present[i] = value != NULL;
        if (!value) continue;
        size_t len = strlen(value);
        if (len >= sizeof(fixture->saved[i])) return false;
        memcpy(fixture->saved[i], value, len + 1);
    }
    return true;
}

static bool dp_eof_restore_env(const struct dp_eof_fixture *fixture)
{
    bool ok = true;
    for (size_t i = 0; i < 2; i++) {
        int rc = fixture->present[i]
            ? platform_environment_set(dp_eof_env[i], fixture->saved[i], 1)
            : dp_environment_unset(dp_eof_env[i]);
        if (rc != 0) ok = false;
    }
    return ok;
}

static bool dp_eof_wait_poll(void *opaque)
{
    struct dp_eof_fixture *fixture = opaque;
    int observation[2];
    ssize_t got = read(fixture->report[0], observation, sizeof(observation));
    if (got == (ssize_t)sizeof(observation)) {
        struct pollfd pending = {.fd = observation[0], .events = POLLIN};
        if (poll(&pending, 1, 0) > 0 && (pending.revents & POLLHUP))
            fixture->stale++;
        fixture->budgets &= observation[1] > 0 && observation[1] <= 5;
        if (observation[0] == -1 && ++fixture->closed == 2)
            fixture->released = write(fixture->gate[1], "go\n", 3) == 3;
    } else if (got >= 0 || (errno != EAGAIN && errno != EINTR)) {
        fixture->budgets = false;
        return true;
    }
    /* Missing EOF exclusion is an assertion failure after bounded observations,
     * rather than a hung test or dependence on elapsed wall time. */
    return fixture->stale >= 128;
}

static bool dp_eof_run(struct dp_eof_fixture *fixture)
{
    char target[32], command[160];
    int n = snprintf(target, sizeof(target), "%d", fixture->report[1]);
    int m = snprintf(command, sizeof(command),
        "printf preserved; exec 1>&- 2>&-; read line </dev/fd/%d",
        fixture->gate[0]);
    if (n <= 0 || (size_t)n >= sizeof(target) ||
        m <= 0 || (size_t)m >= sizeof(command)) return false;
    if (platform_environment_set(dp_eof_env[0], "1", 1) != 0 ||
        platform_environment_set(dp_eof_env[1], target, 1) != 0) return false;
    const clock_iface_t *previous = clock_default();
    clock_iface_t clock = {
        dp_cancel_clock_ns, dp_cancel_clock_wall_ms, &fixture->clock
    };
    const char *argv[] = {"sh", "-c", command, NULL};
    zcl_devloop_process_cancel_clear();
    zcl_devloop_process_cancel_poll_set(dp_eof_wait_poll, fixture);
    clock_set_default(&clock);
    bool ran = zcl_devloop_process_run(".", argv, 60000, &fixture->result);
    clock_set_default(previous);
    zcl_devloop_process_cancel_poll_clear();
    zcl_devloop_process_cancel_clear();
    return ran;
}

static bool dp_eof_fixture_run(struct dp_eof_fixture *fixture)
{
    if (!dp_eof_save_env(fixture)) return false;
    bool setup = pipe(fixture->report) == 0 && pipe(fixture->gate) == 0;
    if (setup)
        setup = fcntl(fixture->report[0], F_SETFL, O_NONBLOCK) == 0;
    /* Only the gate reader is needed by the executed child. */
    if (setup)
        setup = fcntl(fixture->report[0], F_SETFD, FD_CLOEXEC) == 0 &&
                fcntl(fixture->report[1], F_SETFD, FD_CLOEXEC) == 0 &&
                fcntl(fixture->gate[1], F_SETFD, FD_CLOEXEC) == 0;
    bool ran = setup && dp_eof_run(fixture);
    bool restored = dp_eof_restore_env(fixture);
    for (size_t i = 0; i < 2; i++) {
        if (fixture->report[i] >= 0) close(fixture->report[i]);
        if (fixture->gate[i] >= 0) close(fixture->gate[i]);
    }
    return ran && restored;
}

static int test_process_output_eof(void)
{
    int failures = 0;
    TEST("dev platform: EOF excludes the drained output pipe while the child is alive") {
        static struct dp_eof_fixture fixture;
        fixture = (struct dp_eof_fixture){
            .report = {-1, -1}, .gate = {-1, -1}, .budgets = true
        };
        ASSERT(dp_eof_fixture_run(&fixture));
        ASSERT(fixture.closed >= 2 && fixture.released);
        ASSERT(fixture.budgets);
        const struct zcl_devloop_process_result *result = &fixture.result;
        ASSERT(result->exit_code == 0 && !result->cancelled &&
               !result->timed_out && !result->output_truncated);
        ASSERT(strcmp(result->output, "preserved") == 0);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
static bool dp_process_restore_test_env(const char *saved, bool changed)
{
    if (!changed) return true;
    return saved ? platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", saved, 1) == 0 :
                   dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS") == 0;
}

struct dp_process_overlap {
    bool exclusive;
    int executable, inherited;
    struct zcl_devloop_process_result result;
};

static void *dp_process_overlap_run(void *context)
{
    struct dp_process_overlap *f = context;
    const char *argv[] = {"/bin/sh", "-c", "true", NULL};
    const char *env[] = {"PATH=/usr/bin:/bin", NULL};
    if (f->exclusive)
        (void)zcl_devloop_process_run_fd_inherit(".", f->executable, argv, env,
                                                  f->inherited, 30000, NULL, NULL, &f->result);
    else
        (void)zcl_devloop_process_run(".", argv, 30000, &f->result);
    return NULL;
}

static int test_resident_process_overlap(void)
{
    int failures = 0, executable = -1, inherited = -1, notify[2] = {-1, -1};
    pthread_t thread;
    bool started = false, changed = false;
    const char *old = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = old ? strdup(old) : NULL;
    TEST("dev platform: inherited lock runner refuses overlapping cancellation owners") {
        ASSERT(!old || saved);
        executable = open("/bin/sh", O_RDONLY | O_CLOEXEC);
        inherited = open("/dev/null", O_RDONLY | O_CLOEXEC);
        ASSERT(executable >= 0 && inherited >= 3 && pipe(notify) == 0);
        ASSERT(platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        changed = true;
        zcl_devloop_process_cancel_clear();
        for (int exclusive = 0; exclusive <= 1; ++exclusive) {
            struct dp_process_overlap f = {.exclusive = exclusive != 0,
                .executable = executable, .inherited = inherited};
            zcl_devloop_process_test_preexec_notify_fd_set(notify[1]);
            ASSERT(pthread_create(&thread, NULL, dp_process_overlap_run, &f) == 0);
            started = true;
            struct pollfd p = {.fd = notify[0], .events = POLLIN};
            pid_t pids[2];
            ASSERT(poll(&p, 1, 5000) == 1);
            ASSERT(read(notify[0], pids, sizeof(pids)) == (ssize_t)sizeof(pids));
            const char *argv[] = {"/bin/sh", "-c", "true", NULL};
            const char *env[] = {"PATH=/usr/bin:/bin", NULL};
            struct zcl_devloop_process_result result = {0};
            errno = 0;
            ASSERT(!zcl_devloop_process_run_fd_inherit(".", executable, argv, env,
                                                        inherited, 30000, NULL, NULL, &result));
            ASSERT(errno == EBUSY);
            if (exclusive) {
                errno = 0;
                ASSERT(!zcl_devloop_process_run(".", argv, 30000, &result));
                ASSERT(errno == EBUSY);
            }
            zcl_devloop_process_cancel_request();
            ASSERT(pthread_join(thread, NULL) == 0);
            started = false;
            ASSERT(f.result.cancelled && !f.result.timed_out);
            ASSERT(!zcl_devloop_process_cleanup_uncertain());
            errno = 0;
            ASSERT(waitpid(pids[1], NULL, WNOHANG) == -1 && errno == ECHILD);
            zcl_devloop_process_test_preexec_notify_fd_set(-1);
            zcl_devloop_process_cancel_clear();
        }
        PASS();
    } _test_next:;
    if (started) {
        zcl_devloop_process_cancel_request();
        (void)pthread_join(thread, NULL);
    }
    zcl_devloop_process_test_preexec_notify_fd_set(-1);
    zcl_devloop_process_cancel_clear();
    if (notify[0] >= 0) close(notify[0]);
    if (notify[1] >= 0) close(notify[1]);
    if (executable >= 0) close(executable);
    if (inherited >= 0) close(inherited);
    if (!dp_process_restore_test_env(saved, changed)) failures++;
    free(saved);
    return failures;
}
#endif

#if defined(__linux__)
static bool dp_uncertain_boundary_child(const char *marker)
{
    int binary = open("/bin/sh", O_RDONLY | O_CLOEXEC);
    int inherited = open("/dev/null", O_RDONLY | O_CLOEXEC);
    char command[PATH_MAX + 32];
    if (binary < 0 || inherited < 3 ||
        snprintf(command, sizeof(command), "touch %s", marker) >= (int)sizeof(command))
        return false;
    const char *argv[] = {"/bin/sh", "-c", command, NULL};
    const char *env[] = {"PATH=/usr/bin:/bin", NULL};
    struct zcl_devloop_process_result result = {0};
    zcl_devloop_process_cleanup_reset();
    zcl_devloop_process_cancel_clear();
    zcl_devloop_process_test_uncertain_after_acquire();
    errno = 0;
    bool refused = !zcl_devloop_process_run_fd_inherit(".", binary, argv, env,
                                                        inherited, 5000, NULL, NULL, &result);
    bool ok = refused && errno == EBUSY && result.exit_code == -1 &&
              zcl_devloop_process_cleanup_uncertain() && access(marker, F_OK) != 0;
    zcl_devloop_process_cleanup_reset();
    const char *next[] = {"/bin/sh", "-c", "true", NULL};
    ok = ok && zcl_devloop_process_run(".", next, 5000, &result) &&
         result.exit_code == 0 && !result.cancelled && !result.timed_out;
    close(binary);
    close(inherited);
    return ok;
}

static int test_resident_process_uncertain_fence(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0}, marker[PATH_MAX];
    pid_t child = -1;
    TEST("dev platform: post-acquire uncertain cleanup refuses without launching") {
        ASSERT(test_mkdtemp(root, sizeof(root), "process_uncertain_fence") != NULL);
        ASSERT(snprintf(marker, sizeof(marker), "%s/launched", root) < (int)sizeof(marker));
        child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            if (platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) != 0)
                _exit(2);
            _exit(dp_uncertain_boundary_child(marker) ? 0 : 1);
        }
        int status = 0;
        pid_t waited;
        do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
        child = -1;
        ASSERT(waited > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(access(marker, F_OK) != 0 && errno == ENOENT);
        PASS();
    } _test_next:;
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}
#endif

#if defined(__linux__)
struct dp_percall_cancel_fixture {
    int notify;
    pid_t pids[2];
    bool fired;
    unsigned legacy_polls;
};

static bool dp_percall_cancel(void *context)
{
    struct dp_percall_cancel_fixture *f = context;
    struct pollfd p = {.fd = f->notify, .events = POLLIN};
    if (f->fired) return true;
    if (poll(&p, 1, 0) != 1 || !(p.revents & POLLIN)) return false;
    f->fired = read(f->notify, f->pids, sizeof(f->pids)) == (ssize_t)sizeof(f->pids);
    return f->fired;
}

static bool dp_percall_legacy_poll(void *context)
{
    struct dp_percall_cancel_fixture *f = context;
    f->legacy_polls++;
    return false;
}

static int test_resident_process_percall_cancel(void)
{
    int failures = 0, executable = -1, inherited = -1, notify[2] = {-1, -1};
    bool changed = false, poll_set = false;
    const char *old = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = old ? strdup(old) : NULL;
    TEST("dev platform: per-call cancellation reaps child and preserves legacy poll") {
        ASSERT(!old || saved);
        executable = open("/bin/sh", O_RDONLY | O_CLOEXEC);
        inherited = open("/dev/null", O_RDONLY | O_CLOEXEC);
        ASSERT(executable >= 0 && inherited >= 3 && pipe(notify) == 0);
        ASSERT(platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        changed = true;
        zcl_devloop_process_cancel_clear();
        struct dp_percall_cancel_fixture f = {.notify = notify[0]};
        zcl_devloop_process_cancel_poll_set(dp_percall_legacy_poll, &f);
        poll_set = true;
        zcl_devloop_process_test_preexec_notify_fd_set(notify[1]);
        const char *argv[] = {"/bin/sh", "-c", "true", NULL};
        const char *env[] = {"PATH=/usr/bin:/bin", NULL};
        struct zcl_devloop_process_result result = {0};
        ASSERT(!zcl_devloop_process_run_fd_inherit(".", executable, argv, env,
            inherited, 30000, dp_percall_cancel, &f, &result));
        ASSERT(f.fired && result.cancelled && !result.timed_out);
        ASSERT(!zcl_devloop_process_cancel_requested());
        ASSERT(!zcl_devloop_process_cleanup_uncertain());
        errno = 0;
        ASSERT(waitpid(f.pids[1], NULL, WNOHANG) == -1 && errno == ECHILD);
        zcl_devloop_process_test_preexec_notify_fd_set(-1);
        unsigned before = f.legacy_polls;
        const char *legacy[] = {"/bin/sh", "-c", "sleep 0.1", NULL};
        ASSERT(zcl_devloop_process_run(".", legacy, 5000, &result));
        ASSERT(result.exit_code == 0 && f.legacy_polls > before);
        PASS();
    } _test_next:;
    zcl_devloop_process_test_preexec_notify_fd_set(-1);
    if (poll_set) zcl_devloop_process_cancel_poll_clear();
    zcl_devloop_process_cancel_clear();
    if (notify[0] >= 0) close(notify[0]);
    if (notify[1] >= 0) close(notify[1]);
    if (executable >= 0) close(executable);
    if (inherited >= 0) close(inherited);
    if (!dp_process_restore_test_env(saved, changed)) failures++;
    free(saved);
    return failures;
}
#endif

#if defined(__linux__)
static int test_resident_process_inherited_fd(void)
{
    int failures = 0, binary = -1, keep = -1, drop = -1;
    char root[PATH_MAX] = {0}, a[PATH_MAX], b[PATH_MAX], env_keep[40], env_drop[40];
    const char *old = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = old ? strdup(old) : NULL;
    bool changed = false;
    TEST("dev platform: descriptor execution inherits only the requested descriptor") {
        ASSERT(!old || saved);
        ASSERT(test_mkdtemp(root, sizeof(root), "process_fd_allowlist") != NULL);
        ASSERT(snprintf(a, sizeof(a), "%s/keep", root) < (int)sizeof(a));
        ASSERT(snprintf(b, sizeof(b), "%s/drop", root) < (int)sizeof(b));
        binary = open("/bin/sh", O_RDONLY | O_CLOEXEC);
        keep = open(a, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        drop = open(b, O_RDWR | O_CREAT, 0600);
        ASSERT(binary >= 0 && keep >= 3 && drop >= 3);
        ASSERT(snprintf(env_keep, sizeof(env_keep), "KEEP_FD=%d", keep) < (int)sizeof(env_keep));
        ASSERT(snprintf(env_drop, sizeof(env_drop), "DROP_FD=%d", drop) < (int)sizeof(env_drop));
        ASSERT(platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);
        changed = true;
        const char *env[] = {env_keep, env_drop, "PATH=/usr/bin:/bin", NULL};
        const char *argv[] = {"/bin/sh", "-c",
            "test -e /proc/self/fd/$KEEP_FD && test ! -e /proc/self/fd/$DROP_FD", NULL};
        struct zcl_devloop_process_result result = {0};
        ASSERT(zcl_devloop_process_run_fd_inherit(".", binary, argv, env, keep, 30000, NULL, NULL, &result));
        ASSERT(result.exit_code == 0 && !result.term_signal && !result.timed_out && !result.cancelled);
        ASSERT((fcntl(keep, F_GETFD) & FD_CLOEXEC) != 0);
        PASS();
    } _test_next:;
    if (binary >= 0) close(binary);
    if (keep >= 0) close(keep);
    if (drop >= 0) close(drop);
    if (changed && (saved ? platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", saved, 1) :
                          dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS")) != 0) failures++;
    free(saved);
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}
#endif

static int test_resident_process_cancellation(void)
{
    int failures = 0;
    TEST("dev platform: resident cancellation stops an active child and refuses a new spawn") {
        static struct dp_cancel_fixture fixture;
        fixture = (struct dp_cancel_fixture){0};
        ASSERT(dp_cancel_run_fixture(&fixture));
        ASSERT(fixture.ran);
        ASSERT(dp_cancel_observed(&fixture));
        ASSERT(!fixture.spawned && fixture.refused.cancelled &&
               fixture.refusal_errno == ECANCELED);
        PASS();
    } _test_next:;
    return failures;
}

#if defined(ZCL_DEVLOOP_WATCH_PATH_EVENT)
static bool watch_path_json_exact(const char *out, size_t n, bool queued)
{
    if (!zutf8_validate_n(out, n) || !json_valid(out, n)) return false;
    struct json_value doc = {0};
    if (!json_read(&doc, out, n)) return false;
    const char *text = json_get_str(json_get(&doc,
        queued ? "first_queued_path" : "first_path"));
    bool exact = text && strcmp(text, "a\xc3\xa9\"\\\n.c") == 0;
    json_free(&doc);
    return exact;
}

static bool watch_path_stream_encoding(FILE *stream, bool queued)
{
    /* NULL, invalid lead, stray continuation, overlong encoding, surrogate,
     * out-of-range scalar, and truncation must leave the stream untouched. */
    const char *invalid[] = {
        NULL, "a\xff.c", "a\x80.c", "a\xc0\xaf.c", "a\xed\xa0\x80.c",
        "a\xf4\x90\x80\x80.c", "a\xe2\x82"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        if (zcl_devloop_watch_path_event(stream, invalid[i], 1, 2, false, queued))
            return false;
        if (ftell(stream) != 0) return false;
    }
    if (!zcl_devloop_watch_path_event(stream, "a\xc3\xa9\"\\\n.c",
                                    1, 2, false, queued)) return false;
    if (fflush(stream) != 0 || fseek(stream, 0, SEEK_SET) != 0) return false;
    char out[512] = {0};
    size_t n = fread(out, 1, sizeof(out) - 1, stream);
    if (ferror(stream) || !feof(stream)) return false;
    return watch_path_json_exact(out, n, queued);
}

static bool watch_path_encoding_fixture(bool queued)
{
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "watch_path_encoding");
    if (fd < 0) return false;
    FILE *stream = fdopen(fd, "w+");
    if (!stream) {
        (void)close(fd);
        (void)unlink(path);
        return false;
    }
    bool exact = watch_path_stream_encoding(stream, queued);
    int closed = fclose(stream);
    int removed = unlink(path);
    return exact && closed == 0 && removed == 0;
}

#endif

#if defined(__linux__)
/* The serializer unit checks above are supplementary. These four runs enter
 * the public watcher, ingest real inotify edits, and observe its completion. */
struct dp_watch_path_fixture {
    const char *root;
    const char *path;
    int output_fd;
    bool queued;
    bool injected;
    bool failed;
    unsigned foreground_calls;
    bool stopped_drained;
};

static bool dp_watch_capture_read(int fd, char *out, size_t cap)
{
    ssize_t n = pread(fd, out, cap - 1, 0);
    if (n < 0 || (size_t)n == cap - 1) return false;
    out[n] = 0;
    return true;
}

static bool dp_watch_path_stop(void *opaque)
{
    struct dp_watch_path_fixture *f = opaque;
    char out[32768];
    if (!dp_watch_capture_read(f->output_fd, out, sizeof(out))) {
        f->failed = true;
        return true;
    }
    /* Refusal must leave the reactor immediately, before any further poll. */
    if (strstr(out, "source epoch path is not valid UTF-8")) f->failed = true;
    if (!f->injected && strstr(out, "\"status\":\"watching\"")) {
        f->injected = true;
        f->failed = !dp_mk_write(f->root, f->queued ? "seed.c" : f->path,
                                 "int seed(void){return 1;}\n");
    }
    return f->failed || strstr(out, f->queued
        ? "\"first_queued_path\":" : "\"first_path\":") != NULL;
}

static void dp_watch_path_foreground(void *opaque)
{
    struct dp_watch_path_fixture *f = opaque;
    f->foreground_calls++;
    if (f->queued && !dp_mk_write(f->root, f->path,
                                 "int queued(void){return 2;}\n"))
        f->failed = true;
}

static bool dp_watch_journal_drained(const char *root)
{
    int64_t latest = 0, durable = 0;
    int status = 0;
    return zcl_devloop_cycle_stream_marks(root, &latest, &durable) &&
        latest > 0 && latest == durable &&
        waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD;
}

static bool dp_watch_lock_state(const char *root, bool released)
{
    char lock_path[PATH_MAX];
    if (!zcl_devloop_watch_lock_path(root, lock_path, sizeof(lock_path)))
        return false;
    int fd = open(lock_path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return false;
    int rc = flock(fd, LOCK_EX | LOCK_NB);
    bool exact = released ? rc == 0 : rc < 0 && errno == EWOULDBLOCK;
    if (close(fd) != 0) exact = false;
    return exact;
}

static void dp_watch_path_stopped(void *opaque)
{
    struct dp_watch_path_fixture *f = opaque;
    /* Before stopped is emitted the sealer is joined and the journal is
     * durable, while the singleton still excludes another watcher. */
    f->stopped_drained = dp_watch_journal_drained(f->root) &&
        dp_watch_lock_state(f->root, false);
}

static void dp_watch_path_child(struct dp_watch_path_fixture *f)
{
    if (setsid() < 0 || dup2(f->output_fd, STDOUT_FILENO) < 0 ||
        dup2(f->output_fd, STDERR_FILENO) < 0 ||
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "0", 1) != 0)
        _exit(120);
    /* The outer hard bound includes startup, the reactor and its teardown.
     * A signal is a fixture failure, never an encoding-refusal pass. */
    signal(SIGALRM, SIG_DFL);
    alarm(15);
    zcl_devloop_watch_test_foreground_set(dp_watch_path_foreground, f);
    zcl_devloop_watch_test_stopped_set(dp_watch_path_stopped, f);
    int rc = zcl_devloop_watch_mode_until(f->root,
        ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY, dp_watch_path_stop, f);
    if (fflush(stdout) != 0) f->failed = true;
    zcl_devloop_watch_test_foreground_set(NULL, NULL);
    zcl_devloop_watch_test_stopped_set(NULL, NULL);
    bool drained = dp_watch_journal_drained(f->root) &&
        dp_watch_lock_state(f->root, true);
    fprintf(stderr, "watch fixture completion: public_rc=%d stopped_drained=%d "
            "released_drained=%d foreground_calls=%u fixture_failed=%d\n",
            rc, f->stopped_drained, drained, f->foreground_calls, f->failed);
    alarm(0);
    if (f->failed || !f->injected || !drained || !f->stopped_drained ||
        f->foreground_calls != (unsigned)(f->queued || zutf8_validate(f->path)))
        _exit(121);
    _exit(rc);
}

static bool dp_watch_path_fields(const struct json_value *doc, bool queued)
{
    if (json_size(doc) != 5) return false;
    if (!queued) {
        const struct json_value *rescan = json_get(doc, "full_rescan");
        return json_get_int(json_get(doc, "changed_paths")) == 1 &&
            json_get_int(json_get(doc, "mutation_sequence")) > 0 &&
            rescan && rescan->type == JSON_BOOL && !json_get_bool(rescan);
    }
    const char *status = json_get_str(json_get(doc, "status"));
    const char *next = json_get_str(json_get(doc, "agent_next_action"));
    return status && strcmp(status, "superseded") == 0 && next &&
        strcmp(next, "wait for latest verdict") == 0 &&
        json_get_int(json_get(doc, "queued_paths")) == 1;
}

static bool dp_watch_path_record(const char *line, size_t n,
                                 const char *path, bool queued)
{
    if (!zutf8_validate_n(line, n) || !json_valid(line, n)) return false;
    struct json_value doc = {0};
    if (!json_read(&doc, line, n)) return false;
    const char *decoded = json_get_str(json_get(&doc,
        queued ? "first_queued_path" : "first_path"));
    bool exact = decoded && strcmp(decoded, path) == 0 &&
        dp_watch_path_fields(&doc, queued);
    json_free(&doc);
    return exact;
}

struct dp_watch_records {
    const char *path;
    const char *stopped;
    unsigned changed_count;
    unsigned queued_count;
    bool queued;
    bool valid;
};

static bool dp_watch_path_line(const char *line, const char *end,
                               struct dp_watch_records *r)
{
    size_t n = (size_t)(end - line);
    static const char prefix[] = "{\"schema\":\"zcl.dev_source_epoch.v1\",";
    if (n < sizeof(prefix) - 1 || memcmp(line, prefix, sizeof(prefix) - 1) != 0)
        return true;
    const char *key = strstr(line, "\"first_queued_path\":");
    bool queued = key && key < end;
    if (queued) r->queued_count++; else r->changed_count++;
    if (!r->valid && (!r->queued || queued)) return false;
    const char *expected = r->queued && !queued ? "seed.c" : r->path;
    return line < r->stopped && dp_watch_path_record(line, n, expected, queued);
}

static bool dp_watch_path_output(const char *out, const char *path,
                                 bool queued, bool valid)
{
    struct dp_watch_records records = {
        .path = path, .queued = queued, .valid = valid,
        .stopped = strstr(out, "\"status\":\"stopped\""),
    };
    const char *watching = strstr(out, "\"status\":\"watching\"");
    if (!records.stopped || !watching || records.stopped <= watching) return false;
    for (const char *line = out; *line;) {
        const char *end = strchr(line, '\n');
        if (!end || !dp_watch_path_line(line, end, &records)) return false;
        line = end + 1;
    }
    if (records.changed_count != (unsigned)(queued || valid) ||
        records.queued_count != (unsigned)(queued && valid)) return false;
    const char *refusal = strstr(out, "source epoch path is not valid UTF-8");
    if (valid) return refusal == NULL;
    return refusal && refusal < records.stopped;
}

static bool dp_watch_path_wait(pid_t child, bool valid)
{
    int status = 0;
    if (child <= 0) return false;
    pid_t got;
    do { got = waitpid(child, &status, 0); } while (got < 0 && errno == EINTR);
    if (got == child && WIFSIGNALED(status)) (void)kill(-child, SIGKILL);
    bool ok = got == child && WIFEXITED(status) &&
        WEXITSTATUS(status) == (valid ? 0 : 1);
    if (!ok) fprintf(stderr, "watch path production: valid=%d status=%d\n",
                     valid, status);
    return ok;
}

static bool dp_watch_path_run(const char *root, const char *path,
                              bool queued, bool valid)
{
    char capture_path[PATH_MAX], out[32768];
    int fd = test_mkstemp(capture_path, sizeof(capture_path), "watch_production");
    if (fd < 0) return false;
    struct dp_watch_path_fixture fixture = {
        .root = root, .path = path, .output_fd = fd, .queued = queued,
    };
    fflush(NULL);
    pid_t child = fork();
    if (child == 0) dp_watch_path_child(&fixture);
    bool ok = dp_watch_path_wait(child, valid);
    bool captured = dp_watch_capture_read(fd, out, sizeof(out));
    bool exact = captured && dp_watch_path_output(out, path, queued, valid);
    if (!exact) {
        fprintf(stderr, "watch path production: queued=%d valid=%d wrong output\n",
                queued, valid);
        if (captured) (void)fputs(out, stderr);
    }
    ok = ok && exact;
    if (close(fd) != 0) ok = false;
    if (unlink(capture_path) != 0) ok = false;
    return ok;
}

static bool dp_watch_path_production(bool queued, bool valid)
{
    char root[PATH_MAX];
    if (!test_mkdtemp(root, sizeof(root), "watch_path_production")) return false;
    /* Source bytes containing invalid UTF-8 are created only on Linux. */
    const char *path = valid ? "a\xc3\xa9\"\\\n.c" : "a\xff.c";
    bool ok = dp_mk_write(root, "Makefile", "all:\n\t@exit 99\n") &&
        dp_watch_path_run(root, path, queued, valid);
    if (test_rm_rf_recursive(root) != 0) ok = false;
    return ok;
}
#endif

static int test_watch_path_encoding(void)
{
    int failures = 0;
    bool changed = true, queued = true;
#if defined(ZCL_DEVLOOP_WATCH_PATH_EVENT)
    changed = watch_path_encoding_fixture(false);
    queued = watch_path_encoding_fixture(true);
#endif
    bool production[4] = {true, true, true, true};
#if defined(__linux__)
    for (unsigned i = 0; i < 4; i++)
        production[i] = dp_watch_path_production((i & 1u) != 0, i >= 2u);
#endif
    TEST("dev platform: changed and queued paths refuse invalid UTF-8 before output") {
        ASSERT(changed);
        ASSERT(queued);
        for (unsigned i = 0; i < 4; i++) ASSERT(production[i]);
        PASS();
    } _test_next:;
    return failures;
}

static int test_exact_commit_preempts_edit_proof(void)
{
    int failures = 0;
    TEST("dev platform: runnable exact commit retires edit proof without cancelling commit or dirty feedback") {
        ASSERT(zcl_devloop_watch_commit_preemption_selftest());
        PASS();
    } _test_next:;
    return failures;
}

/* The forked edit worker yields to a runnable exact commit proof; the
 * synchronous cycle that holds the reactor did not, so a queued landing
 * proof waited behind work the commit had already subsumed. */
static int test_foreground_cycle_yields_to_commit(void)
{
    int failures = 0;
    char base[PATH_MAX] = {0}, repo[PATH_MAX] = {0};
    const char *current = getenv("ZCL_DEVLOOP_TEST_PROCESS");
    char *saved = current ? strdup(current) : NULL;
    TEST("dev platform: a runnable exact commit cancels the obsolete foreground cycle, rate limited, dirty feedback kept") {
        ASSERT(!current || saved);
        test_make_tmpdir(base, sizeof(base), "dev_platform", "fg_yield");
        int n = snprintf(repo, sizeof(repo), "%s/repo", base);
        ASSERT(n > 0 && (size_t)n < sizeof(repo));
        ASSERT(mkdir(repo, 0700) == 0);
        /* The predicate under test runs real git in the fixture repository,
         * and bounded process execution is refused under ZCL_TESTING unless
         * the isolated fixture opts in. */
        ASSERT(platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1",
                                        1) == 0);
        ASSERT(zcl_devloop_watch_foreground_yield_selftest(repo));
        PASS();
    } _test_next:;
    if (saved) {
        (void)platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", saved, 1);
        free(saved);
    } else {
        (void)dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS");
    }
    if (base[0])
        test_rm_rf_recursive(base);
    return failures;
}

static int test_watcher_stream_backpressure(void)
{
    int failures = 0;
    char home[PATH_MAX] = {0}, repo[PATH_MAX] = {0};
    const char *current_home = getenv("HOME");
    char *saved_home = current_home ? strdup(current_home) : NULL;
    TEST("dev platform: full watcher event queue flushes exact epochs and remains live") {
        ASSERT(!current_home || saved_home);
        test_make_tmpdir(home, sizeof(home), "dev_platform", "watch_stream");
        int n = snprintf(repo, sizeof(repo), "%s/repo", home);
        ASSERT(n > 0 && (size_t)n < sizeof(repo));
        ASSERT(mkdir(repo, 0700) == 0);
        ASSERT(platform_environment_set("HOME", home, 1) == 0);
        ASSERT(zcl_devloop_watch_stream_backpressure_selftest(repo));
        PASS();
    } _test_next:;
    if (saved_home) {
        (void)platform_environment_set("HOME", saved_home, 1);
        free(saved_home);
    } else {
        (void)dp_environment_unset("HOME");
    }
    if (home[0])
        test_rm_rf_recursive(home);
    return failures;
}

static int test_watch_idle_exit(void)
{
    int failures = 0;
    TEST("dev platform: idle watcher exits; source/pending/landing reset or refuse idle-exit") {
        ASSERT(ZCL_DEVLOOP_WATCH_IDLE_BUDGET_MS == (60 * 60 * 1000));
        ASSERT(zcl_devloop_watch_idle_exit_selftest());

        char fixture[PATH_MAX];
        char land_wt[PATH_MAX];
        char other[PATH_MAX];
        int n = snprintf(fixture, sizeof(fixture),
                         "test-tmp/devloop_land_pred_%ld", (long)getpid());
        ASSERT(n > 0 && (size_t)n < sizeof(fixture));
        n = snprintf(land_wt, sizeof(land_wt), "%s/land/wt", fixture);
        ASSERT(n > 0 && (size_t)n < sizeof(land_wt));
        n = snprintf(other, sizeof(other), "%s/other", fixture);
        ASSERT(n > 0 && (size_t)n < sizeof(other));
        ASSERT(dp_mk_write(fixture, "land/queue.lock", "land\n"));
        ASSERT(dp_mk_write(land_wt, ".keep", "wt\n"));
        ASSERT(dp_mk_write(other, ".keep", "not land\n"));
        ASSERT(zcl_devloop_watch_root_is_landing(land_wt));
        ASSERT(!zcl_devloop_watch_root_is_landing(other));
        ASSERT(!zcl_devloop_watch_root_is_landing(NULL));
        PASS();
    } _test_next:;
    return failures;
}

struct process_poll_fixture {
    unsigned calls;
    unsigned cancel_after;
    const char *ready_path;
};

static bool cancel_after_poll(void *opaque)
{
    struct process_poll_fixture *fixture = opaque;
    fixture->calls++;
    /* A poll count is not process readiness: under full-suite load the parent
     * can poll repeatedly before the nested shell has executed its first
     * instruction. When a readiness marker is supplied, cancellation begins
     * only after the child has explicitly published it. */
    if (fixture->ready_path && access(fixture->ready_path, F_OK) != 0)
        return false;
    return fixture->calls >= fixture->cancel_after;
}

static int test_resident_process_supersession(void)
{
    int failures = 0;
    TEST("dev platform: resident process polling cancels superseded work") {
        const char *saved = getenv("ZCL_DEVLOOP_TEST_PROCESS");
        char *saved_copy = saved ? strdup(saved) : NULL;
        ASSERT(!saved || saved_copy);
        ASSERT(platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0);

        struct process_poll_fixture fixture = { .cancel_after = 2 };
        zcl_devloop_process_cancel_poll_set(cancel_after_poll, &fixture);
        const char *argv[] = { "sleep", "30", NULL };
        struct zcl_devloop_process_result result = {0};
        ASSERT(zcl_devloop_process_run(".", argv, 60000, &result));
        zcl_devloop_process_cancel_poll_clear();
        /* Clear shared cancellation before assertions can leave this test. */
        zcl_devloop_process_cancel_clear();
        ASSERT(fixture.calls >= 2);
        ASSERT(result.cancelled);
        ASSERT(!result.timed_out);
        ASSERT(result.elapsed_ms < 1000);

        char pid_path[PATH_MAX], pid_tmp_path[PATH_MAX];
        char script[PATH_MAX * 3 + 160];
        ASSERT(snprintf(pid_path, sizeof(pid_path),
                        "test-tmp/devloop_nested_%ld.pid", (long)getpid()) > 0);
        ASSERT(snprintf(pid_tmp_path, sizeof(pid_tmp_path), "%s.tmp",
                        pid_path) > 0);
        ASSERT(snprintf(script, sizeof(script),
                        "timeout 30 sh -c 'echo $$ > %s && mv %s %s && "
                        "sleep 30'",
                        pid_tmp_path, pid_tmp_path, pid_path) > 0);
        (void)unlink(pid_path);
        (void)unlink(pid_tmp_path);
        fixture.calls = 0;
        fixture.cancel_after = 1;
        fixture.ready_path = pid_path;
        zcl_devloop_process_cancel_poll_set(cancel_after_poll, &fixture);
        const char *nested_argv[] = { "sh", "-c", script, NULL };
        memset(&result, 0, sizeof(result));
        ASSERT(zcl_devloop_process_run(".", nested_argv, 60000, &result));
        zcl_devloop_process_cancel_poll_clear();
        /* The result carries cancellation evidence; the shared flag need not
         * remain armed while descendant/process assertions run. */
        zcl_devloop_process_cancel_clear();
        ASSERT(result.cancelled);
        FILE *pid_file = fopen(pid_path, "r");
        ASSERT(pid_file != NULL);
        long nested_pid = 0;
        ASSERT(fscanf(pid_file, "%ld", &nested_pid) == 1);
        ASSERT(fclose(pid_file) == 0);
        ASSERT(nested_pid > 1);
        bool gone = false;
        const struct timespec retry_delay = { .tv_nsec = 10000000L };
        for (int i = 0; i < 100; i++) {
            if (os_proc_pid_liveness((uint64_t)nested_pid) ==
                OS_PROC_LIVENESS_DEAD) {
                gone = true;
                break;
            }
            (void)nanosleep(&retry_delay, NULL); /* real-clock: pre-existing bounded poll loop, seeded when check_no_real_clock_test_deadline.sh was introduced */
        }
        ASSERT(gone);
        ASSERT(unlink(pid_path) == 0);
        if (saved_copy) {
            ASSERT(platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", saved_copy, 1) == 0);
            free(saved_copy);
        } else {
            ASSERT(dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS") == 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_source_cas_shadow(void)
{
    int failures = 0;
    TEST("dev platform: native source CAS is incremental and remains shadow authority") {
        char fixture[PATH_MAX];
        ASSERT(snprintf(fixture, sizeof(fixture),
                        "test-tmp/dev_source_cas_shadow_%ld",
                        (long)getpid()) < (int)sizeof(fixture));
        ASSERT(test_rm_rf_recursive(fixture) == 0 || errno == ENOENT);
        ASSERT(dp_mk_write(fixture, "core/modules/net/src/source_cas_a.c",
                           "int source_cas_a(void) { return 1; }\n"));
        ASSERT(dp_mk_write(fixture, "core/modules/net/include/net/source_cas_a.h",
                           "int source_cas_a(void);\n"));
        ASSERT(dp_settle(fixture, "core/modules/net/src/source_cas_a.c", 1));
        ASSERT(dp_settle(fixture, "core/modules/net/include/net/source_cas_a.h", 2));

        struct dev_source_record first = {0}, warm = {0}, edited = {0};
        ASSERT(zcl_dev_source_cas_capture(fixture, &first));
        ASSERT(first.cas_present);
        ASSERT(strlen(first.cas_root_sha3) == 64);
        ASSERT(strlen(first.source_id) == 64);
        ASSERT(strlen(first.mutation_id) == 64);
        ASSERT(first.cas_files_total == 2);
        ASSERT(first.cas_files_read == 2);
        ASSERT(first.cas_bytes_total == 61);
        ASSERT(first.cas_bytes_read == 61);

        ASSERT(zcl_dev_source_cas_capture(fixture, &warm));
        ASSERT(warm.cas_present);
        ASSERT(strcmp(first.cas_root_sha3, warm.cas_root_sha3) == 0);
        ASSERT(strcmp(first.source_id, warm.source_id) == 0);
        ASSERT(strcmp(first.mutation_id, warm.mutation_id) == 0);
        ASSERT(warm.cas_files_total == 2);
        ASSERT(warm.cas_files_read == 0);
        ASSERT(warm.cas_nodes_hashed == 0);
        ASSERT(warm.cas_bytes_total == 61);
        ASSERT(warm.cas_bytes_read == 0);

        ASSERT(dp_mk_write(fixture, "core/modules/net/src/source_cas_a.c",
                           "int source_cas_a(void) { return 2; }\n"));
        ASSERT(dp_settle(fixture, "core/modules/net/src/source_cas_a.c", 3));
        ASSERT(zcl_dev_source_cas_capture(fixture, &edited));
        ASSERT(edited.cas_present);
        ASSERT(edited.cas_files_read == 1);
        ASSERT(edited.cas_bytes_total == 61);
        ASSERT(edited.cas_bytes_read == 37);
        ASSERT(strcmp(first.cas_root_sha3, edited.cas_root_sha3) != 0);
        ASSERT(strcmp(first.source_id, edited.source_id) != 0);
        ASSERT(strcmp(first.mutation_id, edited.mutation_id) != 0);

        /* A generation materialized onto tmpfs writes every file inside one
         * coarse timestamp tick, so an edit made in that same tick moves no
         * field of the stat key. Such a leaf is racily clean and must be
         * re-read: pinned here with an mtime that is not older than any
         * capture instant, so no field of the key moves between the two
         * captures below and only the rule can explain the read. */
        char racy_path[PATH_MAX];
        ASSERT(snprintf(racy_path, sizeof(racy_path), "%s/%s", fixture,
                        "core/modules/net/src/source_cas_a.c") > 0);
        struct timespec ahead[2];
        ahead[0].tv_sec = ahead[1].tv_sec = (time_t)4102444800L; /* 2100 */
        ahead[0].tv_nsec = ahead[1].tv_nsec = 0;
        ASSERT(utimensat(AT_FDCWD, racy_path, ahead, 0) == 0);
        struct dev_source_record armed = {0}, racy = {0};
        ASSERT(zcl_dev_source_cas_capture(fixture, &armed));
        ASSERT(armed.cas_files_read == 1);
        ASSERT(zcl_dev_source_cas_capture(fixture, &racy));
        ASSERT(racy.cas_files_read == 1);
        ASSERT(racy.cas_nodes_hashed == 0);
        ASSERT(strcmp(edited.cas_root_sha3, racy.cas_root_sha3) == 0);

        struct dev_source_record authoritative = {0};
        memset(authoritative.source_id, 'a', 64);
        authoritative.source_id[64] = 0;
        memset(authoritative.mutation_id, 'b', 64);
        authoritative.mutation_id[64] = 0;
        ASSERT(zcl_dev_source_cas_capture(fixture, &authoritative));
        ASSERT(strcmp(authoritative.source_id,
                      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == 0);
        ASSERT(strcmp(authoritative.mutation_id,
                      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") == 0);
        ASSERT(test_rm_rf_recursive(fixture) == 0 || errno == ENOENT);
        PASS();
    } _test_next:;
    return failures;
}

static int test_source_identity_failure_tokens(void)
{
    int failures = 0;
    TEST("dev platform: source-identity failures classify to a specific "
         "evidence token and only load-shaped ones retry") {
        struct zcl_devloop_process_result result;
        char why[160];

        memset(&result, 0, sizeof(result));
        result.timed_out = true;
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_timeout") == 0);
        ASSERT(zcl_dev_source_identity_failure_retryable(why));

        memset(&result, 0, sizeof(result));
        result.term_signal = 9;
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_signal_9") == 0);
        ASSERT(zcl_dev_source_identity_failure_retryable(why));

        memset(&result, 0, sizeof(result));
        result.exit_code = 7;
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_exit_7") == 0);
        ASSERT(!zcl_dev_source_identity_failure_retryable(why));

        /* 126 is the runner's own pre-exec setup-failure convention
         * (zcl_devloop_process_run's forked child: setsid, ready-pipe
         * write, chdir, dup2; see ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED),
         * never the capture command's exit code. It is load-shaped, so it
         * must classify distinctly from an ordinary nonzero exit and be
         * retryable. */
        memset(&result, 0, sizeof(result));
        result.exit_code = ZCL_DEVLOOP_PROCESS_EXIT_SETUP_FAILED;
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_runner_setup_failed") == 0);
        ASSERT(zcl_dev_source_identity_failure_retryable(why));

        /* 127 stays "exec failed": a deterministic missing or unrunnable
         * tool that a retry cannot fix. */
        memset(&result, 0, sizeof(result));
        result.exit_code = 127;
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_exit_127") == 0);
        ASSERT(!zcl_dev_source_identity_failure_retryable(why));

        memset(&result, 0, sizeof(result));
        result.output_truncated = true;
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_output_truncated") == 0);
        ASSERT(zcl_dev_source_identity_failure_retryable(why));

        /* A clean process never reaches this classifier in practice
         * (parse_source_record calls it only when process_ok() failed or
         * output was truncated), but the fallback token must stay the
         * undifferentiated one and never be retryable. */
        memset(&result, 0, sizeof(result));
        ASSERT(zcl_dev_source_identity_classify_failure(&result, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_command_failed") == 0);
        ASSERT(!zcl_dev_source_identity_failure_retryable(why));

        ASSERT(zcl_dev_source_identity_classify_failure(NULL, why,
                                                         sizeof(why)));
        ASSERT(strcmp(why, "source_identity_command_failed") == 0);
        ASSERT(!zcl_dev_source_identity_failure_retryable(why));

        /* A content-level defect is a deterministic tool/output bug, not a
         * load symptom, so it must not be retried either. */
        ASSERT(!zcl_dev_source_identity_failure_retryable(
            "source_identity_output_invalid"));
        ASSERT(!zcl_dev_source_identity_failure_retryable(NULL));
        const char *expected = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const char *actual = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        char evidence[320];
        memset(&result, 0, sizeof(result));
        result.exit_code = 3;
        int n = snprintf(result.output, sizeof(result.output),
            "source-identity: source epoch superseded: expected mutation=%s actual=%s\n", expected, actual);
        ASSERT(n > 0); result.output_len = (size_t)n;
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=token_mismatch") && strstr(evidence, expected) && strstr(evidence, actual));
        result.exit_code = 7;
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=process_failed") && strstr(evidence, "actual=unavailable"));
        ASSERT(!zcl_dev_source_mutation_result(NULL, false, expected, evidence, sizeof(evidence)));
        memset(&result, 0, sizeof(result)); result.timed_out = true;
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=timeout") && strstr(evidence, "actual=unavailable"));
        result.timed_out = false; result.term_signal = 9;
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=signal") && strstr(evidence, "signal=9"));
        result.term_signal = 0;
        result.timed_out = false; result.output_truncated = true;
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=truncated"));
        result.output_truncated = false; result.exit_code = 7;
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=process_failed") && strstr(evidence, "exit=7"));
        ASSERT(!zcl_dev_source_mutation_result(&result, false, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=runner_failed"));
        memset(&result, 0, sizeof(result));
        memcpy(result.output, expected, 64); result.output_len = 64;
        ASSERT(zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(!zcl_dev_source_mutation_result(&result, true,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", evidence, sizeof(evidence)));
        memset(&result, 0, sizeof(result)); result.exit_code = 3;
        const char *diagnostic = "source-identity: source mutated during post-proof verification\n";
        result.output_len = strlen(diagnostic); memcpy(result.output, diagnostic, result.output_len);
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=mutation_changed_during_verify"));
        result.output[result.output_len++] = 0; result.output[result.output_len++] = 'x';
        ASSERT(!zcl_dev_source_mutation_result(&result, true, expected, evidence, sizeof(evidence)));
        ASSERT(strstr(evidence, "class=process_failed"));
        PASS();
    } _test_next:;
    return failures;
}

static int test_cycle_proof_reuse_contract(void)
{
    int failures = 0;
    TEST("dev platform: only a passed source-wide verify is reusable proof") {
        ASSERT(zcl_devloop_cycle_proof_complete("passed", "verify"));
        ASSERT(!zcl_devloop_cycle_proof_complete("deferred", "verify"));
        ASSERT(!zcl_devloop_cycle_proof_complete("superseded", "verify"));
        ASSERT(!zcl_devloop_cycle_proof_complete("rejected", "verify"));
        ASSERT(!zcl_devloop_cycle_proof_complete("passed",
                                                 "precommit_probe"));
        ASSERT(!zcl_devloop_cycle_proof_complete("passed",
                                                 "resident_commit"));
        ASSERT(!zcl_devloop_cycle_proof_complete(NULL, "verify"));
        ASSERT(!zcl_devloop_cycle_proof_complete("passed", NULL));
        PASS();
    } _test_next:;
    return failures;
}

static int64_t dp_event_clock_zero(void *opaque)
{
    (void)opaque;
    return 0;
}

static bool dp_event_capture(const char *root, int64_t *after, int *rc,
                              bool *wrote, char *out, size_t capacity)
{
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "event_stdout");
    if (fd < 0) return false;
    int saved = dup(STDOUT_FILENO);
    bool ok = saved >= 0 && fflush(stdout) == 0;
    if (ok) ok = dup2(fd, STDOUT_FILENO) >= 0;
    if (ok) {
        static const clock_iface_t clock = {
            dp_event_clock_zero, dp_event_clock_zero, NULL
        };
        const clock_iface_t *previous = clock_default();
        clock_set_default(&clock);
        *wrote = zcl_native_dev_events_step_for_test(root, after, rc);
        clock_set_default(previous);
    }
    if (saved >= 0) {
        if (dup2(saved, STDOUT_FILENO) < 0) abort();
        close(saved);
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size >= (off_t)capacity) ok = false;
    ssize_t length = pread(fd, out, capacity - 1, 0);
    if (length < 0) ok = false;
    else out[length] = 0;
    if (close(fd) != 0) ok = false;
    if (unlink(path) != 0) ok = false;
    return ok;
}

static bool dp_event_fixture(const char *root, const char *phase,
                              const char *status, int64_t *epoch)
{
    struct json_value cycle;
    json_init(&cycle);
    json_set_object(&cycle);
    bool ok = json_push_kv_str(&cycle, "schema", "zcl.dev_cycle.v1") &&
        json_push_kv_str(&cycle, "phase", phase) &&
        json_push_kv_str(&cycle, "status", status);
    char body[8192], why[160] = {0};
    size_t length = ok ? json_write(&cycle, body, sizeof(body)) : 0;
    json_free(&cycle);
    bool published = length > 0 && length < sizeof(body) &&
        zcl_devloop_cycle_stream_publish(root, body, length, epoch,
                                         why, sizeof(why));
    if (!published)
        fprintf(stderr, "dev events: publication refused: %s\n", why);
    return published;
}

static bool dp_event_encoding_observe(const char *root, const char *phase,
                                      const char *status,
                                   const char *expected)
{
    char output[24000] = {0};
    int64_t epoch = 0, after = 0;
    int rc = ZCL_COMMAND_EXIT_OK;
    bool wrote = false;
    bool ok = dp_event_fixture(root, phase, status, &epoch);
    if (ok) ok = dp_event_capture(root, &after, &rc, &wrote,
                                   output, sizeof(output));
    if (ok) ok = after == epoch && epoch == 1;
    if (ok && expected)
        ok = wrote && rc == ZCL_COMMAND_EXIT_OK &&
            strcmp(output, expected) == 0;
    else if (ok)
        ok = !wrote && rc == ZCL_COMMAND_EXIT_INTERNAL && output[0] == 0;
    return ok;
}

/* Publication needs an initialized ring. Reset creates its private workspace
 * beneath the fixture home rather than the operator's home. */
static bool dp_event_stream_prepare(const char *root)
{
    char why[160] = {0};
    bool ok = zcl_devloop_cycle_stream_reset(root, 0, why, sizeof(why));
    if (!ok) fprintf(stderr, "dev events: stream reset refused: %s\n", why);
    return ok;
}

static bool dp_event_encoding_row(const char *phase, const char *status,
                                   const char *expected)
{
#if defined(_WIN32)
    const char *key = "LOCALAPPDATA";
#else
    const char *key = "HOME";
#endif
    char saved[PATH_MAX], root[PATH_MAX];
    const char *value = getenv(key);
    bool had_value = value != NULL;
    if (had_value) {
        size_t len = strlen(value);
        if (len >= sizeof(saved)) return false;
        memcpy(saved, value, len + 1);
    }
    if (!test_mkdtemp(root, sizeof(root), "event_encoding")) return false;
    bool ok = platform_environment_set(key, root, 1) == 0 &&
        dp_event_stream_prepare(root) &&
        dp_event_encoding_observe(root, phase, status, expected);
    int restored = had_value ? platform_environment_set(key, saved, 1)
                             : dp_environment_unset(key);
    if (restored != 0) abort();
    if (test_rm_rf_recursive(root) != 0) ok = false;
    return ok;
}

static int dp_event_encoding_regression(void)
{
    static const char expected[] =
        "{\"schema\":\"zcl.dev_loop_event.v1\",\"cursor\":1,"
        "\"kind\":\"caf\xc3\xa9\",\"interrupting\":false,\"event\":{"
        "\"schema\":\"zcl.dev_cycle.v1\",\"phase\":\"caf\xc3\xa9\","
        "\"status\":\"ok\"}}\n";
    char oversized[7001];
    memset(oversized, 'a', sizeof(oversized) - 1);
    oversized[sizeof(oversized) - 1] = 0;
    const char *phases[] = {"bad\xff", oversized};
    const char *names[] = {"malformed UTF-8 writes no bytes",
                           "truncated encoding writes no bytes"};
    int failures = 0;
    for (size_t i = 0; i < 2; ++i) {
        bool ok = dp_event_encoding_row("caf\xc3\xa9", "ok", expected) &&
            dp_event_encoding_row(phases[i], i == 1 ? "rejected" : "ok",
                                   NULL);
        printf("  dev events: %s... %s\n", names[i], ok ? "OK" : "FAIL");
        if (!ok) failures++;
    }
    return failures;
}

static int test_progressive_event_vocabulary(void)
{
    int failures = 0;
    failures += dp_event_encoding_regression();
    TEST("dev platform: progressive events have one stable scheduling vocabulary") {
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "edit_seen", "legacy"), "EDIT_SEEN") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "impact_ready", "legacy"), "IMPACT_READY") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "reflex_ready", "candidate_probe"),
                      "COMPILE_GREEN") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "rejected", "compile_link_probe"),
                      "COMPILE_RED") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "story_green", "vault_intent_story"),
                      "STORY_GREEN") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "story_red", "vault_intent_story"),
                      "STORY_RED") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "feedback_ready", "immediate_affected_proofs"),
                      "FOCUSED_GREEN") == 0);
        /* A path-floor run of a wider selection is never FOCUSED_GREEN. */
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "focused_partial", "path_floor_affected_proofs"),
                      "FOCUSED_PARTIAL") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "rejected", "affected_proofs"),
                      "FOCUSED_RED") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "proof_pending", "integration"),
                      "PROOF_PENDING") == 0);
        ASSERT(strcmp(zcl_devloop_progress_phase(
                          "superseded", "source_epoch_cas"),
                      "SUPERSEDED") == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* dev drive projects a path-floor result as partial focused evidence that
 * still waits on the conservative proof, never as a finished verdict. */
static int test_drive_focused_partial(void)
{
    int failures = 0;
    TEST("dev platform: drive projects FOCUSED_PARTIAL as proof pending") {
        char dir[PATH_MAX], why[160] = {0};
        test_make_tmpdir(dir, sizeof(dir), "drive_partial", "cycle");
        static const char cycle[] =
            "{\"schema\":\"zcl.dev_cycle.v1\","
            "\"producer\":\"resident-restart-authority\","
            "\"status\":\"focused_partial\",\"action\":\"restart\","
            "\"reason\":\"process_restart_candidate\","
            "\"phase\":\"FOCUSED_PARTIAL\","
            "\"stage_detail\":\"path_floor_affected_proofs\","
            "\"runtime_published\":false,\"proof_complete\":false,"
            "\"immediate_proof_complete\":true,"
            "\"integration_proof_deferred\":true,"
            "\"bounded_proof_deferred\":true,\"focused_scope\":\"partial\","
            "\"groups_run\":4,\"groups_selected\":58,"
            "\"groups_immediate_selected\":44,\"elapsed_ms\":9,"
            "\"files\":[\"tools/dev/restart_fixture.c\"]}";
        ASSERT(zcl_devloop_cycle_state_write(dir, cycle, sizeof(cycle) - 1,
                                             why, sizeof(why)));
        struct json_value input;
        json_init(&input);
        json_set_object(&input);
        (void)json_push_kv_int(&input, "after_epoch", 0);
        (void)json_push_kv_int(&input, "timeout_ms", 1);
        struct zcl_command_context context = {
            .source_root = dir,
            .authority_ceiling = ZCL_COMMAND_AUTH_OPERATOR,
            .dev_build = true,
        };
        struct zcl_command_request request = {
            .context = &context, .input = &input,
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.dev_drive.v1");
        zcl_native_handle_dev_drive(&request, &reply);
        const char *stage = json_get_str(
            json_get(&reply.data, "publication_stage"));
        const char *blocker = json_get_str(json_get(&reply.data, "blocker"));
        const char *event = json_get_str(json_get(&reply.data, "event"));
        bool ok = reply.exit_code == ZCL_COMMAND_EXIT_OK &&
            stage && strcmp(stage, "PROOF_PENDING") == 0 &&
            blocker && strcmp(blocker, "integration_proof_pending") == 0 &&
            event && strcmp(event, "FOCUSED_PARTIAL") == 0 &&
            !json_get_bool(json_get(&reply.data, "proof_complete"));
        if (!ok)
            fprintf(stderr, "drive partial: exit=%d stage=%s blocker=%s "
                    "event=%s\n", reply.exit_code, stage ? stage : "(none)",
                    blocker ? blocker : "(none)", event ? event : "(none)");
        zcl_command_reply_free(&reply);
        json_free(&input);
        test_rm_rf_recursive(dir);
        ASSERT(ok);
        PASS();
    } _test_next:;
    return failures;
}

static int test_reflex_projection_order(void)
{
    int failures = 0;
    TEST("dev platform: reflex projection preserves ordered fields and renames") {
        const struct dev_reflex_policy_service_v1 *policy =
            dev_reflex_policy_service_builtin();
        static const char input[] =
            "{\"publication_enqueue_us\":31,\"publication_job_root\":\"job\","
            "\"proof_receipt_root\":\"receipt\",\"vcs_commit\":\"commit\","
            "\"source_id_sha256\":\"source\",\"proof_scope\":\"scope\","
            "\"proof_complete\":true,\"runtime_published\":false,"
            "\"closure_us\":23,\"impact_us\":22,\"story_detail\":\"detail\","
            "\"exercised_owner_surface\":\"owner\",\"observation_root\":\"obs\","
            "\"forbidden_effect_mask\":\"mask\",\"story_timeout_ms\":17,"
            "\"story_adapter\":\"adapter\",\"story_fixture_id\":\"fixture-id\","
            "\"story_fixture_root\":\"fixture\",\"story_root\":\"story\","
            "\"story_id\":\"story-id\",\"candidate_bytes_executed\":true,"
            "\"loaded_mapping_root\":\"mapping\",\"candidate_module_root\":\"module\","
            "\"candidate_object_root\":\"object\",\"feedback_class\":\"class\","
            "\"elapsed_ms\":6,\"elapsed_us\":5,\"action\":\"restart\","
            "\"edit_epoch\":3,\"phase\":\"STORY_GREEN\",\"status\":\"story_green\","
            "\"why_not_live\":\"primary\",\"failure_capsule\":\"secondary\","
            "\"reason\":\"tertiary\"}";
        static const char expected[] =
            "{\"schema\":\"zcl.dev_drive.v1\",\"epoch\":9,\"lane\":\"REFLEX\","
            "\"status\":\"story_green\",\"event\":\"STORY_GREEN\",\"edit_epoch\":3,"
            "\"action\":\"restart\",\"feedback_us\":5,\"feedback_ms\":6,"
            "\"feedback_class\":\"class\",\"candidate_object_root\":\"object\","
            "\"candidate_module_root\":\"module\",\"loaded_mapping_root\":\"mapping\","
            "\"candidate_bytes_executed\":true,\"story_id\":\"story-id\","
            "\"story_root\":\"story\",\"story_fixture_root\":\"fixture\","
            "\"story_fixture_id\":\"fixture-id\",\"story_adapter\":\"adapter\","
            "\"story_timeout_ms\":17,\"forbidden_effect_mask\":\"mask\","
            "\"observation_root\":\"obs\",\"exercised_owner_surface\":\"owner\","
            "\"story_detail\":\"detail\",\"impact_us\":22,\"closure_us\":23,"
            "\"runtime_published\":false,\"proof_complete\":true,"
            "\"proof_scope\":\"scope\",\"source_identity_sha256\":\"source\","
            "\"zvcs_commit_root\":\"commit\",\"proof_receipt_root\":\"receipt\","
            "\"publication_job_root\":\"job\",\"publication_enqueue_us\":31,"
            "\"why_not_live\":\"primary\"}";
        struct json_value cycle, compact;
        char body[4096];
        json_init(&cycle);
        ASSERT(json_read(&cycle, input, sizeof(input) - 1));
        ASSERT(policy->project_cycle(&cycle, 9, &compact));
        ASSERT(json_write(&compact, body, sizeof(body)) < sizeof(body));
        ASSERT_STR_EQ(body, expected);
        json_free(&compact);
        json_free(&cycle);
        PASS();
    } _test_next:;
    return failures;
}

static int test_reflex_projection_lanes(void)
{
    int failures = 0;
    TEST("dev platform: reflex lanes and unpublished reasons keep precedence") {
        const struct dev_reflex_policy_service_v1 *policy =
            dev_reflex_policy_service_builtin();
        static const struct {
            const char *input, *lane, *why;
        } cases[] = {
            { "{\"status\":\"story_green\",\"action\":\"restart\",\"runtime_published\":true}", "LIVE", NULL },
            { "{\"status\":\"edit_seen\",\"action\":\"restart\"}", "REFLEX", "runtime publication was not proven" },
            { "{\"status\":\"impact_ready\",\"action\":\"restart\"}", "REFLEX", "runtime publication was not proven" },
            { "{\"status\":\"reflex_ready\",\"action\":\"restart\"}", "REFLEX", "runtime publication was not proven" },
            { "{\"status\":\"compile_only\",\"action\":\"restart\"}", "REFLEX", "runtime publication was not proven" },
            { "{\"status\":\"story_red\",\"action\":\"restart\"}", "REFLEX", "runtime publication was not proven" },
            { "{\"status\":\"fallback_ready\",\"action\":\"restart\",\"why_not_live\":\"\",\"failure_capsule\":\"capsule\",\"reason\":\"reason\"}", "VERIFY", "capsule" },
            { "{\"status\":\"focused_green\",\"action\":\"restart\",\"failure_capsule\":\"\",\"reason\":\"reason\"}", "FAST_RESTART", "reason" },
            { "{}", "VERIFY", "runtime publication was not proven" },
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct json_value cycle, compact;
            json_init(&cycle);
            ASSERT(json_read(&cycle, cases[i].input, strlen(cases[i].input)));
            ASSERT(policy->project_cycle(&cycle, 0, &compact));
            ASSERT_STR_EQ(json_get_str(json_get(&compact, "lane")), cases[i].lane);
            if (cases[i].why)
                ASSERT_STR_EQ(json_get_str(json_get(&compact, "why_not_live")), cases[i].why);
            else
                ASSERT(json_get(&compact, "why_not_live") == NULL);
            json_free(&compact);
            json_free(&cycle);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_reflex_policy_boundary(void)
{
    int failures = 0;
    TEST("dev platform: reflex policy projects feedback and seals proof inputs") {
        const struct dev_reflex_policy_service_v1 *policy =
            dev_reflex_policy_service_builtin();
        ASSERT(policy != NULL);
        ASSERT(!policy->action_changing("impact_ready", NULL));
        ASSERT(policy->action_changing("compile_only", NULL));
        ASSERT(policy->action_changing("story_red", NULL));

        struct json_value cycle;
        struct json_value compact;
        json_init(&cycle);
        json_set_object(&cycle);
        ASSERT(json_push_kv_str(&cycle, "status", "story_green"));
        ASSERT(json_push_kv_str(&cycle, "phase", "STORY_GREEN"));
        ASSERT(json_push_kv_int(&cycle, "edit_epoch", 7));
        ASSERT(json_push_kv_str(&cycle, "action", "hot_shadow"));
        ASSERT(json_push_kv_int(&cycle, "elapsed_us", 90000));
        ASSERT(json_push_kv_str(&cycle, "story_fixture_id", "fixture.v1"));
        ASSERT(json_push_kv_str(&cycle, "story_adapter", "adapter.v1"));
        ASSERT(json_push_kv_int(&cycle, "story_timeout_ms", 1000));
        ASSERT(json_push_kv_str(&cycle, "forbidden_effect_mask",
                               "git|make|network"));
        ASSERT(policy->project_cycle(&cycle, 7, &compact));
        ASSERT_STR_EQ(json_get_str(json_get(&compact, "lane")), "REFLEX");
        ASSERT_STR_EQ(json_get_str(json_get(&compact, "event")),
                      "STORY_GREEN");
        ASSERT_EQ(json_get_int(json_get(&compact, "feedback_us")), 90000);
        ASSERT_STR_EQ(json_get_str(json_get(&compact, "story_fixture_id")),
                      "fixture.v1");
        ASSERT_STR_EQ(json_get_str(json_get(&compact, "story_adapter")),
                      "adapter.v1");
        ASSERT_EQ(json_get_int(json_get(&compact, "story_timeout_ms")), 1000);
        ASSERT_STR_EQ(json_get_str(json_get(&compact,
                                            "forbidden_effect_mask")),
                      "git|make|network");
        json_free(&compact);
        json_free(&cycle);

        struct dev_reflex_proof_handoff_v2 handoff = {
            .candidate_epoch =
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            .source_epoch =
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            .affected_component = "engine/services/src/example.c",
            .action = "affected_proof",
            .proof_inputs_sha3 =
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            .focused_evidence_sha3 =
                "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            .feedback_class = "HOT_SHADOW_CORE",
            .candidate_object_root =
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            .candidate_module_root =
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            .story_root =
                "1111111111111111111111111111111111111111111111111111111111111111",
            .story_fixture_root =
                "2222222222222222222222222222222222222222222222222222222222222222",
            .observation_root =
                "3333333333333333333333333333333333333333333333333333333333333333",
            .affected_file_count = 1,
            .compile_green = true,
            .story_obtained = true,
        };
        const struct dev_reflex_proof_handoff_v2 valid = handoff;
        char why[128] = {0};
        ASSERT(policy->handoff_validate(&handoff, why, sizeof(why)));
        handoff.compile_green = false;
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT(strstr(why, "compile-green") != NULL);
        handoff.compile_green = true;
        (void)snprintf(handoff.feedback_class,
                       sizeof(handoff.feedback_class), "%s", "COMPILE_ONLY");
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT(strstr(why, "behavior feedback class") != NULL);
        handoff.candidate_epoch[0] = '\0';
        handoff.affected_component[0] = '\0';
        handoff.proof_inputs_sha3[0] = '\0';
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "candidate/source epoch must be exact lowercase SHA3 roots");
        memcpy(handoff.candidate_epoch, valid.candidate_epoch, sizeof(handoff.candidate_epoch));
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "affected component, action, and file count are required");
        memcpy(handoff.affected_component, valid.affected_component, sizeof(handoff.affected_component));
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "proof inputs must be one immutable SHA3 root");
        handoff = valid;
        handoff.compile_green = false;
        handoff.story_root[0] = '\0';
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "candidate, story, fixture, and observation roots are required");
        handoff = valid;
        handoff.story_obtained = false;
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "absent story evidence cannot carry a synthetic root");
        handoff.focused_evidence_sha3[0] = '\0';
        (void)snprintf(why, sizeof(why), "%s", "unchanged");
        ASSERT(policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "unchanged");
        handoff.story_obtained = true;
        ASSERT(!policy->handoff_validate(&handoff, why, sizeof(why)));
        ASSERT_STR_EQ(why, "obtained story/focused evidence requires an exact SHA3 root");
        ASSERT(!policy->handoff_validate(NULL, why, sizeof(why)));
        ASSERT_STR_EQ(why, "handoff is absent");
        ASSERT(!policy->handoff_validate(&handoff, NULL, 0));
        PASS();
    } _test_next:;
    return failures;
}

static bool hotfork_test_story(struct zcl_hotfork_observation_v1 *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    out->magic = ZCL_HOTFORK_OBSERVATION_MAGIC;
    return true;
}

static int test_hotfork_descriptor_boundary(void)
{
    int failures = 0;
    TEST("dev platform: HOT_FORK descriptor binds exact object and frozen owner story") {
        ASSERT(zcl_devloop_hotfork_registry_validate());
        const char object_root[] =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        struct zcl_hotfork_capsule_v1 capsule = {
            .abi_version = ZCL_HOTFORK_CAPSULE_ABI_V1,
            .descriptor_size = sizeof(capsule),
            .owner_id = "vcs.source-package-checkout.v1",
            .source_tu = "contexts/commons/modules/vcs/src/source_package_checkout.c",
            .candidate_object_root = object_root,
            .story_id = "source-package-checkout-result-and-shard-shape.v1",
            .story_root =
                "8a4c2158401fba3e82b7b7caf2da54f2725447087d11275774c1a5ef58a29616",
            .story_fixture_root =
                "4f7e0b7ddef2a52441bab973fc33e76dd754bfff9cf2aade463544a931cc4c3c",
            .run_story = hotfork_test_story,
        };
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));
        capsule.candidate_object_root =
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        ASSERT(!zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));
        capsule.candidate_object_root = object_root;
        capsule.story_root =
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        ASSERT(!zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "dev.native-command-input-policy.v1";
        capsule.source_tu = "tools/command/native_dev_input_policy.c";
        capsule.story_id = "native-dev-input-and-interrupt-policy.v1";
        capsule.story_root =
                "6d10e6a34b181a3bb44f5e02217e673bf6ad7704fb9c43fb43b5eba01d8e0e1d";
        capsule.story_fixture_root =
            "84a5a5c9cda8f565a1cc4ac6b8d7c24ad1cbf33e67a540cf929a271028a821a3";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));
        /* The command and watcher shells the pure policy cores moved out of
         * are static authority shells (hotswap_shadow_owners.def), not
         * capsule members: an edit there is an exact shell compile check,
         * never a story over bytes the capsule does not compile. */
        ASSERT(!zcl_devloop_hotfork_descriptor_validate(
            "tools/command/native_dev_command.c", object_root, &capsule));
        ASSERT(!zcl_devloop_hotfork_descriptor_validate(
            "tools/dev/devloop_watch.c", object_root, &capsule));

        capsule.owner_id = "dev.native-hotswap-receipt-policy.v1";
        capsule.source_tu = "tools/command/native_dev_hotswap.c";
        capsule.story_id = "native-dev-hotswap-receipt-policy.v1";
        capsule.story_root =
                "f96b868b4c9bdbcf0f27dee4425783310ab17a67d79c18f03b672a4b0aacbb46";
        capsule.story_fixture_root =
            "0cde6a93be5a14e0a8b8c6087b30f57178d80baf832cd38f71a41d95d6579d5b";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "vcs.devloop-proof-envelope.v1";
        capsule.source_tu = "contexts/commons/modules/vcs/src/vcs_devloop.c";
        capsule.story_id = "vcs-devloop-publication-envelope.v1";
        capsule.story_root =
                "e548f8dea0408988a446c63990b195d75be96d96afd97bb077018ec9e07391ea";
        capsule.story_fixture_root =
            "83ecbf1fe6983cd9d56c53e329743547d431339106902a12885de59a1ef128c8";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "app.native-read-rpc-composition.v1";
        capsule.source_tu = "engine/controllers/src/app_native_handlers.c";
        capsule.story_id = "app-native-read-rpc-composition.v1";
        capsule.story_root =
                "baaf8a04f005d85c3581dcd215fa7f57b42a87dede3546888485bc1a5e631f1e";
        capsule.story_fixture_root =
            "b1bb052aee4622498ef45073f721013b6fa868d86c3864bc2cffd9d5b23cf647";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));
        const char *resident_owner[] = { capsule.source_tu };
        ASSERT(zcl_devloop_hotfork_batch_event(
            ".", resident_owner, 1, ZCL_DEVLOOP_PUBLISH_APPLY) == 0);

        capsule.owner_id = "zcode.moderation-input-policy.v1";
        capsule.source_tu =
            "tools/command/native_zcode_moderation_command.c";
        capsule.story_id = "zcode-moderation-input-policy.v1";
        capsule.story_root =
                "e635c666b7c34417ae7e3193758b5d41cf953f9fd689db85654005c4814da6f1";
        capsule.story_fixture_root =
            "d9185e80e37d0ca3ee3d728340d98b445c6971833a04569b9be0064699c37ef4";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "zcode.dev-input-policy.v1";
        capsule.source_tu = "tools/command/native_zcode_dev_command.c";
        capsule.story_id = "zcode-dev-input-policy.v1";
        capsule.story_root =
                "922b2a12b7a3350f5321030339bfeaa4c828da7c8cf094732625f6b6e024d5c8";
        capsule.story_fixture_root =
            "9628ecb3dda66dc1e4cbb61c95c2a8d4a69b5aee132949a446710c7b3a264526";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "zcode.epoch-propose-input-policy.v1";
        capsule.source_tu =
            "tools/command/native_zcode_epoch_propose_command.c";
        capsule.story_id = "zcode-epoch-propose-input-policy.v1";
        capsule.story_root =
                "c60772a3814ac424f88351b35800d4a8834346f594de320fe862f89094d4837b";
        capsule.story_fixture_root =
            "0fa5413c5a1995a9218b25e09fb199df5097e6d74579aec86755423913c85e5e";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "zcode.passport-input-policy.v1";
        capsule.source_tu =
            "tools/command/native_zcode_passport_command.c";
        capsule.story_id = "zcode-passport-input-policy.v1";
        capsule.story_root =
                "582c424d4bc7711bfb62eaf30f4e48c4b13a2519f9448f5c244ac4d4f9e4fc47";
        capsule.story_fixture_root =
            "4694dba2830b31f0fc2f1a36076ccfb1fb622db329c2ac736a659a6da7fb7aae";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "zcode.workspace-input-policy.v1";
        capsule.source_tu =
            "tools/command/native_zcode_workspace_command.c";
        capsule.story_id = "zcode-workspace-input-policy.v1";
        capsule.story_root =
                "d9d6725572788a6a89dad53461974cd298e220f5886bbfcc6abfa3b8707dd1de";
        capsule.story_fixture_root =
            "1f2478bb32a61ceee86df7160130be132caf9bd808d37f155553cf8bcc306899";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "vcs.source-package-transport-shape.v1";
        capsule.source_tu = "contexts/commons/modules/vcs/src/source_package_transport.c";
        capsule.story_id = "source-package-transport-shape.v1";
        capsule.story_root =
                "be59478a97d7a36ca97a1c772b274b236970c6512b955ff9e49d35797f35d42a";
        capsule.story_fixture_root =
            "7f0099af65b52a8bb07058b75a5f5df74480825a4ad0ee35149eeac5a996e060";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        capsule.owner_id = "zcode.source-bundle-input-policy.v1";
        capsule.source_tu =
            "tools/command/native_zcode_source_bundle_command.c";
        capsule.story_id = "zcode-source-bundle-input-policy.v1";
        capsule.story_root =
            "5bc89f38ee26e61acb4ba8ed09e35220c0d018c3113da27cf9ad966758e0146d";
        capsule.story_fixture_root =
            "4f2383f01fb601897bcfc2f375060129b319e293cb907cf577532efa6000854d";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));

        /* A capsule may own a SET of translation units: an owner TU plus the
         * `sibling_tus` named beside it in engine/composition/hotfork_capsules.def,
         * all #included into the capsule (the kernel command-input capsule
         * is one). An edit to ANY TU in the set must select the capsule: an
         * unclaimed sibling resolves from the RESIDENT binary through
         * RTLD_LAZY and a mutation there cannot turn the story red.
         * Descriptor identity stays the OWNER TU however the set was
         * entered. The owner is the validator's own small TU: the
         * dispatcher shell command_registry.c is outside the set. */
        capsule.owner_id = "kernel.command-input-validation-core.v1";
        capsule.source_tu =
            "engine/modules/kernel/src/command_registry_input_validate.c";
        capsule.story_id = "command-registry-input-validation-core.v1";
        capsule.story_root =
            "c051a5f54e69eb61d541f624bba84ca1d0d9310c68a65e097423c3f89703dfb8";
        capsule.story_fixture_root =
            "dcc2e025037440812fed20b2b0834a0e48b48c30f1df38fa0ac4d941d92c4b2b";
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            capsule.source_tu, object_root, &capsule));
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            "engine/modules/kernel/src/command_registry_input_types.c",
            object_root, &capsule));
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            "engine/modules/kernel/src/command_registry_input_budget.c",
            object_root, &capsule));
        ASSERT(zcl_devloop_hotfork_descriptor_validate(
            "engine/modules/kernel/src/command_registry_devagent_input.c",
            object_root, &capsule));
        /* A kernel TU outside the set is claimed by no capsule at all —
         * including the dispatcher shell the validator moved out of. */
        ASSERT(!zcl_devloop_hotfork_descriptor_validate(
            "engine/modules/kernel/src/command_registry_search.c",
            object_root, &capsule));
        ASSERT(!zcl_devloop_hotfork_descriptor_validate(
            "engine/modules/kernel/src/command_registry.c",
            object_root, &capsule));
        PASS();
    } _test_next:;
    return failures;
}

/* HOT_FORK story adapters are real C files (tools/dev/hotfork_stories/),
 * rendered into the capsule unity after the owner TU set. This drives one
 * real owner through the whole reflex path in an isolated fixture root:
 * the real owner bytes and the real story file, compiled with a real
 * compiler, forked and dlopen'ed. The unchanged owner must reach
 * STORY_GREEN, a compile-valid behavioral mutation STORY_RED, and the
 * artifact cache key must move with the owner or story bytes and with
 * nothing else. */
static const char k_dp_hf_root[] = "test-tmp/dev_hotfork_story";
static const char k_dp_hf_cache[] = "test-tmp/dev_hotfork_story_cache";
static const char k_dp_hf_owner[] =
    "contexts/commons/modules/vcs/src/package_policy.c";
static const char k_dp_hf_story[] =
    "tools/dev/hotfork_stories/package_policy_boundary_calculation_v1.inc";
static const char k_dp_hf_rule[] = "publishes_this_week >= ";

struct dp_hf_seen {
    int event;
    bool plan_cache_hit;
    bool observed;
    bool artifact_cache_hit;
    int64_t compiler_processes;
    int64_t linker_processes;
    char roots[5][65];
    bool isolation[4];
    int64_t timings[10];
    char phase[32];
    char key[65];
    char detail[96];
    char capsule[256];
};

static bool dp_hf_roots(const struct json_value *build,
                         const struct json_value *resident,
                         struct dp_hf_seen *seen)
{
    static const char *const roots[] = {
        "artifact_cache_key_action_root", "candidate_object_root",
        "artifact_sha256", "candidate_module_root",
    };
    for (size_t i = 0; i < 4; i++) {
        const char *value = json_get_str(json_get(build, roots[i]));
        if (!value || strlen(value) != 64)
            return false;
        memcpy(seen->roots[i], value, 65);
    }
    const char *loaded = json_get_str(json_get(resident, "loaded_mapping_root"));
    if (!loaded || strlen(loaded) != 64)
        return false;
    memcpy(seen->roots[4], loaded, 65);
    return strcmp(seen->roots[2], seen->roots[3]) == 0 &&
        strcmp(seen->roots[2], seen->roots[4]) == 0;
}

static bool dp_hf_stages(const struct json_value *build,
                          const struct json_value *resident,
                          struct dp_hf_seen *seen)
{
    static const char *const timings[] = {
        "compile_us", "link_us", "publish_us", "build_total_us",
        "runner_spawn_us", "runner_seal_us", "runner_fork_us",
        "runner_confine_us", "runner_dlopen_us", "runner_story_us",
    };
    for (size_t i = 0; i < 10; i++) {
        const struct json_value *value = json_get(i < 4 ? build : resident,
                                                  timings[i]);
        if (!value || value->type != JSON_INT || json_get_int(value) < 0)
            return false;
        seen->timings[i] = json_get_int(value);
    }
    return true;
}

static bool dp_hf_isolation(const struct json_value *resident,
                             struct dp_hf_seen *seen)
{
    static const char *const isolation[] = {
        "sealed_image", "candidate_bytes_executed",
        "confined_before_load", "wx_enforced",
    };
    for (size_t i = 0; i < 4; i++) {
        const struct json_value *value = json_get(resident, isolation[i]);
        if (!value || value->type != JSON_BOOL || !json_get_bool(value))
            return false;
        seen->isolation[i] = true;
    }
    return true;
}

static bool dp_hf_observe(const struct json_value *doc,
                           struct dp_hf_seen *seen)
{
    const struct json_value *build = json_get(doc, "build_receipt");
    const struct json_value *resident = json_get(doc, "resident");
    const struct json_value *hit = json_get(build, "artifact_cache_hit");
    const struct json_value *cc = json_get(build, "compiler_processes");
    const struct json_value *ld = json_get(build, "linker_processes");
    if (!hit || hit->type != JSON_BOOL || !cc || cc->type != JSON_INT ||
        !ld || ld->type != JSON_INT)
        return false;
    seen->artifact_cache_hit = json_get_bool(hit);
    seen->compiler_processes = json_get_int(cc);
    seen->linker_processes = json_get_int(ld);
    return seen->compiler_processes >= 0 && seen->linker_processes >= 0 &&
        dp_hf_roots(build, resident, seen) &&
        dp_hf_stages(build, resident, seen) &&
        dp_hf_isolation(resident, seen);
}

static void dp_hf_observation(const char *stage, const struct dp_hf_seen *seen)
{
    printf("hotfork module stage=%s observed=%d hit=%d "
           "module_compiler_processes=%lld module_linker_processes=%lld "
           "action=%s object=%s artifact=%s module=%s loaded=%s "
           "sealed=%d executed=%d confined=%d wx=%d\n", stage,
           seen->observed, seen->artifact_cache_hit,
           (long long)seen->compiler_processes,
           (long long)seen->linker_processes, seen->roots[0], seen->roots[1],
           seen->roots[2], seen->roots[3], seen->roots[4],
           seen->isolation[0], seen->isolation[1], seen->isolation[2],
           seen->isolation[3]);
    printf("hotfork timings stage=%s compile=%lld link=%lld publish=%lld "
           "build=%lld spawn=%lld seal=%lld fork=%lld confine=%lld "
           "dlopen=%lld story=%lld unit=us\n", stage,
           (long long)seen->timings[0], (long long)seen->timings[1],
           (long long)seen->timings[2], (long long)seen->timings[3],
           (long long)seen->timings[4], (long long)seen->timings[5],
           (long long)seen->timings[6], (long long)seen->timings[7],
           (long long)seen->timings[8], (long long)seen->timings[9]);
}

static bool dp_hf_slurp(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    size_t n = fread(buf, 1, cap - 1, f);
    bool whole = !ferror(f) && feof(f);
    fclose(f);
    buf[n] = 0;
    return whole && n > 0;
}

static bool dp_hf_copy_file(const char *src, const char *dst)
{
    static char buf[65536];
    FILE *in = fopen(src, "rb");
    FILE *out = in ? fopen(dst, "wb") : NULL;
    bool ok = in && out;
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    ok = ok && !ferror(in);
    if (out && fclose(out) != 0)
        ok = false;
    if (in)
        fclose(in);
    return ok;
}

static bool dp_hf_mkdirs(const char *path)
{
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp))
        return false;
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        bool ok = platform_directory_ensure(tmp, 0755);
        *p = '/';
        if (!ok)
            return false;
    }
    return platform_directory_ensure(tmp, 0755);
}

/* A checked-in header is older than every resident object built from it
 * (dp_settle dates those objects 1600000000 + seq): a copy dated now would
 * read to the HOT_FORK shape guard as a header changed after the resident
 * object was built. The copy keeps the checkout's order instead. */
static bool dp_hf_settled_copy(const char *src, const char *dst)
{
    struct timespec settled[2] = {{1600000000, 0}, {1600000000, 0}};
    return dp_hf_copy_file(src, dst) &&
           utimensat(AT_FDCWD, dst, settled, 0) == 0;
}

/* Copy one checked-in tree (regular files and real directories only) into
 * the fixture root, so every header the compile reads lies inside the
 * checkout its action root is derived for. */
static bool dp_hf_copy_tree(const char *src, const char *dst)
{
    struct platform_directory_list dirs = {0}, files = {0};
    if (!platform_directory_ensure(dst, 0755) ||
        !platform_directory_list_children_sorted(src, &dirs, &files))
        return false;
    bool ok = true;
    for (size_t pass = 0; pass < 2; pass++) {
        const struct platform_directory_list *l = pass ? &dirs : &files;
        for (size_t i = 0; ok && i < l->count; i++) {
            char from[PATH_MAX], to[PATH_MAX];
            ok = snprintf(from, sizeof(from), "%s/%s", src,
                          l->entries[i].name) < (int)sizeof(from) &&
                 snprintf(to, sizeof(to), "%s/%s", dst, l->entries[i].name) <
                     (int)sizeof(to) &&
                 (pass ? dp_hf_copy_tree(from, to)
                       : dp_hf_settled_copy(from, to));
        }
    }
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    return ok;
}

static bool dp_hf_fixture_init(const char *cwd, const char *owner,
                               const char *story)
{
    /* The include trees are copied in: an include dir outside the fixture
     * checkout has no action root, so the cache key would be refused. */
    static const char *const includes[] = {
        "engine/modules/hotswap/include",
        "contexts/commons/modules/vcs/include",
        "platform/modules/base/include",
    };
    char flags[PATH_MAX * 4];
    int n = snprintf(
        flags, sizeof(flags),
        "CC=cc\nCXX=g++\n"
        "COMPILER_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "DEV_CFLAGS=-DZCL_DEV_BUILD -std=c23 -Wall -Wextra -Werror -pedantic"
        " -I%s -I%s -I%s\n"
        "HOTSWAP_MODULE_LDFLAGS=" DP_HOTSWAP_TEST_LINK_FLAGS "\n",
        includes[0], includes[1], includes[2]);
    static const char *const defs[] = {
        "engine/composition/hotswap_swappable.def",
        "engine/composition/hotswap_islands.def",
        "engine/composition/hotswap_services.def",
        "engine/composition/hotswap_shadow_owners.def",
        "engine/composition/hotfork_capsules.def",
    };
    bool ok = n > 0 && n < (int)sizeof(flags) &&
        dp_mk_write(k_dp_hf_root, "Makefile", "# fixture\n");
    for (size_t i = 0; ok && i < sizeof(defs) / sizeof(defs[0]); i++)
        ok = dp_mk_write(k_dp_hf_root, defs[i], "/* fixture */\n");
    for (size_t i = 0; ok && i < sizeof(includes) / sizeof(includes[0]); i++) {
        char from[PATH_MAX], to[PATH_MAX];
        ok = snprintf(from, sizeof(from), "%s/%s", cwd, includes[i]) <
                 (int)sizeof(from) &&
             snprintf(to, sizeof(to), "%s/%s", k_dp_hf_root, includes[i]) <
                 (int)sizeof(to) &&
             dp_hf_mkdirs(to) && dp_hf_copy_tree(from, to);
    }
    /* The action plan is written last so it is never older than its inputs. */
    return ok && dp_mk_write(k_dp_hf_root, k_dp_hf_owner, owner) &&
           dp_mk_write(k_dp_hf_root, k_dp_hf_story, story) &&
           dp_mk_write(k_dp_hf_root, "build/hotswap-fast/flags.env", flags);
}

static void dp_hf_copy(char *out, size_t cap, const char *value)
{
    (void)snprintf(out, cap, "%s", value ? value : "");
}

/* HOT_FORK derives the story's resident callees from the code index's call
 * closure and refuses without one, so every fixture root is indexed once
 * over the bytes it starts from. */
static bool dp_hf_index(const char *root)
{
    struct codeindex *ci = codeindex_open(root);
    if (ci)
        codeindex_close(ci);
    return ci != NULL;
}

/* One save of the owner through the HOT_FORK path; `seen` gets the event
 * code plus the published verdict's phase, cache key and story detail. */
static bool dp_hf_drive(struct dp_hf_seen *seen)
{
    static char verdict[16384];
    static unsigned save_seq;
    const char *paths[] = { k_dp_hf_owner };
    char epoch[65];
    memset(seen, 0, sizeof(*seen));
    /* The watcher binds every save to a 64-hex edit epoch before the batch
     * event; STORY_GREEN's proof handoff refuses an unbound save. */
    snprintf(epoch, sizeof(epoch), "%064x", ++save_seq);
    if (!zcl_devloop_event_edit_epoch_set(epoch))
        return false;
    seen->event = zcl_devloop_hotfork_batch_event(
        k_dp_hf_root, paths, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
    (void)zcl_devloop_event_edit_epoch_set("");
    size_t n = read_native_cycle(k_dp_hf_root, verdict, sizeof(verdict));
    struct json_value doc = {0};
    if (n == 0 || !json_read(&doc, verdict, n)) {
        fprintf(stderr, "hotfork story drive: event=%d published no verdict "
                "(%zu bytes)\n", seen->event, n);
        return false;
    }
    dp_hf_copy(seen->phase, sizeof(seen->phase),
               json_get_str(json_get(&doc, "phase")));
    dp_hf_copy(seen->key, sizeof(seen->key),
               json_get_str(json_get(json_get(&doc, "build_receipt"),
                                     "artifact_cache_key")));
    dp_hf_copy(seen->detail, sizeof(seen->detail),
               json_get_str(json_get(&doc, "story_detail")));
    dp_hf_copy(seen->capsule, sizeof(seen->capsule),
               json_get_str(json_get(&doc, "failure_capsule")));
    seen->plan_cache_hit = json_get_bool(json_get(
        json_get(&doc, "build_receipt"), "plan_cache_hit"));
    seen->observed = dp_hf_observe(&doc, seen);
    json_free(&doc);
    return strlen(seen->key) == 64;
}

static bool dp_hf_expect(const char *stage, const struct dp_hf_seen *seen,
                         const char *phase, const char *detail)
{
    int want_event = strcmp(phase, "STORY_GREEN") == 0
        ? ZCL_DEVLOOP_RESTART_EVENT_PROOF_PENDING
        : ZCL_DEVLOOP_RESTART_EVENT_FINAL;
    bool ok = seen->event == want_event && strcmp(seen->phase, phase) == 0 &&
        strstr(seen->detail, detail) != NULL;
    if (!ok)
        fprintf(stderr, "hotfork story stage %s: event=%d phase=%s detail=%s "
                "(want %s %s)\n", stage, seen->event, seen->phase,
                seen->detail, phase, detail);
    return ok;
}

static bool dp_hf_cold(const struct dp_hf_seen *seen)
{
    return seen->observed && !seen->artifact_cache_hit &&
        seen->compiler_processes > 0 && seen->linker_processes == 1;
}

static bool dp_hf_reused(const struct dp_hf_seen *seen,
                          const struct dp_hf_seen *green)
{
    return seen->observed && seen->artifact_cache_hit &&
        seen->compiler_processes == 0 && seen->linker_processes == 0 &&
        memcmp(seen->roots, green->roots, sizeof(seen->roots)) == 0 &&
        strcmp(seen->key, green->key) == 0;
}

static bool dp_hf_cold_warm(struct dp_hf_seen *green)
{
    struct dp_hf_seen seen;
    if (!dp_hf_drive(green) ||
        !dp_hf_expect("green", green, "STORY_GREEN", "checks=15/15"))
        return false;
    dp_hf_observation("cold", green);
    if (!dp_hf_cold(green) || !dp_hf_drive(&seen))
        return false;
    dp_hf_observation("warm", &seen);
    return dp_hf_reused(&seen, green) &&
        dp_hf_expect("unchanged", &seen, "STORY_GREEN", "checks=15/15");
}

static bool dp_hf_mutant_restore(const char *owner, char *mutated,
                                  const struct dp_hf_seen *green)
{
    struct dp_hf_seen seen;
    /* `>=` becomes `>`: still compiles, but a new user may now publish a
     * second time in one week, which the story refuses. */
    char *rule = strstr(mutated, k_dp_hf_rule);
    if (!rule)
        return false;
    memmove(rule + sizeof(k_dp_hf_rule) - 3, rule + sizeof(k_dp_hf_rule) - 2,
            strlen(rule + sizeof(k_dp_hf_rule) - 2) + 1);
    if (!dp_mk_write(k_dp_hf_root, k_dp_hf_owner, mutated) ||
        !dp_hf_drive(&seen) ||
        !dp_hf_expect("mutated", &seen, "STORY_RED", "checks=14/15") ||
        strcmp(seen.key, green->key) == 0)
        return false;
    dp_hf_observation("mutated", &seen);
    if (!dp_hf_cold(&seen) ||
        !dp_mk_write(k_dp_hf_root, k_dp_hf_owner, owner) ||
        !dp_hf_drive(&seen) ||
        !dp_hf_expect("restored", &seen, "STORY_GREEN", "checks=15/15"))
        return false;
    dp_hf_observation("restored", &seen);
    return dp_hf_reused(&seen, green);
}

/* Green, unchanged re-save, owner mutation, owner restore. */
[[maybe_unused]] static bool dp_hf_owner_cycle(const char *owner, char *mutated,
                              struct dp_hf_seen *green)
{
    return dp_hf_cold_warm(green) &&
        dp_hf_mutant_restore(owner, mutated, green);
}

/* A comment-only story edit is new story bytes: new key, same verdict. */
[[maybe_unused]] static bool dp_hf_story_cycle(const char *story, char *edited,
                              const struct dp_hf_seen *green)
{
    struct dp_hf_seen seen;
    size_t n = strlen(story);
    if (snprintf(edited, n + 64, "%s/* story comment edit */\n", story) <= 0 ||
        !dp_mk_write(k_dp_hf_root, k_dp_hf_story, edited) ||
        !dp_hf_drive(&seen) ||
        !dp_hf_expect("story-edit", &seen, "STORY_GREEN", "checks=15/15") ||
        strcmp(seen.key, green->key) == 0 ||
        !dp_mk_write(k_dp_hf_root, k_dp_hf_story, story) ||
        !dp_hf_drive(&seen))
        return false;
    return strcmp(seen.key, green->key) == 0;
}

/* The fixture's cache and workspace state (under $HOME) stay in test-tmp;
 * the prior HOME is restored afterwards. The cycle stream is reset from
 * epoch 0 because no watcher owns this fixture root. */
static bool dp_hf_env(const char *cwd, bool set)
{
    static char saved_home[PATH_MAX];
    if (!set)
        return dp_environment_unset("ZCL_DEV_ARTIFACT_CACHE") == 0 &&
               dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS") == 0 &&
               (saved_home[0]
                    ? platform_environment_set("HOME", saved_home, 1) == 0
                    : dp_environment_unset("HOME") == 0);
    const char *home = getenv("HOME");
    char cache[PATH_MAX], state_home[PATH_MAX], why[160] = {0};
    dp_hf_copy(saved_home, sizeof(saved_home), home);
    bool ok = snprintf(cache, sizeof(cache), "%s/%s", cwd, k_dp_hf_cache) <
                  (int)sizeof(cache) &&
        snprintf(state_home, sizeof(state_home), "%s/%s/home", cwd,
                 k_dp_hf_cache) < (int)sizeof(state_home) &&
        platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", cache, 1) == 0 &&
        platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 &&
        platform_environment_set("HOME", state_home, 1) == 0;
    return ok && zcl_devloop_cycle_stream_reset(k_dp_hf_root, 0, why,
                                                sizeof(why));
}

/* HOT_FORK compares a candidate's ELF shape with the resident's own build
 * objects, build/dev-obj/epochs/<epoch>/<tu>.o, before it links anything.
 * The fixture models that resident: the owner is compiled with the fixture's
 * frozen action plan into the epoch the dev build names, beside a completed
 * build session carrying the plan's compiler identity, and is dated before
 * the running test binary that plays the resident image. */
static const char k_dp_hs_epoch[] =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
static const char k_dp_hs_object[] =
    "build/dev-obj/epochs/"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/"
    "contexts/commons/modules/vcs/src/package_policy.o";
static const char k_dp_hs_depfile[] =
    "build/dev-obj/epochs/"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/"
    "contexts/commons/modules/vcs/src/package_policy.d";
static const char k_dp_hs_session[] =
    "build/dev-obj/epochs/"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/"
    ".build-session";

/* Value of `key=` in the fixture's frozen action plan. */
static bool dp_hs_plan_value(const char *key, char *out, size_t cap)
{
    static char plan[8192];
    char path[PATH_MAX];
    size_t klen = strlen(key);
    if (snprintf(path, sizeof(path), "%s/build/hotswap-fast/flags.env",
                 k_dp_hf_root) >= (int)sizeof(path) ||
        !dp_hf_slurp(path, plan, sizeof(plan)))
        return false;
    for (char *line = plan; line && *line;) {
        char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        if (len > klen && strncmp(line, key, klen) == 0 && line[klen] == '=')
            return snprintf(out, cap, "%.*s", (int)(len - klen - 1),
                            line + klen + 1) < (int)cap;
        line = end ? end + 1 : NULL;
    }
    return false;
}

static bool dp_hs_run(const char *command)
{
    pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    return waitpid(child, &status, 0) == child && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

static bool dp_hs_session(const char *compiler)
{
    char text[512];
    return snprintf(text, sizeof(text),
                    "schema=zcl.build_epoch_session.v1\ncomplete=1\n"
                    "compiler_id=%s\nepoch=%s\nprofile=dev-v2\n"
                    "flags_sha256=%064x\n",
                    compiler, k_dp_hs_epoch, 7) < (int)sizeof(text) &&
           dp_mk_write(k_dp_hf_root, k_dp_hs_session, text);
}

/* Compiles the fixture owner as it now stands into the resident build
 * object, dated `seq` seconds after the settled base. The object is
 * published under a new inode (compiled beside it, then renamed over it),
 * as zcc publishes epoch objects; a kept baseline is never rewritten in
 * place. */
static bool dp_hs_resident(long seq)
{
    static char cc[1024], cflags[6144], cmd[8192];
    char compiler[80], epoch[80];
    if (!dp_hs_plan_value("CC", cc, sizeof(cc)) ||
        !dp_hs_plan_value("DEV_CFLAGS", cflags, sizeof(cflags)) ||
        !dp_hs_plan_value("COMPILER_ID", compiler, sizeof(compiler)) ||
        snprintf(epoch, sizeof(epoch), "%s\n", k_dp_hs_epoch) >=
            (int)sizeof(epoch) ||
        !dp_mk_write(k_dp_hf_root, "build/dev-obj/.current-epoch", epoch) ||
        !dp_hs_session(compiler) ||
        !dp_mk_write(k_dp_hf_root, k_dp_hs_depfile, "") ||
        snprintf(cmd, sizeof(cmd),
                 "cd '%s' && %s %s -MMD -MF %s -MT %s -c %s -o %s.publish && "
                 "mv -f %s.publish %s",
                 k_dp_hf_root, cc, cflags, k_dp_hs_depfile, k_dp_hs_object,
                 k_dp_hf_owner, k_dp_hs_object, k_dp_hs_object,
                 k_dp_hs_object) >= (int)sizeof(cmd))
        return false;
    return dp_hs_run(cmd) && dp_settle(k_dp_hf_root, k_dp_hs_object, seq);
}

/* `out` is `base` with `from` replaced by `to` (every occurrence when
 * `all`); false when `from` is absent or the result does not fit. */
static bool dp_hs_edit(const char *base, const char *from, const char *to,
                       bool all, char *out, size_t cap)
{
    size_t used = 0, from_len = strlen(from), to_len = strlen(to);
    bool hit = false;
    for (const char *at = base; *at;) {
        const char *next = (!hit || all) ? strstr(at, from) : NULL;
        size_t keep = next ? (size_t)(next - at) : strlen(at);
        if (used + keep + (next ? to_len : 0) >= cap)
            return false;
        memcpy(out + used, at, keep);
        used += keep;
        if (!next)
            break;
        memcpy(out + used, to, to_len);
        used += to_len;
        at = next + from_len;
        hit = true;
    }
    out[used] = 0;
    return hit;
}

static bool dp_hs_story_green(const char *stage, const char *text)
{
    struct dp_hf_seen seen;
    return dp_mk_write(k_dp_hf_root, k_dp_hf_owner, text) &&
           dp_hf_drive(&seen) &&
           dp_hf_expect(stage, &seen, "STORY_GREEN", "checks=15/15");
}

/* A refused candidate compiled, is reported as progress with the named
 * reason, and hands the save back to the watcher (event 0), whose next lane
 * is the restart path. It never reaches the story. */
static bool dp_hs_refused(const char *stage, const char *text,
                          const char *reason)
{
    struct dp_hf_seen seen = {0};
    bool driven = (!text || dp_mk_write(k_dp_hf_root, k_dp_hf_owner, text)) &&
                  dp_hf_drive(&seen);
    bool ok = driven && seen.event == 0 &&
              strcmp(seen.phase, "COMPILE_GREEN") == 0 &&
              strncmp(seen.capsule, reason, strlen(reason)) == 0 &&
              strstr(seen.capsule, "fallback=restart") != NULL &&
              (strcmp(stage, "toolchain-same-stat") != 0 ||
               !seen.plan_cache_hit);
    if (!ok)
        fprintf(stderr, "hotfork shape stage %s: event=%d phase=%s "
                "capsule=%s detail=%s (want refusal %s)\n", stage, seen.event,
                seen.phase, seen.capsule, seen.detail, reason);
    return ok;
}

struct dp_hs_case {
    const char *stage;
    const char *from;
    const char *to;
    bool all;
    const char *reason; /* NULL: must stay STORY_GREEN */
};

/* Anchors in contexts/commons/modules/vcs/src/package_policy.c. */
#define DP_HS_QUEUE "uint32_t vcs_policy_queue_priority(enum vcs_policy_tier tier)\n{\n"
#define DP_HS_QUEUE_RETURN "    return vcs_policy_limits_for(tier)->queue_priority;\n"
#define DP_HS_RATIO "uint64_t vcs_policy_ratio_milli("
#define DP_HS_WEEK "    return day - ((int64_t)policy_iso_weekday(day) - 1);\n"
#define DP_HS_INCLUDE "#include \"vcs/package_policy.h\"\n"

static const struct dp_hs_case k_dp_hs_edits[] = {
    { "body-only", DP_HS_WEEK,
      "    int64_t shift = (int64_t)policy_iso_weekday(day) - 1;\n"
      "    return day - shift;\n", false, NULL },
    { "private-helper-added", DP_HS_QUEUE_RETURN,
      "    return policy_shape_probe_helper(\n"
      "        vcs_policy_limits_for(tier)->queue_priority);\n", false, NULL },
    { "private-helper-renamed", "policy_allow", "policy_permit", true, NULL },
    /* The story does not check its own bindings: the resident's stale copy
     * of the removed function would answer it green. */
    { "exported-function-removed", DP_HS_RATIO,
      "[[maybe_unused]] static uint64_t policy_ratio_removed(", false,
      "HOT_FORK_SHAPE_ABI_REMOVED" },
    { "exported-function-added", DP_HS_QUEUE,
      "uint32_t vcs_policy_shape_probe_added(uint32_t v);\n"
      "uint32_t vcs_policy_shape_probe_added(uint32_t v)\n{\n"
      "    return v + 1u;\n}\n\n" DP_HS_QUEUE, false,
      "HOT_FORK_SHAPE_ABI_ADDED" },
    { "file-scope-static", DP_HS_QUEUE,
      "static uint32_t policy_shape_probe_calls;\n\n" DP_HS_QUEUE
      "    if (policy_shape_probe_calls++ == UINT32_MAX)\n        return 0;\n",
      false, "HOT_FORK_SHAPE_STATE_CHANGED" },
    { "function-local-static", DP_HS_QUEUE,
      DP_HS_QUEUE "    static uint32_t calls;\n"
      "    if (calls++ == UINT32_MAX)\n        return 0;\n", false,
      "HOT_FORK_SHAPE_STATE_CHANGED" },
    /* Never taken by the story, so RTLD_LAZY would admit it green. */
    { "undefined-reference", DP_HS_QUEUE_RETURN,
      "    extern uint32_t vcs_policy_shape_probe_missing(uint32_t v);\n"
      "    if ((int)tier == -7)\n"
      "        return vcs_policy_shape_probe_missing(0u);\n" DP_HS_QUEUE_RETURN,
      false, "HOT_FORK_SHAPE_UNRESOLVED" },
    { "constructor", DP_HS_QUEUE,
      "__attribute__((constructor)) static void policy_shape_probe_ctor(void)\n"
      "{\n}\n\n" DP_HS_QUEUE, false, "HOT_FORK_SHAPE_INIT_FINI" },
};

static bool dp_hs_case_text(const char *base, const struct dp_hs_case *c,
                            char *out, size_t cap)
{
    if (strcmp(c->stage, "private-helper-added") != 0)
        return dp_hs_edit(base, c->from, c->to, c->all, out, cap);
    static char tmp[16384];
    return dp_hs_edit(base, c->from, c->to, false, tmp, sizeof(tmp)) &&
           dp_hs_edit(tmp, DP_HS_QUEUE,
                      "static uint32_t policy_shape_probe_helper(uint32_t v)\n"
                      "{\n    return v;\n}\n\n" DP_HS_QUEUE, false, out, cap);
}

static bool dp_hs_run_case(const char *base, const struct dp_hs_case *c)
{
    static char text[16384];
    if (!dp_hs_case_text(base, c, text, sizeof(text))) {
        fprintf(stderr, "hotfork shape stage %s: anchor missing\n", c->stage);
        return false;
    }
    return c->reason ? dp_hs_refused(c->stage, text, c->reason)
                     : dp_hs_story_green(c->stage, text);
}

/* The resident's plan changes under the same resident objects: a baseline
 * bound to one compiler, driver and flags identity must not judge a
 * candidate built by another. Restoring the plan restores admission. */
static bool dp_hs_toolchain_drift(const char *owner)
{
    static char plan[8192], drifted[8192];
    char path[PATH_MAX];
    struct stat before;
    struct timespec restore[2];
    bool ordinary = snprintf(path, sizeof(path),
                             "%s/build/hotswap-fast/flags.env",
                             k_dp_hf_root) < (int)sizeof(path) &&
           dp_hf_slurp(path, plan, sizeof(plan)) &&
           dp_hs_edit(plan, "DEV_CFLAGS=",
                      "DEV_CFLAGS=-DZCL_SHAPE_TOOLCHAIN_PROBE=1 ", false,
                      drifted, sizeof(drifted)) &&
           dp_mk_write(k_dp_hf_root, "build/hotswap-fast/flags.env",
                       drifted) &&
           dp_hs_refused("toolchain-flags", owner,
                         "HOT_FORK_SHAPE_TOOLCHAIN_CHANGED") &&
           dp_mk_write(k_dp_hf_root, "build/hotswap-fast/flags.env", plan) &&
           dp_hs_story_green("toolchain-restored", owner);
    if (!ordinary || stat(path, &before) != 0 ||
        !dp_hs_edit(plan, "COMPILER_ID=aaaaaaaa",
                    "COMPILER_ID=baaaaaaa", false, drifted,
                    sizeof(drifted)))
        return false;
    restore[0] = (struct timespec){ .tv_nsec = UTIME_OMIT };
#if defined(__APPLE__)
    restore[1] = before.st_mtimespec;
#else
    restore[1] = before.st_mtim;
#endif
    /* Same inode, size and mtime as the cached plan, but different bytes. */
    return dp_mk_write(k_dp_hf_root, "build/hotswap-fast/flags.env",
                       drifted) &&
           utimensat(AT_FDCWD, path, restore, 0) == 0 &&
           dp_hs_refused("toolchain-same-stat", owner,
                         "HOT_FORK_SHAPE_TOOLCHAIN_CHANGED") &&
           dp_mk_write(k_dp_hf_root, "build/hotswap-fast/flags.env", plan) &&
           dp_hs_story_green("toolchain-same-stat-restored", owner);
}

/* A writable static the resident already has is admitted; resizing it is
 * not. A private struct layout is implementation detail. */
#define DP_HS_STATE_BASE \
    "struct policy_shape_probe_pair {\n    uint32_t a;\n};\n" \
    "static uint32_t policy_shape_probe_ring[4];\n" \
    "static const char *policy_shape_probe_names[2] = { \"a\", NULL };\n\n" \
    DP_HS_QUEUE \
    "    struct policy_shape_probe_pair pair = { .a = 1u };\n" \
    "    policy_shape_probe_ring[0] += pair.a;\n" \
    "    policy_shape_probe_names[1] = policy_shape_probe_names[0];\n"

[[maybe_unused]] static bool dp_hs_state_matrix(const char *owner)
{
    static char base[16384], resized[16384], layout[16384], relocs[16384];
    return dp_hs_edit(owner, DP_HS_QUEUE, DP_HS_STATE_BASE, false, base,
                      sizeof(base)) &&
           dp_hs_edit(base, "ring[4]", "ring[8]", false, resized,
                      sizeof(resized)) &&
           dp_hs_edit(base, "    uint32_t a;\n",
                      "    uint32_t a;\n    uint32_t b;\n", false, layout,
                      sizeof(layout)) &&
           dp_hs_edit(base, "{ \"a\", NULL }", "{ \"a\", \"b\" }", false,
                      relocs, sizeof(relocs)) &&
           dp_mk_write(k_dp_hf_root, k_dp_hf_owner, base) &&
           dp_hs_resident(2) &&
           dp_hs_story_green("resident-static-kept", base) &&
           dp_hs_refused("static-array-resized", resized,
                         "HOT_FORK_SHAPE_STATE_CHANGED") &&
           dp_hs_refused("static-relocations-changed", relocs,
                         "HOT_FORK_SHAPE_STATE_CHANGED") &&
           dp_hs_story_green("private-struct-layout", layout);
}

/* One save whose outcome the watcher's own dependency baseline may decide
 * (a changed closure or header answers COMPILE_RED once); a refusal case
 * must still never reach the story. */
static bool dp_hs_predrive(const char *text, bool must_refuse)
{
    struct dp_hf_seen seen = {0};
    bool ok = dp_mk_write(k_dp_hf_root, k_dp_hf_owner, text) &&
              dp_hf_drive(&seen) &&
              (!must_refuse || strcmp(seen.phase, "STORY_GREEN") != 0);
    if (!ok)
        fprintf(stderr, "hotfork shape predrive: event=%d phase=%s "
                "capsule=%s (refusal required: %d)\n", seen.event, seen.phase,
                seen.capsule, must_refuse);
    return ok;
}

#define DP_HS_PROBE_H "contexts/commons/modules/vcs/src/package_policy_probe.h"
#define DP_HS_PROBE2_H \
    "contexts/commons/modules/vcs/src/package_policy_probe2.h"
#define DP_HS_PROBE_INCLUDE "#include \"package_policy_probe.h\"\n"

static bool dp_hs_probe_header(const char *rel, const char *text)
{
    return dp_mk_write(k_dp_hf_root, rel, text) &&
           dp_settle(k_dp_hf_root, rel, 9);
}

/* The resident object is built with the probe headers in place; replacing
 * one with other bytes and setting its mtime back to before the build
 * (cp -p, touch -d, rsync -t, tar) is refused: its ctime cannot be set
 * back. */
static bool dp_hs_header_kept(const char *base)
{
    return dp_hs_probe_header(DP_HS_PROBE_H, "#define VCS_POLICY_PROBE 0u\n") &&
           dp_hs_probe_header(DP_HS_PROBE2_H,
                              "#define VCS_POLICY_PROBE2 0u\n") &&
           dp_mk_write(k_dp_hf_root, k_dp_hf_owner, base) &&
           dp_hs_resident(10) && dp_hs_predrive(base, false) &&
           dp_hs_story_green("header-kept", base) &&
           dp_hs_probe_header(DP_HS_PROBE_H, "#define VCS_POLICY_PROBE 2u\n") &&
           dp_hs_predrive(base, true) &&
           dp_hs_refused("header-replaced-old-mtime", base,
                         "HOT_FORK_SHAPE_HEADER_DRIFT");
}

/* A header the resident object was built from changes, or the candidate
 * includes one the resident object never saw: the candidate is not an edit
 * of the program the resident runs even when its object shape matches.
 * Restoring the exact bytes the resident was built from reuses the
 * artifact admitted for them in this generation (its key binds every
 * header's content). */
static bool dp_hs_header_cases(const char *base, const char *added)
{
    return dp_hs_header_kept(base) &&
           dp_mk_write(k_dp_hf_root, DP_HS_PROBE_H,
                       "#define VCS_POLICY_PROBE 1u\n") &&
           dp_hs_predrive(base, true) &&
           dp_hs_refused("header-changed", base,
                         "HOT_FORK_SHAPE_HEADER_DRIFT") &&
           dp_hs_probe_header(DP_HS_PROBE_H, "#define VCS_POLICY_PROBE 0u\n") &&
           dp_hs_predrive(base, false) &&
           dp_hs_story_green("header-restored", base) &&
           dp_hs_resident(11) && dp_hs_predrive(added, true) &&
           dp_hs_refused("header-added", added, "HOT_FORK_SHAPE_HEADER_DRIFT");
}

[[maybe_unused]] static bool dp_hs_header_drift(const char *owner)
{
    static char base[16384], added[16384];
    return dp_hs_edit(owner, DP_HS_INCLUDE, DP_HS_INCLUDE DP_HS_PROBE_INCLUDE,
                      false, base, sizeof(base)) &&
           dp_hs_edit(base, DP_HS_PROBE_INCLUDE,
                      DP_HS_PROBE_INCLUDE
                      "#include \"package_policy_probe2.h\"\n",
                      false, added, sizeof(added)) &&
           dp_hs_header_cases(base, added);
}

static bool dp_hs_write_object(const char *bytes, size_t len, long seq)
{
    char full[PATH_MAX];
    FILE *f = snprintf(full, sizeof(full), "%s/%s", k_dp_hf_root,
                       k_dp_hs_object) < (int)sizeof(full)
                  ? fopen(full, "wb") : NULL;
    bool ok = f && fwrite(bytes, 1, len, f) == len;
    if (f && fclose(f) != 0)
        ok = false;
    return ok && dp_settle(k_dp_hf_root, k_dp_hs_object, seq);
}

/* A valid ELF64 header naming no sections: parseable, no symbol table. */
static bool dp_hs_headless_object(long seq)
{
    unsigned char ehdr[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };
    ehdr[16] = 1;                    /* e_type ET_REL */
    ehdr[18] = 62;                   /* e_machine EM_X86_64 */
    ehdr[20] = 1;                    /* e_version */
    ehdr[52] = 64;                   /* e_ehsize */
    ehdr[58] = 64;                   /* e_shentsize */
    return dp_hs_write_object((const char *)ehdr, sizeof(ehdr), seq);
}

#define DP_HS_OTHER_COMPILER \
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static bool dp_hs_object_ahead(void)
{
    char full[PATH_MAX];
    struct timespec ahead[2];
    ahead[0].tv_sec = ahead[1].tv_sec = time(NULL) + 3600;
    ahead[0].tv_nsec = ahead[1].tv_nsec = 0;
    return snprintf(full, sizeof(full), "%s/%s", k_dp_hf_root,
                    k_dp_hs_object) < (int)sizeof(full) &&
           utimensat(AT_FDCWD, full, ahead, 0) == 0;
}

static bool dp_hs_unlink(const char *rel)
{
    char full[PATH_MAX];
    return snprintf(full, sizeof(full), "%s/%s", k_dp_hf_root, rel) <
               (int)sizeof(full) &&
           unlink(full) == 0;
}

/* The epoch object replaced by a rebuilt copy newer than the running image:
 * a new inode, as zcc's atomic publication renames one into place when the
 * proof ladder recompiles the TU after the resident linked. */
static bool dp_hs_object_republished(void)
{
    char full[PATH_MAX], tmp[PATH_MAX], buf[8192];
    struct timespec ahead[2];
    ahead[0].tv_sec = ahead[1].tv_sec = time(NULL) + 3600;
    ahead[0].tv_nsec = ahead[1].tv_nsec = 0;
    if (snprintf(full, sizeof(full), "%s/%s", k_dp_hf_root, k_dp_hs_object) >=
            (int)sizeof(full) ||
        snprintf(tmp, sizeof(tmp), "%s.republish", full) >= (int)sizeof(tmp))
        return false;
    FILE *in = fopen(full, "rb");
    FILE *out = in ? fopen(tmp, "wb") : NULL;
    bool ok = out != NULL;
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), in)) > 0)
        ok = fwrite(buf, 1, n, out) == n;
    ok = ok && in && !ferror(in);
    if (in)
        fclose(in);
    if (out && fclose(out) != 0)
        ok = false;
    return ok && utimensat(AT_FDCWD, tmp, ahead, 0) == 0 &&
           rename(tmp, full) == 0;
}

/* Objects rebuilt after the resident linked, or by another compiler. An
 * object touched in place after the resident linked is stale; one the
 * proof ladder republished (a new inode) leaves the object the resident
 * was linked from, which stays the baseline. */
[[maybe_unused]] static bool dp_hs_resident_facts(const char *owner)
{
    char compiler[80];
    return dp_mk_write(k_dp_hf_root, k_dp_hf_owner, owner) &&
           dp_hs_resident(3) && dp_hs_predrive(owner, false) &&
           dp_hs_story_green("facts-green", owner) &&
           dp_hs_object_ahead() &&
           dp_hs_refused("objects-newer-than-resident", NULL,
                         "HOT_FORK_SHAPE_RESIDENT_STALE") &&
           dp_hs_resident(4) && dp_hs_session(DP_HS_OTHER_COMPILER) &&
           dp_hs_refused("objects-from-other-compiler", NULL,
                         "HOT_FORK_SHAPE_TOOLCHAIN_CHANGED") &&
           dp_hs_plan_value("COMPILER_ID", compiler, sizeof(compiler)) &&
           dp_hs_session(compiler) &&
           dp_hs_story_green("facts-restored", owner) &&
           dp_hs_object_republished() &&
           dp_hs_story_green("objects-rebuilt-after-resident", owner);
}

/* No object, an unparseable one, one without a symbol table, no session. */
[[maybe_unused]] static bool dp_hs_missing_facts(void)
{
    static const char garbage[] = "not an ELF object";
    return dp_hs_write_object(garbage, sizeof(garbage) - 1, 5) &&
           dp_hs_refused("object-unparseable", NULL,
                         "HOT_FORK_SHAPE_OBJECT_UNREADABLE") &&
           dp_hs_headless_object(6) &&
           dp_hs_refused("object-without-symtab", NULL,
                         "HOT_FORK_SHAPE_SYMTAB_MISSING") &&
           dp_hs_unlink(k_dp_hs_object) &&
           dp_hs_refused("object-missing", NULL,
                         "HOT_FORK_SHAPE_NO_BASELINE") &&
           dp_hs_resident(8) && dp_hs_unlink(k_dp_hs_depfile) &&
           dp_hs_refused("depfile-missing", NULL,
                         "HOT_FORK_SHAPE_NO_BASELINE") &&
           dp_hs_resident(7) && dp_hs_unlink(k_dp_hs_session) &&
           dp_hs_refused("session-missing", NULL,
                         "HOT_FORK_SHAPE_NO_BASELINE");
}

/* A new header in the candidate's closure. The watcher's own dependency
 * baseline may refuse the first save of a new closure; the candidate must
 * never reach the story either way, and the shape binding names the refusal
 * from then on. Restoring the closure restores admission. */
static bool dp_hs_closure_changed(const char *owner)
{
    static char text[16384];
    struct dp_hf_seen seen = {0};
    return dp_hs_edit(owner, DP_HS_INCLUDE,
                      DP_HS_INCLUDE "#include <limits.h>\n", false, text,
                      sizeof(text)) &&
           dp_mk_write(k_dp_hf_root, k_dp_hf_owner, text) &&
           dp_hf_drive(&seen) && strcmp(seen.phase, "STORY_GREEN") != 0 &&
           dp_hs_refused("closure-changed", text,
                         "HOT_FORK_SHAPE_CLOSURE_CHANGED") &&
           dp_mk_write(k_dp_hf_root, k_dp_hf_owner, owner) &&
           dp_hf_drive(&seen) && dp_hs_story_green("closure-restored", owner);
}

[[maybe_unused]] static bool dp_hs_edit_matrix(const char *owner)
{
    bool ok = dp_hs_story_green("baseline", owner);
    for (size_t i = 0; i < sizeof(k_dp_hs_edits) /
                                     sizeof(k_dp_hs_edits[0]); i++)
        ok = dp_hs_run_case(owner, &k_dp_hs_edits[i]) && ok;
    return ok && dp_hs_closure_changed(owner) && dp_hs_toolchain_drift(owner);
}

static int test_hotfork_shape_refusals(void)
{
    int failures = 0;
    TEST("dev platform: HOT_FORK admits proven ELF edits or refuses unsupported Darwin shapes with restart") {
        static char owner[16384], story[16384];
        char cwd[PATH_MAX];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(!getenv("ZCL_DEV_ARTIFACT_CACHE") &&
               !getenv("ZCL_DEVLOOP_TEST_PROCESS"));
        ASSERT(dp_hf_slurp(k_dp_hf_owner, owner, sizeof(owner)));
        ASSERT(dp_hf_slurp(k_dp_hf_story, story, sizeof(story)));
        test_rm_rf_recursive(k_dp_hf_root);
        test_rm_rf_recursive(k_dp_hf_cache);
        ASSERT(dp_hf_fixture_init(cwd, owner, story));
        ASSERT(dp_hf_index(k_dp_hf_root));
        ASSERT(dp_hs_resident(1));
        ASSERT(dp_hf_env(cwd, true));
#if defined(__APPLE__)
        char edited[16448];
        bool refused = dp_hs_refused("darwin-baseline", owner,
                                     "HOT_FORK_SHAPE_UNSUPPORTED") &&
                       dp_hs_edit(owner, DP_HS_QUEUE_RETURN,
                                  "    return vcs_policy_limits_for(tier)->queue_priority + 1;\n",
                                  false, edited,
                                  sizeof(edited)) &&
                       dp_hs_refused("darwin-body-edit", edited,
                                     "HOT_FORK_SHAPE_UNSUPPORTED");
#else
        bool edits = dp_hs_edit_matrix(owner);
        bool state = dp_hs_state_matrix(owner);
        bool drift = dp_hs_header_drift(owner);
        bool facts = dp_hs_resident_facts(owner) && dp_hs_missing_facts();
#endif
        ASSERT(dp_hf_env(cwd, false));
        test_rm_rf_recursive(k_dp_hf_root);
        test_rm_rf_recursive(k_dp_hf_cache);
#if defined(__APPLE__)
        ASSERT(refused);
#else
        ASSERT(edits);
        ASSERT(state);
        ASSERT(drift);
        ASSERT(facts);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
/* A minimal ELF64 relocatable object in host byte order whose .symtab
 * defines one global absolute function `name` (at most 19 bytes), dated
 * `when`. Rewritten in place: the inode is kept. */
static bool dp_img_fixture(const char *path, const char *name, time_t when)
{
    static const char shstr[] = "\0.symtab\0.strtab\0.shstrtab";
    const uint16_t probe = 1;
    unsigned char buf[160 + 4 * sizeof(Elf64_Shdr)] = {0};
    size_t n = strlen(name);
    Elf64_Ehdr eh = {0};
    Elf64_Sym sym = {0};
    Elf64_Shdr sh[4] = {0};
    if (n == 0 || n > 19)
        return false;
    memcpy(eh.e_ident, ELFMAG, SELFMAG);
    eh.e_ident[EI_CLASS] = ELFCLASS64;
    eh.e_ident[EI_DATA] =
        *(const unsigned char *)&probe ? ELFDATA2LSB : ELFDATA2MSB;
    eh.e_ident[EI_VERSION] = EV_CURRENT;
    eh.e_type = ET_REL;
    eh.e_version = EV_CURRENT;
    eh.e_ehsize = sizeof(eh);
    eh.e_shentsize = sizeof(Elf64_Shdr);
    eh.e_shnum = 4;
    eh.e_shstrndx = 3;
    eh.e_shoff = 160;
    sym.st_name = 1;
    sym.st_info = ELF64_ST_INFO(STB_GLOBAL, STT_FUNC);
    sym.st_shndx = SHN_ABS;
    sh[1] = (Elf64_Shdr){.sh_name = 1, .sh_type = SHT_SYMTAB, .sh_offset = 64,
                         .sh_size = 2 * sizeof(Elf64_Sym), .sh_link = 2,
                         .sh_info = 1, .sh_addralign = 8,
                         .sh_entsize = sizeof(Elf64_Sym)};
    sh[2] = (Elf64_Shdr){.sh_name = 9, .sh_type = SHT_STRTAB,
                         .sh_offset = 112, .sh_size = n + 2,
                         .sh_addralign = 1};
    sh[3] = (Elf64_Shdr){.sh_name = 17, .sh_type = SHT_STRTAB,
                         .sh_offset = 133, .sh_size = sizeof(shstr),
                         .sh_addralign = 1};
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + 64 + sizeof(Elf64_Sym), &sym, sizeof(sym));
    memcpy(buf + 113, name, n);
    memcpy(buf + 133, shstr, sizeof(shstr));
    memcpy(buf + 160, sh, sizeof(sh));
    FILE *f = fopen(path, "r+b");
    if (!f)
        f = fopen(path, "wb");
    bool ok = f && fwrite(buf, 1, sizeof(buf), f) == sizeof(buf);
    if (f && fclose(f) != 0)
        ok = false;
    struct timespec t[2] = {{when, 0}, {when, 0}};
    return ok && utimensat(AT_FDCWD, path, t, 0) == 0;
}
#endif

#if defined(__linux__)
bool zcl_hotfork_shape_test_read_built(const char *kept, const struct stat *st,
                                      struct timespec *built);
static bool dp_built_boundaries(void)
{
    static const long long seconds[] = {LLONG_MIN, LLONG_MAX, 0};
    struct stat st = {.st_dev = 1, .st_ino = 2};
    for (size_t i = 0; i < sizeof(seconds) / sizeof(seconds[0]); i++) {
        char text[128];
        int n = snprintf(text, sizeof(text), "1 2 %lld 999999999\n", seconds[i]);
        if (n < 0 || (size_t)n >= sizeof(text)) return false;
        if (!dp_mk_write(".", "stored-object.built", text)) return false;
        struct timespec built = {.tv_sec = 99, .tv_nsec = 99};
        bool representable = (long long)(time_t)seconds[i] == seconds[i];
        if (zcl_hotfork_shape_test_read_built("stored-object", &st, &built) !=
            representable) return false;
        if (built.tv_sec != (representable ? (time_t)seconds[i] : 0) ||
            built.tv_nsec != (representable ? 999999999 : 0)) return false;
    }
    return true;
}
#endif
static int test_hotfork_shape_built_extent(void)
{
    int failures = 0;
    TEST("dev platform: stored build timestamps refuse trailing fields") {
#if defined(__linux__)
        ASSERT(dp_built_boundaries());
        static const char *const rows[] = {
            "1 2 3 4", "1 2 3 4\n", "1 2 3 4 garbage\n",
            "1 2 3 4 5\n", "1 2 3 4\n1 2 3 4\n", "1 2 3",
            "1 2 3 1000000000\n", "1 2 3 -1\n",
            "1 2 9999999999999999999999999999999999999999 4\n",
            "1 2 -9999999999999999999999999999999999999999 4\n",
            "9999999999999999999999999999999999999999 2 3 4\n",
            "1 9999999999999999999999999999999999999999 3 4\n",
            "1 2 3 9999999999999999999999999999999999999999\n",
            "-1 2 3 4\n", "1 -2 3 4\n", "1 2 3x 4\n",
            "+1 2 3 4\n", "1 +2 3 4\n", "1 2 +3 4\n",
            "1 2 3 +4\n", "10abc 2 3 4\n", "1 2 3 10abc\n",
        };
        struct stat st = {.st_dev = 1, .st_ino = 2};
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            ASSERT(dp_mk_write(".", "stored-object.built", rows[i]));
            struct timespec built = {.tv_sec = 99, .tv_nsec = 99};
            ASSERT_EQ(zcl_hotfork_shape_test_read_built("stored-object", &st,
                                                        &built), i < 2);
            ASSERT_EQ(built.tv_sec, i < 2 ? 3 : 0);
            ASSERT_EQ(built.tv_nsec, i < 2 ? 4 : 0);
        }
        ASSERT(dp_mk_write(".", "stored-object.built", rows[0]));
        int fd = open("stored-object.built", O_WRONLY | O_APPEND | O_CLOEXEC);
        ASSERT(fd >= 0);
        ssize_t n = write(fd, "\0garbage\n", 9);
        int rc = close(fd);
        ASSERT(n == 9 && rc == 0);
        struct timespec built = {.tv_sec = 99, .tv_nsec = 99};
        ASSERT(!zcl_hotfork_shape_test_read_built("stored-object", &st, &built));
        ASSERT_EQ(built.tv_sec, 0);
        ASSERT_EQ(built.tv_nsec, 0);
#endif
        PASS();
    }
#if defined(__linux__)
_test_next:;
#endif
    (void)unlink("stored-object.built");
    return failures;
}

static int test_hotfork_shape_image_cache(void)
{
    int failures = 0;
    TEST("dev platform: HOT_FORK caches ELF image symbols or refuses unsupported image facts") {
#if defined(__linux__)
        static const char fixture[] = "test-tmp/dev_hotfork_image.o";
        static const char absent[] = "zcl_no_such_symbol_q7";
        const char *exe = "/proc/self/exe";
        unsigned long p0 = 0, p = 0;
        (void)unlink(fixture);
        ASSERT(dp_img_fixture(fixture, "zcl_fixture_symbol", 1000000));
        /* Occupy both kinds with the fixture so the counts below are exact
         * (an object has no .dynsym: that parse fails and is not kept). */
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "x", true, &p) == -1);
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbol", false, &p0) == 1);
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbol", false, &p) == 1);
        ASSERT(p == p0);
        ASSERT(zcl_hotfork_shape_test_image_defines(exe, "main", false, &p) == 1);
        ASSERT(p == p0 + 1);
        ASSERT(zcl_hotfork_shape_test_image_defines(exe, "main", false, &p) == 1);
        ASSERT(zcl_hotfork_shape_test_image_defines(exe, absent, false, &p) == 0);
        ASSERT(p == p0 + 1);
        ASSERT(zcl_hotfork_shape_test_image_defines(exe, "malloc", true, &p) == 1);
        ASSERT(p == p0 + 2);
        ASSERT(zcl_hotfork_shape_test_image_defines(exe, "malloc", true, &p) == 1);
        ASSERT(zcl_hotfork_shape_test_image_defines(exe, absent, true, &p) == 0);
        ASSERT(p == p0 + 2);
        ASSERT(dp_img_fixture(fixture, "zcl_fixture_symbol", 1000000));
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbol", false, &p) == 1);
        ASSERT(p == p0 + 3);
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbol", false, &p) == 1);
        ASSERT(p == p0 + 3);
        ASSERT(dp_img_fixture(fixture, "zcl_fixture_symbok", 1000100));
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbol", false, &p) == 0);
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbok", false, &p) == 1);
        ASSERT(p == p0 + 4);
        ASSERT(unlink(fixture) == 0);
        ASSERT(zcl_hotfork_shape_test_image_defines(fixture, "zcl_fixture_symbok", false, &p) == -1);
#else
        unsigned long parses = 999;
        ASSERT(zcl_hotfork_shape_test_image_defines("/no-elf-image", "main",
                                                     false, &parses) == -1);
        ASSERT(parses == 0);
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_hotfork_story_file_green_and_red(void)
{
    int failures = 0;
    TEST("dev platform: HOT_FORK story runs only for admitted shapes; Darwin refuses unsupported shapes") {
        static char owner[16384], story[16384];
#if defined(__linux__)
        static char mutated[16384], edited[16448];
        struct dp_hf_seen green;
#endif
        char cwd[PATH_MAX];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(!getenv("ZCL_DEV_ARTIFACT_CACHE") &&
               !getenv("ZCL_DEVLOOP_TEST_PROCESS"));
        ASSERT(dp_hf_slurp(k_dp_hf_owner, owner, sizeof(owner)));
        ASSERT(dp_hf_slurp(k_dp_hf_story, story, sizeof(story)));
#if defined(__linux__)
        memcpy(mutated, owner, sizeof(owner));
#endif
        test_rm_rf_recursive(k_dp_hf_root);
        test_rm_rf_recursive(k_dp_hf_cache);
        ASSERT(dp_hf_fixture_init(cwd, owner, story));
        ASSERT(dp_hf_index(k_dp_hf_root));
        ASSERT(dp_hs_resident(1));
        ASSERT(dp_hf_env(cwd, true));
#if defined(__APPLE__)
        bool refused = dp_hs_refused("darwin-story", owner,
                                     "HOT_FORK_SHAPE_UNSUPPORTED");
#else
        bool owner_ok = dp_hf_owner_cycle(owner, mutated, &green);
        bool story_ok = owner_ok && dp_hf_story_cycle(story, edited, &green);
#endif
        ASSERT(dp_hf_env(cwd, false));
        test_rm_rf_recursive(k_dp_hf_root);
        test_rm_rf_recursive(k_dp_hf_cache);
#if defined(__APPLE__)
        ASSERT(refused);
#else
        ASSERT(owner_ok);
        ASSERT(story_ok);
#endif
        PASS();
    } _test_next:;
    return failures;
}

#if defined(__linux__)
/* A HOT_FORK story that reaches RESIDENT model code. The shop-want capsule
 * compiles only shop_native_want.c; its story calls shop_want_seal/
 * shop_want_verify from contexts/market/models/src/shop_want.c, outside the
 * capsule's TU set, bound RTLD_LAZY to the resident's copy (the test binary
 * plays the resident). A body edit to that model TU keeps every ABI fact
 * the shape guard reads, so the save must be refused by name rather than
 * answered STORY_GREEN from stale bytes. */
static const char k_dp_hc_root[] = "test-tmp/dev_hotfork_closure";
static const char k_dp_hc_cache[] = "test-tmp/dev_hotfork_closure_cache";
static const char k_dp_hc_owner[] =
    "contexts/market/controllers/src/shop_native_want.c";
static const char k_dp_hc_model[] = "contexts/market/models/src/shop_want.c";
static const char k_dp_hc_story[] =
    "tools/dev/hotfork_stories/shop_want_command_input_core_v1.inc";
#define DP_HC_EPOCH \
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
#define DP_HC_COMPILER \
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define DP_HC_CFLAGS \
    "-DZCL_DEV_BUILD -std=c23 -Wall -Wextra -Werror -pedantic " \
    "-D_POSIX_C_SOURCE=200809L -Icontexts/market/controllers/include " \
    "-Icontexts/market/models/include -Icontexts/market/services/include " \
    "-Icore/chainparams/include -Icore/modules/crypto/include " \
    "-Iengine/controllers/include -Iengine/models/include " \
    "-Iengine/modules/event/include -Iengine/modules/hotswap/include " \
    "-Iengine/modules/kernel/include -Iplatform/modules/base/include " \
    "-Iplatform/modules/json/include -Iplatform/modules/platform/include " \
    "-Iplatform/modules/support/include -Iplatform/modules/util/include " \
    "-Iplatform/modules/sha3/include -Itools -Ivendor/include"
#define DP_HC_VERIFY_OK \
    "        return SHOP_WANT_ERR_SIGNATURE;\n    return SHOP_WANT_OK;\n}\n"
#define DP_HC_VERIFY_BROKEN \
    "        return SHOP_WANT_ERR_SIGNATURE;\n" \
    "    return SHOP_WANT_ERR_SIGNATURE;\n}\n"

/* Copies `rel` from the checkout into the fixture root, dated before every
 * resident object the fixture builds from it. */
static bool dp_hc_settled(const char *cwd, const char *rel)
{
    char from[PATH_MAX], to[PATH_MAX], dir[PATH_MAX];
    if (snprintf(from, sizeof(from), "%s/%s", cwd, rel) >= (int)sizeof(from) ||
        snprintf(to, sizeof(to), "%s/%s", k_dp_hc_root, rel) >=
            (int)sizeof(to))
        return false;
    memcpy(dir, to, sizeof(dir));
    char *slash = strrchr(dir, '/');
    if (!slash)
        return false;
    *slash = '\0';
    return dp_hf_mkdirs(dir) && dp_hf_settled_copy(from, to);
}

/* Every in-tree header and X-macro table (.def) the owner, the model and the
 * story adapter read, as the compiler itself names them (-MM), copied
 * settled. */
static bool dp_hc_copy_headers(const char *cwd)
{
    static char cmd[8192], deps[131072];
    char list[PATH_MAX];
    if (snprintf(list, sizeof(list), "%s/%s/build/fixture-deps.mk", cwd,
                 k_dp_hc_root) >= (int)sizeof(list) ||
        !dp_mk_write(k_dp_hc_root, "build/fixture-deps.mk", "") ||
        snprintf(cmd, sizeof(cmd),
                 "cd '%s' && cc " DP_HC_CFLAGS " -MM %s %s > '%s' && "
                 "cc " DP_HC_CFLAGS " -DZCL_HOTFORK_STORY_PHASE=1 -x c "
                 "-MM %s >> '%s'", cwd, k_dp_hc_owner, k_dp_hc_model, list,
                 k_dp_hc_story, list) >= (int)sizeof(cmd) ||
        !dp_hs_run(cmd) || !dp_hf_slurp(list, deps, sizeof(deps)))
        return false;
    bool ok = true;
    for (char *t = strtok(deps, " \t\r\n\\"); ok && t;
         t = strtok(NULL, " \t\r\n\\")) {
        size_t n = strlen(t);
        if (n < 3 || t[n - 1] == ':' || t[0] == '/' ||
            (strcmp(t + n - 2, ".h") != 0 &&
             (n < 5 || strcmp(t + n - 4, ".def") != 0)))
            continue;
        ok = dp_hc_settled(cwd, t);
    }
    return ok;
}

static bool dp_hc_fixture_init(const char *cwd)
{
    static const char *const defs[] = {
        "engine/composition/hotswap_swappable.def",
        "engine/composition/hotswap_islands.def",
        "engine/composition/hotswap_services.def",
        "engine/composition/hotswap_shadow_owners.def",
        "engine/composition/hotfork_capsules.def",
    };
    char owner[PATH_MAX], story[PATH_MAX];
    bool ok = dp_mk_write(k_dp_hc_root, "Makefile", "# fixture\n");
    for (size_t i = 0; ok && i < sizeof(defs) / sizeof(defs[0]); i++)
        ok = dp_mk_write(k_dp_hc_root, defs[i], "/* fixture */\n");
    ok = ok && dp_hc_copy_headers(cwd) && dp_hc_settled(cwd, k_dp_hc_model) &&
         dp_hc_settled(cwd, k_dp_hc_owner) &&
         dp_hc_settled(cwd, k_dp_hc_story) &&
         snprintf(owner, sizeof(owner), "%s/%s", k_dp_hc_root,
                  k_dp_hc_owner) < (int)sizeof(owner) &&
         snprintf(story, sizeof(story), "%s/%s", k_dp_hc_root,
                  k_dp_hc_story) < (int)sizeof(story) &&
         utimensat(AT_FDCWD, owner, NULL, 0) == 0 &&
         utimensat(AT_FDCWD, story, NULL, 0) == 0;
    /* The action plan is written last so it is never older than its inputs. */
    return ok && dp_mk_write(k_dp_hc_root, "build/hotswap-fast/flags.env",
                             "CC=cc\nCXX=g++\nCOMPILER_ID=" DP_HC_COMPILER
                             "\nDEV_CFLAGS=" DP_HC_CFLAGS "\n"
                             "HOTSWAP_MODULE_LDFLAGS=-shared -nostartfiles "
                             "-Wl,-Bsymbolic\n");
}

/* The resident's build objects for the owner and the model, compiled from
 * the fixture's bytes into the epoch the dev build names and dated after
 * every input. */
static bool dp_hc_resident_tu(const char *tu, long seq)
{
    static char cmd[8192];
    char obj[PATH_MAX], dep[PATH_MAX];
    size_t n = strlen(tu);
    if (snprintf(obj, sizeof(obj), "build/dev-obj/epochs/" DP_HC_EPOCH
                 "/%.*s.o", (int)(n - 2), tu) >= (int)sizeof(obj) ||
        snprintf(dep, sizeof(dep), "build/dev-obj/epochs/" DP_HC_EPOCH
                 "/%.*s.d", (int)(n - 2), tu) >= (int)sizeof(dep) ||
        !dp_mk_write(k_dp_hc_root, dep, "") ||
        snprintf(cmd, sizeof(cmd),
                 "cd '%s' && cc " DP_HC_CFLAGS " -MMD -MF %s -MT %s -c %s "
                 "-o %s.publish && mv -f %s.publish %s", k_dp_hc_root, dep,
                 obj, tu, obj, obj, obj) >= (int)sizeof(cmd))
        return false;
    return dp_hs_run(cmd) && dp_settle(k_dp_hc_root, obj, seq);
}

static bool dp_hc_resident(void)
{
    return dp_mk_write(k_dp_hc_root, "build/dev-obj/.current-epoch",
                       DP_HC_EPOCH "\n") &&
           dp_mk_write(k_dp_hc_root,
                       "build/dev-obj/epochs/" DP_HC_EPOCH "/.build-session",
                       "schema=zcl.build_epoch_session.v1\ncomplete=1\n"
                       "compiler_id=" DP_HC_COMPILER "\n"
                       "epoch=" DP_HC_EPOCH "\nprofile=dev-v2\n"
                       "flags_sha256=" DP_HC_COMPILER "\n") &&
           dp_hc_resident_tu(k_dp_hc_model, 1) &&
           dp_hc_resident_tu(k_dp_hc_owner, 2);
}

static bool dp_hc_env(const char *cwd, bool set)
{
    static char saved_home[PATH_MAX];
    if (!set)
        return dp_environment_unset("ZCL_DEV_ARTIFACT_CACHE") == 0 &&
               dp_environment_unset("ZCL_DEVLOOP_TEST_PROCESS") == 0 &&
               (saved_home[0]
                    ? platform_environment_set("HOME", saved_home, 1) == 0
                    : dp_environment_unset("HOME") == 0);
    const char *home = getenv("HOME");
    char cache[PATH_MAX], state_home[PATH_MAX], why[160] = {0};
    dp_hf_copy(saved_home, sizeof(saved_home), home);
    return snprintf(cache, sizeof(cache), "%s/%s", cwd, k_dp_hc_cache) <
               (int)sizeof(cache) &&
           snprintf(state_home, sizeof(state_home), "%s/%s/home", cwd,
                    k_dp_hc_cache) < (int)sizeof(state_home) &&
           platform_environment_set("ZCL_DEV_ARTIFACT_CACHE", cache, 1) == 0 &&
           platform_environment_set("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 &&
           platform_environment_set("HOME", state_home, 1) == 0 &&
           zcl_devloop_cycle_stream_reset(k_dp_hc_root, 0, why, sizeof(why));
}

/* One save of the shop-want owner through the HOT_FORK path. */
static bool dp_hc_drive(struct dp_hf_seen *seen)
{
    static char verdict[16384];
    static unsigned save_seq;
    const char *paths[] = { k_dp_hc_owner };
    char epoch[65];
    memset(seen, 0, sizeof(*seen));
    snprintf(epoch, sizeof(epoch), "%064x", 0x4c00u + ++save_seq);
    if (!zcl_devloop_event_edit_epoch_set(epoch))
        return false;
    seen->event = zcl_devloop_hotfork_batch_event(
        k_dp_hc_root, paths, 1, ZCL_DEVLOOP_PUBLISH_VERIFY_ONLY);
    (void)zcl_devloop_event_edit_epoch_set("");
    size_t n = read_native_cycle(k_dp_hc_root, verdict, sizeof(verdict));
    struct json_value doc = {0};
    if (n == 0 || !json_read(&doc, verdict, n))
        return false;
    dp_hf_copy(seen->phase, sizeof(seen->phase),
               json_get_str(json_get(&doc, "phase")));
    dp_hf_copy(seen->detail, sizeof(seen->detail),
               json_get_str(json_get(&doc, "story_detail")));
    dp_hf_copy(seen->capsule, sizeof(seen->capsule),
               json_get_str(json_get(&doc, "failure_capsule")));
    json_free(&doc);
    return true;
}

/* Without a code index the story's resident callees cannot be bounded: the
 * candidate builds, and the save is refused rather than answered. */
static bool dp_hc_unindexed(void)
{
    static const char reason[] =
        ZCL_HOTFORK_SHAPE_REASON "CALL_CLOSURE_UNKNOWN";
    struct dp_hf_seen seen;
    bool refused = dp_hc_drive(&seen) && seen.event == 0 &&
                   strcmp(seen.phase, "STORY_GREEN") != 0 &&
                   strncmp(seen.capsule, reason, sizeof(reason) - 1) == 0;
    if (!refused)
        fprintf(stderr, "hotfork closure unindexed: event=%d phase=%s "
                "capsule=%s (want %s)\n", seen.event, seen.phase,
                seen.capsule, reason);
    return refused;
}

/* The unchanged tree answers STORY_GREEN; after a body-only edit to the
 * model TU the story reaches, the save is a named shape refusal that falls
 * back to the restart path and never reaches the story. */
static bool dp_hc_cycle(const char *model)
{
    static char broken[32768];
    struct dp_hf_seen seen;
    bool green = dp_hc_drive(&seen) &&
                 strcmp(seen.phase, "STORY_GREEN") == 0 &&
                 strstr(seen.detail, "checks=3/3") != NULL;
    if (!green) {
        fprintf(stderr, "hotfork closure baseline: event=%d phase=%s "
                "detail=%s capsule=%s\n", seen.event, seen.phase,
                seen.detail, seen.capsule);
        return false;
    }
    bool refused = dp_hs_edit(model, DP_HC_VERIFY_OK, DP_HC_VERIFY_BROKEN,
                              false, broken, sizeof(broken)) &&
                   dp_mk_write(k_dp_hc_root, k_dp_hc_model, broken) &&
                   dp_hc_drive(&seen) && seen.event == 0 &&
                   strcmp(seen.phase, "STORY_GREEN") != 0 &&
                   strncmp(seen.capsule, ZCL_HOTFORK_SHAPE_REASON,
                           sizeof(ZCL_HOTFORK_SHAPE_REASON) - 1) == 0 &&
                   strstr(seen.capsule, k_dp_hc_model) != NULL &&
                   strstr(seen.capsule, "fallback=restart") != NULL;
    if (!refused)
        fprintf(stderr, "hotfork closure model edit: event=%d phase=%s "
                "detail=%s capsule=%s (want a shape refusal naming %s)\n",
                seen.event, seen.phase, seen.detail, seen.capsule,
                k_dp_hc_model);
    return refused;
}

#endif

static int test_hotfork_resident_model_closure(void)
{
    int failures = 0;
    TEST("dev platform: HOT_FORK refuses changed or unsupported resident call closure") {
#if defined(__linux__)
        static char model[32768];
        char cwd[PATH_MAX];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(!getenv("ZCL_DEV_ARTIFACT_CACHE") &&
               !getenv("ZCL_DEVLOOP_TEST_PROCESS"));
        ASSERT(dp_hf_slurp(k_dp_hc_model, model, sizeof(model)));
        ASSERT(strstr(model, DP_HC_VERIFY_OK) != NULL);
        test_rm_rf_recursive(k_dp_hc_root);
        test_rm_rf_recursive(k_dp_hc_cache);
        ASSERT(dp_hc_fixture_init(cwd));
        ASSERT(dp_hc_resident());
        ASSERT(dp_hc_env(cwd, true));
        bool ok = dp_hc_unindexed() && dp_hf_index(k_dp_hc_root) &&
                  dp_hc_cycle(model);
        ASSERT(dp_hc_env(cwd, false));
        test_rm_rf_recursive(k_dp_hc_root);
        test_rm_rf_recursive(k_dp_hc_cache);
        ASSERT(ok);
#else
        char why[256] = {0};
        ASSERT(!zcl_hotfork_shape_closure_admit("/no-elf-root", "owner.c",
                                                NULL, "adapter", why,
                                                sizeof(why)));
        ASSERT(strncmp(why, "HOT_FORK_SHAPE_UNSUPPORTED",
                       sizeof("HOT_FORK_SHAPE_UNSUPPORTED") - 1) == 0);
        ASSERT(strstr(why, "fallback=restart") != NULL);
        ASSERT(zcl_hotfork_shape_refused(why));
#endif
        PASS();
    } _test_next:;
    return failures;
}

static int test_template_generator_concurrency(void)
{
    int failures = 0;
    TEST("dev platform: concurrent template generators preserve source identity") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            execlp("make", "make", "-s", "templates-no-touch-selftest",
                   (char *)NULL);
            _exit(127);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_generator_stamp_gate(void)
{
    int failures = 0;
    TEST("dev platform: stamp-gated generators skip a settled tree and rerun on change") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            execlp("make", "make", "-s", "gen-stamps-selftest", (char *)NULL);
            _exit(127);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* The lint gates plant short-lived source files inside the production
 * tree while other groups run in the same checkout, so a fixture that
 * appears or vanishes during a whole-tree source-identity capture must not
 * make `make` refuse to select a compile epoch.
 *
 * The Makefile never compiles a "/_" path component, so such paths are
 * excluded from the build identity. An ephemeral fixture stays visible to
 * Git (which the gates grep) while the tree's source identity stays
 * byte-identical. Runs in a disposable Git worktree so its churn cannot
 * overlap a frozen proof generation. */
#define DP_EPHEMERAL_FIXTURE_REL \
    "engine/services/src/_dev_platform_source_identity_fixture_tmp.c"

/* The native source-identity-batch token passes must emit byte-identical
 * preimages to the portable shell oracle. This is the exactness contract
 * behind the parse-time speedup: the identity, mutation, and inventory
 * digests cannot move when the helper takes over, and shadow mode must
 * agree on a tree that also carries a live untracked file and a symlink. */
/* The build-epoch integrity gate must run both real probes on any host:
 * pins driver discovery when a plain `cc` lacks cc1plus or a `gcc` rejects
 * -std=c23. A private directory holds the native pool's diagnostics; no
 * invocation may inherit a cached PASS. */
static int test_cold_epoch_integrity_gate(void)
{
    int failures = 0;
    TEST("dev platform: build-epoch integrity runs both real probes") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            /* The cold probe can outlive the runner's silence bound. Give its
             * real phases a path to this group while retaining the full log. */
            int progress_fd = dup(STDOUT_FILENO);
            char progress_text[24];
            if (progress_fd < 0 ||
                snprintf(progress_text, sizeof(progress_text), "%d", progress_fd) <= 0 ||
                setenv("EPOCH_SELFTEST_PROGRESS_FD", progress_text, 1) != 0)
                _exit(127);
            execlp("bash", "bash", "-c",
                   "set -eu\n"
                   "origin=\"$(pwd -P)\"\n"
                   "scratch=\"$(mktemp -d "
                   "${TMPDIR:-/tmp}/zcl-cold-epoch.XXXXXX)\"\n"
                   "cleanup() {\n"
                   "  cd \"$origin\"\n"
                   "  rm -rf \"$scratch\"\n"
                   "}\n"
                   "trap cleanup EXIT HUP INT TERM\n"
                   "ZCL_BUILD_EPOCH_CACHE_DIR=\"$scratch/cache\" \\\n"
                   "  make --no-print-directory check-build-epoch-integrity \\\n"
                   "  >\"$scratch/out.log\" 2>&1 || { cat \"$scratch/out.log\"; exit 1; }\n"
                   "grep -Eq '^PASS check-build-epoch-selftest[[:space:]]' \"$scratch/out.log\" &&\n"
                   "grep -Eq '^PASS check-make-depfile-scope-selftest[[:space:]]' "
                   "\"$scratch/out.log\" || { cat \"$scratch/out.log\"; exit 1; }\n",
                   (char *)NULL);
            _exit(127);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_native_identity_tokens_match_oracle(void)
{
    int failures = 0;
    TEST("dev platform: native identity tokens match the portable oracle") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            execlp("bash", "bash", "-c",
                   "set -eu\n"
                   "origin=\"$(pwd -P)\"\n"
                   "scratch=\"$(mktemp -d "
                   "${TMPDIR:-/tmp}/zcl-identity-native.XXXXXX)\"\n"
                   "tree=\"$scratch/tree\"\n"
                   "cleanup() {\n"
                   "  cd \"$origin\"\n"
                   "  git worktree remove --force \"$tree\" "
                   ">/dev/null 2>&1 || :\n"
                   "  rm -rf \"$scratch\"\n"
                   "}\n"
                   "trap cleanup EXIT HUP INT TERM\n"
                   "git worktree add --detach \"$tree\" HEAD >/dev/null\n"
                   "cd \"$tree\"\n"
                   "printf 'int zcl_native_oracle_probe(void) { return 7; }\\n' "
                   "> engine/services/src/native_oracle_probe_tmp.c\n"
                   "ln -s Makefile native_oracle_link_tmp\n"
                   "native=\"$(tools/dev/source-identity.sh capture-record)\"\n"
                   "portable=\"$(ZCL_SOURCE_IDENTITY_BATCH_DISABLE=1 "
                   "tools/dev/source-identity.sh capture-record)\"\n"
                   "[ \"$native\" = \"$portable\" ] || {\n"
                   "  echo \"native and portable capture records differ:\" "
                   "\"$native\" vs \"$portable\" >&2\n"
                   "  exit 1\n"
                   "}\n"
                   "ZCL_SOURCE_IDENTITY_BATCH_SHADOW=1 "
                   "tools/dev/source-identity.sh capture-record >/dev/null\n"
                   "record=\"$(tools/dev/source-identity.sh capture-record-evidence \"$scratch/before\")\"\n"
                   "read -r id clean token <<< \"$record\"\n"
                   "tools/dev/source-identity.sh verify-mutation \"$token\" \"$scratch/before\" \"$scratch/stable\" >/dev/null\n"
                   "[ ! -e \"$scratch/stable\" ]\n"
                   "cp Makefile \"$scratch/replacement\"; mv \"$scratch/replacement\" Makefile\n"
                   "printf 'sentinel\\n' > \"$scratch/occupied\"\n"
                   "if tools/dev/source-identity.sh verify-mutation \"$token\" \"$scratch/before\" \"$scratch/occupied\" >\"$scratch/occupied.log\" 2>&1; then exit 1; fi\n"
                   "[ \"$(cat \"$scratch/occupied\")\" = sentinel ] || exit 1\n"
                   "[ \"$(wc -l < \"$scratch/occupied.log\")\" -eq 1 ] || exit 1\n"
                   "if tools/dev/source-identity.sh verify-mutation \"$token\" \"$scratch/before\" \"$scratch/changed\" >\"$scratch/verify.log\" 2>&1; then exit 1; fi\n"
                   "grep -F 'changed Makefile ' \"$scratch/changed\" >/dev/null\n"
                   "[ -s \"$scratch/mutation-after.bin\" ]\n"
                   "record=\"$(tools/dev/source-identity.sh capture-record-evidence \"$scratch/before-mode\")\"\n"
                   "read -r id clean token <<< \"$record\"; chmod u+x Makefile\n"
                   "if tools/dev/source-identity.sh verify-mutation \"$token\" \"$scratch/before-mode\" \"$scratch/mode\" >\"$scratch/verify-mode.log\" 2>&1; then exit 1; fi\n"
                   "grep -F 'changed Makefile ' \"$scratch/mode\" >/dev/null\n"
                   "printf 'bad' > \"$scratch/malformed\"\n"
                   "if tools/dev/source-identity.sh verify-mutation \"$token\" \"$scratch/malformed\" \"$scratch/bad-report\" >/dev/null 2>&1; then exit 1; fi\n"
                   "[ ! -e \"$scratch/bad-report\" ]\n",
                   (char *)NULL);
            _exit(127);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_ephemeral_fixture_leaves_source_identity(void)
{
    int failures = 0;
    TEST("dev platform: ephemeral lint fixtures do not move source identity") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            execlp("bash", "bash", "-c",
                   "set -eu\n"
                   "fixture=" DP_EPHEMERAL_FIXTURE_REL "\n"
                   "origin=\"$(pwd -P)\"\n"
                   "scratch=\"$(mktemp -d "
                   "${TMPDIR:-/tmp}/zcl-identity-fixture.XXXXXX)\"\n"
                   "tree=\"$scratch/tree\"\n"
                   "cleanup() {\n"
                   "  rm -f \"$tree/$fixture\"\n"
                   "  cd \"$origin\"\n"
                   "  git worktree remove --force \"$tree\" "
                   ">/dev/null 2>&1 || :\n"
                   "  rm -rf \"$scratch\"\n"
                   "}\n"
                   "trap cleanup EXIT HUP INT TERM\n"
                   "git worktree add --detach \"$tree\" HEAD >/dev/null\n"
                   "cd \"$tree\"\n"
                   "rm -f \"$fixture\"\n"
                   "before=\"$(tools/dev/source-identity.sh capture-record)\"\n"
                   "printf 'void zcl_ephemeral_fixture(void) { }\\n' "
                   "> \"$fixture\"\n"
                   "listing=\"$(git ls-files --others --exclude-standard -- "
                   "engine/services/src)\"\n"
                   "case \"$listing\" in\n"
                   "  *\"$fixture\"*) ;;\n"
                   "  *) echo 'fixture is hidden from Git; the lint gates that"
                   " grep --untracked would stop seeing their own fixtures'"
                   " >&2; exit 1 ;;\n"
                   "esac\n"
                   "during=\"$(tools/dev/source-identity.sh capture-record)\"\n"
                   "read -r before_id before_clean before_mutation "
                   "<<< \"$before\"\n"
                   "read -r during_id during_clean during_mutation "
                   "<<< \"$during\"\n"
                   "[ \"$before_id\" = \"$during_id\" ] && "
                   "[ \"$before_clean\" = \"$during_clean\" ] || {\n"
                   "  echo 'an ephemeral lint fixture changed the source"
                   " identity; every concurrent make in this checkout would"
                   " refuse to select a compile epoch' >&2\n"
                   "  exit 1\n"
                   "}\n"
                   "tools/dev/source-identity.sh verify-mutation "
                   "\"$before_mutation\" >/dev/null\n"
                   "rm -f \"$fixture\"\n"
                   "after=\"$(tools/dev/source-identity.sh capture-record)\"\n"
                   "read -r after_id after_clean after_mutation "
                   "<<< \"$after\"\n"
                   "[ \"$before_id\" = \"$after_id\" ] && "
                   "[ \"$before_clean\" = \"$after_clean\" ] || {\n"
                   "  echo 'removing an ephemeral lint fixture changed the"
                   " source identity' >&2\n"
                   "  exit 1\n"
                   "}\n"
                   "[ \"$before_mutation\" = \"$during_mutation\" ] && "
                   "[ \"$during_mutation\" = \"$after_mutation\" ] || {\n"
                   "  echo 'an ephemeral lint fixture entered the source"
                   " mutation epoch' >&2\n"
                   "  exit 1\n"
                   "}\n"
                   "tools/dev/source-identity.sh verify-mutation "
                   "\"$before_mutation\" >/dev/null\n",
                   (char *)NULL);
            _exit(127);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* A build whose tree gains a file between capture-record and verify-record is
 * refused, and the refusal names that file: a log written inside the worktree
 * is the usual cause, and the path is the only actionable fact in the error. */
static int test_superseded_build_names_stray_path(void)
{
    int failures = 0;
    TEST("dev platform: superseded build names the stray worktree path") {
        pid_t child = fork();
        ASSERT(child >= 0);
        if (child == 0) {
            execlp("bash", "bash", "-c",
                   "set -eu\n"
                   "origin=\"$(pwd -P)\"\n"
                   "scratch=\"$(mktemp -d "
                   "${TMPDIR:-/tmp}/zcl-superseded.XXXXXX)\"\n"
                   "tree=\"$scratch/tree\"\n"
                   "cleanup() {\n"
                   "  cd \"$origin\"\n"
                   "  git worktree remove --force \"$tree\" "
                   ">/dev/null 2>&1 || :\n"
                   "  rm -rf \"$scratch\"\n"
                   "}\n"
                   "trap cleanup EXIT HUP INT TERM\n"
                   "git worktree add --detach \"$tree\" HEAD >/dev/null\n"
                   "cd \"$tree\"\n"
                   "read -r id clean mutation <<< "
                   "\"$(tools/dev/source-identity.sh capture-record)\"\n"
                   "printf 'build output\\n' > stray-build-output.txt\n"
                   "if tools/dev/source-identity.sh verify-record \"$id\" "
                   "\"$clean\" \"$mutation\" >/dev/null 2> \"$scratch/err\"; then\n"
                   "  echo 'verify-record accepted a tree changed after"
                   " capture' >&2\n"
                   "  exit 1\n"
                   "fi\n"
                   "grep -q 'source build superseded' \"$scratch/err\" || {\n"
                   "  cat \"$scratch/err\" >&2\n"
                   "  exit 1\n"
                   "}\n"
                   "grep -q 'stray-build-output.txt' \"$scratch/err\" || {\n"
                   "  cat \"$scratch/err\" >&2\n"
                   "  echo 'superseded build did not name the stray path'"
                   " >&2\n"
                   "  exit 1\n"
                   "}\n",
                   (char *)NULL);
            _exit(127);
        }
        int status = 0;
        ASSERT(waitpid(child, &status, 0) == child);
        ASSERT(WIFEXITED(status));
        ASSERT(WEXITSTATUS(status) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Resident watcher session: identity and a stop that leaves nothing ──
 *
 * A stand-in with the resident watcher's process shape: a setsid() session
 * leader holding the checkout's singleton lock, plus one proof worker child
 * that closes the lock and takes `linger_ms` to honour SIGTERM. On SIGTERM
 * (a stop) or SIGUSR1 (an idle exit or loop error) the leader signals the
 * worker, releases the lock, then joins the worker, as devloop_watch.c
 * does. It is double-forked so init reaps it, works from the checkout root,
 * and runs this test binary's image, so only launch identity, never the
 * executable's name, can vouch for it. */
struct dp_fake_watch {
    pid_t watcher;
    pid_t worker;
};

/* Bind both stand-ins to the original test owner, not to each other: tests
 * intentionally kill the watcher while its worker remains alive. */
struct dp_fake_owner { pid_t pid; uint64_t born; };
static bool dp_pid_running(pid_t pid);

#if defined(__linux__)
static bool dp_fake_owner_alive(const struct dp_fake_owner *owner)
{
    uint64_t born = 0;
    return dp_pid_running(owner->pid) &&
           os_proc_pid_start_token((uint64_t)owner->pid, &born) && born == owner->born;
}

static int dp_fake_wait_signal(const sigset_t *set, const struct dp_fake_owner *owner)
{
    const struct timespec tick = {.tv_sec = 0, .tv_nsec = 100000000};
    for (;;) {
        if (!dp_fake_owner_alive(owner)) return -1;
        int sig = sigtimedwait(set, NULL, &tick);
        int wait_errno = errno;
        if (!dp_fake_owner_alive(owner)) return -1;
        if (sig >= 0) return sig;
        if (wait_errno != EAGAIN && wait_errno != EINTR) return -1;
    }
}
#endif

[[noreturn]] static void dp_fake_worker(int linger_ms, const struct dp_fake_owner *owner)
{
    sigset_t term;
    int sig = 0;
    sigemptyset(&term);
    sigaddset(&term, SIGTERM);
    (void)owner;
#if defined(__linux__)
    sig = dp_fake_wait_signal(&term, owner);
    if (sig < 0) _exit(0);
    int64_t deadline = platform_time_monotonic_ms() + linger_ms;
    while (platform_time_monotonic_ms() < deadline) {
        if (!dp_fake_owner_alive(owner)) _exit(0);
        int64_t remaining = deadline - platform_time_monotonic_ms();
        if (remaining > 0) platform_sleep_ms(remaining < 100 ? (int)remaining : 100);
    }
#else
    (void)sigwait(&term, &sig);
    platform_sleep_ms(linger_ms);
#endif
    _exit(0);
}

[[noreturn]] static void dp_fake_watcher(const char *root, int linger_ms,
                                         int report_fd, const struct dp_fake_owner *owner)
{
    char lock[PATH_MAX];
    sigset_t stop;
    int sig = 0;
    (void)setsid();
    if (chdir(root) != 0)
        _exit(2);
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    sigaddset(&stop, SIGUSR1);
    (void)sigprocmask(SIG_BLOCK, &stop, NULL);
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) _exit(2);
    int fd = zcl_devloop_watch_lock_path(root, lock, sizeof(lock))
        ? open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600) : -1;
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0 || ftruncate(fd, 0) != 0 ||
        dprintf(fd, "%ld verify ready proofq1\n", (long)getpid()) <= 0)
        _exit(2);
#if defined(__linux__)
    if (!dp_fake_owner_alive(owner)) _exit(2);
#endif
    pid_t worker = fork();
    if (worker == 0) {
        (void)close(fd);
        (void)close(report_fd);
        dp_fake_worker(linger_ms, owner);
    }
    pid_t pids[2] = {getpid(), worker};
    if (worker < 0) _exit(3);
    bool report_ok = write(report_fd, pids, sizeof(pids)) == sizeof(pids);
#if defined(__linux__)
    report_ok = report_ok && dp_fake_owner_alive(owner);
#endif
    if (!report_ok) {
        (void)kill(worker, SIGKILL);
        (void)waitpid(worker, NULL, 0);
        _exit(3);
    }
    (void)close(report_fd);
#if defined(__linux__)
    sig = dp_fake_wait_signal(&stop, owner);
#else
    (void)sigwait(&stop, &sig);
#endif
    (void)kill(worker, sig < 0 ? SIGKILL : SIGTERM);
    (void)close(fd);
    (void)waitpid(worker, NULL, 0);
    _exit(0);
}

/* Start one stand-in and record it exactly as the launcher records the
 * watcher it forks. */
static bool dp_fake_watch_start(const char *root, int linger_ms,
                                struct dp_fake_watch *out)
{
    int report[2];
    memset(out, 0, sizeof(*out));
    struct dp_fake_owner owner = {.pid = getpid()};
#if defined(__linux__)
    if (!os_proc_pid_start_token((uint64_t)owner.pid, &owner.born)) return false;
#endif
    if (pipe(report) != 0)
        return false;
    pid_t middle = fork();
    if (middle == 0) {
        (void)close(report[0]);
        if (fork() == 0)
            dp_fake_watcher(root, linger_ms, report[1], &owner);
        _exit(0);
    }
    (void)close(report[1]);
    pid_t pids[2] = {0, 0};
    struct pollfd ready = {.fd = report[0], .events = POLLIN};
    bool ok = middle > 0 && waitpid(middle, NULL, 0) == middle &&
              poll(&ready, 1, 5000) == 1 &&
              read(report[0], pids, sizeof(pids)) == sizeof(pids) &&
              pids[0] > 1 && pids[1] > 1;
    (void)close(report[0]);
    if (!ok)
        return false;
    out->watcher = pids[0];
    out->worker = pids[1];
    return zcl_devloop_watch_session_record(root, (int64_t)out->watcher);
}

/* Failure-path hygiene: never let a stand-in outlive its case. */
static void dp_fake_watch_reap(const struct dp_fake_watch *fake)
{
    if (fake->watcher <= 1)
        return;
    (void)zcl_devloop_process_session_members(fake->watcher, SIGKILL);
    for (int i = 0; i < 200 &&
         zcl_devloop_process_session_members(fake->watcher, 0) > 0; i++)
        platform_sleep_ms(10);
}

/* A killed worker whose parent died with it waits as a zombie for its new
 * reaper; it is not running. */
static bool dp_pid_running(pid_t pid)
{
    if (kill(pid, 0) != 0)
        return false;
#if defined(__linux__)
    char path[64], stat[256] = {0};
    (void)snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t got = read(fd, stat, sizeof(stat) - 1);
    (void)close(fd);
    const char *close_paren = got > 0 ? strrchr(stat, ')') : NULL;
    return !close_paren || close_paren[1] != ' ' || close_paren[2] != 'Z';
#else
    return true;
#endif
}

/* A canonical checkout-shaped root: .cache for the lock and records, and a
 * Makefile so the launcher accepts it. */
static bool dp_watch_session_root(char root[PATH_MAX], const char *leaf)
{
    const char *base = getenv("TMPDIR");
    char made[PATH_MAX], cache[PATH_MAX], makefile[PATH_MAX];
    int n = snprintf(made, sizeof(made), "%s/%s.XXXXXX",
                     base && base[0] ? base : ".", leaf);
    if (n <= 0 || n >= (int)sizeof(made) || !mkdtemp(made) ||
        !realpath(made, root))
        return false;
    n = snprintf(cache, sizeof(cache), "%s/.cache", root);
    int m = snprintf(makefile, sizeof(makefile), "%s/Makefile", root);
    if (n <= 0 || n >= (int)sizeof(cache) || m <= 0 ||
        m >= (int)sizeof(makefile) || mkdir(cache, 0700) != 0)
        return false;
    int fd = open(makefile, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    return fd >= 0 && close(fd) == 0;
}

/* Block until the lock at `root` is free (the group watchdog bounds a
 * wedge); the holder has then let go or died. */
static bool dp_wait_lock_free(const char *root)
{
    char lock[PATH_MAX];
    if (!zcl_devloop_watch_lock_path(root, lock, sizeof(lock)))
        return false;
    int fd = open(lock, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool released = flock(fd, LOCK_EX) == 0;
    (void)close(fd);
    return released;
}

static bool dp_pipe_cloexec(int fds[2])
{
    return pipe(fds) == 0 && fcntl(fds[0], F_SETFD, FD_CLOEXEC) == 0 &&
           fcntl(fds[1], F_SETFD, FD_CLOEXEC) == 0;
}

/* A foreign process for identity checks: a setsid() leader running another
 * program from the checkout root (so only its image can tell it apart).
 * With `hold_fd` >= 0 (close-on-exec in the caller) it runs
 * `sh -c 'sleep 60 & read x'` on that stdin, keeping the session alive after
 * the leader exits on EOF; otherwise `sleep 60`. Returns once the program
 * has replaced the forked image. */
static pid_t dp_foreign_session(const char *root, int hold_fd)
{
    int exec_seen[2];
    if (!dp_pipe_cloexec(exec_seen))
        return -1;
    pid_t child = fork();
    if (child == 0) {
        (void)close(exec_seen[0]);
        (void)setsid();
        if (chdir(root) != 0)
            _exit(126);
        if (hold_fd >= 0) {
            if (dup2(hold_fd, STDIN_FILENO) < 0)
                _exit(126);
            execl("/bin/sh", "sh", "-c", "sleep 60 & read x", (char *)NULL);
        } else {
            execl("/bin/sleep", "sleep", "60", (char *)NULL);
        }
        _exit(127);
    }
    (void)close(exec_seen[1]);
    char byte;
    while (child > 0 && read(exec_seen[0], &byte, 1) < 0 && errno == EINTR)
        ;
    (void)close(exec_seen[0]);
    return child;
}

/* Rewrite the birth token (third field) of the record for `pid`: what a
 * record looks like once its pid has been recycled. */
static bool dp_record_corrupt_token(const char *root, pid_t pid)
{
    char path[PATH_MAX], body[256] = {0}, schema[64];
    long long recorded = 0;
    unsigned long long token = 0;
    int used = 0;
    int n = snprintf(path, sizeof(path), "%s/%s/%ld", root,
                     ZCL_DEVLOOP_WATCH_SESSION_DIR_REL, (long)pid);
    int fd = n > 0 && n < (int)sizeof(path)
        ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0)
        return false;
    ssize_t got = read(fd, body, sizeof(body) - 1);
    (void)close(fd);
    if (got <= 0 || sscanf(body, "%63s %lld %llu%n", schema, &recorded,
                           &token, &used) != 3)
        return false;
    char rewritten[256];
    n = snprintf(rewritten, sizeof(rewritten), "%s %lld %llu%s", schema,
                 recorded, token + 1, body + used);
    fd = n > 0 && n < (int)sizeof(rewritten)
        ? open(path, O_WRONLY | O_TRUNC | O_CLOEXEC) : -1;
    if (fd < 0)
        return false;
    bool ok = write(fd, rewritten, (size_t)n) == (ssize_t)n;
    return close(fd) == 0 && ok;
}

static int64_t dp_lock_text_pid(const char *root)
{
    char lock[PATH_MAX], body[64] = {0};
    if (!zcl_devloop_watch_lock_path(root, lock, sizeof(lock)))
        return 0;
    int fd = open(lock, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    ssize_t got = read(fd, body, sizeof(body) - 1);
    (void)close(fd);
    return got > 0 ? strtoll(body, NULL, 10) : 0;
}

#if defined(__linux__)
static void dp_kill_if_same(pid_t pid, uint64_t born)
{
    uint64_t current = 0;
    if (pid > 1 && born && os_proc_pid_start_token((uint64_t)pid, &current) &&
        current == born && dp_pid_running(pid)) (void)kill(pid, SIGKILL);
}

static bool dp_fake_owner_read(int fd, struct dp_fake_watch *fake,
                               uint64_t *watcher_born, uint64_t *worker_born)
{
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    if (poll(&ready, 1, 5000) != 1 || // real-clock: real detached child readiness pipe
        read(fd, fake, sizeof(*fake)) != sizeof(*fake)) return false;
    bool watcher_id = os_proc_pid_start_token((uint64_t)fake->watcher, watcher_born);
    bool worker_id = os_proc_pid_start_token((uint64_t)fake->worker, worker_born);
    return watcher_id && worker_id;
}

static bool dp_fake_owner_wait(const struct dp_fake_watch *fake)
{
    for (int i = 0; i < 300 &&
         (dp_pid_running(fake->watcher) || dp_pid_running(fake->worker)); i++)
        platform_sleep_ms(10); // real-clock: bounded wait for detached OS processes to exit
    return !dp_pid_running(fake->watcher) && !dp_pid_running(fake->worker);
}

static bool dp_fake_owner_death(void)
{
    char root[PATH_MAX] = {0};
    struct dp_fake_watch fake = {0};
    uint64_t watcher_born = 0, worker_born = 0;
    int p[2];
    if (!dp_watch_session_root(root, "watch-owner-death")) return false;
    if (pipe(p) != 0) { (void)test_rm_rf_recursive(root); return false; }
    pid_t parent = getpid(), owner = fork();
    if (owner == 0) {
        (void)close(p[0]);
        if (!os_proc_bind_parent_death(SIGKILL, (uint64_t)parent)) _exit(2);
        if (!dp_fake_watch_start(root, 30000, &fake) ||
            write(p[1], &fake, sizeof(fake)) != sizeof(fake)) _exit(2);
        for (;;) pause();
    }
    (void)close(p[1]);
    bool ok = owner > 0 && dp_fake_owner_read(p[0], &fake, &watcher_born, &worker_born);
    (void)close(p[0]);
    if (owner > 0) { (void)kill(owner, SIGKILL); (void)waitpid(owner, NULL, 0); }
    ok = ok && dp_fake_owner_wait(&fake);
    dp_kill_if_same(fake.worker, worker_born);
    dp_kill_if_same(fake.watcher, watcher_born);
    (void)test_rm_rf_recursive(root);
    return ok;
}
#endif

static int test_watch_session_stop_leaves_nothing(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: the session library never signals a running leader and prunes a session that left nothing") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
#if defined(__linux__)
        ASSERT(dp_fake_owner_death());
#endif
        ASSERT(dp_watch_session_root(root, "watch-stop"));
        ASSERT(dp_fake_watch_start(root, 1500, &fake));
        ASSERT_EQ(dp_lock_text_pid(root), (int64_t)fake.watcher);
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_LIVE);
        uint64_t born = 0;
        ASSERT(os_proc_pid_start_token((uint64_t)fake.watcher, &born));
        struct zcl_devloop_watch_stop stop = {.expect_born = born,
                                              .budget_ms = 8000};
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_LEADER_RUNNING);
        ASSERT_EQ(stop.escalation, 0);
        ASSERT(dp_pid_running(fake.watcher));
        /* It leaves as its stop endpoint would make it: the worker is
         * joined, so nothing of the session is left to retire. */
        ASSERT(kill(fake.watcher, SIGTERM) == 0);
        for (int i = 0; i < 400 &&
             zcl_devloop_process_session_members(fake.watcher, 0) > 0; i++)
            platform_sleep_ms(10);
        ASSERT_EQ(zcl_devloop_process_session_members(fake.watcher, 0),
                  (size_t)0);
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_GONE);
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        PASS();
    } _test_next:;
    dp_fake_watch_reap(&fake);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_watch_session_orphaned_worker_stopped(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: the session library retires a killed watcher's surviving proof worker by its recorded birth") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-orphan"));
        ASSERT(dp_fake_watch_start(root, 30000, &fake));
        uint64_t born = 0;
        ASSERT(os_proc_pid_start_token((uint64_t)fake.watcher, &born));
        /* OOM or a harness cleanup: the leader dies, its lock with it, and
         * the proof worker keeps running for another 30 s. */
        ASSERT(kill(fake.watcher, SIGKILL) == 0);
        ASSERT(dp_wait_lock_free(root));
        ASSERT(dp_pid_running(fake.worker));
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_ORPHANED);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0),
                  (int64_t)fake.watcher);
        struct zcl_devloop_watch_orphan rows[4];
        ASSERT_EQ(zcl_devloop_watch_session_orphans(root, rows, 4), (size_t)1);
        ASSERT_EQ(rows[0].pid, (int64_t)fake.watcher);
        ASSERT_EQ(rows[0].born, born);
        struct zcl_devloop_watch_stop stop = {.expect_born = born,
                                              .budget_ms = 1000};
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOPPED);
        ASSERT(stop.escalation >= 1);
        ASSERT_EQ(zcl_devloop_process_session_members(fake.watcher, 0),
                  (size_t)0);
        ASSERT(!dp_pid_running(fake.worker));
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0), (int64_t)0);
        PASS();
    } _test_next:;
    dp_fake_watch_reap(&fake);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_watch_session_retired_owner_stops(void)
{
    int failures = 0;
    struct dp_fake_watch old = {0}, owner = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: a watcher that gave up the lock is refused while it runs, retired by its birth once orphaned, and the current owner is never touched") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-retired"));
        ASSERT(dp_fake_watch_start(root, 30000, &old));
        uint64_t born = 0;
        ASSERT(os_proc_pid_start_token((uint64_t)old.watcher, &born));
        /* It leaves its loop (idle exit, stream error): lock released, the
         * proof worker still running for another 30 s. */
        ASSERT(kill(old.watcher, SIGUSR1) == 0);
        ASSERT(dp_wait_lock_free(root));
        /* A launcher must not start beside it: that was the duplicate. */
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0),
                  (int64_t)old.watcher);
        /* Another watcher (the hook's `dev proof ensure`) takes the lock. */
        ASSERT(dp_fake_watch_start(root, 100, &owner));
        ASSERT_EQ(dp_lock_text_pid(root), (int64_t)owner.watcher);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, owner.watcher),
                  (int64_t)old.watcher);
        /* Its leader still runs: the library refuses it untouched. */
        struct zcl_devloop_watch_stop stop = {.expect_born = born,
                                              .budget_ms = 1000};
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, old.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_LEADER_RUNNING);
        ASSERT(dp_pid_running(old.worker));
        /* Once its leader is gone, its birth retires what is left, not the
         * current owner, without waiting out the worker's 30 s. */
        ASSERT(kill(old.watcher, SIGKILL) == 0);
        for (int i = 0; i < 200 && dp_pid_running(old.watcher); i++)
            platform_sleep_ms(10);
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, old.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOPPED);
        ASSERT(stop.escalation >= 1);
        ASSERT_EQ(zcl_devloop_process_session_members(old.watcher, 0),
                  (size_t)0);
        ASSERT(!dp_pid_running(old.worker));
        ASSERT(kill(owner.watcher, 0) == 0);
        ASSERT(kill(owner.worker, 0) == 0);
        ASSERT_EQ(dp_lock_text_pid(root), (int64_t)owner.watcher);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, owner.watcher),
                  (int64_t)0);
        PASS();
    } _test_next:;
    dp_fake_watch_reap(&old);
    dp_fake_watch_reap(&owner);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_watch_session_refuses_unproven_pid(void)
{
    int failures = 0;
    struct dp_fake_watch owner = {0};
    char root[PATH_MAX] = {0};
    pid_t bystander = -1, foreign = -1;
    TEST("dev platform: stop never signals a process launch identity does not name") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-refuse"));
        ASSERT(dp_fake_watch_start(root, 100, &owner));
        bystander = fork();
        if (bystander == 0) {
            (void)setsid();
            for (;;)
                pause();
        }
        ASSERT(bystander > 1);
        struct zcl_devloop_watch_stop stop = {
            .expect_born = 1,
            .budget_ms = 1000};
        /* An unrecorded live process: no record names it. */
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, bystander, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_NOT_RUNNING);
        /* A record whose birth token is not this process's birth: a
         * recycled pid. It proves nothing, and it is pruned. */
        (void)zcl_devloop_watch_session_record(root, bystander);
        ASSERT(dp_record_corrupt_token(root, bystander));
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, bystander),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, bystander, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_NOT_RUNNING);
        /* A forged record for a foreign same-user session leader (a shell,
         * a node, a multiplexer) working in the checkout: its birth token is
         * public, its image is not a dev watcher's. */
        foreign = dp_foreign_session(root, -1);
        ASSERT(foreign > 1);
        (void)zcl_devloop_watch_session_record(root, foreign);
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, foreign),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, owner.watcher),
                  (int64_t)0);
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, foreign, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_NOT_RUNNING);
        ASSERT(dp_pid_running(foreign));
        /* The lock owner itself runs: never signalled through here. */
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, owner.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_LEADER_RUNNING);
        ASSERT(kill(bystander, 0) == 0);
        ASSERT(kill(owner.watcher, 0) == 0);
        ASSERT(kill(owner.worker, 0) == 0);
        PASS();
    } _test_next:;
    if (bystander > 1) {
        (void)kill(bystander, SIGKILL);
        (void)waitpid(bystander, NULL, 0);
    }
    if (foreign > 1) {
        (void)kill(foreign, SIGKILL);
        (void)waitpid(foreign, NULL, 0);
    }
    dp_fake_watch_reap(&owner);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_watch_session_foreign_orphan_never_signalled(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0};
    pid_t leader = -1;
    int hold[2] = {-1, -1};
    TEST("dev platform: a stale record over an unrelated orphaned session is pruned, never signalled") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-foreign"));
        ASSERT(dp_pipe_cloexec(hold));
        leader = dp_foreign_session(root, hold[0]);
        ASSERT(leader > 1);
        (void)close(hold[0]);
        hold[0] = -1;
        /* Recorded while alive (a recycled pid, or a forged record), then
         * the leader exits and leaves its background job in the session. */
        (void)zcl_devloop_watch_session_record(root, leader);
        (void)close(hold[1]);
        hold[1] = -1;
        ASSERT(waitpid(leader, NULL, 0) == leader);
        ASSERT(zcl_devloop_process_session_members(leader, 0) >= (size_t)1);
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, leader),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0), (int64_t)0);
        struct zcl_devloop_watch_stop stop = {.budget_ms = 1000};
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, leader, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_NOT_RUNNING);
        ASSERT(zcl_devloop_process_session_members(leader, 0) >= (size_t)1);
        PASS();
    } _test_next:;
    for (int i = 0; i < 2; i++)
        if (hold[i] >= 0)
            (void)close(hold[i]);
    if (leader > 1) {
        (void)zcl_devloop_process_session_members(leader, SIGKILL);
        (void)waitpid(leader, NULL, WNOHANG);
    }
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

/* The stand-in plus a helper member that, when told to, runs the stop from
 * inside the watcher's own session and reports the result. */
struct dp_inside_stop {
    int result;
    int escalation;
};

[[noreturn]] static void dp_fake_watcher_with_helper(const char *root,
                                                     int cmd_fd, int ready_fd,
                                                     int report_fd,
                                                     const struct dp_fake_owner *owner)
{
    char lock[PATH_MAX];
    sigset_t stop;
    (void)setsid();
    if (chdir(root) != 0)
        _exit(2);
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    (void)sigprocmask(SIG_BLOCK, &stop, NULL);
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) _exit(2);
    int fd = zcl_devloop_watch_lock_path(root, lock, sizeof(lock))
        ? open(lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600) : -1;
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0 || ftruncate(fd, 0) != 0 ||
        dprintf(fd, "%ld verify ready proofq1\n", (long)getpid()) <= 0)
        _exit(2);
    pid_t leader = getpid();
    uint64_t born = 0;
    /* The parent kills this leader as soon as it reads ready_fd. Capture its
     * birth token before the helper can be scheduled after that kill. */
    if (!os_proc_pid_start_token((uint64_t)leader, &born))
        _exit(2);
#if defined(__linux__)
    if (!dp_fake_owner_alive(owner)) _exit(2);
#endif
    pid_t helper = fork();
    if (helper == 0) {
        char go = 0;
        (void)close(fd);
        (void)close(ready_fd);
        if (read(cmd_fd, &go, 1) != 1)
            _exit(3);
        struct zcl_devloop_watch_stop io = {.expect_born = born,
                                            .budget_ms = 5000};
        struct dp_inside_stop out = {0};
        out.result = (int)zcl_devloop_watch_session_stop(root, leader, &io);
        out.escalation = io.escalation;
        _exit(write(report_fd, &out, sizeof(out)) == sizeof(out) ? 0 : 4);
    }
    pid_t pids[2] = {leader, helper};
    (void)close(cmd_fd);
    (void)close(report_fd);
    if (helper < 0) _exit(3);
    if (write(ready_fd, pids, sizeof(pids)) != sizeof(pids)) {
        (void)kill(helper, SIGKILL);
        (void)waitpid(helper, NULL, 0);
        _exit(3);
    }
    (void)close(ready_fd);
#if defined(__linux__)
    (void)dp_fake_wait_signal(&stop, owner);
#else
    int sig = 0;
    (void)owner;
    (void)sigwait(&stop, &sig);
#endif
    (void)close(fd);
    _exit(0);
}

#if defined(__linux__)
static bool dp_helper_owner_death(void)
{
    char root[PATH_MAX] = {0};
    int cmd[2], ready[2];
    struct dp_fake_watch fake = {0};
    uint64_t watcher_born = 0, worker_born = 0;
    if (!dp_watch_session_root(root, "watch-helper-owner")) return false;
    if (pipe(cmd) != 0) { (void)test_rm_rf_recursive(root); return false; }
    if (pipe(ready) != 0) {
        (void)close(cmd[0]); (void)close(cmd[1]); (void)test_rm_rf_recursive(root);
        return false;
    }
    pid_t parent = getpid(), owner = fork();
    if (owner == 0) {
        (void)close(ready[0]);
        if (!os_proc_bind_parent_death(SIGKILL, (uint64_t)parent)) _exit(2);
        struct dp_fake_owner identity = {.pid = getpid()};
        if (!os_proc_pid_start_token((uint64_t)identity.pid, &identity.born)) _exit(2);
        pid_t leader = fork();
        if (leader == 0) {
            (void)close(cmd[1]);
            int sink = open("/dev/null", O_WRONLY);
            if (sink < 0) _exit(2);
            dp_fake_watcher_with_helper(root, cmd[0], ready[1], sink, &identity);
        }
        (void)close(cmd[0]); (void)close(ready[1]);
        if (leader < 0) _exit(2);
        for (;;) pause();
    }
    (void)close(cmd[0]); (void)close(cmd[1]); (void)close(ready[1]);
    bool ok = owner > 0 && dp_fake_owner_read(ready[0], &fake, &watcher_born, &worker_born);
    (void)close(ready[0]);
    if (owner > 0) { (void)kill(owner, SIGKILL); (void)waitpid(owner, NULL, 0); }
    ok = ok && dp_fake_owner_wait(&fake);
    dp_kill_if_same(fake.worker, worker_born); dp_kill_if_same(fake.watcher, watcher_born);
    (void)test_rm_rf_recursive(root);
    return ok;
}
#endif

static int test_watch_session_stop_from_own_session(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0};
    pid_t pids[2] = {0, 0};
    int cmd[2] = {-1, -1}, ready[2] = {-1, -1}, report[2] = {-1, -1};
    TEST("dev platform: a stop run inside a leaderless watcher session never signals its own session") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
#if defined(__linux__)
        ASSERT(dp_helper_owner_death());
#endif
        ASSERT(dp_watch_session_root(root, "watch-inside"));
        ASSERT(pipe(cmd) == 0 && pipe(ready) == 0 && pipe(report) == 0);
        struct dp_fake_owner owner = {.pid = getpid()};
#if defined(__linux__)
        ASSERT(os_proc_pid_start_token((uint64_t)owner.pid, &owner.born));
#endif
        pid_t middle = fork();
        if (middle == 0) {
            (void)close(cmd[1]);
            (void)close(ready[0]);
            (void)close(report[0]);
            if (fork() == 0)
                dp_fake_watcher_with_helper(root, cmd[0], ready[1], report[1], &owner);
            _exit(0);
        }
        ASSERT(middle > 0 && waitpid(middle, NULL, 0) == middle);
        (void)close(cmd[0]);
        (void)close(ready[1]);
        (void)close(report[1]);
        cmd[0] = ready[1] = report[1] = -1;
        struct pollfd wait_ready = {.fd = ready[0], .events = POLLIN};
        ASSERT(poll(&wait_ready, 1, 5000) == 1);
        ASSERT(read(ready[0], pids, sizeof(pids)) == sizeof(pids));
        ASSERT(pids[0] > 1 && pids[1] > 1);
        ASSERT(zcl_devloop_watch_session_record(root, pids[0]));
        /* The leader dies; the helper, still in its session, runs the stop. */
        ASSERT(kill(pids[0], SIGKILL) == 0);
        ASSERT(dp_wait_lock_free(root));
        char go = 1;
        ASSERT(write(cmd[1], &go, 1) == 1);
        struct dp_inside_stop out = {0};
        struct pollfd wait_report = {.fd = report[0], .events = POLLIN};
        ASSERT(poll(&wait_report, 1, 20000) == 1);
        /* The helper lived to report: its own session was refused. */
        ASSERT(read(report[0], &out, sizeof(out)) == sizeof(out));
        ASSERT_EQ(out.result, (int)ZCL_DEVLOOP_WATCH_STOP_ID_MISMATCH);
        ASSERT_EQ(out.escalation, 0);
        PASS();
    } _test_next:;
    int *fds[] = {cmd, ready, report};
    for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); i++)
        for (int j = 0; j < 2; j++)
            if (fds[i][j] >= 0)
                (void)close(fds[i][j]);
    if (pids[0] > 1) {
        (void)zcl_devloop_process_session_members(pids[0], SIGKILL);
        for (int i = 0; i < 200 &&
             zcl_devloop_process_session_members(pids[0], 0) > 0; i++)
            platform_sleep_ms(10);
    }
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

/* The launcher's `owner_active`: a watcher holds this checkout's lock. */
static bool dp_lock_is_held(const char *root)
{
    char lock[PATH_MAX];
    if (!root ||
        !zcl_devloop_watch_lock_path(root, lock, sizeof(lock)))
        return false;
    int fd = open(lock, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool held = flock(fd, LOCK_EX | LOCK_NB) != 0;
    (void)close(fd);
    return held;
}

static int test_watch_session_admit_attach_refuse(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0}, brief = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: a launcher attaches to the live watcher and never starts beside a retiring one") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-admit"));
        ASSERT(dp_fake_watch_start(root, 30000, &fake));
        /* The owner holds the lock: attach at once. */
        ASSERT_EQ(zcl_devloop_watch_session_admit(root, dp_lock_is_held, 5000),
                  (int64_t)0);
        /* It leaves its loop; its proof worker runs on for 30 s. The
         * launcher waits out its budget and names it instead of forking. */
        ASSERT(kill(fake.watcher, SIGUSR1) == 0);
        ASSERT(dp_wait_lock_free(root));
        ASSERT_EQ(zcl_devloop_watch_session_admit(root, dp_lock_is_held, 200),
                  (int64_t)fake.watcher);
        ASSERT(!dp_lock_is_held(root));
        dp_fake_watch_reap(&fake);
        ASSERT_EQ(zcl_devloop_process_session_members(fake.watcher, 0),
                  (size_t)0);
        /* One that finishes inside the wait admits the launcher. */
        ASSERT(dp_fake_watch_start(root, 300, &brief));
        ASSERT(kill(brief.watcher, SIGUSR1) == 0);
        ASSERT(dp_wait_lock_free(root));
        ASSERT_EQ(zcl_devloop_watch_session_admit(root, dp_lock_is_held, 10000),
                  (int64_t)0);
        ASSERT_EQ(zcl_devloop_process_session_members(brief.watcher, 0),
                  (size_t)0);
        PASS();
    } _test_next:;
    dp_fake_watch_reap(&fake);
    dp_fake_watch_reap(&brief);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

static bool dp_record_path(const char *root, pid_t pid, char path[PATH_MAX])
{
    int n = snprintf(path, PATH_MAX, "%s/%s/%ld", root,
                     ZCL_DEVLOOP_WATCH_SESSION_DIR_REL, (long)pid);
    return n > 0 && n < PATH_MAX;
}

static bool dp_path_exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

/* The leader of dp_leaderless_session: forks `members` idle members that
 * work from `member_cwd`, reports its pid and the last member's once every
 * member has settled there, and exits when `go_fd` reaches EOF. The report
 * is the caller's readiness barrier: a member still in the leader's
 * directory (the root) would vouch for the session the caller is about to
 * prove unprovable. */
[[noreturn]] static void dp_leaderless_leader(const char *root, int members,
                                              const char *member_cwd,
                                              int report_fd, int go_fd)
{
    int settled[2];
    (void)setsid();
    if (chdir(root) != 0 || pipe(settled) != 0)
        _exit(2);
    pid_t last = -1;
    for (int i = 0; i < members; i++) {
        last = fork();
        if (last == 0) {
            char one = 1;
            (void)close(settled[0]);
            if (chdir(member_cwd) != 0 || write(settled[1], &one, 1) != 1)
                _exit(2);
            (void)close(settled[1]);
            for (;;)
                pause();
        }
        if (last < 0)
            _exit(3);
    }
    (void)close(settled[1]);
    char byte;
    for (int i = 0; i < members; i++)
        if (read(settled[0], &byte, 1) != 1)
            _exit(3);
    (void)close(settled[0]);
    pid_t pids[2] = {getpid(), last};
    if (write(report_fd, pids, sizeof(pids)) != sizeof(pids))
        _exit(3);
    ssize_t got = read(go_fd, &byte, 1);
    _exit(got < 0 ? 4 : 0);
}

/* A recorded session whose leader has exited and left `members` processes
 * of this image, each working from `member_cwd`. Returns the leader's pid
 * (reaped) and one member's pid in `member`. */
static pid_t dp_leaderless_session(const char *root, int members,
                                   const char *member_cwd, pid_t *member)
{
    int report[2], go[2];
    *member = -1;
    if (!dp_pipe_cloexec(report))
        return -1;
    if (!dp_pipe_cloexec(go)) {
        (void)close(report[0]);
        (void)close(report[1]);
        return -1;
    }
    pid_t leader = fork();
    if (leader == 0) {
        (void)close(report[0]);
        (void)close(go[1]);
        dp_leaderless_leader(root, members, member_cwd, report[1], go[0]);
    }
    (void)close(report[1]);
    (void)close(go[0]);
    pid_t pids[2] = {0, 0};
    struct pollfd ready = {.fd = report[0], .events = POLLIN};
    bool ok = leader > 1 && poll(&ready, 1, 10000) == 1 &&
              read(report[0], pids, sizeof(pids)) == sizeof(pids) &&
              pids[1] > 1 && zcl_devloop_watch_session_record(root, leader);
    (void)close(report[0]);
    (void)close(go[1]); /* EOF: the leader exits */
    if (leader > 1)
        (void)waitpid(leader, NULL, 0);
    *member = pids[1];
    return ok ? leader : -leader;
}

/* A trusted record the running processes can neither prove nor disprove is
 * kept, never signalled, and holds the launcher back. */
static int dp_assert_unproven_kept(const char *root, pid_t leader,
                                   pid_t member)
{
    int failures = 0;
    char path[PATH_MAX];
    {
        ASSERT(dp_record_path(root, leader, path));
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, leader),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_UNPROVEN);
        ASSERT(dp_path_exists(path));
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0), (int64_t)leader);
        ASSERT(dp_path_exists(path));
        ASSERT_EQ(zcl_devloop_watch_session_admit(root, dp_lock_is_held, 200),
                  (int64_t)leader);
        struct zcl_devloop_watch_stop stop = {.budget_ms = 1000};
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, leader, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_UNPROVEN);
        ASSERT(dp_path_exists(path));
        ASSERT(dp_pid_running(member));
    } _test_next:;
    return failures;
}

static void dp_session_kill(pid_t leader)
{
    if (leader <= 1)
        return;
    (void)zcl_devloop_process_session_members(leader, SIGKILL);
    for (int i = 0; i < 400 &&
         zcl_devloop_process_session_members(leader, 0) > 0; i++)
        platform_sleep_ms(10);
}

static int test_watch_session_unproven_record_kept(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0};
    pid_t strayed = -1, crowd = -1, member = -1;
    TEST("dev platform: a session that cannot be proven right now is kept, not forgotten") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-unproven"));
        /* The only survivor runs the recorded dev image but not from the
         * root (the rooted member already exited): not proven, not
         * disproven. */
        strayed = dp_leaderless_session(root, 1, "/", &member);
        ASSERT(strayed > 1);
        ASSERT_EQ(dp_assert_unproven_kept(root, strayed, member), 0);
        dp_session_kill(strayed);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0), (int64_t)0);
        strayed = -1;
        /* More members than one sweep can list: the unlisted ones are
         * unproven. */
        crowd = dp_leaderless_session(root, 65, root, &member);
        ASSERT(crowd > 1);
        ASSERT_EQ(dp_assert_unproven_kept(root, crowd, member), 0);
        dp_session_kill(crowd);
        ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0), (int64_t)0);
        crowd = -1;
        PASS();
    } _test_next:;
    dp_session_kill(strayed < 0 ? -strayed : strayed);
    dp_session_kill(crowd < 0 ? -crowd : crowd);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

enum dp_tamper {
    DP_TAMPER_FILE_MODE,
    DP_TAMPER_DIR_MODE,
    DP_TAMPER_HARDLINK,
    DP_TAMPER_SYMLINK,
    DP_TAMPER_BOOT,
    DP_TAMPER_COUNT,
};

/* Rewrite the boot id (fourth field) of a record: one written in another
 * boot. */
static bool dp_record_other_boot(const char *path)
{
    char body[256] = {0}, schema[64], boot[64], rest[128];
    long long recorded = 0;
    unsigned long long token = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t got = fd >= 0 ? read(fd, body, sizeof(body) - 1) : -1;
    if (fd >= 0)
        (void)close(fd);
    if (got <= 0 || sscanf(body, "%63s %lld %llu %63s %127[^\n]", schema,
                           &recorded, &token, boot, rest) != 5)
        return false;
    boot[0] = boot[0] == '0' ? '1' : '0';
    char rewritten[256];
    int n = snprintf(rewritten, sizeof(rewritten), "%s %lld %llu %s %s\n",
                     schema, recorded, token, boot, rest);
    fd = n > 0 && n < (int)sizeof(rewritten)
        ? open(path, O_WRONLY | O_TRUNC | O_CLOEXEC) : -1;
    if (fd < 0)
        return false;
    bool ok = write(fd, rewritten, (size_t)n) == (ssize_t)n;
    return close(fd) == 0 && ok;
}

static bool dp_tamper_record(const char *root, const char *path,
                             enum dp_tamper how, char aside[PATH_MAX])
{
    char dir[PATH_MAX];
    int n = snprintf(dir, sizeof(dir), "%s/%s", root,
                     ZCL_DEVLOOP_WATCH_SESSION_DIR_REL);
    int m = snprintf(aside, PATH_MAX, "%s/record.aside", root);
    if (n <= 0 || n >= (int)sizeof(dir) || m <= 0 || m >= PATH_MAX)
        return false;
    switch (how) {
    case DP_TAMPER_FILE_MODE:
        return chmod(path, 0620) == 0;
    case DP_TAMPER_DIR_MODE:
        return chmod(dir, 0770) == 0;
    case DP_TAMPER_HARDLINK:
        return link(path, aside) == 0;
    case DP_TAMPER_SYMLINK:
        return rename(path, aside) == 0 && symlink(aside, path) == 0;
    case DP_TAMPER_BOOT:
        return dp_record_other_boot(path);
    case DP_TAMPER_COUNT:
        break;
    }
    return false;
}

static int test_watch_session_record_extent(void)
{
    int failures = 0, fd = -1;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0}, path[PATH_MAX], body[300];
    TEST("dev platform: session records refuse hidden tails and accept complete EOF records") {
#if !defined(__linux__)
        PASS();
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-extent"));
        ASSERT(dp_fake_watch_start(root, 30000, &fake));
        ASSERT(dp_record_path(root, fake.watcher, path));
        for (int row = 0; row < 6; row++) {
            ASSERT(zcl_devloop_watch_session_record(root, fake.watcher));
            fd = open(path, O_RDWR | O_CLOEXEC);
            ASSERT(fd >= 0);
            ssize_t n = read(fd, body, 255);
            ASSERT(n > 1 && n < 255);
            size_t len = (size_t)n;
            if (row == 1) { body[len++] = 0; body[len++] = 'x'; }
            if (row == 2) len--; /* Complete record at EOF. */
            if (row == 3) body[len++] = 'x';
            if (row == 4) { memset(body + len, 'x', 300 - len); len = 300; }
            if (row == 5) len -= 2; /* Incomplete last scalar. */
            ASSERT(ftruncate(fd, 0) == 0);
            ASSERT(pwrite(fd, body, len, 0) == (ssize_t)len);
            int rc = close(fd);
            fd = -1;
            ASSERT(rc == 0);
            ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                      row == 0 || row == 2
                          ? (int)ZCL_DEVLOOP_WATCH_SESSION_LIVE
                          : (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        }
        PASS();
    } _test_next:;
    if (fd >= 0) (void)close(fd);
    dp_fake_watch_reap(&fake);
    if (root[0]) (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_watch_session_untrusted_record_pruned(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0}, dir[PATH_MAX] = {0};
    TEST("dev platform: a writable, linked or other-boot record over a live watcher is pruned, never signalled") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc (exe, cwd, boot_id) */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-trust"));
        ASSERT(dp_fake_watch_start(root, 100, &fake));
        char path[PATH_MAX], aside[PATH_MAX];
        ASSERT(dp_record_path(root, fake.watcher, path));
        ASSERT(snprintf(dir, sizeof(dir), "%s/%s", root,
                        ZCL_DEVLOOP_WATCH_SESSION_DIR_REL) > 0);
        for (int how = 0; how < DP_TAMPER_COUNT; how++) {
            ASSERT(zcl_devloop_watch_session_record(root, fake.watcher));
            ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                      (int)ZCL_DEVLOOP_WATCH_SESSION_LIVE);
            ASSERT(dp_tamper_record(root, path, (enum dp_tamper)how, aside));
            ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                      (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
            ASSERT(!dp_path_exists(path));
            ASSERT_EQ(zcl_devloop_watch_session_retiring(root, 0), (int64_t)0);
            struct zcl_devloop_watch_stop stop = {.budget_ms = 1000};
            ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher,
                                                          &stop),
                      (int)ZCL_DEVLOOP_WATCH_STOP_NOT_RUNNING);
            ASSERT(dp_pid_running(fake.watcher));
            ASSERT(dp_pid_running(fake.worker));
            (void)unlink(aside);
            ASSERT(chmod(dir, 0700) == 0);
        }
        PASS();
    } _test_next:;
    if (dir[0])
        (void)chmod(dir, 0700);
    dp_fake_watch_reap(&fake);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

static int test_watch_session_stop_binds_birth(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: the session library signals only a leaderless recorded session carrying the named birth") {
#if !defined(__linux__)
        PASS(); /* birth tokens and sessions need /proc */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-birth"));
        ASSERT(dp_fake_watch_start(root, 30000, &fake));
        uint64_t born = 0;
        ASSERT(os_proc_pid_start_token((uint64_t)fake.watcher, &born));
        /* A running leader is never signalled here, whatever it is named
         * by: only its bound session endpoint asks it to stop. */
        struct zcl_devloop_watch_stop stop = {.expect_born = born,
                                              .budget_ms = 1000};
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_LEADER_RUNNING);
        ASSERT(dp_pid_running(fake.watcher));
        ASSERT(dp_pid_running(fake.worker));
        /* Leaderless: another birth, or none named, is refused untouched. */
        ASSERT(kill(fake.watcher, SIGKILL) == 0);
        ASSERT(dp_wait_lock_free(root));
        stop.expect_born = born + 1;
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_ID_MISMATCH);
        stop.expect_born = 0;
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_ID_MISMATCH);
        ASSERT(dp_pid_running(fake.worker));
        stop.expect_born = born;
        ASSERT_EQ((int)zcl_devloop_watch_session_stop(root, fake.watcher, &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOPPED);
        ASSERT_EQ(zcl_devloop_process_session_members(fake.watcher, 0),
                  (size_t)0);
        PASS();
    } _test_next:;
    dp_fake_watch_reap(&fake);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

/* A reused pid now owned by another user's session leader: kill(pid, 0)
 * reports EPERM and its image cannot be read. The birth token in
 * /proc/<pid>/stat is world-readable and differs from the record's, which
 * proves the reuse on its own; the record must be pruned, not kept
 * UNPROVEN (a launcher would refuse beside it forever). */
static int test_watch_session_reused_pid_other_user(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: a record whose pid now has another birth is pruned even when the process cannot be signalled") {
#if !defined(__linux__)
        PASS(); /* birth tokens need /proc */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-reused"));
        ASSERT(dp_fake_watch_start(root, 100, &fake));
        ASSERT(dp_record_corrupt_token(root, fake.watcher));
        struct zcl_devloop_watch_session_test_hooks hooks = {
            .signal0_denied_pid = fake.watcher};
        zcl_devloop_watch_session_test_hooks_set(&hooks);
        enum zcl_devloop_watch_session_state state =
            zcl_devloop_watch_session_probe(root, fake.watcher);
        int64_t retiring = zcl_devloop_watch_session_retiring(root, 0);
        zcl_devloop_watch_session_test_hooks_set(NULL);
        ASSERT_EQ((int)state, (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        ASSERT_EQ(retiring, (int64_t)0);
        char path[PATH_MAX];
        ASSERT(dp_record_path(root, fake.watcher, path));
        ASSERT(!dp_path_exists(path));
        ASSERT(dp_pid_running(fake.watcher));
        PASS();
    } _test_next:;
    zcl_devloop_watch_session_test_hooks_set(NULL);
    dp_fake_watch_reap(&fake);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

/* The launcher rewrites a record (a new file renamed over the old) while a
 * prune of the old one is in flight. */
static void dp_rewrite_record_once(const char *root, int64_t pid, void *opaque)
{
    bool *done = opaque;
    if (*done)
        return;
    *done = true;
    (void)zcl_devloop_watch_session_record(root, pid);
}

static int test_watch_session_forget_spares_rewritten_record(void)
{
    int failures = 0;
    struct dp_fake_watch fake = {0};
    char root[PATH_MAX] = {0};
    TEST("dev platform: pruning a disproven record never removes a record written in its place") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-forget"));
        ASSERT(dp_fake_watch_start(root, 100, &fake));
        ASSERT(dp_record_corrupt_token(root, fake.watcher));
        bool rewritten = false;
        struct zcl_devloop_watch_session_test_hooks hooks = {
            .before_forget = dp_rewrite_record_once, .opaque = &rewritten};
        zcl_devloop_watch_session_test_hooks_set(&hooks);
        enum zcl_devloop_watch_session_state state =
            zcl_devloop_watch_session_probe(root, fake.watcher);
        zcl_devloop_watch_session_test_hooks_set(NULL);
        ASSERT_EQ((int)state, (int)ZCL_DEVLOOP_WATCH_SESSION_ABSENT);
        ASSERT(rewritten);
        char path[PATH_MAX];
        ASSERT(dp_record_path(root, fake.watcher, path));
        ASSERT(dp_path_exists(path));
        ASSERT_EQ((int)zcl_devloop_watch_session_probe(root, fake.watcher),
                  (int)ZCL_DEVLOOP_WATCH_SESSION_LIVE);
        PASS();
    } _test_next:;
    zcl_devloop_watch_session_test_hooks_set(NULL);
    dp_fake_watch_reap(&fake);
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

/* True while `pid` is a child of this process that has not been reaped
 * (running or a zombie). */
static bool dp_unreaped_child(pid_t pid)
{
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    return pid > 1 &&
           waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0;
}

/* A watcher that never came up: a setsid() leader working from `root` with
 * one member that ignores SIGTERM. Returns the leader (this process's
 * child) and the member in `member`. */
static pid_t dp_stalled_watcher(const char *root, pid_t *member)
{
    int report[2];
    *member = -1;
    if (!dp_pipe_cloexec(report))
        return -1;
    pid_t leader = fork();
    if (leader == 0) {
        (void)close(report[0]);
        (void)setsid();
        if (chdir(root) != 0)
            _exit(2);
        pid_t worker = fork();
        if (worker == 0) {
            /* Reporting the pid is the readiness barrier: the parent may
             * send SIGTERM as soon as it reads, so install SIG_IGN first. */
            if (signal(SIGTERM, SIG_IGN) == SIG_ERR)
                _exit(3);
            pid_t ready_pid = getpid();
            if (write(report[1], &ready_pid, sizeof(ready_pid)) !=
                sizeof(ready_pid))
                _exit(3);
            (void)close(report[1]);
            for (;;)
                (void)pause();
        }
        (void)close(report[1]);
        if (worker < 0)
            _exit(3);
        for (;;)
            (void)pause();
    }
    (void)close(report[1]);
    struct pollfd ready = {.fd = report[0], .events = POLLIN};
    bool ok = leader > 1 && poll(&ready, 1, 10000) == 1 &&
              read(report[0], member, sizeof(*member)) == sizeof(*member);
    (void)close(report[0]);
    return ok ? leader : -leader;
}

static int test_watch_session_abort_child(void)
{
    int failures = 0;
    char root[PATH_MAX] = {0};
    pid_t leader = -1, member = -1;
    TEST("dev platform: a launcher retires the watcher it forked only by parentage, escalating past SIGTERM, and leaves no process or record") {
#if !defined(__linux__)
        PASS(); /* launch identity needs /proc */
        goto _test_next;
#endif
        ASSERT(dp_watch_session_root(root, "watch-abort"));
        leader = dp_stalled_watcher(root, &member);
        ASSERT(leader > 1 && member > 1);
        ASSERT(zcl_devloop_watch_session_record(root, leader));
        char path[PATH_MAX];
        ASSERT(dp_record_path(root, leader, path));
        ASSERT(dp_path_exists(path));
        /* Nothing that is not an unreaped child of the caller is touched:
         * not the caller itself, not the watcher's own member. */
        struct zcl_devloop_watch_stop stop = {.budget_ms = 300};
        ASSERT_EQ((int)zcl_devloop_watch_session_abort_child(root, getpid(),
                                                             &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_ID_MISMATCH);
        ASSERT_EQ((int)zcl_devloop_watch_session_abort_child(root, member,
                                                             &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_ID_MISMATCH);
        ASSERT_EQ(stop.escalation, 0);
        ASSERT(dp_pid_running(member));
        ASSERT(dp_pid_running(leader));
        /* The member ignores SIGTERM: only the SIGKILL tail ends it. */
        ASSERT_EQ((int)zcl_devloop_watch_session_abort_child(root, leader,
                                                             &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOPPED);
        ASSERT_EQ(stop.escalation, 2);
        ASSERT_EQ(stop.members_left, (size_t)0);
        ASSERT(!dp_unreaped_child(leader));
        ASSERT(!dp_pid_running(member));
        ASSERT(!dp_path_exists(path));
        /* Once reaped, the pid proves nothing: a second call is refused. */
        ASSERT_EQ((int)zcl_devloop_watch_session_abort_child(root, leader,
                                                             &stop),
                  (int)ZCL_DEVLOOP_WATCH_STOP_ID_MISMATCH);
        PASS();
    } _test_next:;
    /* A leaked leader is still this process's child, so its session id
     * cannot have been reused: killing that session is safe. */
    if (dp_unreaped_child(leader)) {
        dp_session_kill(leader);
        (void)kill(leader, SIGKILL);
        (void)waitpid(leader, NULL, 0);
    }
    if (root[0])
        (void)test_rm_rf_recursive(root);
    return failures;
}

extern bool zcl_devloop_restart_response_stream_test(FILE *, FILE *);

static bool dp_response_output(FILE *out, const char *bytes, size_t length)
{
    char result[4097] = {0};
    size_t wanted = length == 4095 ? 4096 : 4;
    if (fseek(out, 0, SEEK_SET) != 0 ||
        fread(result, 1, sizeof(result), out) != wanted)
        return false;
    return length == 4095 ? memcmp(result, bytes, length) == 0 &&
                           result[length] == '\n' :
                           memcmp(result, "a\nb\n", 4) == 0;
}

static FILE *dp_response_fixture(void)
{
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "restart-response");
    if (fd < 0)
        return NULL;
    FILE *stream = fdopen(fd, "w+b");
    if (!stream)
        (void)close(fd);
    if (unlink(path) != 0) {
        if (stream)
            (void)fclose(stream);
        return NULL;
    }
    return stream;
}

static bool dp_response_bytes(const char *bytes, size_t length, bool expected)
{
    FILE *in = dp_response_fixture(), *out = dp_response_fixture();
    bool ok = false;
    if (in && out && fwrite(bytes, 1, length, in) == length &&
        fseek(in, 0, SEEK_SET) == 0) {
        ok = zcl_devloop_restart_response_stream_test(in, out) == expected;
        if (ok && expected)
            ok = dp_response_output(out, bytes, length);
    }
    if (in) fclose(in);
    if (out) fclose(out);
    return ok;
}

static int test_restart_response_extent(void)
{
    int failures = 0;
    TEST("dev platform: restart response refuses hidden or split tokens") {
        char oversized[4097];
        memset(oversized, 'x', 4096);
        oversized[4096] = '\n';
        ASSERT(dp_response_bytes(oversized, sizeof(oversized), false));
        ASSERT(dp_response_bytes("a\0b\n", 4, false));
        ASSERT(dp_response_bytes(" a\t b\n", 6, true));
        ASSERT(dp_response_bytes("a b", 3, true));
        ASSERT(dp_response_bytes(oversized, 4095, true));
        PASS();
    } _test_next:;
    return failures;
}

extern bool zcl_devloop_restart_metadata_end(FILE *);

static bool dp_restart_metadata_read_error(FILE *f)
{
    int fd = fileno(f);
    int saved = dup(fd);
    if (saved < 0)
        return false;
    if (close(fd) != 0) {
        (void)close(saved);
        return false;
    }
    /* With the stream positioned at its end and EOF cleared, the next
     * read reaches the closed descriptor instead of a buffered byte. */
    bool accepted = zcl_devloop_restart_metadata_end(f);
    bool read_error = ferror(f) != 0 && feof(f) == 0;
    int restored = dup2(saved, fd);
    int closed = close(saved);
    return !accepted && read_error && restored == fd && closed == 0;
}

static int test_restart_metadata_error(void)
{
    int failures = 0;
    FILE *f = NULL;
    TEST("dev platform: restart digest metadata refuses terminal read error") {
        f = dp_response_fixture();
        ASSERT(f != NULL);
        ASSERT_EQ(setvbuf(f, NULL, _IONBF, 0), 0);
        char digest[65];
        memset(digest, 'a', 64);
        digest[64] = '\n';
        ASSERT_EQ(fwrite(digest, 1, sizeof(digest), f), sizeof(digest));
        ASSERT_EQ(fseek(f, 0, SEEK_SET), 0);
        ASSERT_EQ(fread(digest, 1, sizeof(digest), f), sizeof(digest));
        ASSERT(zcl_devloop_restart_metadata_end(f));
        ASSERT(feof(f) != 0 && ferror(f) == 0);
        clearerr(f);
        ASSERT_EQ(fseek(f, 0, SEEK_SET), 0);
        ASSERT(!zcl_devloop_restart_metadata_end(f));
        ASSERT_EQ(fseek(f, 0, SEEK_END), 0);
        ASSERT(dp_restart_metadata_read_error(f));
        PASS();
    } _test_next:;
    if (f && fclose(f) != 0)
        failures++;
    return failures;
}

/* Case identity and ownership are kept in one table. The registered base
 * group proves the partition; each child group runs its assigned cases. */
struct dp_shard_case {
    const char *name;
    int (*run)(void);
    unsigned shard;
};
#define DP_CASE(fn, owner) {#fn, fn, owner}
static const struct dp_shard_case g_dp_cases[] = {
    DP_CASE(test_restart_metadata_error, 3),
    DP_CASE(test_restart_response_extent, 3),
    DP_CASE(test_failure_store, 5),
    DP_CASE(test_cycle_seal_batch, 5),
    DP_CASE(test_drive_wait_ignores_seal_lock, 5),
    DP_CASE(test_mirror_write_joins_ring, 5),
    DP_CASE(test_distill_first_error, 7),
    DP_CASE(test_hotswap_artifact_cache, 4),
    DP_CASE(test_hotswap_probe_build_failure_log, 7),
    DP_CASE(test_hotswap_probe_source, 7),
    DP_CASE(test_hotswap_inline_source, 7),
    DP_CASE(test_hotswap_inline_registry_gate, 7),
    DP_CASE(test_hotswap_unity_extent, 4),
    DP_CASE(test_hotfork_story_file_green_and_red, 5),
    DP_CASE(test_hotfork_shape_refusals, 5),
    DP_CASE(test_hotfork_shape_image_cache, 5),
    DP_CASE(test_hotfork_shape_built_extent, 5),
    DP_CASE(test_hotfork_resident_model_closure, 7),
    DP_CASE(test_resident_restart_builder, 4),
    DP_CASE(test_restart_argument_encoding, 4),
    DP_CASE(test_restart_plan_hidden_suffix, 3),
    DP_CASE(test_shell_compiled_epoch_scope, 5),
    DP_CASE(test_shell_compiled_epoch_scope_header_invalidation, 5),
#if defined(__APPLE__)
    DP_CASE(test_darwin_attested_descriptor_process, 4),
#endif
#if defined(__linux__)
    DP_CASE(test_resident_process_inherited_fd, 3),
    DP_CASE(test_resident_process_overlap, 3),
    DP_CASE(test_resident_process_uncertain_fence, 3),
    DP_CASE(test_resident_process_percall_cancel, 3),
#endif
    DP_CASE(test_resident_process_cancellation, 3),
    DP_CASE(test_exact_commit_preempts_edit_proof, 4),
    DP_CASE(test_watch_path_encoding, 4),
    DP_CASE(test_foreground_cycle_yields_to_commit, 4),
    DP_CASE(test_watcher_stream_backpressure, 4),
    DP_CASE(test_watcher_journal_sealer, 4),
    DP_CASE(test_watch_idle_exit, 4),
    DP_CASE(test_resident_process_supersession, 4),
    DP_CASE(test_native_source_cas_shadow, 5),
    DP_CASE(test_source_identity_failure_tokens, 5),
    DP_CASE(test_cycle_proof_reuse_contract, 5),
    DP_CASE(test_progressive_event_vocabulary, 5),
    DP_CASE(test_reflex_policy_boundary, 5),
    DP_CASE(test_reflex_projection_order, 5),
    DP_CASE(test_reflex_projection_lanes, 5),
    DP_CASE(test_drive_focused_partial, 5),
    DP_CASE(test_hotfork_descriptor_boundary, 5),
    DP_CASE(test_template_generator_concurrency, 1),
    DP_CASE(test_generator_stamp_gate, 3),
    DP_CASE(test_watch_session_stop_leaves_nothing, 3),
    DP_CASE(test_watch_session_orphaned_worker_stopped, 0),
    DP_CASE(test_watch_session_admit_attach_refuse, 5),
    DP_CASE(test_watch_session_foreign_orphan_never_signalled, 2),
    DP_CASE(test_watch_session_stop_from_own_session, 3),
    DP_CASE(test_watch_session_retired_owner_stops, 2),
    DP_CASE(test_watch_session_refuses_unproven_pid, 1),
    DP_CASE(test_watch_session_unproven_record_kept, 1),
    DP_CASE(test_watch_session_untrusted_record_pruned, 0),
    DP_CASE(test_watch_session_record_extent, 0),
    DP_CASE(test_watch_session_stop_binds_birth, 3),
    DP_CASE(test_watch_session_reused_pid_other_user, 6),
    DP_CASE(test_watch_session_forget_spares_rewritten_record, 7),
    DP_CASE(test_watch_session_abort_child, 1),
    DP_CASE(test_ephemeral_fixture_leaves_source_identity, 7),
    DP_CASE(test_native_identity_tokens_match_oracle, 6),
    DP_CASE(test_cold_epoch_integrity_gate, 0),
    DP_CASE(test_superseded_build_names_stray_path, 0),
    DP_CASE(test_menu_and_search, 6),
    DP_CASE(test_change_classification, 6),
    DP_CASE(test_change_plan_closure, 6),
    DP_CASE(test_watcher_publication_containment, 6),
    DP_CASE(test_watch_start_wait_reply, 6),
    DP_CASE(test_watch_relevance, 6),
    DP_CASE(test_core_classification, 6),
    DP_CASE(test_core_refusal_envelope, 6),
    DP_CASE(test_core_refusal_cycle, 6),
    DP_CASE(test_core_refusal_token, 6),
    DP_CASE(test_public_app_abi, 7),
    DP_CASE(test_app_runtime_transaction, 7),
    DP_CASE(test_app_definition_compiler, 7),
    DP_CASE(test_strict_dev_app_producers, 7),
    DP_CASE(test_app_definition_hostile_fixtures, 7),
    DP_CASE(test_signed_app_events, 7),
    DP_CASE(test_social_sim, 7),
    DP_CASE(test_native_activation_switch, 7),
    DP_CASE(test_native_activation_request_builder, 7),
    DP_CASE(test_activation_mapping_and_selector_records, 7),
};
#undef DP_CASE
#define DP_CASE_COUNT (sizeof(g_dp_cases) / sizeof(g_dp_cases[0]))
#define DP_SHARD_COUNT 8u

static const char *const g_dp_env_keys[] = {
    "HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "TMPDIR",
};
struct dp_saved_env {
    char *value[sizeof(g_dp_env_keys) / sizeof(g_dp_env_keys[0])];
    bool present[sizeof(g_dp_env_keys) / sizeof(g_dp_env_keys[0])];
};

static bool dp_restore_env(struct dp_saved_env *saved)
{
    bool ok = true;
    for (size_t i = 0; i < sizeof(g_dp_env_keys) / sizeof(g_dp_env_keys[0]); i++) {
        int rc = saved->present[i]
            ? setenv(g_dp_env_keys[i], saved->value[i], 1)
            : unsetenv(g_dp_env_keys[i]);
        if (rc != 0) ok = false;
        free(saved->value[i]);
        saved->value[i] = NULL;
    }
    return ok;
}

static bool dp_private_env(struct dp_saved_env *saved, const char *root)
{
    for (size_t i = 0; i < sizeof(g_dp_env_keys) / sizeof(g_dp_env_keys[0]); i++) {
        const char *value = getenv(g_dp_env_keys[i]);
        saved->present[i] = value != NULL;
        if (value) {
            saved->value[i] = strdup(value);
            if (!saved->value[i]) {
                for (size_t j = 0; j < i; j++) free(saved->value[j]);
                return false;
            }
        }
    }
    for (size_t i = 0; i < sizeof(g_dp_env_keys) / sizeof(g_dp_env_keys[0]); i++) {
        if (setenv(g_dp_env_keys[i], root, 1) != 0) {
            (void)dp_restore_env(saved);
            return false;
        }
    }
    return true;
}

static int dp_run_shard(unsigned shard)
{
    char cwd[PATH_MAX], root[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)) ||
        snprintf(root, sizeof(root), "%s.dp_shard_%ld_%u_XXXXXX",
                 cwd, (long)getpid(), shard + 1u) >= (int)sizeof(root) ||
        !mkdtemp(root)) {
        perror("dev_platform: private shard directory");
        return 1;
    }
    struct dp_saved_env saved = {0};
    if (!dp_private_env(&saved, root)) {
        fprintf(stderr, "dev_platform: private environment failed\n");
        (void)test_rm_rf_recursive(root);
        return 1;
    }
    int failures = 0;
    printf("=== dev_platform shard=%u pid=%ld root=%s ===\n",
           shard + 1u, (long)getpid(), root);
    for (size_t i = 0; i < DP_CASE_COUNT; i++) {
        if (g_dp_cases[i].shard != shard) continue;
        int64_t started = platform_time_monotonic_ms();
        int added = g_dp_cases[i].run();
        int64_t finished = platform_time_monotonic_ms();
        failures += added;
        printf("[dev-platform-case] shard=%u name=%s ms=%lld failures=%d\n",
               shard + 1u, g_dp_cases[i].name,
               (long long)(finished >= started ? finished - started : -1), added);
    }
    if (!dp_restore_env(&saved)) failures++;
    if (test_rm_rf_recursive(root) != 0) failures++;
    return failures;
}

static bool dp_partition_counts(unsigned counts[DP_SHARD_COUNT])
{
    bool unique = true;
    for (size_t i = 0; i < DP_CASE_COUNT; i++) {
        if (g_dp_cases[i].shard >= DP_SHARD_COUNT) {
            unique = false;
            continue;
        }
        counts[g_dp_cases[i].shard]++;
        for (size_t j = 0; j < i; j++)
            if (g_dp_cases[i].run == g_dp_cases[j].run ||
                strcmp(g_dp_cases[i].name, g_dp_cases[j].name) == 0)
                unique = false;
    }
    return unique;
}

static int test_dev_platform_platform_arm(void)
{
    int failures = 0;
    unsigned counts[DP_SHARD_COUNT] = {0};
    bool unique = dp_partition_counts(counts);
    size_t owned = 0;
    bool nonempty = true;
    for (unsigned i = 0; i < DP_SHARD_COUNT; i++) {
        owned += counts[i];
        nonempty &= counts[i] > 0;
    }
    if (DP_CASE_COUNT != 80u + (unsigned)(
#if defined(__linux__)
            4
#else
            0
#endif
            ) + (unsigned)(
#if defined(__APPLE__)
            1
#else
            0
#endif
            ) || owned != DP_CASE_COUNT || !unique || !nonempty) {
        fprintf(stderr, "dev_platform: case partition invalid\n");
        failures++;
    }
    const char *plans[] = {"dev_platform"};
    char expanded[DP_SHARD_COUNT + 1u][ZCL_TEST_GROUP_FULL_MAX];
    bool truncated = false;
    size_t selected = zcl_test_group_expand_plan(plans, 1, expanded,
                                                  DP_SHARD_COUNT + 1u,
                                                  &truncated);
    if (selected != DP_SHARD_COUNT + 1u || truncated) {
        fprintf(stderr, "dev_platform: proof family omits a shard\n");
        failures++;
    }
    printf("dev_platform partition: cases=%zu shards=%u failures=%d\n",
           DP_CASE_COUNT, DP_SHARD_COUNT, failures);
    return failures;
}

int test_dev_platform_shard_01(void) { return dp_run_shard(0); }
int test_dev_platform_shard_02(void) { return dp_run_shard(1); }
int test_dev_platform_shard_03(void) { return dp_run_shard(2); }
int test_dev_platform_shard_04(void) { return dp_run_shard(3); }
int test_dev_platform_shard_05(void) { return dp_run_shard(4); }
int test_dev_platform_shard_06(void) { return dp_run_shard(5); }
int test_dev_platform_shard_07(void) { return dp_run_shard(6); }
int test_dev_platform_shard_08(void) { return dp_run_shard(7); }
#else  /* _WIN32 */
/* Windows has no fork()/waitpid process model; this group's forked dev-platform child lane
 * cannot run here. Skipped loudly rather than faked. */
static int test_dev_platform_platform_arm(void)
{
    printf("dev_platform: SKIP (Windows): forked dev-platform child lane\n");
    return 0;
}
#endif

#if defined(_WIN32)
int test_dev_platform_shard_01(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_02(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_03(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_04(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_05(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_06(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_07(void) { return test_dev_platform_platform_arm(); }
int test_dev_platform_shard_08(void) { return test_dev_platform_platform_arm(); }
#endif

#if !defined(_WIN32)
/* The epoch lease owner is the NEAREST make. A recipe's make runs the session
 * driver, and an outer make may run that recipe in turn; the driver must name
 * the inner make. The driver's owner-token failure reports the pid it resolved,
 * so the test compares that pid with the recipe's own $PPID. */
#define EPN_SHA_LEN 64

static bool epn_write_exec(const char *root, const char *rel, const char *body)
{
    char path[PATH_MAX];
    return snprintf(path, sizeof(path), "%s/%s", root, rel) < (int)sizeof(path) &&
           dp_mk_write(root, rel, body) && chmod(path, 0700) == 0;
}

static bool epn_copy_epoch_lock(const char *cwd, const char *root)
{
    char src[PATH_MAX], dst[PATH_MAX];
    if (snprintf(src, sizeof(src), "%s/build/bin/build-epoch-lock-wait", cwd) >=
            (int)sizeof(src) ||
        snprintf(dst, sizeof(dst), "%s/build/bin/build-epoch-lock-wait", root) >=
            (int)sizeof(dst))
        return false;
    return dp_mk_write(root, "build/bin/build-epoch-lock-wait", "") &&
           dp_hf_copy_file(src, dst) && chmod(dst, 0700) == 0;
}

static bool epn_copy_tool(const char *cwd, const char *root, const char *name)
{
    char rel[PATH_MAX], src[PATH_MAX], dst[PATH_MAX];
    if (snprintf(rel, sizeof(rel), "tools/dev/%s", name) >= (int)sizeof(rel) ||
        snprintf(src, sizeof(src), "%s/%s", cwd, rel) >= (int)sizeof(src) ||
        snprintf(dst, sizeof(dst), "%s/%s", root, rel) >= (int)sizeof(dst))
        return false;
    return dp_mk_write(root, rel, "") && dp_hf_copy_file(src, dst);
}

/* A two-level make chain around a copy of the real driver. The process-start
 * token helper always fails, so the driver stops right after it resolves the
 * owner and names that pid in its refusal. Everything else is a stub. */
static bool epn_fixture(const char *cwd, const char *root)
{
    char sha_a[EPN_SHA_LEN + 1], sha_e[EPN_SHA_LEN + 1], inner[2048];
    memset(sha_a, 'a', EPN_SHA_LEN);
    sha_a[EPN_SHA_LEN] = '\0';
    memset(sha_e, 'e', EPN_SHA_LEN);
    sha_e[EPN_SHA_LEN] = '\0';
    return epn_copy_tool(cwd, root, "build-epoch-session.sh") &&
           epn_copy_tool(cwd, root, "build-epoch-open-file-identity.sh") &&
           epn_copy_epoch_lock(cwd, root) &&
           epn_write_exec(root, "tools/dev/process-start-token.sh",
                          "#!/bin/sh\nexit 1\n") &&
           epn_write_exec(root, "tools/dev/build-epoch-key.sh",
                          "#!/bin/sh\nexit 0\n") &&
           dp_mk_write(root, "tmp/.keep", "") &&
           dp_mk_write(root, "outer.mk", "all:\n\t$(MAKE) -s -f inner.mk\n") &&
           snprintf(inner, sizeof(inner),
                    "all:\n"
                    "\techo $$PPID > inner.pid\n"
                    "\tTMPDIR=tmp bash tools/dev/build-epoch-session.sh verify"
                    " build/obj/epochs/%s/.build-session"
                    " build/obj/epochs/%s/.leases/1 build/obj build/cand 1"
                    " %s 1 %s %s %s dev-v2 -O2 - cc c++ $$PPID"
                    " tools/dev/build-epoch-key.sh 2> script.err"
                    " >/dev/null\n",
                    sha_e, sha_e, sha_a, sha_a, sha_a, sha_e) <
               (int)sizeof(inner) &&
           dp_mk_write(root, "inner.mk", inner);
}

static bool epn_owner_pid_matches(const char *root)
{
    static char err[8192], inner_pid[64], want[160];
    char path[PATH_MAX], cmd[PATH_MAX + 96];
    if (snprintf(cmd, sizeof(cmd), "cd '%s' && make -s -f outer.mk "
                 ">make.log 2>&1", root) >= (int)sizeof(cmd))
        return false;
    (void)dp_hs_run(cmd); /* the driver refuses on purpose; read its trace */
    if (snprintf(path, sizeof(path), "%s/inner.pid", root) >= (int)sizeof(path) ||
        !dp_hf_slurp(path, inner_pid, sizeof(inner_pid)))
        return false;
    inner_pid[strcspn(inner_pid, "\n")] = '\0';
    if (snprintf(path, sizeof(path), "%s/script.err", root) >= (int)sizeof(path) ||
        !dp_hf_slurp(path, err, sizeof(err)) || inner_pid[0] == '\0')
        return false;
    return snprintf(want, sizeof(want),
                    "could not identify live Make owner pid=%s;", inner_pid) <
               (int)sizeof(want) && strstr(err, want) != NULL;
}

static int test_epoch_owner_is_nearest_make(void)
{
    int failures = 0;
    TEST("dev platform: the epoch lease owner is the nearest make, not the outer one") {
        char cwd[PATH_MAX], root[PATH_MAX];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(test_mkdtemp(root, sizeof(root), "epoch_owner") != NULL);
        ASSERT(epn_fixture(cwd, root));
        ASSERT(epn_owner_pid_matches(root));
        ASSERT(test_rm_rf_recursive(root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

struct epn_preflight_scan { int pre, standalone, begin, end, combined, continuation; bool block; };

static const char *const epn_combined_prereqs[] = {
    "lint-fast-preflight: $(EQUIHASH_FACT_TOOL) $(LINTC_TOOL) $(FILE_SIZE_POLICY_BIN) $(TOOLGEN_BIN) $(if $(filter check-vendor-provenance check-tor-provenance,$(LINT_FAST_PREFLIGHT_GATES)),tor-provenance-ready,) $(TOR_PROVENANCE_BIN) \\\n",
    "        $(HOTSWAP_ACTION_PLAN) $(CAPABILITY_INVENTORY_TOOL) $(ZCODE_PACKAGE_REGISTRY_CHECK_BIN) \\\n",
    "        $(REPRO_NETWORK_POLICY_SELFTEST_BIN) $(BUILD_EPOCH_INTEGRITY_LINT_BIN) $(CHECKOUT_LOCK_SELFTEST_LINT_BIN) \\\n",
    "        $(Z23_DEV_BIN) $(DEV_PACKAGE_VERIFY_BIN)\n"
};

static bool epn_preflight_line(struct epn_preflight_scan *s, const char *line, FILE *out)
{
    if (!strchr(line, '\n')) return false;
    if (s->continuation) {
        if (strcmp(line, epn_combined_prereqs[s->continuation])) return false;
        if (++s->continuation == 4) s->continuation = 0;
        return fputs(line, out) != EOF;
    }
    if (!strcmp(line, epn_combined_prereqs[0])) {
        s->combined++; s->continuation = 1;
        return fputs(line, out) != EOF;
    }
    if (!strcmp(line, "# lint-preflight-epoch-verify fixture begin\n")) { s->block = true; s->begin++; }
    bool select = s->block;
    if (!strncmp(line, "lint-preflight: $(Z23_DEV_BIN)", 29)) { s->pre++; select = true; }
    if (!strcmp(line, "check-capability-closure lint lint-preflight lint-fast-preflight: $(CAPABILITY_STANDALONE_OBJS)\n")) {
        s->standalone++; select = true;
    }
    if (select && fputs(line, out) == EOF) return false;
    if (!strcmp(line, "# lint-preflight-epoch-verify fixture end\n")) { s->block = false; s->end++; }
    return true;
}

static bool epn_preflight_complete(const struct epn_preflight_scan *scan)
{
    return !scan->block && !scan->continuation && scan->combined == 1 &&
           scan->pre == 1 && scan->standalone == 1 && scan->begin == 1 && scan->end == 1;
}

/* Include the repository's actual preflight edges and verification recipe;
 * refuse a changed layout rather than silently testing a stale graph. */
static bool epn_preflight_edges(const char *root)
{
    FILE *in = fopen("Makefile", "r");
    char path[PATH_MAX], line[4096];
    if (!in || snprintf(path, sizeof(path), "%s/actual-edges.mk", root) >= (int)sizeof(path)) {
        if (in) fclose(in);
        return false;
    }
    FILE *out = fopen(path, "w");
    if (!out) { fclose(in); return false; }
    struct epn_preflight_scan scan = {0}; bool ok = true;
    while (fgets(line, sizeof(line), in)) {
        if (!epn_preflight_line(&scan, line, out)) { ok = false; break; }
    }
    if (ferror(in)) ok = false;
    if (fclose(in)) ok = false;
    if (fclose(out)) ok = false;
    return ok && epn_preflight_complete(&scan);
}

static bool epn_preflight_tools(const char *cwd, const char *root)
{
    const char *tools[] = {"build-epoch-session.sh", "build-epoch-open-file-identity.sh",
                           "compile-epoch-object.sh", "process-start-token.sh"};
    for (size_t i = 0; i < sizeof(tools) / sizeof(tools[0]); i++) {
        char path[PATH_MAX];
        if (!epn_copy_tool(cwd, root, tools[i]) ||
            snprintf(path, sizeof(path), "%s/tools/dev/%s", root, tools[i]) >= (int)sizeof(path) ||
            chmod(path, 0700) != 0) return false;
    }
    if (!epn_copy_epoch_lock(cwd, root)) return false;
    return epn_write_exec(root, "tools/dev/build-epoch-key.sh",
        "#!/bin/sh\ncase \"$1\" in compiler-id) printf '%064d\\n' 1;; "
        "build-system-id) printf '%064d\\n' 2;; key) printf '%064d\\n' 3;; *) exit 2;; esac\n") &&
        epn_write_exec(root, "tools/dev/source-identity.sh", "#!/bin/sh\n[ \"$1\" = verify-record ]\n") &&
        dp_mk_write(root, "fixture.c", "int fixture(void) { return 7; }\n");
}

static bool epn_preflight_makefile(const char *root, const char *goal)
{
    static const char mk[] =
        "S := $(shell printf '%064d' 4)\nM := $(shell printf '%064d' 5)\n"
        "C := $(shell printf '%064d' 1)\nE := $(shell printf '%064d' 3)\n"
        "O := objects\nD := $(O)/epochs/$(E)\nSESSION := $(D)/.build-session\nLEASE := $(D)/.leases/fixture\n"
        "Z23_DEV_BIN := verified\nDEV_PACKAGE_VERIFY_BIN := verified\nLINTC_TOOL := verified\n"
        "TOOLGEN_BIN := verified\nCAPABILITY_INVENTORY_TOOL := verified\nCAPABILITY_STANDALONE_OBJS := writer\n"
        "LINT_FAST_PREFLIGHT_GATES := check-vendor-provenance\n"
        "include actual-edges.mk\n.PHONY: lint-preflight lint-fast-preflight acquire verified writer tor-provenance-ready\n"
        "tor-provenance-ready:\n\t@printf ready > tor-ready\n"
        "acquire:\n\t@tools/dev/build-epoch-session.sh acquire $(SESSION) $(LEASE) $(O) - 1 $(S) 1 $(M) $(C) $(E) fixture-v1 -O2 - cc c++ $$PPID\n"
        "verified: acquire\n\t@tools/dev/build-epoch-session.sh verify $(SESSION) $(LEASE) $(O) - 1 $(S) 1 $(M) $(C) $(E) fixture-v1 -O2 - cc c++ $$PPID\n\t@printf 'x\\n' >> barrier\n"
        "writer: acquire\n\t@read token < barrier\n\t@tools/dev/compile-epoch-object.sh dep $(D)/standalone.o fixture.c $(S) 1 $(M) $(E) $(C) $(SESSION) -- cc -std=c23 -O2\n"
        "check-capability-closure lint-preflight lint-fast-preflight:\n\t@test -f $(D)/standalone.o && test ! -e $(D)/.unverified && { [ \"$@\" != lint-fast-preflight ] || test -f tor-ready; }\n"
        "\t@if [ \"$@\" = check-capability-closure ]; then grep -qx x barrier; fi\n"
        "BUILD_EPOCH_SESSION_TOOL := tools/dev/build-epoch-session.sh\nDEV_SESSION := $(SESSION)\nDEV_LEASE := $(LEASE)\nDEV_OBJ_ROOT := $(O)\nBIN_DIR := unused\nBUILD_EPOCH_KEEP := 1\n"
        "BUILD_SOURCE_ID := $(S)\nBUILD_CLEAN := 1\nBUILD_MUTATION := $(M)\nBUILD_COMPILER_ID := $(C)\nDEV_COMPILE_EPOCH := $(E)\nDEV_PROFILE := fixture-v1\nDEV_EPOCH_COMPILE_FLAGS := -O2\nDEV_EPOCH_LINK_FLAGS := -\n";
    char fifo[PATH_MAX];
    if (!dp_mk_write(root, "fixture.mk", mk)) return false;
    /* With the closure edge missing, a FIFO reader would wait forever for
     * the absent binary writer. A ready token lets that regression fail. */
    if (!strcmp(goal, "check-capability-closure"))
        return dp_mk_write(root, "barrier", "ready\n");
    return snprintf(fifo, sizeof(fifo), "%s/barrier", root) < (int)sizeof(fifo) &&
           mkfifo(fifo, 0600) == 0;
}

static bool epn_preflight_case(const char *cwd, const char *goal)
{
    char root[PATH_MAX], command[PATH_MAX + 128];
    if (!test_mkdtemp(root, sizeof(root), "epoch_preflight") ||
        !epn_preflight_edges(root) || !epn_preflight_tools(cwd, root) ||
        !epn_preflight_makefile(root, goal) ||
        snprintf(command, sizeof(command),
                 "cd '%s' && MAKEFLAGS= MFLAGS= make -s -j2 -f fixture.mk %s >make.log 2>&1",
                 root, goal) >= (int)sizeof(command)) return false;
    if (!dp_hs_run(command)) {
        char path[PATH_MAX], output[8192];
        if (snprintf(path, sizeof(path), "%s/make.log", root) < (int)sizeof(path) &&
            dp_hf_slurp(path, output, sizeof(output))) fprintf(stderr, "preflight fixture: %s\n", output);
        return false;
    }
    return test_rm_rf_recursive(root) == 0;
}

static int test_epoch_preflight_final_verify(void)
{
    int failures = 0;
    TEST("dev platform: both preflight targets verify after every standalone epoch writer") {
        char cwd[PATH_MAX];
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(epn_preflight_case(cwd, "lint-preflight"));
        ASSERT(epn_preflight_case(cwd, "lint-fast-preflight"));
        ASSERT(epn_preflight_case(cwd, "check-capability-closure"));
        PASS();
    } _test_next:;
    return failures;
}

#endif

static bool dp_environment_matches(const char *name, const char *expected)
{
    char value[64];
    bool present;
    return platform_environment_get(name, value, sizeof(value), &present) == 0 &&
           present == (expected != NULL) && platform_environment_is_set(name) == present &&
           strcmp(value, expected ? expected : "") == 0;
}

static const char *dp_win32_value;
static unsigned dp_process_attempts;

static int dp_crt_write(const char *name, const char *value)
{
    (void)name;
    dp_win32_value = *value ? value : NULL;
    return 0;
}

static int dp_process_failure(const char *name, const char *value)
{
    (void)name;
    (void)value;
    ++dp_process_attempts;
    return EIO;
}

static bool dp_fail_restore;

static int dp_fail_nonempty_update(const char *name, const char *value)
{
    (void)name;
    ++dp_process_attempts;
    if (dp_process_attempts == 1)
        return value && dp_win32_value && !strcmp(value, "new") &&
               !strcmp(dp_win32_value, value) ? EACCES : EINVAL;
    if (dp_win32_value || !value || *value)
        return EINVAL;
    if (dp_fail_restore)
        return EACCES;
    dp_win32_value = value;
    return 0;
}

static int dp_environment_values(void)
{
    int failures = 0;
    const char *name = "ZCL_TEST_DEV_PLATFORM_ENV";
    struct fixture_env original = {0}, empty = {0}, missing = {0};
    TEST("dev platform: failed Windows empty set and unset preserve present-empty") {
        dp_win32_value = "";
        dp_process_attempts = 0;
        const char *values[] = {"", NULL};
        for (size_t i = 0; i < 2; ++i) {
            ASSERT(platform_environment_update_views(name, values[i], NULL, true,
                                                     dp_crt_write, dp_process_failure) == EIO);
            ASSERT(dp_process_attempts == i + 1);
            ASSERT(dp_win32_value && !*dp_win32_value);
        }
    }
    TEST("dev platform: failed nonempty Windows update restores present-empty") {
        dp_win32_value = "";
        dp_process_attempts = 0;
        dp_fail_restore = false;
        ASSERT(platform_environment_update_views(name, "new", NULL, true,
                   dp_crt_write, dp_fail_nonempty_update) == EACCES);
        ASSERT(dp_process_attempts == 2);
        ASSERT(dp_win32_value && !*dp_win32_value);
        dp_process_attempts = 0;
        dp_fail_restore = true;
        ASSERT(platform_environment_update_views(name, "new", NULL, true,
                   dp_crt_write, dp_fail_nonempty_update) == EIO);
        ASSERT(dp_process_attempts == 2);
        ASSERT(dp_win32_value == NULL);
    }
    TEST("dev platform: environment distinguishes absent, empty and nonempty") {
        ASSERT(fixture_env_save(&original, name));
        ASSERT(platform_environment_unset(name) == 0);
        ASSERT(dp_environment_matches(name, NULL));
        ASSERT(fixture_env_save(&missing, name));
        ASSERT(platform_environment_set(name, "first", 0) == 0);
        ASSERT(platform_environment_set(name, "second", 0) == 0);
        ASSERT(dp_environment_matches(name, "first"));
        ASSERT(getenv(name) && strcmp(getenv(name), "first") == 0);
        size_t size = 0;
        char exact[sizeof("first")];
        ASSERT(platform_environment_read(name, NULL, 0, &size) == 0);
        ASSERT(size == sizeof(exact));
        ASSERT(platform_environment_read(name, exact, sizeof(exact), &size) == 0);
        ASSERT(size == sizeof(exact) && memcmp(exact, "first", sizeof(exact)) == 0);
        char buf[1];
        bool present;
        errno = 0;
        ASSERT(platform_environment_get(name, buf, sizeof(buf), &present) == -1);
        ASSERT(errno == ERANGE);
        ASSERT(platform_environment_set(name, "", 1) == 0);
        ASSERT(platform_environment_set(name, "second", 0) == 0);
        ASSERT(dp_environment_matches(name, ""));
        ASSERT(platform_environment_get(name, buf, sizeof(buf), &present) == 0);
        ASSERT(present && buf[0] == '\0');
        ASSERT(fixture_env_save(&empty, name));
        ASSERT(platform_environment_unset(name) == 0);
        ASSERT(dp_environment_matches(name, NULL));
        ASSERT(fixture_env_restore(&empty));
        ASSERT(dp_environment_matches(name, ""));
        ASSERT(platform_environment_set(name, "second", 1) == 0);
        ASSERT(dp_environment_matches(name, "second"));
        ASSERT(fixture_env_restore(&missing));
        ASSERT(dp_environment_matches(name, NULL));
        ASSERT(getenv(name) == NULL);
        ASSERT(platform_environment_unset(name) == 0);
        PASS();
    } _test_next:;
    fixture_env_discard(&missing);
    fixture_env_discard(&empty);
    if (!fixture_env_restore(&original))
        failures++;
    return failures;
}

static int dp_environment_invalid(void)
{
    int failures = 0;
    TEST("dev platform: invalid environment arguments report EINVAL") {
        const char *invalid[] = {NULL, "", "A=B"};
        char buf[8];
        bool present;
        for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            errno = 0;
            ASSERT(platform_environment_set(invalid[i], "x", 1) == -1);
            ASSERT(errno == EINVAL);
            errno = 0;
            ASSERT(platform_environment_unset(invalid[i]) == -1);
            ASSERT(errno == EINVAL);
            errno = 0;
            ASSERT(!platform_environment_is_set(invalid[i]));
            ASSERT(errno == EINVAL);
            errno = 0;
            ASSERT(platform_environment_get(invalid[i], buf, sizeof(buf), &present) == -1);
            ASSERT(errno == EINVAL);
        }
        errno = 0;
        ASSERT(platform_environment_set("ZCL_TEST_DEV_PLATFORM_ENV", NULL, 1) == -1);
        ASSERT(errno == EINVAL);
        PASS();
    } _test_next:;
    return failures;
}

static int dp_environment_path(void)
{
    int failures = 0;
    struct fixture_env original = {0};
    TEST("dev platform: fixture PATH uses the host separator") {
        ASSERT(fixture_env_save(&original, "PATH"));
        ASSERT(platform_environment_unset("PATH") == 0);
        ASSERT(fixture_path_prepend("last"));
        ASSERT(dp_environment_matches("PATH", "last"));
        ASSERT(fixture_path_prepend("first"));
#if defined(_WIN32)
        ASSERT(dp_environment_matches("PATH", "first;last"));
#else
        ASSERT(dp_environment_matches("PATH", "first:last"));
#endif
        ASSERT(platform_environment_set("PATH", "", 1) == 0);
        ASSERT(fixture_path_prepend("only"));
#if defined(_WIN32)
        ASSERT(dp_environment_matches("PATH", "only;"));
#else
        ASSERT(dp_environment_matches("PATH", "only:"));
#endif
        PASS();
    } _test_next:;
    if (!fixture_env_restore(&original))
        failures++;
    return failures;
}

int test_dev_platform(void)
{
    int failures = test_dev_platform_platform_arm();
    failures += dp_environment_values();
    failures += dp_environment_invalid();
    failures += dp_environment_path();
#if !defined(_WIN32)
    failures += test_process_output_eof();
    failures += test_epoch_owner_is_nearest_make();
    failures += test_epoch_preflight_final_verify();
#endif
    return failures;
}

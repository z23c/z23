/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: `z23 app publish` and `z23 app get`, the stranger's path: A
 * publishes a saved copy, B (another HOME and datadir, no file from A)
 * lists the catalog, fetches by identity, verifies and runs it. The
 * transport (bundle offer and fetch, board post and list) is a stub behind
 * zcl_app_offer_set_call, the way zcode_package_receive stands in for the
 * swarm; every board post the stub serves is really Ed25519-signed, and
 * every other leaf (share, verify, receive, build, open) is the real one.
 * Proven:
 *   - publish's plan writes nothing (no transport call, the HOME and
 *     datadir trees are unchanged) and its confirm offers the signed share
 *     bytes once and posts ONE zcl.app_offer.v1 entry to room apps that
 *     names exactly those bytes;
 *   - the entry round-trips through the catalog, and a malformed or
 *     tampered post is dropped;
 *   - get refuses a wrong sha256, root or publisher BEFORE any prompt and
 *     keeps nothing;
 *   - get hands the very bytes A offered to app.receive-copy, whose
 *     confirm shows A's full fingerprint and root, builds and opens;
 *   - MCP refuses app.publish and app.get (owner authority). */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700 /* nftw */
#endif
#include "test/test_core.h"
#include "test/app_seed_fixture.h"
#include "presentation/canvas.h"

#include "command/native_app_compose.h"
#include "command/native_app_front_door.h"
#include "command/native_app_offer.h"
#include "command/native_app_get_stage.h"
#include "command/native_app_fetch_progress.h"
#include "command/native_app_network.h"
#include "command/native_app_network_link.h"
#include "command/native_app_network_job.h"
#include "command/native_command.h"
#include "command/native_app_network_worker.h"
#include "command/native_app_scratch.h"
#include "command/native_app_network_controller.h"
#include "command/native_app_network_lifeline.h"
#include "command/native_app_discover.h"
#include "command/native_app_discover_view.h"
#include "command/native_app_confirm.h"
#include "presentation/canvas.h"
#include "command/app_selection.h"
#include "config/command_catalog.h"
#include "config/boot.h"
#include "config/boot_fleet_board.h"
#include "config/boot_internal.h"
#include "config/db_service.h"
#include "config/runtime.h"
#include "command/native_zcode_package_copy.h"
#include "command/native_zcode_package_bundle.h"
#include "command/native_app_library_command.h"
#include "test_app_network_link.h"

#if defined(_WIN32)
int test_app_get(void);
int test_app_get(void)
{
    printf("app get... SKIP (the copy open spawns through resident_launch, "
           "which refuses on Windows)\n");
    return 0;
}
#else

#include "base/cleanse.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "models/database.h"
#include "rpc/server.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "net/tor_integration.h"
#include "plugin/plugin_dist.h"
#include "plugin/plugin_pack.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "slhdsa/slhdsa_kat.h"
#include "vcs/bundle_carry.h"
#include "vcs/package_manifest.h"
#include "vcs/package_prepare.h"
#include "util/file_io.h"
#include "util/spawn.h"
#include <dirent.h>

#include <ftw.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <stdatomic.h>
#include <unistd.h>

#define TAG_PATH 1400
#define TAG_CARRIER \
    "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00"
#define TAG_ONION \
    "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
#define TAG_ENDPOINT TAG_ONION ":28133"
#define TAG_LOCAL_HOST "1111111111111111111111111111111111111111111111111111111111111111"
#define TAG_NOISE_PEER "noise:" TAG_LOCAL_HOST
#define TAG_TCP_ENDPOINT "127.0.0.1:28333"
#define TAG_TEXT (ZCL_APP_OFFER_TEXT_MAX + 1u)

/* The `app discover` worker-child seam this file owns (see
 * test_app_network_link.h); the command reads these under ZCL_TESTING. */
bool (*zcl_test_app_discover_job)(void *context,
    const struct app_network_job_args *args,
    struct app_network_job_result *result);
void *zcl_test_app_discover_job_context;
static char g_discover_datadir[TAG_PATH];

int zcl_test_app_run_copy_poll(long pid);
static int tag_process_observation(void)
{
    int failures = 0;
    TEST("app get: resident readiness rejects an unobservable process") {
        pid_t child = fork();
        if (child == 0) { for (;;) pause(); }
        int alive = child > 0 ? zcl_test_app_run_copy_poll((long)child) : -1;
        if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
        int absent = zcl_test_app_run_copy_poll(2147483647L);
        ASSERT(child > 0 && alive == 0 && absent == 2);
        PASS();
    } _test_next:;
    return failures;
}

/* ── the stub transport ─────────────────────────────────────────────── */

struct tag_stub {
    int offers, posts, lists, catalog_lists, shows, fetches, enables;
    uint8_t *bytes; /* what A's node was handed to offer */
    size_t len;
    char sha[65];
    char text[TAG_TEXT]; /* what A posted */
    char result_text[TAG_TEXT];
    char enable_text[TAG_TEXT];
    char room[40], kind[16], scope[16];
    int64_t ttl;
    struct json_value board; /* the posts B's node holds */
    bool tamper;             /* the fetch delivers other bytes */
    bool malformed_board;
    const char *catalog_error;
    int show_mode;
    int page_mode;
    bool fetch_partial;
    bool onion_unavailable;
    bool onion_changed;
    bool noise_id_unavailable;
    bool malformed_post_id;
    bool fail_result_post;
    bool change_after_offer, bad_host_offer, fail_host_post, change_staged_after_receive;
    bool fail_host_output_alloc;
    int fetch_failures;
    char fetch_root[65], fetch_peer[96], fetch_out[TAG_PATH], shown_id[65];
    char fetch_endpoint[ZCL_APP_OFFER_V2_ENDPOINT_MAX + 1u];
    size_t fetch_peers_count;
    char fetch_first_extra_peer[96];
};

static struct tag_stub g_tag;
static bool tag_require_fetch_progress;
static atomic_bool tag_fetch_progress_seen;
static atomic_bool tag_fetch_progress_release;
static atomic_bool tag_fetch_progress_entered, tag_fetch_progress_timeout;
static atomic_bool tag_fetch_progress_skip_once, tag_fetch_progress_skipped;
static int g_tag_rpc_mode;
static bool tag_capture_signed_post(struct zcl_command_reply *out);

extern bool zcl_app_get_host_reply_valid_for_testing(const struct json_value *, const char *);
extern void zcl_test_app_get_host_enabled(const char *, const char *, const char *, struct zcl_command_reply *);
extern bool zcl_test_app_publish_next(char *, size_t, const char *, const char *, const char *, const char *);

static bool tag_host_reply_case(const char *ok_field, const char *host,
                                const char *carrier, const char *generation)
{
    char wire[600];
    int n = snprintf(wire, sizeof(wire), "{%s\"host\":\"%s\",\"carrier\":\"%s\",\"enabled\":true,\"generation\":%s}",
                     ok_field, host, carrier, generation);
    struct json_value body; json_init(&body);
    bool valid = n > 0 && (size_t)n < sizeof(wire) && json_read(&body, wire, (size_t)n) &&
                 zcl_app_get_host_reply_valid_for_testing(&body, TAG_CARRIER);
    json_free(&body);
    return valid;
}
static bool tag_host_missing_hint(void)
{
    char datadir[4300], wire[8192]; memset(datadir, '\'', sizeof(datadir) - 1);
    datadir[0] = '/'; datadir[sizeof(datadir) - 1] = 0;
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_get.v1");
    zcl_test_app_get_host_enabled(datadir, TAG_LOCAL_HOST, TAG_CARRIER, &reply);
    const struct zcl_command_spec *spec = asf_spec("app.get");
    size_t n = spec ? zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &reply, wire, sizeof(wire)) : 0;
    struct json_value decoded; json_init(&decoded);
    bool parsed = n && n < sizeof(wire) && json_read(&decoded, wire, n);
    const struct json_value *facts = json_get(json_get(&decoded, "error"), "facts");
    const char *host = zcl_package_copy_str(facts, "hosting_host"), *carrier = zcl_package_copy_str(facts, "hosting_carrier");
    bool ok = parsed && reply.error.mutated && !strcmp(reply.error.code, "HOSTING_RESULT_UNAVAILABLE") &&
        json_get_bool(json_get(facts, "hosting_enabled")) && host && carrier &&
        !strcmp(host, TAG_LOCAL_HOST) && !strcmp(carrier, TAG_CARRIER) &&
        json_get_int(json_get(facts, "hosting_generation")) == 1;
    json_free(&decoded); zcl_command_reply_free(&reply); return ok;
}

static char *tag_onion_rpc_fault(int mode)
{
    switch (mode) {
    case 1: return strdup("not JSON");
    case 2: return strdup("{\"schema\":\"zcl.onion_status.v1\",\"bootstrap_state\":\"starting\",\"tor_ready\":false,\"onion_service_ready\":false,\"onion_address\":\"\",\"p2p_publish_ready\":false,\"port_mapping\":{\"routes\":[]}}");
    case 3: return strdup("{\"schema\":\"wrong\",\"bootstrap_state\":\"ready\",\"tor_ready\":true,\"onion_service_ready\":true,\"onion_address\":\"x\"}");
    case 4: { char *s = malloc(65538); if (s) { memset(s, 'x', 65537); s[65537] = '\0'; } return s; }
    case 5: return strdup("{\"schema\":\"zcl.onion_status.v1\",\"bootstrap_state\":\"ready\",\"tor_ready\":true,\"onion_service_ready\":true,\"onion_address\":\"" TAG_ONION "\",\"p2p_publish_ready\":true,\"port_mapping\":{\"routes\":[{\"name\":\"p2p_tcp\",\"virtual_port\":28133,\"installed\":true},{\"name\":\"p2p_tcp\",\"virtual_port\":28134,\"installed\":true}]}}");
    case 7: return strdup("{\"error\":{\"message\":\"offline\"}}");
    case 8: return strdup("{\"schema\":\"zcl.onion_status.v1\",\"bootstrap_state\":\"ready\",\"tor_ready\":true,\"onion_service_ready\":true,\"onion_address\":\"" TAG_ONION "\",\"p2p_publish_ready\":true,\"port_mapping\":{\"routes\":[{\"name\":\"p2p_tcp\",\"virtual_port\":65536,\"installed\":true}]}}");
    case 9: return strdup("{\"schema\":\"zcl.onion_status.v1\",\"bootstrap_state\":\"ready\",\"tor_ready\":false,\"onion_service_ready\":true,\"onion_address\":\"" TAG_ONION "\",\"p2p_publish_ready\":true,\"port_mapping\":{\"routes\":[{\"name\":\"p2p_tcp\",\"virtual_port\":28133,\"installed\":true}]}}");
    default: return NULL;
    }
}

/* A busy node's bounded dial ledger precedes the installed port mapping in
 * onionstatus. Exercise the real registry/CLI bridge, not the offer stub. */
static char *tag_busy_onion_rpc(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "onionstatus")) return strdup("null");
    if (g_tag_rpc_mode) return tag_onion_rpc_fault(g_tag_rpc_mode);
    char wire[8192];
    int n = snprintf(wire, sizeof(wire), "{\"schema\":\"zcl.onion_status.v1\",\"bootstrap_state\":\"ready\",\"tor_ready\":true,\"onion_service_ready\":true,\"onion_address\":\"%s\",\"p2p_publish_ready\":true,\"recent_dials\":[", TAG_ONION);
    if (n <= 0 || (size_t)n >= sizeof(wire)) return NULL;
    size_t used = (size_t)n;
    for (int i = 0; i < 16; ++i) {
        n = snprintf(wire + used, sizeof(wire) - used,
            "%s{\"schema\":\"zcl.onion_dial_stages.v1\",\"target\":\"%s\",\"generation\":%d,\"active\":false,\"elapsed_ms\":1111,\"first_incomplete_stage\":\"complete\",\"dial_started\":1,\"stream_queued\":1,\"circuit_ready\":1,\"bridge_up\":1,\"open_refused\":0,\"circuit_timeout\":0,\"circuit_torn_down\":0,\"bridge_closed\":1,\"bytes_to_peer\":8192,\"bytes_from_peer\":1048576,\"peers_answered\":1}", i ? "," : "", TAG_ENDPOINT, i);
        if (n <= 0 || (size_t)n >= sizeof(wire) - used) return NULL;
        used += (size_t)n;
    }
    n = snprintf(wire + used, sizeof(wire) - used,
        "],\"port_mapping\":{\"routes\":[{\"name\":\"p2p_tcp\",\"virtual_port\":28133,\"installed\":true}]}}");
    return n > 0 && (size_t)n < sizeof(wire) - used ? strdup(wire) : NULL;
}

static int tag_busy_onion_bridge(void)
{
    int failures = 0;
    TEST("app host: busy onion status retains actual ready endpoint through the CLI bridge") {
        char host[63], endpoint[ZCL_APP_OFFER_ONION_MAX + 1u]; bool read = false;
        node_rpc_client_set_test_hook(tag_busy_onion_rpc);
        bool ready = zcl_app_offer_local_endpoint(host, endpoint, &read);
        bool right_endpoint = !strcmp(host, TAG_ONION) && !strcmp(endpoint, TAG_ENDPOINT);
        g_tag_rpc_mode = 1; bool bad_read = true;
        bool bad_ready = zcl_app_offer_local_endpoint(host, endpoint, &bad_read);
        g_tag_rpc_mode = 2; bool idle_read = false;
        bool idle_ready = zcl_app_offer_local_endpoint(host, endpoint, &idle_read);
        g_tag_rpc_mode = 3; bool schema_read = true;
        bool schema_ready = zcl_app_offer_local_endpoint(host, endpoint, &schema_read);
        g_tag_rpc_mode = 4; bool large_read = true;
        bool large_ready = zcl_app_offer_local_endpoint(host, endpoint, &large_read);
        g_tag_rpc_mode = 5; bool duplicate_read = false;
        bool duplicate_ready = zcl_app_offer_local_endpoint(host, endpoint, &duplicate_read);
        g_tag_rpc_mode = 6; bool null_read = true;
        bool null_ready = zcl_app_offer_local_endpoint(host, endpoint, &null_read);
        g_tag_rpc_mode = 7; bool error_read = true;
        bool error_ready = zcl_app_offer_local_endpoint(host, endpoint, &error_read);
        g_tag_rpc_mode = 8; bool port_read = false;
        bool port_ready = zcl_app_offer_local_endpoint(host, endpoint, &port_read);
        g_tag_rpc_mode = 9; bool contradiction_read = false;
        bool contradiction_ready = zcl_app_offer_local_endpoint(host, endpoint, &contradiction_read);
        g_tag_rpc_mode = 0;
        node_rpc_client_set_test_hook(NULL);
        ASSERT(read); ASSERT(ready); ASSERT(right_endpoint);
        ASSERT(!bad_read && !bad_ready); ASSERT(idle_read && !idle_ready);
        ASSERT(!schema_read && !schema_ready); ASSERT(!large_read && !large_ready);
        ASSERT(duplicate_read && !duplicate_ready);
        ASSERT(!null_read && !null_ready); ASSERT(!error_read && !error_ready);
        ASSERT(port_read && !port_ready);
        ASSERT(contradiction_read && !contradiction_ready);
        PASS();
    } _test_next:;
    return failures;
}

/* A node that is up but refusing the board listing answers fleet_board with
 * its own fb_error body inside the JSON-RPC result; only transport errors
 * carry the {"error":{...}} envelope. Exercise the real board listing
 * through the CLI bridge, not the offer stub. */
static int g_tag_board_mode;
static char *tag_board_rpc(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "fleet_board")) return strdup("null");
    if (g_tag_board_mode == 1)
        return strdup("{\"ok\":false,\"code\":\"NODE_DB_UNAVAILABLE\","
                      "\"message\":\"the node database is not open; "
                      "the board lives in it\"}");
    if (g_tag_board_mode == 2)
        return strdup("{\"error\":{\"code\":-32000,\"message\":\"offline\"}}");
    if (g_tag_board_mode == 3) return strdup("{\"ok\":true}");
    if (g_tag_board_mode == 4) return strdup("{\"error\":{\"code\":-32097,\"message\":\"private cookie detail\"}}");
    if (g_tag_board_mode == 5) return strdup("{\"error\":{\"code\":\"-32097\",\"message\":\"other refusal\"}}");
    if (g_tag_board_mode == 6) return strdup("{bad");
    if (g_tag_board_mode == 7) return strdup("{\"ok\":false,\"code\":\"DENIED\",\"message\":\"board denied\",\"error\":{\"code\":-32097}}");
    return NULL;
}

static bool tag_offline_next(const struct asf_leaf *leaf, const char *profile)
{
    if (leaf->out.next_count != 1 || strcmp(leaf->out.next[0].command, "app.library")) return false;
    struct json_value args; json_init(&args);
    bool ok = json_read(&args, leaf->out.next[0].input_json,
                        strlen(leaf->out.next[0].input_json));
    const struct json_value *dir = json_get(&args, "datadir");
    ok = ok && dir && dir->type == JSON_STR && json_get_str(dir) &&
         !strcmp(json_get_str(dir), profile) && json_size(&args) == 1 &&
         strstr(leaf->out.next[0].reason, "saved apps") != NULL;
    json_free(&args); return ok;
}

static bool tag_offline_case(const char *profile, int mode, bool expect_next)
{
    struct asf_leaf leaf; asf_open(&leaf);
    g_tag_board_mode = mode;
    bool ok = json_push_kv_str(&leaf.in, "datadir", profile) && asf_exec("app.get", &leaf);
    ok = ok && leaf.out.status != ZCL_COMMAND_STATUS_PASSED &&
        leaf.out.exit_code == ZCL_COMMAND_EXIT_TRANSIENT &&
        !strcmp(leaf.out.error.code, "BOARD_UNREADABLE") &&
        leaf.out.error.retryable && !leaf.out.error.mutated &&
        strstr(leaf.out.error.message, mode == 1 ? "NODE_DB_UNAVAILABLE" :
               "Could not query the selected node") &&
        !strstr(leaf.out.error.message, "private cookie detail");
    if (expect_next) ok = ok && tag_offline_next(&leaf, profile);
    else ok = ok && leaf.out.next_count == 0 &&
        strstr(leaf.out.error.next_action, "could not be prepared") != NULL;
    asf_close(&leaf);
    return ok;
}

static bool tag_offline_long_profile(const char *root, char *profile, size_t cap)
{
    int n = snprintf(profile, cap, "%s", root);
    if (n < 0 || (size_t)n >= cap) return false;
    char component[101];
    memset(component, 'x', sizeof(component) - 1);
    component[sizeof(component) - 1] = '\0';
    for (int i = 0; i < 4; ++i) {
        size_t used = strlen(profile);
        n = snprintf(profile + used, cap - used, "/%s", component);
        if (n < 0 || (size_t)n >= cap - used || mkdir(profile, 0700) != 0) return false;
    }
    return true;
}

void zcl_test_task_verifier_missing(bool missing);

static int tag_composed_tasks_verifier(void)
{
    int failures = 0;
    char root[TAG_PATH] = "", wire[32768];
    struct json_value input; json_init(&input); json_set_object(&input);
    struct zcl_command_reply inner, outer;
    zcl_command_reply_init(&inner, "zcl.task_document.v1");
    zcl_command_reply_init(&outer, "zcl.app_open.v1");
    TEST("composed Tasks verifier refusal keeps actionable recovery") {
        ASSERT(test_mkdtemp(root, sizeof(root), "app_tasks_compose"));
        ASSERT(json_push_kv_str(&input, "datadir", root));
        ASSERT(json_push_kv_str(&input, "app", "local/tasks"));
        ASSERT(json_push_kv_str(&input, "action", "open"));
        ASSERT(json_push_kv_str(&input, "preview_root", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        ASSERT(json_push_kv_str(&input, "preview_receipt", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));
        ASSERT(json_push_kv_str(&input, "preview_program", "bin/ztasks"));
        zcl_test_task_verifier_missing(true);
        bool ok = zcl_app_inner_call("app.tasks", &input, &inner, NULL);
        zcl_test_task_verifier_missing(false);
        ASSERT(!ok && !strcmp(inner.error.code, "TASK_VERIFIER_UNAVAILABLE"));
        zcl_app_inner_fail(&outer, &inner, false);
        ASSERT(!strcmp(outer.error.phase, "open") && outer.error.human_action_required);
        ASSERT(!strcmp(outer.error.next_action, inner.error.next_action));
        ASSERT(strstr(outer.error.next_action, "z23-package-verify") != NULL);
        const struct zcl_command_spec *spec = asf_spec("app.open");
        ASSERT(spec && zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &outer, wire, sizeof(wire)));
        ASSERT(strstr(wire, "TASK_VERIFIER_UNAVAILABLE") && strstr(wire, "z23-package-verify"));
        ASSERT(strstr(wire, "\"phase\":\"open\"") && strstr(wire, "\"human_action_required\":true"));
        ASSERT(!outer.error.mutated);
        PASS();
    } _test_next:;
    zcl_test_task_verifier_missing(false);
    zcl_command_reply_free(&inner); zcl_command_reply_free(&outer); json_free(&input);
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}

static int tag_composed_tasks_stale(void)
{
    int failures = 0;
    char root[TAG_PATH] = "", wire[32768];
    struct json_value input; json_init(&input); json_set_object(&input);
    struct zcl_command_reply inner, outer;
    zcl_command_reply_init(&inner, "zcl.task_document.v1");
    zcl_command_reply_init(&outer, "zcl.app_open.v1");
    TEST("composed stale Tasks failure keeps the same-profile reload command") {
        ASSERT(test_mkdtemp(root, sizeof(root), "app_tasks_stale_compose"));
        ASSERT(json_push_kv_str(&input, "datadir", root));
        ASSERT(json_push_kv_str(&input, "app", "local/tasks"));
        ASSERT(json_push_kv_str(&input, "action", "add"));
        ASSERT(json_push_kv_str(&input, "title", "Winner"));
        ASSERT(json_push_kv_int(&input, "expected_revision", 0));
        ASSERT(zcl_app_inner_call("app.tasks", &input, &inner, NULL));
        zcl_command_reply_free(&inner);
        ASSERT(!zcl_app_inner_call("app.tasks", &input, &inner, NULL));
        ASSERT(inner.next_count == 1 && !strcmp(inner.next[0].command, "app.tasks"));
        zcl_app_inner_fail(&outer, &inner, false);
        ASSERT(outer.next_count == 1 && !strcmp(outer.next[0].input_json, inner.next[0].input_json));
        ASSERT(!strcmp(outer.error.next_action, inner.error.next_action));
        ASSERT(strstr(outer.next[0].input_json, root) && strstr(outer.next[0].input_json, "list"));
        const struct zcl_command_spec *spec = asf_spec("app.open");
        ASSERT(spec && zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &outer, wire, sizeof(wire)));
        ASSERT(strstr(wire, "TASK_SAVE_FAILED") && strstr(wire, "app.tasks"));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&inner); zcl_command_reply_free(&outer); json_free(&input);
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}

static int tag_composed_recovery_full(void)
{
    int failures = 0;
    struct zcl_command_reply inner, outer;
    zcl_command_reply_init(&inner, "zcl.task_document.v1");
    zcl_command_reply_init(&outer, "zcl.app_open.v1");
    TEST("full composed recovery retains existing actions and admits omission") {
        zcl_command_reply_fail(&inner, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
                               "TASK_SAVE_FAILED", "save", false, false, "stale", "app.tasks");
        (void)snprintf(inner.error.current_state, sizeof(inner.error.current_state), "retained_replay");
        (void)snprintf(inner.error.failure_id, sizeof(inner.error.failure_id), "inner-failure");
        ASSERT(zcl_command_reply_add_next(&inner, "app.tasks", "{}", "reload"));
        for (size_t i = 0; i < ZCL_COMMAND_MAX_NEXT; ++i)
            ASSERT(zcl_command_reply_add_next(&outer, "app.library", "{}", "existing"));
        zcl_app_inner_fail(&outer, &inner, true);
        ASSERT(outer.next_count == ZCL_COMMAND_MAX_NEXT && outer.error.mutated);
        ASSERT(!outer.error.current_state[0] && !outer.error.failure_id[0]);
        ASSERT(outer.error.human_action_required && strstr(outer.error.next_action, "could not be included"));
        for (size_t i = 0; i < outer.next_count; ++i)
            ASSERT(!strcmp(outer.next[i].command, "app.library"));
        char wire[32768]; const struct zcl_command_spec *spec = asf_spec("app.open");
        ASSERT(spec && zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &outer, wire, sizeof(wire)));
        ASSERT(strstr(wire, "\"mutated\":true") != NULL);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&inner); zcl_command_reply_free(&outer);
    return failures;
}

static int tag_offline_unsafe_profile(void)
{
    int failures = 0;
    char root[TAG_PATH] = "", profile[TAG_PATH];
    TEST("app get: unsafe or oversized saved-app navigation stays omitted") {
        ASSERT(test_mkdtemp(root, sizeof(root), "app_get_unsafe_profile"));
        int n = snprintf(profile, sizeof(profile), "%s/person's profile", root);
        ASSERT(n > 0 && (size_t)n < sizeof(profile));
        ASSERT(mkdir(profile, 0700) == 0);
        node_rpc_client_set_test_hook(tag_board_rpc);
        ASSERT(tag_offline_case(profile, 4, false));
        ASSERT(tag_offline_long_profile(root, profile, sizeof(profile)));
        ASSERT(strlen(profile) > 384);
        ASSERT(tag_offline_case(profile, 4, false));
        PASS();
    } _test_next:;
    g_tag_board_mode = 0;
    node_rpc_client_set_test_hook(NULL);
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}

static int tag_offline_catalog_recovery(void)
{
    int failures = 0;
    char root[TAG_PATH] = "", profile[TAG_PATH];
    TEST("app get: catalog failures offer same-profile saved apps without hiding the cause") {
        ASSERT(test_mkdtemp(root, sizeof(root), "app_get_offline"));
        int n = snprintf(profile, sizeof(profile), "%s/private profile \"quoted\"", root);
        ASSERT(n > 0 && (size_t)n < sizeof(profile));
        ASSERT(mkdir(profile, 0700) == 0);
        node_rpc_client_set_test_hook(tag_board_rpc);
        const int modes[] = {4, 1};
        for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
            ASSERT(tag_offline_case(profile, modes[i], true));
        }
        PASS();
    } _test_next:;
    g_tag_board_mode = 0;
    node_rpc_client_set_test_hook(NULL);
    if (root[0]) test_rm_rf_recursive(root);
    return failures;
}

static bool tag_board_unreachable_cases(struct zcl_app_offer_row *rows, struct zcl_app_offer_page *page)
{
    struct zcl_command_reply why;
    g_tag_board_mode = 4;
    bool ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, page, &why);
    bool unreachable = !ok && !strcmp(why.error.code, "BOARD_UNREADABLE") &&
        strstr(why.error.message, "Could not query the selected node") &&
        strstr(why.error.message, "running") && strstr(why.error.message, "RPC credentials") &&
        !strstr(why.error.message, "private cookie detail") && !strstr(why.error.message, "board refused");
    zcl_command_reply_free(&why);
    g_tag_board_mode = 5;
    ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, page, &why);
    bool string_refusal = !ok && strstr(why.error.message, "board refused") && strstr(why.error.message, "other refusal");
    zcl_command_reply_free(&why);
    g_tag_board_mode = 6;
    ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, page, &why);
    bool malformed = !ok && strstr(why.error.message, "did not answer");
    zcl_command_reply_free(&why);
    g_tag_board_mode = 7;
    ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, page, &why);
    bool mixed = !ok && strstr(why.error.message, "board denied") && !strstr(why.error.message, "Could not query");
    zcl_command_reply_free(&why);
    return unreachable && string_refusal && malformed && mixed;
}
static int tag_board_refusal_bridge(void)
{
    int failures = 0;
    TEST("app catalog: a running node's own board refusal names the node's message; silence still says start the node") {
        struct zcl_app_offer_row *rows = calloc(ZCL_APP_OFFER_ROWS_MAX, sizeof(*rows));
        struct zcl_app_offer_page page;
        struct zcl_command_reply why;
        ASSERT(rows);
        node_rpc_client_set_test_hook(tag_board_rpc);
        g_tag_board_mode = 1;
        bool app_ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why);
        bool names_db = !app_ok &&
            !strcmp(why.error.code, "BOARD_UNREADABLE") &&
            strstr(why.error.message, "NODE_DB_UNAVAILABLE") &&
            strstr(why.error.message, "the node database is not open");
        zcl_command_reply_free(&why);
        g_tag_board_mode = 2;
        bool transport_ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why);
        bool names_transport = !transport_ok &&
            !strcmp(why.error.code, "BOARD_UNREADABLE") &&
            strstr(why.error.message, "offline");
        zcl_command_reply_free(&why);
        g_tag_board_mode = 3;
        bool unexplained_ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why);
        bool ok_body_start_node = !unexplained_ok &&
            !strcmp(why.error.code, "BOARD_UNREADABLE") &&
            strstr(why.error.message, "did not answer");
        zcl_command_reply_free(&why);
        bool typed_cases = tag_board_unreachable_cases(rows, &page);
        g_tag_board_mode = 0;
        bool silent_ok = zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why);
        bool silent_start_node = !silent_ok &&
            !strcmp(why.error.code, "BOARD_UNREADABLE") &&
            strstr(why.error.message, "start the node");
        node_rpc_client_set_test_hook(NULL);
        zcl_command_reply_free(&why);
        free(rows);
        ASSERT(names_db); ASSERT(names_transport); ASSERT(typed_cases);
        ASSERT(ok_body_start_node); ASSERT(silent_start_node);
        PASS();
    } _test_next:;
    g_tag_board_mode = 0;
    return failures;
}

static void tag_sha(const uint8_t *b, size_t n, char hex[65])
{
    uint8_t d[32];
    struct sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_write(&ctx, b, n);
    sha256_finalize(&ctx, d);
    zcl_hex_encode(d, 32, hex);
}

static const char *tag_in(const struct json_value *in, const char *key)
{
    const char *s = json_get_str(json_get(in, key));
    return s ? s : "";
}

/* Isolated public-board RPC and codec bridge: no sockets or public peers. */
struct tag_real_board {
    struct node_db source, destination;
    struct db_service service;
    struct app_runtime_context runtime;
    struct boot_svc_ctx svc;
    struct rpc_table table;
    char dir[TAG_PATH], warmup[256];
    bool active, was_warming, transferred, list_offers;
};
static struct tag_real_board g_real_board;

static void tag_real_board_close(void)
{
    struct tag_real_board *b = &g_real_board;
    if (b->active) {
        app_runtime_set_current(NULL);
        if (b->was_warming) set_rpc_warmup_started(b->warmup);
        boot_fleet_board_shutdown();
    }
    if (b->source.open) node_db_close(&b->source);
    if (b->destination.open) node_db_close(&b->destination);
    if (b->dir[0]) test_rm_rf_recursive(b->dir);
    memset(b, 0, sizeof(*b));
}

static bool tag_real_board_open(void)
{
    struct tag_real_board *b = &g_real_board;
    memset(b, 0, sizeof(*b));
    uint8_t existing_key[32];
    if (app_runtime_db_service() || app_runtime_snapshot_sync() || app_runtime_mempool() ||
        app_runtime_wallet() || app_runtime_main_state() || app_runtime_coins_tip() ||
        boot_fleet_board_public_identity(existing_key)) return false;
    if (!test_mkdtemp(b->dir, sizeof(b->dir), "app_report_board") ||
        !node_db_open(&b->source, ":memory:") ||
        !node_db_open(&b->destination, ":memory:")) return false;
    b->service.node_db = &b->source; b->service.started = true;
    b->runtime.db_service = &b->service;
    b->svc.node_db = &b->source; b->svc.datadir = b->dir;
    boot_fleet_board_wire(&b->svc);
    app_runtime_set_current(&b->runtime);
    rpc_table_init(&b->table); boot_fleet_board_register_rpc(&b->table);
    b->was_warming = rpc_is_in_warmup(b->warmup, sizeof(b->warmup));
    set_rpc_warmup_finished(); b->active = true;
    return true;
}

static bool tag_real_board_rpc(const char *op, const struct json_value *input,
                               struct json_value *result)
{
    struct json_value in, params; json_init(&in); json_init(&params);
    bool ok = json_copy_checked(&in, input) && json_push_kv_str(&in, "op", op);
    json_set_array(&params);
    ok = ok && json_push_back(&params, &in) &&
        rpc_table_execute(&g_real_board.table, "fleet_board", &params, result) &&
        json_get_bool(json_get(result, "ok"));
    json_free(&params); json_free(&in); return ok;
}

static bool tag_real_board_received(const uint8_t key[32], const uint8_t signer[32])
{
    struct db_fleet_board_post received;
    return db_fleet_board_post_find(&g_real_board.destination, key, &received) &&
        !memcmp(received.post.id, key, 32) && !memcmp(received.post.host_pubkey, signer, 32) &&
        !strcmp(received.post.text, g_tag.result_text);
}

static bool tag_real_board_source(const uint8_t key[32], const uint8_t signer[32],
                                  struct db_fleet_board_post *row)
{
    return db_fleet_board_post_find(&g_real_board.source, key, row) &&
        row->post.kind == FLEET_BOARD_KIND_RESULT && row->post.scope == FLEET_BOARD_SCOPE_PUBLIC &&
        !strcmp(row->post.room, "apps") && !strcmp(row->post.text, g_tag.result_text) &&
        !memcmp(row->post.host_pubkey, signer, 32) && fleet_board_post_verify(&row->post) == FLEET_BOARD_OK;
}

static bool tag_real_board_transfer(const char *id)
{
    struct tag_real_board *b = &g_real_board;
    uint8_t key[32], signer[32], frame[FLEET_BOARD_FRAME_MAX]; size_t len = 0;
    struct db_fleet_board_post row; struct fleet_board_post decoded;
    bool stored = false;
    if (!id || !fleet_board_id_from_hex(id, key) ||
        !boot_fleet_board_public_identity(signer) ||
        !tag_real_board_source(key, signer, &row) ||
        fleet_board_frame_encode_post(&row.post, frame, sizeof(frame), &len) != FLEET_BOARD_OK ||
        fleet_board_frame_decode_post(frame, len, &decoded) != FLEET_BOARD_OK ||
        db_fleet_board_post_ingest(&b->destination, &decoded,
            (int64_t)platform_time_wall_unix(), &stored) != FLEET_BOARD_OK || !stored ||
        !tag_real_board_received(key, signer))
        return false;
    b->transferred = true; return true;
}

static bool tag_offer(const struct json_value *in, struct zcl_command_reply *out)
{
    free(g_tag.bytes);
    g_tag.bytes = NULL;
    if (!zcl_read_whole_file(tag_in(in, "file"), ZCL_APP_OFFER_SIZE_MAX,
                             &g_tag.bytes, &g_tag.len, "test.app_get"))
        return false;
    tag_sha(g_tag.bytes, g_tag.len, g_tag.sha);
    g_tag.offers++;
    if (g_tag.change_after_offer) g_tag.onion_changed = true;
    const char *endpoint = tag_in(in, "endpoint");
    return json_push_kv_str(&out->data, "root", g_tag.bad_host_offer ? "bad" : TAG_CARRIER) &&
           json_push_kv_str(&out->data, "sha256", g_tag.sha) &&
           json_push_kv_int(&out->data, "size", (int64_t)g_tag.len) &&
           json_push_kv_bool(&out->data, "pinned", true) &&
           (!*endpoint || (json_push_kv_str(&out->data, "noise_peer", TAG_NOISE_PEER) &&
               json_push_kv_str(&out->data, "endpoint", endpoint)));
}

static bool tag_change_staged(void)
{
    FILE *f = fopen(g_tag.fetch_out, "r+b");
    if (!f) return false;
    int c = fgetc(f); bool ok = c != EOF && fseek(f, 0, SEEK_SET) == 0 && fputc(c ^ 1, f) != EOF;
    if (fclose(f) != 0) ok = false;
    return ok;
}

static bool tag_current_stage_dir(char *out, size_t cap)
{
    if (snprintf(out, cap, "%s", g_tag.fetch_out) >= (int)cap) return false;
    char *slash = strrchr(out, '/');
    if (!slash) return false;
    *slash = '\0';
    return true;
}

static bool tag_remove_plan_stage(void)
{
    char dir[TAG_PATH];
    return tag_current_stage_dir(dir, sizeof(dir)) &&
        unlink(g_tag.fetch_out) == 0 && rmdir(dir) == 0;
}

static bool tag_real_board_post(const struct json_value *in, struct zcl_command_reply *out)
{
    struct json_value reply; json_init(&reply);
    bool ok = tag_real_board_rpc("post", in, &reply);
    const char *id = json_get_str(json_get(&reply, "id"));
    ok = ok && tag_real_board_transfer(id) && json_copy_checked(&out->data, &reply);
    json_free(&reply); return ok;
}

static bool tag_post_capture(const struct json_value *in,
                             struct zcl_command_reply *out)
{
    const struct json_value *ttl = json_get(in, "ttl");
    g_tag.posts++;
    bool result = strcmp(tag_in(in, "kind"), "result") == 0;
    if (result) (void)snprintf(g_tag.result_text, sizeof(g_tag.result_text), "%s", tag_in(in, "text"));
    else (void)snprintf(g_tag.text, sizeof(g_tag.text), "%s", tag_in(in, "text"));
    (void)snprintf(g_tag.room, sizeof(g_tag.room), "%s", tag_in(in, "room"));
    (void)snprintf(g_tag.kind, sizeof(g_tag.kind), "%s", tag_in(in, "kind"));
    (void)snprintf(g_tag.scope, sizeof(g_tag.scope), "%s",
                   tag_in(in, "scope"));
    g_tag.ttl = ttl && ttl->type == JSON_INT ? json_get_int(ttl) : 0;
    if (result && g_real_board.active) return tag_real_board_post(in, out);
    if (result && g_tag.change_staged_after_receive && !tag_change_staged()) return false;
    if (result && g_tag.fail_result_post) return false;
    if (!result && g_tag.fail_host_post) return false;
    if (g_tag.malformed_post_id) return json_push_kv_str(&out->data, "id", "bad");
    if (!result) return tag_capture_signed_post(out);
    return json_push_kv_str(&out->data, "id",
                            "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d"
                            "1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d");
}

static void tag_wait_fetch_progress(void)
{
    if (tag_require_fetch_progress) {
        if (atomic_exchange(&tag_fetch_progress_skip_once, false)) {
            atomic_store(&tag_fetch_progress_skipped, true);
            return;
        }
        atomic_store(&tag_fetch_progress_entered, true);
        int64_t end = platform_time_monotonic_ms() + 30000;
        while (!atomic_load(&tag_fetch_progress_release) && platform_time_monotonic_ms() < end)
            platform_sleep_ms(1);
        if (!atomic_load(&tag_fetch_progress_release)) atomic_store(&tag_fetch_progress_timeout, true);
    }
}
/* Match the real fleet fetch's exclusive, owner-only output. */
static bool tag_write_fetch(const void *bytes, size_t len)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(g_tag.fetch_out, &file))
        return false;
    bool ok = platform_private_file_write_at(&file, bytes, len, 0) &&
        platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static bool tag_fetch(const struct json_value *in, struct zcl_command_reply *out)
{
    tag_wait_fetch_progress();
    g_tag.fetches++;
    (void)snprintf(g_tag.fetch_root, sizeof(g_tag.fetch_root), "%s",
                   tag_in(in, "root"));
    (void)snprintf(g_tag.fetch_peer, sizeof(g_tag.fetch_peer), "%s",
                   tag_in(in, "peer"));
    (void)snprintf(g_tag.fetch_out, sizeof(g_tag.fetch_out), "%s",
                   tag_in(in, "out"));
    (void)snprintf(g_tag.fetch_endpoint, sizeof(g_tag.fetch_endpoint), "%s",
                   tag_in(in, "endpoint"));
    const struct json_value *peers = json_get(in, "peers");
    g_tag.fetch_peers_count = (peers && peers->type == JSON_ARR) ? json_size(peers) : 0u;
    g_tag.fetch_first_extra_peer[0] = '\0';
    if (g_tag.fetch_peers_count > 0) {
        const struct json_value *p0 = json_at(peers, 0);
        if (p0 && p0->type == JSON_STR)
            (void)snprintf(g_tag.fetch_first_extra_peer,
                           sizeof(g_tag.fetch_first_extra_peer), "%s",
                           json_get_str(p0));
    }
    if (g_tag.fetch_failures > 0) { g_tag.fetch_failures--; return false; }
    if (!g_tag.bytes || g_tag.len < 64)
        return false;
    if (g_tag.fetch_partial) {
        (void)tag_write_fetch("partial", sizeof("partial") - 1);
        return false;
    }
    if (g_tag.tamper)
        g_tag.bytes[g_tag.len / 2] ^= 0x01;
    bool ok = tag_write_fetch(g_tag.bytes, g_tag.len);
    if (g_tag.tamper)
        g_tag.bytes[g_tag.len / 2] ^= 0x01;
    return ok && json_push_kv_str(&out->data, "state", "complete");
}

static bool tag_onion_status(struct zcl_command_reply *out)
{
    struct json_value mapping, routes, route;
    json_init(&mapping); json_set_object(&mapping);
    json_init(&routes); json_set_array(&routes);
    json_init(&route); json_set_object(&route);
    bool ok = json_push_kv_str(&route, "name", "p2p_tcp") &&
              json_push_kv_bool(&route, "installed", !g_tag.onion_unavailable) &&
              json_push_kv_int(&route, "virtual_port", g_tag.onion_changed ? 28134 : 28133) &&
              json_push_back(&routes, &route) && json_push_kv(&mapping, "routes", &routes) &&
              json_push_kv_str(&out->data, "bootstrap_state", g_tag.onion_unavailable ? "publishing" : "ready") &&
              json_push_kv_bool(&out->data, "tor_ready", !g_tag.onion_unavailable) &&
              json_push_kv_bool(&out->data, "onion_service_ready", !g_tag.onion_unavailable) &&
              json_push_kv_bool(&out->data, "p2p_publish_ready", !g_tag.onion_unavailable) &&
              json_push_kv_str(&out->data, "onion_address", TAG_ONION) &&
              json_push_kv(&out->data, "port_mapping", &mapping);
    json_free(&route); json_free(&routes); json_free(&mapping);
    return ok;
}

static bool tag_host_enable_carrier(const char *text, char carrier[65])
{
    struct zcl_app_offer offer; struct zcl_app_offer_v2 v2;
    if (!text) return false;
    size_t len = strlen(text);
    if (zcl_app_offer_parse(text, len, &offer)) {
        memcpy(carrier, offer.carrier, 65); return true;
    }
    if (zcl_app_offer_parse_v2(text, len, &v2)) {
        memcpy(carrier, v2.carrier, 65); return true;
    }
    return false;
}

static bool tag_host_enable(const struct json_value *in, struct zcl_command_reply *out)
{
    char carrier[65];
    const char *text = tag_in(in, "offer");
    g_tag.enables++;
    bool ok = !g_tag.fail_host_post && tag_host_enable_carrier(text, carrier) &&
         json_get_bool(json_get(in, "confirm")) &&
         strlen(tag_in(in, "plan_id")) == 64 && strlen(tag_in(in, "token")) == 32 &&
         json_push_kv_bool(&out->data, "ok", true) &&
         json_push_kv_str(&out->data, "host", TAG_LOCAL_HOST) &&
         json_push_kv_str(&out->data, "carrier", carrier) &&
         json_push_kv_int(&out->data, "generation", 1) &&
         json_push_kv_bool(&out->data, "enabled", true);
    if (ok) (void)snprintf(g_tag.enable_text, sizeof(g_tag.enable_text), "%s", text);
    if (ok && g_tag.fail_host_output_alloc) zcl_alloc_fault_fail_next("json_push_kv_key");
    return ok;
}

static bool tag_show(const struct json_value *in, struct zcl_command_reply *out)
{
    g_tag.shows++;
    (void)snprintf(g_tag.shown_id, sizeof(g_tag.shown_id), "%s", tag_in(in, "id"));
    if (g_real_board.active && g_real_board.list_offers) {
        struct json_value reply; json_init(&reply);
        g_real_board.service.node_db = &g_real_board.destination;
        bool ok = tag_real_board_rpc("show", in, &reply) && json_copy_checked(&out->data, &reply);
        g_real_board.service.node_db = &g_real_board.source;
        json_free(&reply); return ok;
    }
    if (g_tag.show_mode == 1) return false;
    for (size_t i = 0; i < json_size(&g_tag.board); ++i) {
        const struct json_value *post = json_at(&g_tag.board, i);
        const char *id = json_get_str(json_get(post, "id"));
        if (id && (g_tag.show_mode == 2 || !strcmp(id, tag_in(in, "id"))))
            return json_copy_checked(&out->data, post);
    }
    return false;
}

static size_t tag_page_start(int64_t before, const char *id)
{
    size_t start = 0, total = json_size(&g_tag.board);
    if (before) for (; start < total; ++start) {
        const struct json_value *p = json_at(&g_tag.board, start);
        int64_t t = json_get_int(json_get(p, "created_at"));
        const char *key = tag_in(p, "id");
        if (t < before || (t == before && strcmp(key, id) < 0)) break;
    }
    return start;
}
static struct { bool active; unsigned calls; int64_t before; char id[65]; bool same; } tag_retry_cursor;
static void tag_retry_cursor_observe(int64_t before, const char *id)
{
    if (!tag_retry_cursor.active || !before) return;
    if (tag_retry_cursor.calls++ == 0) {
        tag_retry_cursor.before = before;
        (void)snprintf(tag_retry_cursor.id, sizeof(tag_retry_cursor.id), "%s", id);
    } else if (tag_retry_cursor.calls == 2) {
        tag_retry_cursor.same = before == tag_retry_cursor.before && !strcmp(id, tag_retry_cursor.id);
    }
}
static bool tag_list_page(const struct json_value *in, struct zcl_command_reply *out)
{
        struct json_value posts; json_init(&posts); json_set_array(&posts);
        int64_t before = json_get_int(json_get(in, "before_created_at"));
        const char *id = tag_in(in, "before_id"); size_t total = json_size(&g_tag.board);
        tag_retry_cursor_observe(before, id);
        size_t start = tag_page_start(before, id);
        size_t end = start + ZCL_APP_OFFER_ROWS_MAX;
        if (end > total) end = total;
        bool ok = true;
        for (size_t i = start; ok && i < end; ++i) ok = json_push_back(&posts, json_at(&g_tag.board, i));
        bool more = end < total;
        ok = ok && json_push_kv(&out->data, "posts", &posts) &&
            json_push_kv_int(&out->data, "returned", (int64_t)(end - start)) &&
            json_push_kv_bool(&out->data, "has_more", more);
        if (ok && more) {
            const struct json_value *last = json_at(&g_tag.board, end - 1);
            ok = json_push_kv_int(&out->data, "next_created_at", g_tag.page_mode == 3 && before ? before : json_get_int(json_get(last, "created_at"))) &&
                json_push_kv_str(&out->data, "next_id", g_tag.page_mode == 2 ? "malformed" :
                    g_tag.page_mode == 3 && before ? id : tag_in(last, "id"));
        }
        json_free(&posts); return ok;
}
static bool tag_list(const struct json_value *in, struct zcl_command_reply *out)
{
    g_tag.lists++;
    if (g_real_board.active && (!strcmp(tag_in(in, "kind"), "result") ||
        (g_real_board.list_offers && !strcmp(tag_in(in, "kind"), "offer")))) {
        struct json_value reply; json_init(&reply);
        g_real_board.service.node_db = &g_real_board.destination;
        bool ok = tag_real_board_rpc("list", in, &reply) && json_copy_checked(&out->data, &reply);
        g_real_board.service.node_db = &g_real_board.source;
        json_free(&reply); return ok;
    }
    if (!strcmp(tag_in(in, "kind"), "offer")) g_tag.catalog_lists++;
    if (g_tag.malformed_board) return true;
    if (g_tag.page_mode == 4) {
        struct json_value posts; json_init(&posts); json_set_array(&posts);
        bool ok = json_push_back(&posts, json_at(&g_tag.board, 0)) &&
            json_push_kv(&out->data, "posts", &posts);
        json_free(&posts); return ok;
    }
    if (g_tag.page_mode) return tag_list_page(in, out);
    return json_push_kv(&out->data, "posts", &g_tag.board) &&
        json_push_kv_int(&out->data, "returned", (int64_t)json_size(&g_tag.board)) &&
        json_push_kv_bool(&out->data, "has_more", false);
}

static bool tag_call(const char *path, const struct json_value *in,
                     struct zcl_command_reply *out)
{
    bool ok;
    zcl_command_reply_init(out, "zcl.test.app_get.stub.v1");
    if (strcmp(path, ZCL_APP_OFFER_BUNDLE_OFFER) == 0)
        ok = tag_offer(in, out);
    else if (strcmp(path, ZCL_APP_OFFER_BOARD_POST) == 0)
        ok = tag_post_capture(in, out);
    else if (strcmp(path, ZCL_APP_OFFER_BUNDLE_FETCH) == 0)
        ok = tag_fetch(in, out);
    else if (strcmp(path, ZCL_APP_OFFER_BOARD_LIST) == 0 && g_tag.catalog_error) {
        zcl_command_reply_fail(out, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_TRANSIENT,
            g_tag.catalog_error, "execute", true, false, "untrusted remote detail", path);
        return false;
    } else if (strcmp(path, ZCL_APP_OFFER_BOARD_LIST) == 0)
        ok = tag_list(in, out);
    else if (strcmp(path, ZCL_APP_OFFER_BOARD_SHOW) == 0)
        ok = tag_show(in, out);
    else if (strcmp(path, ZCL_APP_OFFER_BOARD_STATUS) == 0)
        ok = json_push_kv_str(&out->data, "host", TAG_LOCAL_HOST);
    else if (strcmp(path, "core.network.onion.status") == 0)
        ok = tag_onion_status(out);
    else if (strcmp(path, "ops.mesh.identity") == 0) {
        if (g_tag.noise_id_unavailable) return false;
        struct json_value tr; json_init(&tr); json_set_object(&tr);
        ok = json_push_kv_str(&tr, "local_noise_fingerprint_sha3", TAG_LOCAL_HOST) &&
             json_push_kv(&out->data, "transport", &tr);
        json_free(&tr);
    } else if (strcmp(path, ZCL_APP_HOST_ENABLE) == 0)
        ok = tag_host_enable(in, out);
    else {
        zcl_command_reply_free(out);
        return zcl_app_inner_call(path, in, out, NULL);
    }
    if (!ok)
        zcl_command_reply_fail(out, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED, "STUB_FAILED",
                               "execute", false, false, "stub transport",
                               path);
    return ok;
}

/* ── signed board posts, as B's node renders them ───────────────────── */

struct tag_post_spec {
    const char *text;
    const char *room;
    uint8_t kind;
    bool tamper; /* one byte of the text changes after signing */
};

static void tag_identity(uint8_t sk[32], uint8_t pk[32], uint8_t byte)
{
    uint8_t seed[32];
    memset(seed, byte, sizeof(seed));
    ed25519_keypair(pk, sk, seed);
}

#define TAG_NET_RELAY TAG_ONION
#define TAG_NET_HOST "bcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxy.onion"
struct tag_net {
    uint8_t *bytes, *manifest;
    size_t size, manifest_len;
    char frame[8192], badframe[8192], id[65];
    int fault, calls, board_calls, cancel_checks, cancel_at;
};

static bool tag_net_bad_frame(struct tag_net *f, struct fleet_board_post *p,
                              const uint8_t sk[32], const uint8_t pk[32])
{
    uint8_t wire[4096]; size_t len = 0;
    snprintf(p->text, sizeof(p->text), "not an app");
    p->text_len = (uint32_t)strlen(p->text);
    bool ok = fleet_board_post_sign(p, sk, pk) == FLEET_BOARD_OK &&
        fleet_board_frame_encode_post(p, wire, sizeof(wire), &len) == FLEET_BOARD_OK &&
        len * 2u + 1u <= sizeof(f->badframe);
    if (ok) zcl_hex_encode(wire, len, f->badframe);
    return ok;
}

static bool tag_net_prepare_carrier(struct tag_net *f, uint8_t root[32])
{
    for (size_t i = 0; i < f->size; i++)
        f->bytes[i] = (uint8_t)(i * 31u + i / VCS_PACKAGE_CHUNK_BYTES);
    uint8_t hashes[(VCS_BUNDLE_MAX_BYTES / VCS_PACKAGE_CHUNK_BYTES + 1u) * 32u];
    uint32_t chunks = (uint32_t)((f->size + VCS_PACKAGE_CHUNK_BYTES - 1u) / VCS_PACKAGE_CHUNK_BYTES);
    bool ok = true;
    for (size_t i = 0; ok && i < chunks; i++) {
        size_t offset = i * VCS_PACKAGE_CHUNK_BYTES;
        size_t n = f->size - offset;
        if (n > VCS_PACKAGE_CHUNK_BYTES) n = VCS_PACKAGE_CHUNK_BYTES;
        ok = vcs_package_chunk_hash(f->bytes + offset, n, hashes + i * 32u);
    }
    struct vcs_package_manifest m; vcs_package_manifest_init(&m);
    ok = ok && vcs_package_manifest_add(&m, VCS_BUNDLE_PATH, VCS_PACKAGE_MODE_FILE,
                                        f->size, hashes, chunks) &&
        vcs_package_manifest_root(&m, root) &&
        vcs_package_manifest_serialize(&m, &f->manifest, &f->manifest_len);
    vcs_package_manifest_free(&m);
    return ok;
}

static bool tag_net_init(struct tag_net *f, size_t size)
{
    memset(f, 0, sizeof(*f)); f->size = size;
    if (!size || size > VCS_BUNDLE_MAX_BYTES) return false;
    f->bytes = zcl_malloc(f->size, "test.network.bytes");
    if (!f->bytes) return false;
    uint8_t root[32] = {0}, sha[32]; struct sha256_ctx ctx;
    bool ok = tag_net_prepare_carrier(f, root);
    struct zcl_app_offer offer = {0};
    snprintf(offer.name, sizeof(offer.name), "test/app");
    memset(offer.root, '1', 64); offer.root[64] = 0;
    memset(offer.publisher, '2', 66); offer.publisher[66] = 0;
    zcl_hex_encode(root, 32, offer.carrier);
    sha256_init(&ctx); sha256_write(&ctx, f->bytes, f->size); sha256_finalize(&ctx, sha);
    zcl_hex_encode(sha, 32, offer.sha256); offer.size = (int64_t)f->size;
    snprintf(offer.onion, sizeof(offer.onion), "%s:28133", TAG_NET_HOST);
    struct fleet_board_post *p = zcl_calloc(1, sizeof(*p), "test.network.post");
    if (!p) return false;
    p->kind = FLEET_BOARD_KIND_OFFER; p->scope = FLEET_BOARD_SCOPE_PUBLIC;
    p->created_at = (uint64_t)platform_time_wall_unix(); p->ttl = 3600;
    snprintf(p->room, sizeof(p->room), "apps");
    ok = ok && zcl_app_offer_format(&offer, p->text, sizeof(p->text));
    p->text_len = (uint32_t)strlen(p->text);
    uint8_t sk[32], pk[32], wire[4096]; size_t wire_len = 0;
    tag_identity(sk, pk, 42);
    ok = ok && fleet_board_post_sign(p, sk, pk) == FLEET_BOARD_OK &&
        fleet_board_frame_encode_post(p, wire, sizeof(wire), &wire_len) == FLEET_BOARD_OK &&
        wire_len * 2u + 1u <= sizeof(f->frame);
    if (ok) {
        zcl_hex_encode(wire, wire_len, f->frame); fleet_board_id_to_hex(p->id, f->id);
        ok = tag_net_bad_frame(f, p, sk, pk);
    }
    free(p); return ok;
}

static bool tag_net_slice(struct tag_net *f, const char *path,
                          const uint8_t **data, size_t *size)
{
    unsigned chunk = 0; size_t offset = 0;
    const char *p = strstr(path, "/0/");
    if (!p || sscanf(p, "/0/%u/slice/%zu", &chunk, &offset) != 2) return false;
    size_t start = (size_t)chunk * VCS_PACKAGE_CHUNK_BYTES + offset;
    if (start >= f->size || offset >= VCS_PACKAGE_CHUNK_BYTES) return false;
    *size = f->size - start; if (*size > 48u * 1024u) *size = 48u * 1024u;
    if (*size > VCS_PACKAGE_CHUNK_BYTES - offset) *size = VCS_PACKAGE_CHUNK_BYTES - offset;
    *data = f->bytes + start; return true;
}
static bool tag_net_board_fault(struct tag_net *f, uint8_t *out, size_t cap, size_t *size)
{
    if (f->fault == 1) {
        if (*size == cap) return false;
        out[*size] = 0;
        char *frame = strstr((char *)out, "\"frames\":[\"");
        if (!frame) return false;
        frame += strlen("\"frames\":[\"");
        frame[20] = frame[20] == '0' ? '1' : '0';
    }
    if (f->fault == 5 && *size) (*size)--;
    if (f->fault == 6) *size = cap + 1u;
    return true;
}
static bool tag_net_fault(struct tag_net *f, const char *path, uint8_t *out,
                          size_t cap, size_t *size)
{
    if (!strncmp(path, "/board", 6))
        return tag_net_board_fault(f, out, cap, size);
    bool slice = strstr(path, "/slice/") != NULL;
    if (f->fault == 2 && slice && *size) out[0] ^= 1;
    if (f->fault == 3 && slice && *size) (*size)--;
    if (f->fault == 4 && !slice && *size) out[*size - 1] ^= 1;
    return true;
}
static bool tag_net_board_body(struct tag_net *f, char *json, size_t cap, size_t *size)
{
    char bad[8192]; const char *second = "";
    if (f->fault == 8 || f->fault == 9) {
        snprintf(bad, sizeof(bad), "%s", f->fault == 8 ? f->badframe : f->frame);
        if (f->fault == 9) bad[20] = bad[20] == '0' ? '1' : '0';
        second = bad;
    }
    int n = snprintf(json, cap, "{\"schema\":\"zcl.board_apps.v1\",\"version\":1,\"frames\":[\"%s\"%s%s%s],\"incomplete\":false}",
                     f->frame, second[0] ? ",\"" : "", second, second[0] ? "\"" : "");
    if (n < 0 || (size_t)n >= cap) return false;
    *size = (size_t)n; return true;
}
static bool tag_net_fetch(void *context, const char *onion, const char *path,
                          uint8_t *out, size_t cap, size_t *len, int *status,
                          unsigned timeout_ms)
{
    struct tag_net *f = context; f->calls++;
    if (!timeout_ms) return false;
    const uint8_t *data = NULL; size_t size = 0; char json[17000];
    if (!strncmp(path, "/board/apps/v1", 14)) {
        f->board_calls++;
        if (strcmp(onion, TAG_NET_RELAY) || f->fault == 10) return false;
        if (!tag_net_board_body(f, json, sizeof(json), &size)) return false;
        data = (const uint8_t *)json;
    } else {
        if (strcmp(onion, TAG_NET_HOST)) return false;
        if (strstr(path, "/slice/")) {
            if (!tag_net_slice(f, path, &data, &size)) return false;
        } else { data = f->manifest; size = f->manifest_len; }
    }
    if (size > cap) return false;
    memcpy(out, data, size);
    if (!tag_net_fault(f, path, out, cap, &size)) return false;
    *len = size; *status = 200; return true;
}

struct tag_parallel {
    struct tag_net net;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    unsigned entered, active, peak;
    bool overlap, missed, barrier, second_done, cancel, expire, expire_entered;
    bool rolling, rolling_fault, first_started, first_waiting, fifth_started, fifth_before_release;
    bool failure_observed; unsigned spawns_at_failure, spawns_final;
    unsigned slice_fault;
    atomic_bool cancel_requested;
};
static bool tag_parallel_wait(struct tag_parallel *p, const bool *condition, unsigned ms)
{
    struct timespec until;
    if (clock_gettime(CLOCK_REALTIME, &until)) return false;
    until.tv_sec += (time_t)(ms / 1000u);
    until.tv_nsec += (long)(ms % 1000u) * 1000000L;
    if (until.tv_nsec >= 1000000000L) { until.tv_sec++; until.tv_nsec -= 1000000000L; }
    int rc = 0;
    while ((!condition || !*condition) && !rc) rc = pthread_cond_timedwait(&p->cond, &p->mutex, &until);
    return condition ? *condition : rc == ETIMEDOUT;
}
static bool tag_parallel_enter(struct tag_parallel *p, unsigned timeout_ms)
{
    p->active++; if (p->active > p->peak) p->peak = p->active;
    if (p->cancel) atomic_store_explicit(&p->cancel_requested, true, memory_order_release);
    if (p->expire) {
        p->expire_entered = true;
        if (!tag_parallel_wait(p, NULL, timeout_ms + 50u)) p->missed = true;
    }
    if (!p->barrier || p->entered >= 2) return false;
    p->entered++;
    if (p->entered == 2) {
        p->overlap = !p->missed; pthread_cond_broadcast(&p->cond); return true;
    }
    if (!tag_parallel_wait(p, &p->overlap, 2000)) p->missed = true;
    if (p->overlap && !tag_parallel_wait(p, &p->second_done, 2000)) p->missed = true;
    return false;
}
static bool tag_parallel_fault(struct tag_parallel *p, bool slice, bool ok,
    uint8_t *out, size_t *len, int *status)
{
    if (!slice) return ok;
    if (p->slice_fault == 1) ok = false;
    if (p->slice_fault == 2) *status = 503;
    if (p->slice_fault == 3 && *len) (*len)--;
    if (p->slice_fault == 4 && *len) out[0] ^= 1;
    return ok;
}
static void tag_rolling_gate(struct tag_parallel *p, const char *path)
{
    const char *offset = strrchr(path, '/');
    if (!offset) { p->missed = true; return; }
    if (p->rolling_fault) {
        if (!strcmp(offset + 1, "0") && !tag_parallel_wait(p, &p->failure_observed, 2000)) p->missed = true;
        return;
    }
    if (!strcmp(offset + 1, "0")) {
        p->first_waiting = true; p->first_started = true; pthread_cond_broadcast(&p->cond);
        if (!tag_parallel_wait(p, &p->fifth_started, 2000)) p->missed = true;
        p->first_waiting = false;
    } else if (!strcmp(offset + 1, "196608")) {
        p->fifth_before_release = p->first_waiting;
        p->fifth_started = true; pthread_cond_broadcast(&p->cond);
    } else if (!tag_parallel_wait(p, &p->first_started, 2000)) p->missed = true;
}
static bool tag_parallel_fetch(void *context, const char *onion, const char *path,
    uint8_t *out, size_t cap, size_t *len, int *status, unsigned timeout_ms)
{
    struct tag_parallel *p = context;
    pthread_mutex_lock(&p->mutex);
    bool slice = strstr(path, "/slice/") != NULL;
    bool second = slice && tag_parallel_enter(p, timeout_ms);
    if (slice && (p->rolling || p->rolling_fault)) tag_rolling_gate(p, path);
    bool ok = tag_net_fetch(&p->net, onion, path, out, cap, len, status, timeout_ms);
    if (slice && p->rolling_fault && strstr(path, "/slice/196608")) *status = 503;
    if (second) { p->second_done = true; pthread_cond_broadcast(&p->cond); }
    ok = tag_parallel_fault(p, slice, ok, out, len, status);
    if (slice) p->active--;
    pthread_mutex_unlock(&p->mutex);
    return ok;
}
static bool tag_parallel_cancelled(void *context)
{
    struct tag_parallel *p = context;
    return p->cancel && atomic_load_explicit(&p->cancel_requested, memory_order_acquire);
}
static bool tag_parallel_success(struct tag_parallel *p, bool parallel, const uint8_t *out, size_t len)
{
    if (p->rolling) return len == p->net.size && !memcmp(out, p->net.bytes, len) &&
        p->fifth_before_release && !p->missed;
    return len == p->net.size && !memcmp(out, p->net.bytes, len) &&
        (parallel ? p->overlap && !p->missed && p->second_done : p->peak == 1);
}
static bool tag_parallel_rolling_failure(struct tag_parallel *p, const uint8_t *out,
                                         enum app_network_error error)
{
    return !out && error == APP_NETWORK_UNAVAILABLE && p->failure_observed &&
        p->spawns_at_failure == p->spawns_final && !p->missed;
}
static bool tag_parallel_outcome(struct tag_parallel *p, bool fetched, bool expected,
    bool parallel, const uint8_t *out, size_t len, enum app_network_error error)
{
    if (fetched != expected || p->active != 0 || p->peak > 4) return false;
    if (p->rolling_fault) return tag_parallel_rolling_failure(p, out, error);
    if (expected) return tag_parallel_success(p, parallel, out, len);
    if (out) return false;
    if (p->cancel) return error == APP_NETWORK_CANCELLED &&
        atomic_load_explicit(&p->cancel_requested, memory_order_acquire);
    if (p->expire) return error == APP_NETWORK_TIMEOUT && p->expire_entered && !p->missed;
    if (p->slice_fault >= 3) return error == APP_NETWORK_CONTENT_MISMATCH;
    return error == APP_NETWORK_UNAVAILABLE;
}
static bool tag_parallel_cleanup(struct tag_parallel *p, struct vcs_package_store *store,
    uint8_t *out, const char *dir, bool ok)
{
    free(out); if (store) vcs_package_store_close(store);
    if (dir[0]) ok = test_rm_rf_recursive(dir) == 0 && ok;
    free(p->net.bytes); free(p->net.manifest);
    pthread_cond_destroy(&p->cond); pthread_mutex_destroy(&p->mutex); return ok;
}
static bool tag_parallel_expected(unsigned fault, bool cancel, bool expire, int spawn_after, int join_after)
{ return !fault && !cancel && !expire && spawn_after < 0 && join_after < 0; }
extern void zcl_test_app_network_failure_observer(void (*observer)(void *), void *context);
extern unsigned zcl_test_app_network_spawn_count(void);
static void tag_rolling_failure_observed(void *context)
{
    struct tag_parallel *p = context; pthread_mutex_lock(&p->mutex);
    p->spawns_at_failure = zcl_test_app_network_spawn_count();
    p->failure_observed = true; pthread_cond_broadcast(&p->cond); pthread_mutex_unlock(&p->mutex);
}
static bool tag_parallel_finish(struct tag_parallel *p, struct vcs_package_store *store,
    const struct zcl_app_offer_row *row, bool fetched, bool expected, bool parallel,
    const uint8_t *out, size_t len, enum app_network_error error)
{
    bool ok = tag_parallel_outcome(p, fetched, expected, parallel, out, len, error);
    if (p->rolling_fault && store) { uint8_t root[32];
        ok = ok && zcl_hex_decode_lower(row->offer.carrier, root, sizeof(root)) &&
            !vcs_package_store_chunk_present(store, root, 0, 0); }
    if ((p->rolling || p->rolling_fault) && !ok)
        fprintf(stderr, "rolling fixture: fetched=%d fifth_before_release=%d missed=%d peak=%u active=%u\n",
            fetched, p->fifth_before_release, p->missed, p->peak, p->active);
    return ok;
}
static bool tag_network_parallel_case(bool parallel, unsigned slice_fault, bool cancel,
    bool expire, int spawn_after, int join_after, unsigned rolling)
{
    struct tag_parallel p = {0}; char dir[TAG_PATH] = {0};
    if (pthread_mutex_init(&p.mutex, NULL)) return false;
    if (pthread_cond_init(&p.cond, NULL)) { pthread_mutex_destroy(&p.mutex); return false; }
    atomic_init(&p.cancel_requested, false);
    p.barrier = parallel && !expire && !rolling; p.rolling = rolling == 1u; p.rolling_fault = rolling == 2u;
    p.slice_fault = slice_fault; p.cancel = cancel; p.expire = expire;
    bool ok = tag_net_init(&p.net, VCS_PACKAGE_CHUNK_BYTES + 13u);
    struct app_network_transport t = {.fetch = tag_parallel_fetch, .cancelled = tag_parallel_cancelled, .context = &p,
        .timeout_ms = 120000, .parallel_safe = parallel};
    struct zcl_app_offer_row row = {0}; enum app_network_error error = APP_NETWORK_UNAVAILABLE;
    uint8_t *out = NULL; size_t len = 0; bool mutated = false;
    struct vcs_package_store *store = NULL;
    if (ok && test_mkdtemp(dir, sizeof(dir), "app_network_parallel")) store = vcs_package_store_open(dir, VCS_BUNDLE_MAX_BYTES * 10u);
    int64_t now = platform_time_wall_unix();
    ok = ok && store && app_network_exact(&t, TAG_NET_RELAY, p.net.id, now, &row, &error);
    if (expire) t.timeout_ms = 1000;
    zcl_test_app_network_thread_faults(spawn_after, join_after);
    if (p.rolling_fault) zcl_test_app_network_failure_observer(tag_rolling_failure_observed, &p);
    bool fetched = ok && app_network_carrier(&t, TAG_NET_RELAY, TAG_NET_HOST, &row, now, store, &out, &len, &mutated, &error);
    p.spawns_final = zcl_test_app_network_spawn_count();
    zcl_test_app_network_failure_observer(NULL, NULL);
    zcl_test_app_network_thread_faults(-1, -1);
    bool expected = !p.rolling_fault && tag_parallel_expected(slice_fault, cancel, expire, spawn_after, join_after);
    ok = tag_parallel_finish(&p, store, &row, fetched, expected, parallel, out, len, error) && ok;
    return tag_parallel_cleanup(&p, store, out, dir, ok);
}
static bool tag_network_parallel(void)
{
    return tag_network_parallel_case(true, 0, false, false, -1, -1, 1) &&
        tag_network_parallel_case(true, 0, false, false, -1, -1, 2) &&
        tag_network_parallel_case(true, 0, false, false, -1, -1, false) &&
        tag_network_parallel_case(false, 0, false, false, -1, -1, false) &&
        tag_network_parallel_case(true, 1, false, false, -1, -1, false) &&
        tag_network_parallel_case(true, 2, false, false, -1, -1, false) &&
        tag_network_parallel_case(true, 3, false, false, -1, -1, false) &&
        tag_network_parallel_case(true, 4, false, false, -1, -1, false) &&
        tag_network_parallel_case(true, 0, false, false, 1, -1, false) &&
        tag_network_parallel_case(true, 0, false, false, -1, 0, false) &&
        tag_network_parallel_case(true, 0, true, false, -1, -1, false) &&
        tag_network_parallel_case(true, 0, false, true, -1, -1, false);
}

static bool tag_net_wrong_sha(struct tag_net *f)
{
    uint8_t wire[4096], sk[32], pk[32]; size_t n = 0;
    struct fleet_board_post *p = zcl_calloc(1, sizeof(*p), "test.network.sha");
    if (!p) return false;
    struct zcl_app_offer offer;
    bool ok = zcl_hex_decode_n(f->frame, wire, sizeof(wire), &n) &&
        fleet_board_frame_decode_post(wire, n, p) == FLEET_BOARD_OK &&
        zcl_app_offer_parse(p->text, p->text_len, &offer);
    if (ok) {
        offer.sha256[0] = offer.sha256[0] == '0' ? '1' : '0';
        ok = zcl_app_offer_format(&offer, p->text, sizeof(p->text));
        p->text_len = (uint32_t)strlen(p->text);
    }
    tag_identity(sk, pk, 42);
    ok = ok && fleet_board_post_sign(p, sk, pk) == FLEET_BOARD_OK &&
        fleet_board_frame_encode_post(p, wire, sizeof(wire), &n) == FLEET_BOARD_OK &&
        n * 2u + 1u <= sizeof(f->frame);
    if (ok) { zcl_hex_encode(wire, n, f->frame); fleet_board_id_to_hex(p->id, f->id); }
    free(p); return ok;
}
static bool tag_net_cancelled(void *context)
{
    struct tag_net *f = context;
    f->cancel_checks++;
    return f->fault == 7 || (f->cancel_at && f->cancel_checks >= f->cancel_at);
}
static bool tag_network_quota(struct tag_net *f, struct app_network_transport *t,
                              const struct zcl_app_offer_row *row, int64_t now)
{
    char dir[PATH_MAX] = ""; uint8_t seed_root[32], *out = NULL, seed[8];
    size_t len = 0, seed_len = 0; bool mutated = false;
    enum app_network_error error = APP_NETWORK_OK;
    bool made = test_mkdtemp(dir, sizeof(dir), "app_network_quota") != NULL;
    struct vcs_package_store *store = made ? vcs_package_store_open(dir, VCS_PACKAGE_CHUNK_BYTES) : NULL;
    const uint8_t keep[] = "keep";
    bool ok = store && vcs_bundle_put_to_no_evict(store, keep, sizeof(keep), seed_root) == VCS_BUNDLE_OK;
    f->fault = 0;
    ok = ok && !app_network_carrier(t, TAG_NET_RELAY, TAG_NET_HOST, row, now,
                                    store, &out, &len, &mutated, &error) &&
         mutated && !out && error == APP_NETWORK_STORE_REFUSED &&
         vcs_bundle_get_from(store, seed_root, seed, sizeof(seed), &seed_len) == VCS_BUNDLE_OK &&
         seed_len == sizeof(keep) && !memcmp(seed, keep, sizeof(keep));
    free(out); if (store) vcs_package_store_close(store);
    if (made) ok = test_rm_rf_recursive(dir) == 0 && ok;
    return ok;
}

static bool tag_network_cancellation(struct tag_net *f, struct app_network_transport *t,
                                     const struct zcl_app_offer_row *row,
                                     struct vcs_package_store *store, int64_t now)
{
    uint8_t *out = NULL; size_t len = 0; bool mutated = false;
    enum app_network_error error = APP_NETWORK_OK;
    int before_checks = f->cancel_checks;
    bool ok = app_network_carrier(t, TAG_NET_RELAY, TAG_NET_HOST, row, now,
                                   store, &out, &len, &mutated, &error) && mutated &&
         len == f->size && memcmp(out, f->bytes, len) == 0;
    free(out); out = NULL;
    int carrier_checks = f->cancel_checks - before_checks;
    f->cancel_at = f->cancel_checks + carrier_checks;
    mutated = false;
    ok = ok && carrier_checks > 0 &&
         !app_network_carrier(t, TAG_NET_RELAY, TAG_NET_HOST, row, now,
                              store, &out, &len, &mutated, &error) &&
         mutated && !out && len == 0 && error == APP_NETWORK_CANCELLED;
    f->cancel_at = 0; free(out); return ok;
}
static bool tag_network_bad_carriers(struct tag_net *f, struct app_network_transport *t,
                                     const struct zcl_app_offer_row *row,
                                     struct vcs_package_store *store, int64_t now)
{
    for (int fault = 2; fault <= 4; fault++) {
        uint8_t *out = NULL; size_t len = 0; bool mutated = false;
        enum app_network_error error = APP_NETWORK_OK; f->fault = fault;
        bool refused = !app_network_carrier(t, TAG_NET_RELAY, TAG_NET_HOST, row, now,
                                            store, &out, &len, &mutated, &error);
        free(out);
        if (!refused || mutated != (fault != 4)) return false;
        if (fault != 4 && error != APP_NETWORK_CONTENT_MISMATCH) return false;
    }
    f->fault = 0; return true;
}
static bool tag_network_bad_catalog(struct tag_net *f, struct app_network_transport *t, int64_t now)
{
    struct zcl_app_offer_row row, rows[4]; size_t count = 7; bool incomplete = true;
    enum app_network_error error;
    if (app_network_exact(t, TAG_NET_RELAY,
        "0000000000000000000000000000000000000000000000000000000000000000", now, &row, &error) ||
        app_network_exact(t, TAG_NET_RELAY, f->id, now + 7200, &row, &error)) return false;
    f->fault = 1;
    if (app_network_exact(t, TAG_NET_RELAY, f->id, now, &row, &error) || error != APP_NETWORK_INVALID_RESPONSE) return false;
    for (int fault = 5; fault <= 6; fault++) {
        f->fault = fault; count = 7; incomplete = true;
        if (app_network_catalog(t, TAG_NET_RELAY, now, rows, 4, &count, &incomplete, &error) || count || incomplete) return false;
    }
    for (int fault = 8; fault <= 9; fault++) {
        f->fault = fault; count = 0; incomplete = false;
        if (!app_network_catalog(t, TAG_NET_RELAY, now, rows, 4, &count, &incomplete, &error) ||
            count != 1 || !incomplete || strcmp(rows[0].post_id, f->id)) return false;
    }
    f->fault = 0; return true;
}
static bool tag_network_bad_sha(struct tag_net *f, struct app_network_transport *t,
                                struct vcs_package_store *store, int64_t now)
{
    struct zcl_app_offer_row row; uint8_t *out = NULL; size_t len = 0; bool mutated = false;
    enum app_network_error error;
    bool ok = tag_net_wrong_sha(f) && app_network_exact(t, TAG_NET_RELAY, f->id, now, &row, &error) &&
        !app_network_carrier(t, TAG_NET_RELAY, TAG_NET_HOST, &row, now, store, &out, &len, &mutated, &error) &&
        mutated && !out && error == APP_NETWORK_CONTENT_MISMATCH && tag_network_quota(f, t, &row, now);
    free(out); f->fault = 7; int before = f->calls;
    return ok && !app_network_exact(t, TAG_NET_RELAY, f->id, now, &row, &error) &&
           error == APP_NETWORK_CANCELLED && f->calls == before;
}
extern bool zcl_test_app_network_emit_direct(int fd, const uint8_t *bytes, size_t len, const char *frame);
extern bool zcl_test_app_network_direct_consume(const char *frame, const char *post_id,
    const struct app_network_test_hooks *hooks, void *context, struct zcl_command_reply *reply);
static bool tag_direct_expired_consumer(const char *frame, int64_t now)
{
    size_t n = strlen(frame) / 2u, len = 0; uint8_t wire[4096], sk[32], pk[32];
    struct fleet_board_post *post = zcl_calloc(1, sizeof(*post), "test.expired.post");
    if (!post) return false;
    tag_identity(sk, pk, 42);
    bool ok = n <= sizeof(wire) && zcl_hex_decode_lower(frame, wire, n) &&
        fleet_board_frame_decode_post(wire, n, post) == FLEET_BOARD_OK;
    if (ok) { post->created_at = (uint64_t)(now - 7200); post->ttl = 3600; }
    ok = ok && fleet_board_post_sign(post, sk, pk) == FLEET_BOARD_OK &&
        fleet_board_frame_encode_post(post, wire, sizeof(wire), &len) == FLEET_BOARD_OK;
    char expired[8192], id[65];
    if (ok) { zcl_hex_encode(wire, len, expired); fleet_board_id_to_hex(post->id, id); }
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
    ok = ok && !zcl_test_app_network_direct_consume(expired, id, NULL, NULL, &reply) &&
        !strcmp(reply.error.code, "INVALID_SIGNED_RESPONSE") && !reply.error.mutated;
    zcl_command_reply_free(&reply); free(post); return ok;
}
static bool tag_direct_carrier_fault(char *wire, size_t len, const struct app_network_job_args *args,
                                     struct app_network_job_result *result)
{
    char *carrier = strstr(wire, "\"carrier_hex\":\""); char carrier_byte = 0;
    if (carrier) { carrier += strlen("\"carrier_hex\":\""); carrier_byte = *carrier; *carrier = *carrier == '0' ? '1' : '0'; }
    bool ok = carrier && !zcl_test_app_network_job_parse(wire, len, args, result) && !result->bytes;
    if (carrier) *carrier = carrier_byte;
    return ok;
}
static bool tag_direct_frame_faults(char *wire, size_t len, const struct app_network_job_args *args,
                                    struct app_network_job_result *result)
{
    char *field = strstr(wire, "\"frame\":\""); char frame_byte = 0;
    if (field) { frame_byte = field[10]; field[10] = field[10] == '0' ? '1' : '0'; }
    bool ok = field && !zcl_test_app_network_job_parse(wire, len, args, result) && !result->bytes;
    if (field) { field[10] = frame_byte; field[1] = 'x'; }
    ok = ok && field && !zcl_test_app_network_job_parse(wire, len, args, result) && !result->bytes;
    if (field) field[1] = 'f';
    return ok;
}
static bool tag_direct_valid_wire(char *wire, size_t end, const struct app_network_job_args *args,
                                  struct app_network_job_result *result, const uint8_t *bytes,
                                  size_t len, const char *frame)
{
    wire[end] = 0;
    bool ok = zcl_test_app_network_job_parse(wire, end, args, result) && result->len == len &&
        !memcmp(result->bytes, bytes, len) && !strcmp(result->frame, frame);
    free(result->bytes); result->bytes = NULL;
    return ok && !zcl_test_app_network_job_parse(wire, end - 1u, args, result);
}
static bool tag_direct_extra_fields(char *wire, size_t len, const struct app_network_job_args *args,
                                    struct app_network_job_result *result)
{
    memcpy(wire + len - 1, ",\"extra\":0}", 12);
    bool ok = !zcl_test_app_network_job_parse(wire, len + 10u, args, result) && !result->bytes;
    memcpy(wire + len - 1, ",\"ok\":true}", 12);
    return ok && !zcl_test_app_network_job_parse(wire, len + 10u, args, result) && !result->bytes;
}
static bool tag_direct_roundtrip(struct tag_net *f, const uint8_t *bytes, size_t len, const char *frame)
{
    FILE *stream = tmpfile(); if (!stream) return false;
    char url[257]; snprintf(url, sizeof(url), "http://%s/board/apps/v1/%s", TAG_NET_RELAY, f->id);
    struct app_network_job_args args = {.mode = "direct", .url = url};
    struct app_network_job_result result = {0};
    bool ok = zcl_test_app_network_emit_direct(fileno(stream), bytes, len, frame) &&
        fflush(stream) == 0 && fseek(stream, 0, SEEK_END) == 0;
    long end = ok ? ftell(stream) : -1; ok = ok && end > 0 && fseek(stream, 0, SEEK_SET) == 0;
    char *wire = ok ? zcl_malloc((size_t)end + 64u, "test.direct.wire") : NULL;
    ok = ok && wire && fread(wire, 1, (size_t)end, stream) == (size_t)end;
    if (ok) {
        ok = tag_direct_valid_wire(wire, (size_t)end, &args, &result, bytes, len, frame) &&
            tag_direct_carrier_fault(wire, (size_t)end, &args, &result) &&
            tag_direct_frame_faults(wire, (size_t)end, &args, &result) &&
            tag_direct_extra_fields(wire, (size_t)end, &args, &result);
    }
    free(wire); fclose(stream); return ok;
}
static bool tag_network_direct(struct tag_net *f, struct app_network_transport *t,
                               struct vcs_package_store *store, int64_t now)
{
    char frame[APP_NETWORK_FRAME_HEX_CAP]; uint8_t *bytes = NULL; size_t len = 0;
    bool mutated = false; enum app_network_error error = APP_NETWORK_OK;
    int before = f->board_calls;
    bool ok = app_network_direct(t, TAG_NET_RELAY, f->id, now, store, frame, &bytes, &len, &mutated, &error) &&
        f->board_calls == before + 1 && len == f->size && !memcmp(bytes, f->bytes, len) &&
        tag_direct_roundtrip(f, bytes, len, frame) && tag_direct_expired_consumer(frame, now);
    free(bytes); bytes = NULL;
    struct zcl_app_offer_row row = {0};
    ok = ok && !app_network_frame_row(frame, f->id, now + 3601, &row);
    char wrong[65]; memset(wrong, '0', 64); wrong[64] = 0;
    ok = ok && !app_network_frame_row(frame, wrong, now, &row);
    f->fault = 9;
    ok = ok && !app_network_direct(t, TAG_NET_RELAY, f->id, now, store, frame, &bytes, &len, &mutated, &error) && !bytes;
    f->fault = 0; return ok;
}
static bool tag_network_fault_cases(struct tag_net *f, struct app_network_transport *t,
    struct zcl_app_offer_row *row, struct vcs_package_store *store, int64_t now)
{
    return tag_network_cancellation(f, t, row, store, now) &&
        tag_network_bad_carriers(f, t, row, store, now) && tag_network_bad_catalog(f, t, now) &&
        tag_network_direct(f, t, store, now) && tag_network_bad_sha(f, t, store, now);
}
static bool tag_network_unsafe_cancel_refused(struct tag_net *f, int64_t now)
{
    struct app_network_transport t = {.fetch = tag_net_fetch, .fetch_budgeted = app_network_tor_fetch_budgeted,
        .cancelled = tag_net_cancelled, .context = f, .timeout_ms = 120000, .parallel_safe = true};
    struct zcl_app_offer_row row = {0}; enum app_network_error error; int before = f->calls;
    return !app_network_exact(&t, TAG_NET_RELAY, f->id, now, &row, &error) && f->calls == before;
}
/* A selected signed post must be rechecked before any carrier admission. */
static bool tag_network_catalog_disappears(void)
{
    struct tag_net f;
    bool ok = tag_net_init(&f, VCS_PACKAGE_CHUNK_BYTES + 13u);
    char dir[PATH_MAX] = "";
    if (ok) ok = test_mkdtemp(dir, sizeof(dir), "app_recheck") != NULL;
    struct vcs_package_store *store = ok ? vcs_package_store_open(dir, vcs_package_store_quota_bytes()) : NULL;
    struct app_network_transport t = {.fetch = tag_net_fetch, .cancelled = tag_net_cancelled,
                                     .context = &f, .timeout_ms = 120000};
    struct zcl_app_offer_row row = {0};
    enum app_network_error error = APP_NETWORK_OK;
    uint8_t *out = NULL; size_t len = 0; bool mutated = false;
    int64_t now = platform_time_wall_unix();
    if (ok) ok = store && app_network_exact(&t, TAG_NET_RELAY, f.id, now, &row, &error);
    int calls = f.calls, boards = f.board_calls;
    f.fault = 10;
    if (ok) ok = !app_network_carrier(&t, TAG_NET_RELAY, TAG_NET_HOST, &row, now,
                                      store, &out, &len, &mutated, &error) &&
                 error == APP_NETWORK_UNAVAILABLE && !mutated && !out && len == 0 &&
                 f.board_calls == boards + 1 && f.calls == calls + 1;
    free(out);
    if (store) vcs_package_store_close(store);
    if (dir[0] && test_rm_rf_recursive(dir) != 0) ok = false;
    free(f.bytes); free(f.manifest);
    return ok;
}

static bool tag_network_exercise(void)
{
    struct tag_net f; bool ok = tag_net_init(&f, VCS_PACKAGE_CHUNK_BYTES + 13u);
    char dir[PATH_MAX] = "";
    if (ok) ok = test_mkdtemp(dir, sizeof(dir), "app_network") != NULL;
    struct vcs_package_store *store = ok ? vcs_package_store_open(dir, vcs_package_store_quota_bytes()) : NULL;
    struct app_network_transport t = {.fetch = tag_net_fetch, .cancelled = tag_net_cancelled,
                                      .context = &f, .timeout_ms = 120000};
    struct zcl_app_offer_row row = {0}, rows[4] = {0}; size_t count = 0; bool incomplete = true;
    enum app_network_error error = APP_NETWORK_OK; int64_t now = platform_time_wall_unix();
    ok = ok && store && tag_network_unsafe_cancel_refused(&f, now) &&
         app_network_catalog(&t, TAG_NET_RELAY, now, rows, 4, &count, &incomplete, &error) &&
         count == 1 && !incomplete && app_network_exact(&t, TAG_NET_RELAY, f.id, now, &row, &error) &&
         tag_network_fault_cases(&f, &t, &row, store, now);
    if (store) vcs_package_store_close(store);
    if (dir[0]) ok = test_rm_rf_recursive(dir) == 0 && ok;
    free(f.bytes); free(f.manifest); return ok;
}
/* Exercise sliced retrieval through the same private-store opener as the worker. */
static bool tag_network_worker_deadline(void)
{
    const struct { bool started; int64_t elapsed; unsigned remaining; enum app_network_error error; } cases[] = {
        {true, 120000, 0, APP_NETWORK_TIMEOUT}, {true, 120001, 0, APP_NETWORK_TIMEOUT},
        {true, 119999, 1, APP_NETWORK_UNAVAILABLE}, {false, 120000, 0, APP_NETWORK_UNAVAILABLE},
        {true, -1, 0, APP_NETWORK_UNAVAILABLE}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        enum app_network_error error = APP_NETWORK_UNAVAILABLE;
        unsigned remaining = zcl_test_app_network_bootstrap_budget(cases[i].started, cases[i].elapsed, 120000, &error);
        if (remaining != cases[i].remaining || error != cases[i].error) return false;
    }
    return true;
}

static bool tag_network_worker_capacity(void)
{
    struct tag_net f; bool ok = tag_net_init(&f, VCS_BUNDLE_MAX_BYTES);
    char dir[PATH_MAX] = "";
    if (ok) ok = test_mkdtemp(dir, sizeof(dir), "app_network_worker_capacity") != NULL;
    struct vcs_package_store *store = ok ? zcl_test_app_network_worker_store_open(dir) : NULL;
    struct app_network_transport t = {.fetch = tag_net_fetch, .cancelled = tag_net_cancelled,
                                      .context = &f, .timeout_ms = 120000};
    struct zcl_app_offer_row row = {0}; uint8_t *out = NULL; size_t len = 0;
    enum app_network_error error = APP_NETWORK_OK; bool mutated = false;
    int64_t now = platform_time_wall_unix();
    ok = ok && store && app_network_exact(&t, TAG_NET_RELAY, f.id, now, &row, &error) &&
         app_network_carrier(&t, TAG_NET_RELAY, TAG_NET_HOST, &row, now,
                             store, &out, &len, &mutated, &error) &&
         mutated && len == f.size && !memcmp(out, f.bytes, len);
    free(out); if (store) vcs_package_store_close(store);
    if (dir[0]) ok = test_rm_rf_recursive(dir) == 0 && ok;
    free(f.bytes); free(f.manifest); return ok;
}

/* First-contact discovery: the bare endpoint forms the relaxed parser adds,
 * and the junk shapes it must still refuse. */
static int tag_network_link_bare(void)
{
    int failures = 0;
    TEST("app network: a bare v3 onion or host:port names the room; junk is refused") {
        char bad[80]; struct app_network_link link;
        ASSERT(app_network_link_parse(TAG_ONION, &link) && !link.exact &&
               !link.post_id[0] && !strcmp(link.onion, TAG_ONION) && !link.port);
        ASSERT(snprintf(bad, sizeof(bad), "%s:28133", TAG_ONION) > 0);
        ASSERT(app_network_link_parse(bad, &link) && !link.exact &&
               !link.post_id[0] && !strcmp(link.onion, TAG_ONION) && link.port == 28133u);
        ASSERT(snprintf(bad, sizeof(bad), "%s:0", TAG_ONION) > 0);
        ASSERT(!app_network_link_parse(bad, &link) && !link.onion[0]);
        ASSERT(snprintf(bad, sizeof(bad), "%s:99999", TAG_ONION) > 0);
        ASSERT(!app_network_link_parse(bad, &link));
        ASSERT(snprintf(bad, sizeof(bad), "%s:2813a", TAG_ONION) > 0);
        ASSERT(!app_network_link_parse(bad, &link));
        ASSERT(!app_network_link_parse("short.onion", &link));
        PASS();
    } _test_next:;
    return failures;
}

/* Exact links preserve the offered identity; a bare v3 onion (optionally
 * host:port) names the whole room, and junk of every shape is refused. */
static int tag_network_link(void)
{
    int failures = 0;
    TEST("app network: exact link preserves identity and rejects ambiguity") {
        static const char id[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        char url[257], bad[300]; struct app_network_link link;
        ASSERT(snprintf(url, sizeof(url), "http://%s/board/apps/v1/%s", TAG_ONION, id) > 0);
        ASSERT(app_network_link_parse(url, &link) && link.exact &&
               !strcmp(link.onion, TAG_ONION) && !strcmp(link.post_id, id) && !link.port);
        ASSERT(snprintf(url, sizeof(url), "http://%s/board/apps/v1", TAG_ONION) > 0);
        ASSERT(app_network_link_parse(url, &link) && !link.exact && !link.post_id[0]);
        ASSERT(snprintf(bad, sizeof(bad), "%s?x=1", url) > 0);
        ASSERT(!app_network_link_parse(bad, &link) && !link.onion[0] && !link.exact);
        ASSERT(snprintf(bad, sizeof(bad), "%s/%s/extra", url, id) > 0);
        ASSERT(!app_network_link_parse(bad, &link));
        ASSERT(snprintf(bad, sizeof(bad), "http://user@%s/board/apps/v1", TAG_ONION) > 0);
        ASSERT(!app_network_link_parse(bad, &link));
        ASSERT(snprintf(bad, sizeof(bad), "http://%s:80/board/apps/v1", TAG_ONION) > 0);
        ASSERT(!app_network_link_parse(bad, &link));
        memset(bad, 'a', sizeof(bad) - 1); bad[sizeof(bad) - 1] = 0;
        ASSERT(!app_network_link_parse(bad, &link));
        PASS();
    } _test_next:;
    return failures;
}

static int tag_network_ipc(void)
{
    int failures = 0; struct app_network_job_args args = {.mode = "catalog"};
    struct app_network_job_result result = {0};
    static const char good[] = "{\"schema\":\"zcl.app_network_worker.v1\",\"ok\":true,\"incomplete\":false,\"rows\":[]}";
    static const char raw_nul[] = "{\"schema\":\"zcl.app_network_worker.v1\",\"ok\":true,\"incomplete\":false,\"rows\":[]}\0junk";
    static const char decoded_nul[] = "{\"schema\":\"zcl.app_network_worker.v1\\u0000junk\",\"ok\":true,\"incomplete\":false,\"rows\":[]}";
    static const char refused[] = "{\"schema\":\"zcl.app_network_worker.v1\",\"ok\":false,\"error\":7}";
    TEST("network worker IPC rejects raw and decoded hidden suffixes") {
        ASSERT(zcl_test_app_network_job_parse(good, sizeof(good) - 1, &args, &result));
        ASSERT(!zcl_test_app_network_job_parse(raw_nul, sizeof(raw_nul) - 1, &args, &result));
        ASSERT(!zcl_test_app_network_job_parse(decoded_nul, sizeof(decoded_nul) - 1, &args, &result));
        ASSERT(!zcl_test_app_network_job_parse(refused, sizeof(refused) - 1, &args, &result));
        ASSERT(result.error == APP_NETWORK_STORE_REFUSED);
        PASS();
    } _test_next:;
    return failures;
}
extern bool zcl_test_app_network_retry_fetch(tor_fetch_dispatch_fn dispatch, uint8_t *out,
                                             size_t cap, size_t *len, int *status);
extern bool zcl_test_app_network_retry_budget(tor_fetch_dispatch_fn dispatch, uint8_t *out,
    size_t cap, size_t *len, int *status, int64_t deadline, atomic_uint *attempts, unsigned max_seconds);
extern bool zcl_test_app_network_retry_cancel(tor_fetch_dispatch_fn dispatch, uint8_t *out,
    size_t cap, size_t *len, int *status, int64_t deadline, atomic_uint *attempts,
    bool (*cancelled)(void *), void *context);
static atomic_uint tag_retry_dispatches;
static atomic_int tag_retry_first_timeout;
static atomic_bool tag_retry_pending_ready;
static unsigned tag_retry_mode;
static tor_fetch_callback_fn tag_retry_pending;
static void *tag_retry_pending_context;
static pthread_t tag_retry_thread;
static bool tag_retry_thread_started;
static void *tag_retry_delayed(void *unused)
{
    (void)unused; platform_sleep_ms(1100);
    tag_retry_pending(-1, NULL, 0, tag_retry_pending_context); return NULL;
}
static int tag_retry_dispatch(const char *onion, const char *path, bool post,
    const uint8_t *body, size_t body_len, tor_fetch_callback_fn callback, void *context, int timeout)
{
    (void)onion; (void)path; (void)post; (void)body; (void)body_len; (void)timeout;
    static const uint8_t response[] = {42};
    unsigned call = atomic_fetch_add(&tag_retry_dispatches, 1u) + 1u;
    if (call == 1) atomic_store(&tag_retry_first_timeout, timeout);
    if (tag_retry_mode == 1) callback(-1, NULL, 0, context);
    else if (tag_retry_mode == 2) callback(200, NULL, 1, context);
    else if (tag_retry_mode == 3) { tag_retry_pending = callback; tag_retry_pending_context = context;
        atomic_store_explicit(&tag_retry_pending_ready, true, memory_order_release); }
    else if (tag_retry_mode == 4) callback(503, NULL, 0, context);
    else if (tag_retry_mode == 6) callback(-1, NULL, 1, context);
    else if (tag_retry_mode == 7) return -1;
    else if (tag_retry_mode == 8) callback(-1, response, sizeof(response), context);
    else if (tag_retry_mode == 5 && call == 1) {
        tag_retry_pending = callback; tag_retry_pending_context = context;
        if (pthread_create(&tag_retry_thread, NULL, tag_retry_delayed, NULL) != 0) return -1;
        tag_retry_thread_started = true;
    } else if (call == 1 && tag_retry_mode == 0) callback(-1, NULL, 0, context);
    else callback(200, response, sizeof(response), context);
    return 0;
}
struct tag_retry_parallel { atomic_uint *attempts; bool result; };
static void *tag_retry_parallel_run(void *context)
{
    struct tag_retry_parallel *p = context; uint8_t out[8]; size_t len; int status;
    p->result = zcl_test_app_network_retry_budget(tag_retry_dispatch, out, sizeof(out), &len, &status,
        platform_time_monotonic_ms() + 5000, p->attempts, 1u);
    return NULL;
}
static bool tag_retry_parallel_budget(void)
{
    atomic_uint attempts; atomic_init(&attempts, 126u); atomic_store(&tag_retry_dispatches, 0u);
    tag_retry_mode = 1; struct tag_retry_parallel p[4] = {0}; pthread_t threads[4]; unsigned started = 0;
    for (; started < 4; started++) { p[started].attempts = &attempts;
        if (pthread_create(&threads[started], NULL, tag_retry_parallel_run, &p[started]) != 0) break; }
    bool ok = started == 4;
    for (unsigned i = 0; i < started; i++) ok = pthread_join(threads[i], NULL) == 0 && !p[i].result && ok;
    return ok && atomic_load(&attempts) == 128u && atomic_load(&tag_retry_dispatches) == 2u;
}
static bool tag_retry_single(unsigned mode, bool expected, int expected_status)
{
    uint8_t out[8] = {0}; size_t len = 0; int status = 0; atomic_uint attempts;
    atomic_init(&attempts, 0u); atomic_store(&tag_retry_dispatches, 0u); tag_retry_mode = mode;
    bool ok = zcl_test_app_network_retry_budget(tag_retry_dispatch, out, sizeof(out), &len, &status,
        platform_time_monotonic_ms() + 5000, &attempts, 1u);
    return ok == expected && status == expected_status && atomic_load(&tag_retry_dispatches) == (mode == 1 ? 4u : 1u);
}
static bool tag_retry_faults(void)
{
    return tag_retry_single(1, false, 0) && tag_retry_single(2, false, 0) &&
        tag_retry_single(4, true, 503) && tag_retry_single(6, false, 0) &&
        tag_retry_single(7, false, 0) && tag_retry_single(8, false, 0) && tag_retry_parallel_budget();
}
static bool tag_retry_late_callback(void)
{
    uint8_t out[8] = {0}; size_t len = 0; int status = 0; atomic_uint attempts;
    atomic_init(&attempts, 0u); atomic_store(&tag_retry_dispatches, 0u); tag_retry_mode = 5; tag_retry_thread_started = false;
    bool ok = zcl_test_app_network_retry_budget(tag_retry_dispatch, out, sizeof(out), &len, &status,
        platform_time_monotonic_ms() + 8000, &attempts, 1u);
    ok = tag_retry_thread_started && pthread_join(tag_retry_thread, NULL) == 0 && ok &&
        atomic_load(&tag_retry_first_timeout) == 1 && atomic_load(&tag_retry_dispatches) == 2u;
    atomic_store(&attempts, 0u); atomic_store(&tag_retry_dispatches, 0u); tag_retry_mode = 3;
    tag_retry_pending = NULL;
    bool expired = !zcl_test_app_network_retry_budget(tag_retry_dispatch, out, sizeof(out), &len, &status,
        platform_time_monotonic_ms() + 1500, &attempts, 1u);
    if (tag_retry_pending) tag_retry_pending(-1, NULL, 0, tag_retry_pending_context);
    return ok && expired && tag_retry_pending && atomic_load(&tag_retry_dispatches) == 1u;
}
static bool tag_retry_cancelled(void *context)
{ return atomic_load_explicit((atomic_bool *)context, memory_order_acquire); }
static void *tag_retry_cancel_thread(void *context)
{
    int64_t end = platform_time_monotonic_ms() + 5000;
    while (!atomic_load_explicit(&tag_retry_pending_ready, memory_order_acquire) &&
           platform_time_monotonic_ms() < end) platform_sleep_ms(1);
    atomic_store_explicit((atomic_bool *)context, true, memory_order_release); return NULL;
}
static bool tag_retry_cancel_pending(void)
{
    uint8_t out[8] = {0}; size_t len = 0; int status = 0; atomic_uint attempts; atomic_bool cancel;
    atomic_init(&attempts, 0u); atomic_init(&cancel, false); atomic_store(&tag_retry_dispatches, 0u);
    tag_retry_mode = 3; tag_retry_pending = NULL; atomic_store(&tag_retry_pending_ready, false); pthread_t thread;
    if (pthread_create(&thread, NULL, tag_retry_cancel_thread, &cancel) != 0) return false;
    bool refused = !zcl_test_app_network_retry_cancel(tag_retry_dispatch, out, sizeof(out), &len, &status,
        platform_time_monotonic_ms() + 5000, &attempts, tag_retry_cancelled, &cancel);
    bool joined = pthread_join(thread, NULL) == 0;
    if (tag_retry_pending) tag_retry_pending(-1, NULL, 0, tag_retry_pending_context);
    return refused && joined && tag_retry_pending && atomic_load(&tag_retry_dispatches) == 1u;
}
static int tag_network_retry(void)
{
    int failures = 0;
    TEST("terminal Tor transport failure permits a bounded later success") {
        uint8_t out[8] = {0}; size_t len = 0; int status = 0; atomic_store(&tag_retry_dispatches, 0u); tag_retry_mode = 0;
        ASSERT(zcl_test_app_network_retry_fetch(tag_retry_dispatch, out, sizeof(out), &len, &status));
        ASSERT_EQ(atomic_load(&tag_retry_dispatches), 2u); ASSERT_EQ(status, 200); ASSERT_EQ(len, 1u); ASSERT_EQ(out[0], 42);
        ASSERT(tag_retry_faults()); ASSERT(tag_retry_late_callback()); ASSERT(tag_retry_cancel_pending());
        PASS();
    } _test_next:;
    return failures;
}

struct tag_diagnostic_clock { int64_t ns; unsigned mode; };
static int64_t tag_diagnostic_now(void *context)
{ return ((struct tag_diagnostic_clock *)context)->ns; }
static bool tag_diagnostic_fetch(void *context, const char *onion, const char *path,
    uint8_t *out, size_t cap, size_t *len, int *status, int64_t deadline,
    atomic_uint *attempts, bool (*cancelled)(void *))
{
    (void)onion; (void)path; (void)out; (void)cap; (void)deadline; (void)cancelled;
    struct tag_diagnostic_clock *c = context; *len = 0;
    atomic_store(attempts, c->mode == 2 ? 128u : 1u);
    *status = c->mode == 0 ? 503 : c->mode == 3 ? 200 : 0;
    if (c->mode == 3) c->ns += 200000000LL;
    return c->mode == 0 || c->mode == 3;
}
static bool tag_diagnostic_case(unsigned mode)
{
    struct tag_diagnostic_clock c = {.ns = 1000000000LL, .mode = mode};
    clock_iface_t clock = {.now_monotonic_ns = tag_diagnostic_now, .now_wall_ms = tag_diagnostic_now, .self = &c};
    const clock_iface_t *prior = clock_default(); clock_set_default(&clock);
    struct app_network_diagnostic d = {0};
    struct app_network_transport t = {.fetch = app_network_tor_fetch, .fetch_budgeted = tag_diagnostic_fetch,
        .context = &c, .timeout_ms = 100, .diagnostic = &d};
    struct zcl_app_offer_row row; size_t count = 0; bool incomplete = false; enum app_network_error error;
    bool ok = app_network_catalog(&t, TAG_ONION, 1, &row, 1, &count, &incomplete, &error);
    clock_set_default(prior);
    return !ok && count == 0 && d.phase == APP_NET_PHASE_BOARD &&
        d.attempts == (mode == 2 ? 128u : 1u) && d.transport_ok == (mode == 0 || mode == 3) &&
        d.last_http_status == (mode == 0 ? 503 : mode == 3 ? 200 : 0) &&
        error == (mode == 3 ? APP_NETWORK_TIMEOUT : APP_NETWORK_UNAVAILABLE);
}
static bool tag_diagnostic_wire(unsigned attempts, bool accepted)
{
    char wire[384]; struct app_network_job_args args = {.mode = "catalog"};
    struct app_network_job_result r = {.error = APP_NETWORK_UNAVAILABLE};
    int n = snprintf(wire, sizeof(wire), "{\"schema\":\"zcl.app_network_worker.v1\",\"ok\":false,\"error\":2,"
        "\"diagnostic\":{\"phase\":6,\"elapsed_ms\":120000,\"attempts\":%u,\"http_status\":503,\"transport_ok\":true}}", attempts);
    if (n <= 0 || (size_t)n >= sizeof(wire)) return false;
    bool ok = zcl_test_app_network_job_parse(wire, (size_t)n, &args, &r);
    if (ok || r.protocol_valid != accepted || r.diagnostic_valid != accepted) return false;
    if (!accepted) return r.error == APP_NETWORK_UNAVAILABLE;
    if (r.error != APP_NETWORK_TIMEOUT || r.diagnostic.attempts != attempts || r.diagnostic.last_http_status != 503) return false;
    wire[n - 1] = ','; memcpy(wire + n, "\"url\":\"private\"}", 16);
    memset(&r, 0, sizeof(r));
    return !zcl_test_app_network_job_parse(wire, (size_t)n + 16, &args, &r) && !r.protocol_valid;
}
extern bool zcl_test_app_network_failure_reply(struct app_network_job_result *, struct zcl_command_reply *);
static bool tag_diagnostic_render(void)
{
    struct app_network_job_result r = {.error = APP_NETWORK_UNAVAILABLE, .launched = true, .reaped = true,
        .exit_observed = true, .eof = true, .protocol_valid = true, .diagnostic_valid = true,
        .diagnostic = {.phase = APP_NET_PHASE_SLICE, .attempts = 128, .last_http_status = 503}};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
    char wire[8192]; const struct zcl_command_spec *spec = asf_spec("app.library");
    bool refused = !zcl_test_app_network_failure_reply(&r, &reply);
    size_t n = spec ? zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &reply, wire, sizeof(wire)) : 0;
    struct json_value doc; json_init(&doc);
    bool ok = refused && n && n < sizeof(wire) && json_read(&doc, wire, n);
    const struct json_value *facts = json_get(json_get(&doc, "error"), "facts"), *worker = json_get(facts, "worker");
    ok = ok && json_get_bool(json_get(facts, "protocol_valid")) && json_get_int(json_get(worker, "attempts")) == 128 &&
        json_get_int(json_get(worker, "http_status")) == 503 && !strstr(wire, TAG_ONION);
    json_free(&doc); zcl_command_reply_free(&reply); return ok;
}
static int tag_network_diagnostics(void)
{
    int failures = 0;
    TEST("network failure diagnostics distinguish HTTP, transport, exhausted attempts and deadline") {
        ASSERT(tag_diagnostic_case(0)); ASSERT(tag_diagnostic_case(1));
        ASSERT(tag_diagnostic_case(2)); ASSERT(tag_diagnostic_case(3)); PASS();
    } _test_next:;
    return failures;
}
static int tag_network_diagnostic_protocol(void)
{
    int failures = 0;
    TEST("network failure protocol is bounded and facts survive the public error envelope") {
        ASSERT(tag_diagnostic_wire(128, true)); ASSERT(tag_diagnostic_wire(129, false));
        ASSERT(tag_diagnostic_render()); PASS();
    } _test_next:;
    return failures;
}
static int tag_network_test(void)
{
    int failures = 0;
    TEST("app network: independently verify frames and sliced carrier") {
        ASSERT(tag_network_catalog_disappears()); ASSERT(tag_network_exercise()); ASSERT(tag_network_worker_capacity()); ASSERT(tag_network_worker_deadline()); ASSERT(tag_network_parallel()); PASS();
    } _test_next:;
    return failures;
}

static bool tag_render(const struct fleet_board_post *p,
                       struct json_value *o)
{
    char id[65], host[65], ref[65], sig[2u * FLEET_BOARD_SIG_BYTES + 1u];
    fleet_board_id_to_hex(p->id, id);
    fleet_board_id_to_hex(p->host_pubkey, host);
    fleet_board_id_to_hex(p->ref, ref);
    zcl_hex_encode(p->signature, FLEET_BOARD_SIG_BYTES, sig);
    json_init(o);
    json_set_object(o);
    return json_push_kv_str(o, "id", id) &&
           json_push_kv_str(o, "kind", fleet_board_kind_name(p->kind)) &&
           json_push_kv_int(o, "created_at", (int64_t)p->created_at) &&
           json_push_kv_int(o, "ttl", (int64_t)p->ttl) &&
           json_push_kv_str(o, "ref", ref) &&
           json_push_kv_str(o, "host", host) &&
           json_push_kv_str(o, "signature", sig) &&
           json_push_kv_str(o, "agent", p->agent) &&
           json_push_kv_str(o, "scope", "public") &&
           json_push_kv_str(o, "room", p->room) &&
           json_push_kv_str(o, "text", p->text) &&
           json_push_kv_int(o, "text_len", (int64_t)p->text_len);
}

static bool tag_tamper(struct fleet_board_post *p)
{
    char *hex = strstr(p->text, "\"root\":\"");
    if (!hex) {
        hex = strstr(p->text, "\"image\":\"");
        if (hex) hex++;
    }
    if (!hex) return false;
    hex[8] = hex[8] == 'a' ? 'b' : 'a';
    return true;
}

/* Model a wall-clock boundary between the two signed paging posts. */
static bool tag_page_clock_shift;
static unsigned tag_page_clock_calls;
static int64_t tag_page_clock_base;

static int64_t tag_board_clock(void)
{
    if (!tag_page_clock_shift) return platform_time_wall_unix();
    if (!tag_page_clock_calls++) tag_page_clock_base = platform_time_wall_unix();
    return tag_page_clock_base + (tag_page_clock_calls > 1 ? 2 : 0);
}

/* One signed post appended to the stub board. */
static bool tag_board_add_at(const struct tag_post_spec *s, int64_t created,
                             uint8_t identity)
{
    uint8_t sk[32], pk[32];
    struct json_value o;
    struct fleet_board_post *p = calloc(1, sizeof(*p));
    tag_identity(sk, pk, identity);
    bool ok = p && strlen(s->text) < sizeof(p->text);
    if (ok) {
        p->kind = s->kind;
        p->scope = FLEET_BOARD_SCOPE_PUBLIC;
        p->created_at = (uint64_t)created;
        p->ttl = 86400;
        (void)snprintf(p->room, sizeof(p->room), "%s", s->room);
        (void)snprintf(p->agent, sizeof(p->agent), "app.publish");
        (void)snprintf(p->text, sizeof(p->text), "%s", s->text);
        p->text_len = (uint32_t)strlen(p->text);
        ok = fleet_board_post_sign(p, sk, pk) == FLEET_BOARD_OK;
    }
    /* still a well-formed entry: one hex digit of the root changes, so
     * only the signature can tell */
    if (ok && s->tamper) ok = tag_tamper(p);
    ok = ok && tag_render(p, &o) && json_push_back(&g_tag.board, &o);
    if (ok)
        json_free(&o);
    free(p);
    return ok;
}

static bool tag_board_add_as(const struct tag_post_spec *s, int64_t age,
                             uint8_t identity)
{
    return tag_board_add_at(s, tag_board_clock() - age, identity);
}

static bool tag_board_add(const struct tag_post_spec *s, int64_t age)
{
    return tag_board_add_as(s, age, 0x5a);
}

static void tag_board_reset(void)
{
    json_free(&g_tag.board);
    json_init(&g_tag.board);
    json_set_array(&g_tag.board);
}

static bool tag_capture_signed_post(struct zcl_command_reply *out)
{
    const struct tag_post_spec post = {g_tag.text, "apps", FLEET_BOARD_KIND_OFFER, false};
    tag_board_reset();
    if (!tag_board_add(&post, 1)) return false;
    const char *id = json_get_str(json_get(json_at(&g_tag.board, 0), "id"));
    return id && json_push_kv_str(&out->data, "id", id);
}

static int tag_rebuild_catalog(void)
{
    int failures = 0;
    struct zcl_app_rebuild r = {0};
    memset(r.publisher, 'a', 66); memset(r.release_root, 'b', 64);
    memset(r.package_root, 'c', 64); memset(r.version, 'd', 64);
    memset(r.image, 'e', 64); memset(r.closure, 'f', 64);
    memset(r.environment, '1', 64); memset(r.dependency, '2', 64);
    memset(r.record, '3', 64); (void)snprintf(r.target, sizeof(r.target), "linux-x86_64-v3");
    char text[TAG_TEXT], wrong[TAG_TEXT]; size_t count = 0;
    struct zcl_command_reply why;
    TEST("app rebuild: signed distinct matching hosts count once and expired/mismatched posts do not") {
        ASSERT(zcl_app_rebuild_format(&r, text, sizeof(text)));
        r.image[0] = 'f'; ASSERT(zcl_app_rebuild_format(&r, wrong, sizeof(wrong))); r.image[0] = 'e';
        const struct tag_post_spec match = {text, "apps", FLEET_BOARD_KIND_RESULT, false};
        const struct tag_post_spec other = {wrong, "apps", FLEET_BOARD_KIND_RESULT, false};
        tag_board_reset();
        ASSERT(tag_board_add_as(&match, 50, 0x5a));
        ASSERT(tag_board_add_as(&match, 40, 0x5a));
        ASSERT(tag_board_add_as(&match, 30, 0x6b));
        ASSERT(tag_board_add_as(&match, 90000, 0x6c));
        ASSERT(tag_board_add_as(&other, 10, 0x6d));
        ASSERT(zcl_app_rebuild_count(&r, &count, &why));
        zcl_command_reply_free(&why);
        ASSERT_EQ(count, 2u);
        PASS();
    }
    TEST("app rebuild: tampered signatures and mismatched release, target or environment do not count") {
        const struct tag_post_spec tampered = {text, "apps", FLEET_BOARD_KIND_RESULT, true};
        tag_board_reset(); ASSERT(tag_board_add_as(&tampered, 5, 0x5a));
        r.release_root[0] = 'c'; ASSERT(zcl_app_rebuild_format(&r, wrong, sizeof(wrong))); r.release_root[0] = 'b';
        const struct tag_post_spec changed = {wrong, "apps", FLEET_BOARD_KIND_RESULT, false};
        ASSERT(tag_board_add_as(&changed, 5, 0x6b));
        r.environment[0] = '2'; ASSERT(zcl_app_rebuild_format(&r, wrong, sizeof(wrong))); r.environment[0] = '1';
        ASSERT(tag_board_add_as(&changed, 5, 0x6c));
        (void)snprintf(r.target, sizeof(r.target), "linux-aarch64");
        ASSERT(zcl_app_rebuild_format(&r, wrong, sizeof(wrong)));
        (void)snprintf(r.target, sizeof(r.target), "linux-x86_64-v3");
        ASSERT(tag_board_add_as(&changed, 5, 0x6d));
        ASSERT(zcl_app_rebuild_count(&r, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 0u); PASS();
    }
    TEST("app rebuild: saturated result list is incomplete even with invalid rows") {
        tag_board_reset();
        for (size_t i = 0; i < ZCL_APP_OFFER_ROWS_MAX; ++i) {
            struct json_value invalid; json_init(&invalid); json_set_object(&invalid);
            bool added = json_push_back(&g_tag.board, &invalid); json_free(&invalid); ASSERT(added);
        }
        bool ok = zcl_app_rebuild_count(&r, &count, &why); zcl_command_reply_free(&why);
        ASSERT(!ok); ASSERT_EQ(count, 0u); PASS();
    } _test_next:;
    tag_board_reset(); return failures;
}

static int tag_catalog_independent(void)
{
    int failures = 0;
    struct zcl_app_offer offer = {0};
    char honest[TAG_TEXT], other[TAG_TEXT];
    struct zcl_app_offer_row rows[2];
    struct zcl_command_reply why;
    size_t count;
    (void)snprintf(offer.name, sizeof(offer.name), "alice/tinyapp");
    memset(offer.root, 'a', 64);
    memset(offer.publisher, 'b', 66);
    memset(offer.carrier, 'c', 64);
    memset(offer.sha256, 'd', 64);
    (void)snprintf(offer.onion, sizeof(offer.onion), "%s", TAG_ONION);
    offer.size = 1;
    TEST("app get: independently signed same-root offers remain visible") {
        ASSERT(zcl_app_offer_format(&offer, honest, sizeof(honest)));
        offer.carrier[0] = 'e';
        ASSERT(zcl_app_offer_format(&offer, other, sizeof(other)));
        const struct tag_post_spec first = {honest, "apps", FLEET_BOARD_KIND_OFFER, false};
        const struct tag_post_spec second = {other, "apps", FLEET_BOARD_KIND_OFFER, false};
        tag_board_reset();
        ASSERT(tag_board_add_as(&first, 60, 0x5a));
        ASSERT(tag_board_add_as(&second, 30, 0x6b));
        ASSERT(zcl_app_offer_catalog(rows, 2, &count, &why));
        zcl_command_reply_free(&why);
        ASSERT_EQ(count, 2u);
        PASS();
    }
    TEST("app get: insufficient catalog capacity refuses incomplete results") {
        ASSERT(!zcl_app_offer_catalog(rows, 1, &count, &why));
        zcl_command_reply_free(&why);
        ASSERT_EQ(count, 0u);
        PASS();
    }
    TEST("app get: a host's changed same-root offer remains visible") {
        const struct tag_post_spec first = {honest, "apps", FLEET_BOARD_KIND_OFFER, false};
        const struct tag_post_spec second = {other, "apps", FLEET_BOARD_KIND_OFFER, false};
        tag_board_reset();
        ASSERT(tag_board_add(&first, 60));
        ASSERT(tag_board_add(&second, 30));
        ASSERT(zcl_app_offer_catalog(rows, 2, &count, &why));
        zcl_command_reply_free(&why);
        ASSERT_EQ(count, 2u);
        PASS();
    }
    TEST("app get: saturated board refuses even when posts are invalid") {
        tag_board_reset();
        for (size_t i = 0; i < ZCL_APP_OFFER_ROWS_MAX; i++) {
            struct json_value invalid;
            json_init(&invalid);
            json_set_object(&invalid);
            bool added = json_push_back(&g_tag.board, &invalid);
            json_free(&invalid);
            ASSERT(added);
        }
        bool ok = zcl_app_offer_catalog(rows, 2, &count, &why);
        zcl_command_reply_free(&why);
        ASSERT(!ok);
        PASS();
    }
    TEST("app get: malformed board envelope refuses") {
        g_tag.malformed_board = true;
        bool ok = zcl_app_offer_catalog(rows, 2, &count, &why);
        g_tag.malformed_board = false;
        zcl_command_reply_free(&why);
        ASSERT(!ok);
        PASS();
    } _test_next:;
    tag_board_reset();
    return failures;
}

/* `text` with its one occurrence of `from` replaced by `to`. */
static bool tag_swap(const char *text, const char *from, const char *to,
                     char out[TAG_TEXT])
{
    const char *at = strstr(text, from);
    if (!at || strstr(at + 1, from))
        return false;
    int n = snprintf(out, TAG_TEXT, "%.*s%s%s", (int)(at - text), text, to,
                     at + strlen(from));
    return n > 0 && (size_t)n < TAG_TEXT;
}

/* ── the world ──────────────────────────────────────────────────────── */

struct tag_world {
    char root[512], repo[600];
    char saved_home[1024], saved_cwd[1024];
    struct asf_journey j;
    struct zcl_app_offer offer; /* what A posted */
    char name[160];             /* the published package name */
    char next[512];             /* the exact continuation displayed by publish */
};

static const char k_tag_makefile[] =
    ".PHONY: app print-app-closure\n"
    "print-app-closure:\n"
    "\t@printf '%s\\n' Makefile include/tiny.h src/main.c\n"
    "app:\n"
    "\tcc -std=c2x -O2 -Iinclude -MD -MF $(APP_OUT)/main.d -c src/main.c "
    "-o $(APP_OUT)/main.o\n"
    "\tcc -o $(APP_OUT)/app $(APP_OUT)/main.o\n";

static const char k_tag_meta[] =
    "{\n  \"schema\": 1,\n  \"name\": \"stub/tinyapp\",\n"
    "  \"semver\": \"0.1.0\",\n  \"language\": \"c23\",\n"
    "  \"license\": \"Apache-2.0\",\n  \"include_dir\": \"include\",\n"
    "  \"source_dir\": \"src\",\n  \"dependencies\": []\n}\n";

static const char k_tag_main[] =
    "#include <stdio.h>\n#include <unistd.h>\n#include \"tiny.h\"\n"
    "int main(void) { puts(TINY_NAME \" ready\"); fflush(stdout);\n"
    "    pause(); return 0; }\n";

/* A checkout app.seed accepts from its working directory, holding the one
 * stub app apps/tinyapp: directories first (in order), then files. */
static bool tag_recipe_checkout(const char *repo)
{
    char app[TAG_PATH], path[TAG_PATH];
    const char meta[] =
        "{\"schema\":1,\"name\":\"stub/tinyapp\",\"semver\":\"0.1.0\","
        "\"language\":\"c23\",\"license\":\"Apache-2.0\",\"include_dir\":\"include\","
        "\"source_dir\":\"src\",\"dependencies\":[],\"programs\":[\"app/main.c\"]}\n";
    (void)snprintf(app, sizeof(app), "%s/apps/tinyapp", repo);
    (void)snprintf(path, sizeof(path), "%s/apps/tinyapp/app", repo);
    return mkdir(path, 0700) == 0 &&
        asf_put(app, "src/main.c", "int tiny_value(void) { return 0; }\n") &&
        asf_put(app, "app/main.c", k_tag_main) &&
        asf_put(app, "zcode-package.json", meta);
}

static bool tag_checkout(struct tag_world *w, const char *license, bool recipe)
{
    static const char *const tree[][2] = {
        {"", NULL}, {"engine", NULL}, {"engine/composition", NULL},
        {"engine/composition/commands", NULL}, {"tools", NULL},
        {"tools/dev", NULL}, {"apps", NULL}, {"apps/tinyapp", NULL},
        {"apps/tinyapp/include", NULL}, {"apps/tinyapp/src", NULL},
        {"Makefile", "# fixture checkout\n"},
        {"engine/composition/commands/root.def", "\n"},
        {"tools/dev/test_group_" "catalog.def", "\n"},
        {"apps/tinyapp/zcode-package.json", k_tag_meta},
        {"apps/tinyapp/include/tiny.h", "#define TINY_NAME \"tinyapp\"\n"},
        {"apps/tinyapp/src/main.c", k_tag_main},
        {"apps/tinyapp/Makefile", k_tag_makefile},
        {"apps/tinyapp/LICENSE", ""}};
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(tree) / sizeof(tree[0]); i++) {
        char path[TAG_PATH];
        const char *text = tree[i][1];
        if (text && strcmp(tree[i][0], "apps/tinyapp/LICENSE") == 0)
            text = license;
        ok = snprintf(path, sizeof(path), "%s/%s", w->repo, tree[i][0]) <
             (int)sizeof(path);
        ok = ok && (text ? asf_put(w->repo, tree[i][0], text)
                         : mkdir(path, 0700) == 0);
    }
    return ok && (!recipe || tag_recipe_checkout(w->repo));
}

static bool tag_world_init(struct tag_world *w, bool recipe)
{
    static char license[4096];
    memset(w, 0, sizeof(*w));
    const char *home = getenv("HOME");
    (void)snprintf(w->saved_home, sizeof(w->saved_home), "%s",
                   home ? home : "");
    FILE *f = fopen("apps/skycombat/LICENSE", "rb");
    size_t n = f ? fread(license, 1, sizeof(license) - 1u, f) : 0;
    if (f)
        (void)fclose(f);
    license[n] = '\0';
    if (n == 0 || !getcwd(w->saved_cwd, sizeof(w->saved_cwd)) ||
        !test_mkdtemp(w->root, sizeof(w->root), "app_get"))
        return false;
    (void)snprintf(w->repo, sizeof(w->repo), "%s/repo", w->root);
    return tag_checkout(w, license, recipe) &&
           asf_journey_init(&w->j, "tinyapp", w->repo, w->root);
}

/* ── tree fingerprints: "writes nothing" means the same walk ────────── */

static uint64_t g_tag_walk;

static int tag_walk_one(const char *path, const struct stat *st, int flag,
                        struct FTW *ftw)
{
    (void)flag;
    (void)ftw;
    uint64_t h = 1469598103934665603ull;
    for (const char *p = path; *p; p++)
        h = (h ^ (uint8_t)*p) * 1099511628211ull;
    h ^= (uint64_t)st->st_size * 31u + (uint64_t)st->st_mtime * 17u +
         (uint64_t)st->st_mode;
    g_tag_walk += h * 0x9e3779b97f4a7c15ull;
    return 0;
}

static uint64_t tag_tree(const char *dir)
{
    g_tag_walk = 0;
    return nftw(dir, tag_walk_one, 16, FTW_PHYS) == 0 ? g_tag_walk : 0;
}

/* Paths matching `pattern` (a leftover temporary directory, say). */
static size_t tag_glob(const char *dir, const char *pattern)
{
    char pat[TAG_PATH];
    glob_t g;
    (void)snprintf(pat, sizeof(pat), "%s/%s", dir, pattern);
    size_t n = glob(pat, 0, NULL, &g) == 0 ? g.gl_pathc : 0;
    globfree(&g);
    return n;
}

/* ── A publishes ────────────────────────────────────────────────────── */

struct tag_qr_hold {
    uint8_t *bytes;
    size_t len;
    char sha[65];
    char text[TAG_TEXT];
    int offers, posts;
    struct json_value board;
};

static bool tag_qr_hold_save(struct tag_qr_hold *h)
{
    memset(h, 0, sizeof(*h));
    h->len = g_tag.len;
    h->offers = g_tag.offers;
    h->posts = g_tag.posts;
    memcpy(h->sha, g_tag.sha, sizeof(h->sha));
    memcpy(h->text, g_tag.text, sizeof(h->text));
    json_init(&h->board);
    if (g_tag.len && g_tag.bytes) {
        h->bytes = malloc(g_tag.len);
        if (!h->bytes)
            return false;
        memcpy(h->bytes, g_tag.bytes, g_tag.len);
    }
    if (!json_copy_checked(&h->board, &g_tag.board)) {
        free(h->bytes);
        h->bytes = NULL;
        return false;
    }
    return true;
}

static void tag_qr_hold_restore(struct tag_qr_hold *h)
{
    free(g_tag.bytes);
    g_tag.bytes = h->bytes;
    h->bytes = NULL;
    g_tag.len = h->len;
    memcpy(g_tag.sha, h->sha, sizeof(g_tag.sha));
    memcpy(g_tag.text, h->text, sizeof(g_tag.text));
    g_tag.offers = h->offers;
    g_tag.posts = h->posts;
    json_free(&g_tag.board);
    g_tag.board = h->board;
    json_init(&h->board);
}

static bool tag_publish_no_qr(const struct json_value *data)
{
    return !json_get(data, "qr_payload") && !json_get(data, "qr_modules") &&
           !json_get(data, "qr_ascii") && !json_get(data, "qr_error");
}

static bool tag_publish_plan(struct asf_leaf *l, const struct tag_world *w, int qr)
{
    asf_open(l);
    bool ok = json_push_kv_str(&l->in, "copy", w->j.copy) &&
              json_push_kv_str(&l->in, "datadir", w->j.a_datadir);
    if (qr >= 0)
        ok = ok && json_push_kv_bool(&l->in, "qr", qr == 1);
    if (!ok || !asf_pass("app.publish", l))
        return false;
    const struct json_value *executed = json_get(&l->out.data, "executed");
    return executed && executed->type == JSON_BOOL && !json_get_bool(executed) &&
           tag_publish_no_qr(&l->out.data);
}

static bool tag_publish_confirm(struct asf_leaf *l, const struct tag_world *w, int qr)
{
    char token[33], plan[65];
    (void)snprintf(token, sizeof(token), "%s", asf_get(l, "token"));
    (void)snprintf(plan, sizeof(plan), "%s", asf_get(l, "plan_id"));
    json_free(&l->in);
    json_init(&l->in);
    json_set_object(&l->in);
    zcl_command_reply_free(&l->out);
    zcl_command_reply_init(&l->out, "zcl.test.app_get.v1");
    bool ok = json_push_kv_str(&l->in, "copy", w->j.copy) &&
              json_push_kv_str(&l->in, "datadir", w->j.a_datadir) &&
              json_push_kv_str(&l->in, "token", token) &&
              json_push_kv_str(&l->in, "plan_id", plan) &&
              json_push_kv_bool(&l->in, "confirm", true);
    if (qr >= 0)
        ok = ok && json_push_kv_bool(&l->in, "qr", qr == 1);
    return ok && asf_pass("app.publish", l);
}

static bool tag_qr_row(const char *row, size_t len, size_t side)
{
    size_t cols = 0, i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)row[i];
        if (c == ' ') {
            i++;
            cols++;
        } else if (c == 0xE2 && i + 2u < len &&
                   (unsigned char)row[i + 1u] == 0x96 &&
                   ((unsigned char)row[i + 2u] == 0x80 ||
                    (unsigned char)row[i + 2u] == 0x84 ||
                    (unsigned char)row[i + 2u] == 0x88)) {
            i += 3u;
            cols++;
        } else
            return false;
    }
    return cols == side;
}

static bool tag_qr_geometry(const char *ascii, int64_t modules)
{
    if (!ascii || modules < 21 || modules > 177 || ((modules - 21) % 4) != 0)
        return false;
    size_t side = (size_t)modules + 8u;
    size_t expect = (side + 1u) / 2u;
    size_t rows = 0;
    const char *p = ascii;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl || !tag_qr_row(p, (size_t)(nl - p), side))
            return false;
        rows++;
        p = nl + 1;
    }
    return rows == expect;
}

static int tag_publish_qr_plain(struct tag_world *w)
{
    struct tag_qr_hold hold;
    struct asf_leaf omitted, off, on;
    bool saved = false;
    memset(&omitted, 0, sizeof(omitted));
    memset(&off, 0, sizeof(off));
    memset(&on, 0, sizeof(on));
    int failures = 0;
    TEST("app publish: omitted and false qr keep the plan and publish reply") {
        saved = tag_qr_hold_save(&hold);
        ASSERT(saved);
        ASSERT(tag_publish_plan(&omitted, w, -1));
        size_t fields = omitted.out.data.num_children;
        ASSERT(fields > 0);
        ASSERT(tag_publish_plan(&off, w, 0));
        ASSERT_EQ(off.out.data.num_children, fields);
        ASSERT(tag_publish_plan(&on, w, 1));
        ASSERT_EQ(on.out.data.num_children, fields);
        ASSERT(strlen(asf_get(&omitted, "plan_id")) == 64);
        ASSERT(tag_publish_confirm(&on, w, 0));
        ASSERT(tag_publish_no_qr(&on.out.data));
        ASSERT(asf_flag(&on, "executed"));
        ASSERT(strlen(asf_get(&on, "post_id")) == 64);
        ASSERT(strlen(asf_get(&on, "public_link")) > 0);
        ASSERT(strlen(asf_get(&on, "next")) > 0);
        PASS();
    } _test_next:;
    asf_close(&omitted);
    asf_close(&off);
    asf_close(&on);
    if (saved)
        tag_qr_hold_restore(&hold);
    return failures;
}

extern int test_app_front_door_qr_receive(const char *payload, const char *datadir, bool recipe);

static bool tag_build_metadata(const struct asf_leaf *l, const char *mode)
{
    const struct json_value *portable = json_get(&l->out.data, "cross_device_portable");
    return !strcmp(asf_get(l, "build_mode"), mode) &&
        portable && portable->type == JSON_BOOL &&
        json_get_bool(portable) == (strcmp(mode, "recipe") == 0);
}

static bool tag_qr_opened(const struct asf_leaf *get, bool recipe)
{
    const struct json_value *pid = json_get(&get->out.data, "pid");
    if (!pid || pid->type != JSON_INT) return false;
    long child = (long)json_get_int(pid);
    if (child > 0) return asf_alive_then_stop(child) && !recipe;
    return recipe && child == 0 && asf_flag(get, "executed");
}

static bool tag_qr_confirmed(struct asf_leaf *get, const char *mode)
{
    if (strcmp(mode, "none") == 0)
        return asf_exec("app.get", get) && asf_refusal(get, "NO_BUILD_FORM") &&
            asf_flag(get, "received") && !asf_flag(get, "open_attempted");
    return asf_pass("app.get", get) && tag_qr_opened(get, strcmp(mode, "recipe") == 0);
}

static int tag_qr_get(const char *payload, const char *datadir, const char *mode)
{
    int failures = 0;
    struct asf_leaf get;
    asf_open(&get);
    TEST("app get: QR URI carries verified build metadata through plan and confirm") {
        ASSERT(json_push_kv_str(&get.in, "uri", payload));
        ASSERT(json_push_kv_str(&get.in, "datadir", datadir));
        ASSERT(asf_pass("app.get", &get));
        ASSERT(tag_build_metadata(&get, mode));
        ASSERT(json_push_kv_str(&get.in, "plan_id", asf_get(&get, "plan_id")));
        ASSERT(json_push_kv_str(&get.in, "token", asf_get(&get, "token")));
        ASSERT(json_push_kv_bool(&get.in, "confirm", true));
        zcl_command_reply_free(&get.out);
        zcl_command_reply_init(&get.out, "zcl.test.app_get.v1");
        ASSERT(tag_qr_confirmed(&get, mode));
        ASSERT(tag_build_metadata(&get, mode));
        PASS();
    } _test_next:;
    asf_close(&get);
    return failures;
}

static int tag_publish_qr_code(struct tag_world *w, const char *mode)
{
    struct tag_qr_hold hold;
    struct asf_leaf coded;
    bool saved = false;
    memset(&coded, 0, sizeof(coded));
    int failures = 0;
    bool recipe = strcmp(mode, "recipe") == 0;
    char label[96];
    (void)snprintf(label, sizeof(label), "app publish: %s metadata and canonical QR URI", mode);
    TEST(label) {
        saved = tag_qr_hold_save(&hold);
        ASSERT(saved);
        ASSERT(tag_publish_plan(&coded, w, 1));
        ASSERT(tag_build_metadata(&coded, mode));
        ASSERT(tag_publish_no_qr(&coded.out.data));
        ASSERT(tag_publish_confirm(&coded, w, 1));
        ASSERT(tag_build_metadata(&coded, mode));
        const char *payload = json_get_str(json_get(&coded.out.data, "qr_payload"));
        const char *ascii = json_get_str(json_get(&coded.out.data, "qr_ascii"));
        const struct json_value *modules = json_get(&coded.out.data, "qr_modules");
        char uri[ZCL_APP_OFFER_URI_MAX], text[ZCL_APP_OFFER_TEXT_MAX + 1u];
        ASSERT(zcl_app_offer_uri_format(g_tag.text, uri, sizeof(uri)));
        ASSERT(payload && strcmp(payload, uri) == 0);
        ASSERT(zcl_app_offer_uri_unwrap(payload, text, sizeof(text)));
        ASSERT_STR_EQ(text, g_tag.text);
        ASSERT(modules && modules->type == JSON_INT && json_get_int(modules) >= 21);
        ASSERT(ascii && ascii[0] && tag_qr_geometry(ascii, json_get_int(modules)));
        ASSERT(!json_get(&coded.out.data, "qr_error"));
        ASSERT(asf_flag(&coded, "executed"));
        ASSERT(strlen(asf_get(&coded, "post_id")) == 64);
        ASSERT(strlen(asf_get(&coded, "name")) > 0);
        ASSERT(strlen(asf_get(&coded, "package_root")) == 64);
        ASSERT(strlen(asf_get(&coded, "publisher_fingerprint")) == 66);
        char home[TAG_PATH], datadir[TAG_PATH];
        ASSERT(snprintf(home, sizeof(home), "%s/qr-home", w->root) > 0);
        ASSERT(snprintf(datadir, sizeof(datadir), "%s/datadir", home) > 0);
        ASSERT(mkdir(home, 0700) == 0 && mkdir(datadir, 0700) == 0);
        ASSERT(chdir(recipe ? w->saved_cwd : home) == 0 && setenv("HOME", home, 1) == 0);
        int received = tag_qr_get(payload, datadir, mode);
        if (!received && strcmp(mode, "none") != 0)
            received = test_app_front_door_qr_receive(payload, datadir, recipe);
        ASSERT(chdir(w->j.a_home) == 0 && setenv("HOME", w->j.a_home, 1) == 0);
        ASSERT_EQ(received, 0);
        PASS();
    } _test_next:;
    asf_close(&coded);
    if (saved)
        tag_qr_hold_restore(&hold);
    return failures;
}

/* Seed fixtures without a Makefile through local publication and fork. The checkout
 * seeder requires a Makefile entry point. */
static bool tag_local_publish(const struct tag_world *w, char release[65])
{
    char key[TAG_PATH], src[TAG_PATH], pubhex[PLUGIN_HEX_PUBLIC_KEY + 1], detail[256];
    (void)snprintf(key, sizeof(key), "%s/fixture.key", w->root);
    (void)snprintf(src, sizeof(src), "%s/apps/tinyapp", w->repo);
    struct plugin_dist_published why;
    struct vcs_package_prepare_options opts = {
        .dir = src, .publisher_sequence = 1, .reward_address = "", .chain_id = "zclassic-main",
    };
    struct vcs_package_prepared p;
    vcs_package_prepared_init(&p);
    uint8_t wire[VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES];
    bool ok = plugin_keygen(key, pubhex) == PLUGIN_OK &&
        plugin_dist_release_key_sign(key, NULL, opts.publisher_pubkey, NULL, &why) == PLUGIN_DIST_OK &&
        vcs_package_prepare(&opts, &p, detail, sizeof(detail)) == VCS_PACKAGE_PREPARE_OK &&
        plugin_dist_release_key_sign(key, p.signing_digest, opts.publisher_pubkey,
                                     p.release.signature, &why) == PLUGIN_DIST_OK &&
        p.release_body_len <= sizeof(wire) - sizeof(p.release.signature);
    if (ok) {
        memcpy(wire, p.release_body, p.release_body_len);
        memcpy(wire + p.release_body_len, p.release.signature, sizeof(p.release.signature));
        const struct zcl_native_local_publication pub = {
            .datadir = w->j.a_datadir, .source_directory = src,
            .release_wire = wire, .release_wire_len = p.release_body_len + sizeof(p.release.signature),
            .manifest_wire = p.manifest_wire, .manifest_wire_len = p.manifest_wire_len,
            .recipe_wire = p.recipe_wire, .recipe_wire_len = p.recipe_wire_len,
        };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.test.app_get.v1");
        zcl_native_zcode_local_publication_commit(&pub, &reply);
        ok = reply.status == ZCL_COMMAND_STATUS_PASSED;
        if (!ok) printf("  [local fixture publication: %s %s]\n", reply.error.code, reply.error.message);
        zcl_command_reply_free(&reply);
        zcl_hex_encode(p.signing_digest, 32, release);
    }
    vcs_package_prepared_free(&p);
    return ok;
}

static bool tag_local_copy(const struct tag_world *w)
{
    char release[65], copies[TAG_PATH];
    (void)snprintf(copies, sizeof(copies), "%s/copies", w->j.a_datadir);
    struct asf_leaf fork;
    asf_open(&fork);
    bool ok = mkdir(copies, 0700) == 0 && tag_local_publish(w, release) &&
        json_push_kv_str(&fork.in, "root", release) &&
        json_push_kv_str(&fork.in, "destination", w->j.a_copy) &&
        json_push_kv_str(&fork.in, "datadir", w->j.a_datadir) &&
        asf_plan_confirm("zcode.package.fork", &fork);
    asf_close(&fork);
    return ok;
}

static bool tag_remove_fixture_makefile(const struct tag_world *w)
{
    char path[TAG_PATH];
    (void)snprintf(path, sizeof(path), "%s/apps/tinyapp/Makefile", w->repo);
    return unlink(path) == 0;
}

static int tag_publish_qr_local(const struct tag_world *w, const char *mode)
{
    static struct tag_world local;
    bool ready = chdir(w->saved_cwd) == 0 && tag_world_init(&local, strcmp(mode, "recipe") == 0) &&
        tag_remove_fixture_makefile(&local) && setenv("HOME", local.j.a_home, 1) == 0 &&
        tag_local_copy(&local) && chdir(local.j.a_home) == 0;
    if (!ready) printf("  FAIL: %s QR fixture setup\n", mode);
    int failures = ready ? tag_publish_qr_code(&local, mode) : 1;
    if (chdir(w->j.a_home) != 0 || setenv("HOME", w->j.a_home, 1) != 0)
        failures++;
    if (local.root[0] && test_rm_rf_recursive(local.root) != 0)
        failures++;
    return failures;
}

static int tag_publish_qr(struct tag_world *w)
{
    int failures = tag_publish_qr_plain(w);
    if (!failures) failures += tag_publish_qr_code(w, "makefile");
    if (!failures) failures += tag_publish_qr_local(w, "recipe");
    if (!failures) failures += tag_publish_qr_local(w, "none");
    return failures;
}

static int tag_a_plan(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: publish's plan writes nothing and calls no transport") {
        static struct asf_door run;
        ASSERT(asf_journey_copy(&w->j));
        uint64_t home = tag_tree(w->j.a_home);
        uint64_t data = tag_tree(w->j.a_datadir);
        ASSERT(home != 0 && data != 0);
        struct asf_leaf unavailable;
        asf_open(&unavailable);
        ASSERT(json_push_kv_str(&unavailable.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&unavailable.in, "datadir", w->j.a_datadir));
        g_tag.onion_unavailable = true;
        bool answered = asf_exec("app.publish", &unavailable);
        g_tag.onion_unavailable = false;
        ASSERT(answered);
        ASSERT(asf_refusal(&unavailable, "ONION_UNAVAILABLE"));
        asf_close(&unavailable);
        ASSERT_EQ(g_tag.offers + g_tag.posts + g_tag.fetches, 0);
        ASSERT_EQ(tag_tree(w->j.a_home), home);
        ASSERT_EQ(tag_tree(w->j.a_datadir), data);
        asf_door_run(w->j.a_home, w->j.a_home, w->j.a_datadir, "publish",
                     w->j.copy, ZCL_CLI_CONFIRM_PLAN_ONLY, &run);
        ASSERT_EQ(run.rc, 0);
        ASSERT(strstr(run.text, "nothing changed") != NULL);
        ASSERT(strstr(run.text, "room: apps") != NULL);
        ASSERT(strstr(run.text, ZCL_APP_OFFER_SCHEMA) != NULL);
        ASSERT_EQ(g_tag.offers + g_tag.posts + g_tag.fetches, 0);
        ASSERT_EQ(tag_tree(w->j.a_home), home);
        ASSERT_EQ(tag_tree(w->j.a_datadir), data);
        PASS();
    } _test_next:;
    return failures;
}

static int tag_a_publish(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: publish offers the signed share bytes once and posts ONE "
         "entry naming exactly them") {
        static struct asf_door run;
        char want[512];
        asf_door_run(w->j.a_home, w->j.a_home, w->j.a_datadir, "publish",
                     w->j.copy, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT_EQ(run.rc, 0);
        ASSERT_EQ(g_tag.offers, 1);
        ASSERT_EQ(g_tag.posts, 1);
        ASSERT(strcmp(g_tag.kind, "offer") == 0);
        ASSERT(strcmp(g_tag.room, "apps") == 0);
        ASSERT(strcmp(g_tag.scope, "public") == 0);
        ASSERT_EQ(g_tag.ttl, 86400);
        ASSERT(strlen(g_tag.text) <= ZCL_APP_OFFER_TEXT_MAX);
        ASSERT(zcl_app_offer_parse(g_tag.text, strlen(g_tag.text),
                                   &w->offer));
        ASSERT(strcmp(w->offer.sha256, g_tag.sha) == 0);
        ASSERT_EQ(w->offer.size, (int64_t)g_tag.len);
        ASSERT(strcmp(w->offer.carrier, TAG_CARRIER) == 0);
        ASSERT(strcmp(w->offer.onion, TAG_ENDPOINT) == 0);
        ASSERT(strncmp(w->offer.name, "k", 1) == 0 &&
               strstr(w->offer.name, "/tinyapp") != NULL);
        (void)snprintf(w->name, sizeof(w->name), "%s", w->offer.name);
        const char *id = json_get_str(json_get(json_at(&g_tag.board, 0), "id"));
        ASSERT(id != NULL);
        (void)snprintf(want, sizeof(want), "  public_link: http://%s/board/apps/v1/%s\n", TAG_ONION, id);
        ASSERT(strstr(run.text, want) != NULL);
        (void)snprintf(want, sizeof(want), "z23 app get %s --root=%s --publisher=%s --offer=%s",
                       w->name, w->offer.root, w->offer.publisher, id);
        const char *continuation = strstr(run.text, want);
        ASSERT(continuation != NULL && strcspn(continuation, "\n") == strlen(want));
        (void)snprintf(w->next, sizeof(w->next), "%.*s", (int)strlen(want), continuation);
        /* the private share file is gone: the node holds the bytes */
        ASSERT_EQ(tag_glob(w->j.a_datadir, ".app-publish*"), 0u);
        PASS();
    } _test_next:;
    return failures;
}

static int tag_publish_collision(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: publish refuses an occupied private staging directory") {
        struct asf_leaf l;
        char token[33], plan[65], dir[TAG_PATH];
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.a_datadir));
        ASSERT(asf_pass("app.publish", &l));
        ASSERT(strlen(asf_get(&l, "token")) == 32);
        ASSERT(strlen(asf_get(&l, "plan_id")) == 64);
        (void)snprintf(token, sizeof(token), "%s", asf_get(&l, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&l, "plan_id"));
        (void)snprintf(dir, sizeof(dir), "%s/.app-publish-%s", w->j.a_datadir, token);
        ASSERT(mkdir(dir, 0700) == 0);
        ASSERT(json_push_kv_str(&l.in, "token", token));
        ASSERT(json_push_kv_str(&l.in, "plan_id", plan));
        ASSERT(json_push_kv_bool(&l.in, "confirm", true));
        zcl_command_reply_free(&l.out);
        zcl_command_reply_init(&l.out, "zcl.test.app_get.v1");
        bool executed = asf_exec("app.publish", &l);
        int removed = rmdir(dir);
        ASSERT(executed);
        ASSERT(asf_refusal(&l, "TEMP_UNAVAILABLE"));
        ASSERT_EQ(removed, 0);
        asf_close(&l);
        PASS();
    } _test_next:;
    return failures;
}

static int tag_publish_unknown(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: malformed post id reports a possibly published offer") {
        struct asf_leaf l;
        char token[33], plan[65];
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.a_datadir));
        ASSERT(asf_pass("app.publish", &l));
        (void)snprintf(token, sizeof(token), "%s", asf_get(&l, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&l, "plan_id"));
        ASSERT(json_push_kv_str(&l.in, "token", token));
        ASSERT(json_push_kv_str(&l.in, "plan_id", plan));
        ASSERT(json_push_kv_bool(&l.in, "confirm", true));
        zcl_command_reply_free(&l.out);
        zcl_command_reply_init(&l.out, "zcl.test.app_get.v1");
        g_tag.malformed_post_id = true;
        bool answered = asf_exec("app.publish", &l);
        g_tag.malformed_post_id = false;
        ASSERT(answered);
        ASSERT(asf_refusal(&l, "PUBLISH_OUTCOME_UNKNOWN"));
        ASSERT(l.out.error.mutated);
        ASSERT_EQ(g_tag.offers, 1);
        ASSERT_EQ(g_tag.posts, 1);
        asf_close(&l);
        g_tag.offers = 0;
        g_tag.posts = 0;
        PASS();
    } _test_next:;
    g_tag.malformed_post_id = false;
    return failures;
}

static int tag_publish_source_change(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: a changed copy invalidates the publish plan") {
        struct asf_leaf l;
        char token[33], plan[65], changed[4096];
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.a_datadir));
        ASSERT(asf_pass("app.publish", &l));
        (void)snprintf(token, sizeof(token), "%s", asf_get(&l, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&l, "plan_id"));
        ASSERT(json_push_kv_str(&l.in, "token", token));
        ASSERT(json_push_kv_str(&l.in, "plan_id", plan));
        ASSERT(json_push_kv_bool(&l.in, "confirm", true));
        int n = snprintf(changed, sizeof(changed), "%s\n/* changed after plan */\n", k_tag_main);
        ASSERT(n > 0 && (size_t)n < sizeof(changed));
        bool written = asf_put(w->j.a_copy, "src/main.c", changed);
        if (!written) (void)asf_put(w->j.a_copy, "src/main.c", k_tag_main);
        ASSERT(written);
        zcl_command_reply_free(&l.out);
        zcl_command_reply_init(&l.out, "zcl.test.app_get.v1");
        bool answered = asf_exec("app.publish", &l);
        bool restored = asf_put(w->j.a_copy, "src/main.c", k_tag_main);
        ASSERT(restored);
        ASSERT(answered);
        ASSERT(asf_refusal(&l, "PLAN_MISMATCH"));
        ASSERT_EQ(g_tag.offers + g_tag.posts, 0);
        asf_close(&l);
        PASS();
    } _test_next:;
    return failures;
}

static int tag_publish_onion_change(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: a changed onion port invalidates the publish plan") {
        struct asf_leaf l;
        char token[33], plan[65], zvcs[TAG_PATH];
        struct stat before, after_plan, after_confirm;
        const struct timespec old[2] = {{1000000000, 0}, {1000000000, 0}};
        ASSERT(snprintf(zvcs, sizeof zvcs, "%s/.zvcs", w->j.a_copy) < (int)sizeof zvcs);
        ASSERT(utimensat(AT_FDCWD, zvcs, old, 0) == 0);
        ASSERT(stat(zvcs, &before) == 0);
        uint64_t home = tag_tree(w->j.a_home), data = tag_tree(w->j.a_datadir);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.a_datadir));
        ASSERT(asf_pass("app.publish", &l));
        ASSERT(stat(zvcs, &after_plan) == 0);
        bool plan_unchanged = tag_tree(w->j.a_home) == home && tag_tree(w->j.a_datadir) == data;
        (void)snprintf(token, sizeof(token), "%s", asf_get(&l, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&l, "plan_id"));
        ASSERT(json_push_kv_str(&l.in, "token", token));
        ASSERT(json_push_kv_str(&l.in, "plan_id", plan));
        ASSERT(json_push_kv_bool(&l.in, "confirm", true));
        zcl_command_reply_free(&l.out);
        zcl_command_reply_init(&l.out, "zcl.test.app_get.v1");
        g_tag.onion_changed = true;
        bool answered = asf_exec("app.publish", &l);
        bool observed = stat(zvcs, &after_confirm) == 0;
        g_tag.onion_changed = false;
        if (observed && (before.st_mtime != after_plan.st_mtime || before.st_mtime != after_confirm.st_mtime))
            fprintf(stderr, "publish plan changed %s mtime: before=%lld plan=%lld confirm=%lld\n",
                    zvcs, (long long)before.st_mtime, (long long)after_plan.st_mtime,
                    (long long)after_confirm.st_mtime);
        ASSERT(answered);
        ASSERT(observed);
        ASSERT(asf_refusal(&l, "PLAN_MISMATCH"));
        ASSERT_EQ(g_tag.offers + g_tag.posts, 0);
        ASSERT(plan_unchanged);
        ASSERT_EQ(after_plan.st_mtime, before.st_mtime);
        ASSERT_EQ(after_confirm.st_mtime, before.st_mtime);
        ASSERT_EQ(tag_tree(w->j.a_home), home);
        ASSERT_EQ(tag_tree(w->j.a_datadir), data);
        asf_close(&l);
        PASS();
    } _test_next:;
    g_tag.onion_changed = false;
    return failures;
}

static int tag_publish_onion_dirty(struct tag_world *w)
{
    char changed[4096];
    int n = snprintf(changed, sizeof changed, "%s\n/* unsaved plan fixture */\n", k_tag_main);
    if (n <= 0 || (size_t)n >= sizeof changed || !asf_put(w->j.a_copy, "src/main.c", changed))
        return 1;
    int failures = tag_publish_onion_change(w);
    if (!asf_put(w->j.a_copy, "src/main.c", k_tag_main)) ++failures;
    return failures;
}

/* ── the catalog ────────────────────────────────────────────────────── */

static bool tag_board_valid(const struct tag_world *w, int64_t age)
{
    const struct tag_post_spec s = {g_tag.text, "apps",
                                    FLEET_BOARD_KIND_OFFER, false};
    return w->offer.root[0] && tag_board_add(&s, age);
}

static int tag_catalog(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: the entry round-trips through the catalog as one row") {
        struct asf_leaf l;
        char text[TAG_TEXT], brief[ZCL_APP_SHORT_FINGERPRINT_LEN], root16[17];
        ASSERT(zcl_app_offer_format(&w->offer, text, sizeof(text)));
        ASSERT(strcmp(text, g_tag.text) == 0);
        tag_board_reset();
        ASSERT(tag_board_valid(w, 300) && tag_board_valid(w, 60));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(asf_pass("app.get", &l));
        ASSERT_EQ(json_get_int(json_get(&l.out.data, "count")), 1);
        const char *line =
            json_get_str(json_at(json_get(&l.out.data, "lines"), 0));
        ASSERT(zcl_app_short_fingerprint(w->offer.publisher, brief));
        (void)snprintf(root16, sizeof(root16), "%.16s", w->offer.root);
        ASSERT(line && strstr(line, w->name) && strstr(line, brief) &&
               strstr(line, root16) && strstr(line, "1m ago"));
        asf_close(&l);
        PASS();
    } _test_next:;
    return failures;
}

/* Each malformed text, as A's own entry with one field broken. */
static bool tag_malformed(const struct tag_world *w, size_t i,
                          char out[TAG_TEXT])
{
    const struct zcl_app_offer *o = &w->offer;
    char upper[65], size[48], big[48];
    for (size_t k = 0; k < 64; k++)
        upper[k] = (char)(o->root[k] >= 'a' ? o->root[k] - 32 : o->root[k]);
    upper[64] = '\0';
    (void)snprintf(size, sizeof(size), "\"size\":%lld", (long long)o->size);
    (void)snprintf(big, sizeof(big), "\"size\":%u",
                   ZCL_APP_OFFER_SIZE_MAX + 1u);
    const char *swap[][2] = {
        {o->root, upper}, {o->onion, "198.51.100.7:8033"}, {size, big},
        {"{\"schema\"", "{\"x\":1,\"schema\""},
        {ZCL_APP_OFFER_SCHEMA, "zcl.app_offer.v2"},
        {o->publisher, "02abc"}, {"\"name\":\"k", "\"name\":\"K"}};
    if (i < sizeof(swap) / sizeof(swap[0]))
        return tag_swap(g_tag.text, swap[i][0], swap[i][1], out);
    (void)snprintf(out, TAG_TEXT, "%s", "not an entry");
    return i == sizeof(swap) / sizeof(swap[0]);
}

static int tag_dropped(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: a malformed, mis-roomed, wrong-kind or tampered post is "
         "dropped") {
        char bad[TAG_TEXT];
        struct zcl_app_offer_row row;
        struct zcl_app_offer_row rows[16];
        struct zcl_command_reply why;
        size_t count = 99;
        tag_board_reset();
        for (size_t i = 0; tag_malformed(w, i, bad); i++) {
            const struct tag_post_spec s = {bad, "apps",
                                            FLEET_BOARD_KIND_OFFER, false};
            ASSERT(!zcl_app_offer_parse(bad, strlen(bad), &row.offer));
            ASSERT(tag_board_add(&s, 30));
        }
        const struct tag_post_spec other[] = {
            {g_tag.text, "general", FLEET_BOARD_KIND_OFFER, false},
            {g_tag.text, "apps", FLEET_BOARD_KIND_NOTE, false},
            {g_tag.text, "apps", FLEET_BOARD_KIND_OFFER, true}};
        for (size_t i = 0; i < sizeof(other) / sizeof(other[0]); i++)
            ASSERT(tag_board_add(&other[i], 30));
        for (size_t i = 0; i < json_size(&g_tag.board); i++)
            ASSERT(!zcl_app_offer_from_post(json_at(&g_tag.board, i), &row));
        ASSERT(tag_board_valid(w, 30));
        ASSERT(zcl_app_offer_catalog(rows, 16, &count, &why));
        zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u);
        ASSERT(strcmp(rows[0].offer.root, w->offer.root) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* ── B gets ─────────────────────────────────────────────────────────── */

/* The board holds A's entry with one field replaced (signed as such). */
static bool tag_board_variant(const struct tag_world *w, const char *from,
                              const char *to, bool tamper)
{
    char text[TAG_TEXT];
    tag_board_reset();
    if (!from)
        return tag_board_valid(w, 30);
    const struct tag_post_spec s = {text, "apps", FLEET_BOARD_KIND_OFFER,
                                    tamper};
    return tag_swap(g_tag.text, from, to, text) && tag_board_add(&s, 30);
}

static bool tag_catalog_cli(const char *datadir, const char *name)
{
    const struct zcl_command_spec *spec = asf_spec("app.get");
    FILE *out = tmpfile();
    int saved = dup(STDOUT_FILENO), rc = -1;
    if (!spec || !out || saved < 0) {
        if (out) fclose(out);
        if (saved >= 0) close(saved);
        return false;
    }
    (void)fflush(stdout);
    bool redirected = dup2(fileno(out), STDOUT_FILENO) >= 0;
    bool handled = redirected && zcl_app_front_door_try(spec, NULL, 0, 0, datadir, &rc);
    (void)fflush(stdout);
    bool restored = dup2(saved, STDOUT_FILENO) >= 0;
    close(saved);
    rewind(out);
    char text[2048];
    size_t n = fread(text, 1, sizeof(text) - 1u, out);
    text[n] = '\0';
    fclose(out);
    return handled && restored && rc == 0 && strstr(text, name) != NULL;
}

static int tag_publish_long_name(struct tag_world *w)
{
    int failures = 0;
    TEST("app publish: continuation holds a maximum-length legal name") {
        struct zcl_app_offer offer = w->offer;
        memset(offer.name, 'a', sizeof(offer.name) - 1);
        offer.name[VCS_PACKAGE_RELEASE_NAME_HALF_MAX] = '/';
        offer.name[sizeof(offer.name) - 1] = '\0';
        const char *id = json_get_str(json_get(json_at(&g_tag.board, 0), "id"));
        char next[512], short_next[16];
        ASSERT(id && zcl_app_offer_valid(&offer));
        ASSERT(zcl_test_app_publish_next(next, sizeof(next), offer.name, offer.root, offer.publisher, id));
        ASSERT(strstr(next, offer.name) && strstr(next, id));
        ASSERT(!zcl_test_app_publish_next(short_next, sizeof(short_next), offer.name, offer.root, offer.publisher, id));
        PASS();
    } _test_next:;
    return failures;
}

static int tag_published_continuation(struct tag_world *w)
{
    int failures = 0;
    TEST("app publish: displayed continuation selects its exact offer among competing names") {
        char text[TAG_TEXT], other_root[65], command[512], *save = NULL;
        memset(other_root, 'a', 64); other_root[64] = '\0';
        ASSERT(tag_swap(g_tag.text, w->offer.root, other_root, text));
        const struct tag_post_spec other = {text, "apps", FLEET_BOARD_KIND_OFFER, false};
        ASSERT(tag_board_add_as(&other, 1, 0x6b));
        (void)snprintf(command, sizeof(command), "%s", w->next);
        const char *words[7]; size_t count = 0;
        for (char *p = strtok_r(command, " ", &save); p && count < 7; p = strtok_r(NULL, " ", &save))
            words[count++] = p;
        ASSERT(count == 7 && !strcmp(words[0], "z23") && !strcmp(words[1], "app") && !strcmp(words[2], "get"));
        FILE *out = tmpfile(); ASSERT(out != NULL);
        int saved = dup(STDOUT_FILENO), rc = -1, shows = g_tag.shows, lists = g_tag.catalog_lists;
        ASSERT(saved >= 0 && fflush(stdout) == 0 && dup2(fileno(out), STDOUT_FILENO) >= 0);
        bool handled = zcl_app_front_door_try(asf_spec("app.get"), words, count, 3, w->j.b_datadir, &rc);
        (void)fflush(stdout); bool restored = dup2(saved, STDOUT_FILENO) >= 0;
        close(saved); fclose(out);
        ASSERT(handled && restored && rc == 0);
        ASSERT(g_tag.shows == shows + 1 && g_tag.catalog_lists == lists);
        ASSERT(tag_remove_plan_stage());
        PASS();
    } _test_next:;
    return failures;
}

static int tag_identity_selection(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: ambiguous name needs an exact root and publisher") {
        char text[TAG_TEXT], other_root[65];
        struct asf_leaf l;
        memset(other_root, 'a', 64); other_root[64] = '\0';
        ASSERT(tag_swap(g_tag.text, w->offer.root, other_root, text));
        tag_board_reset();
        const struct tag_post_spec other = {text, "apps", FLEET_BOARD_KIND_OFFER, false};
        ASSERT(tag_board_valid(w, 60));
        ASSERT(tag_board_add_as(&other, 30, 0x6b));
        ASSERT(tag_catalog_cli(w->j.b_datadir, w->name));
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "root", w->offer.root));
        ASSERT(asf_exec("app.get", &l));
        ASSERT(asf_refusal(&l, "BAD_INPUT"));
        asf_close(&l);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "name", w->name));
        ASSERT(asf_exec("app.get", &l));
        ASSERT(asf_refusal(&l, "AMBIGUOUS"));
        ASSERT(strstr(asf_get(&l, "choice_a"), "--publisher=") != NULL);
        ASSERT(strstr(asf_get(&l, "choice_b"), "--root=") != NULL);
        ASSERT(strstr(asf_get(&l, "choice_a"), "-datadir=") != NULL);
        ASSERT(strstr(asf_get(&l, "choice_a"), w->j.b_datadir) != NULL);
        ASSERT(strstr(asf_get(&l, "choice_b"), "-datadir=") != NULL);
        ASSERT(strstr(asf_get(&l, "choice_b"), w->j.b_datadir) != NULL);
        asf_close(&l);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "name", w->name));
        ASSERT(json_push_kv_str(&l.in, "root", w->offer.root));
        ASSERT(json_push_kv_str(&l.in, "publisher", w->offer.publisher));
        ASSERT(asf_pass("app.get", &l));
        ASSERT(strcmp(asf_get(&l, "package_root"), w->offer.root) == 0);
        asf_close(&l);
        ASSERT(tag_remove_plan_stage());
        PASS();
    } _test_next:;
    return failures;
}

/* The plan-only next command must repeat the identity the door consumed,
 * so pasting it back lands on the same offer from any directory. */
static int tag_get_plan_hint(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: the plan-only next command keeps the identity selectors") {
        char root_sel[80], publisher_sel[96], text[2048];
        ASSERT(snprintf(root_sel, sizeof(root_sel), "--root=%s",
                        w->offer.root) < (int)sizeof(root_sel));
        ASSERT(snprintf(publisher_sel, sizeof(publisher_sel), "--publisher=%s",
                        w->offer.publisher) < (int)sizeof(publisher_sel));
        const char *words[6] = {"z23", "app", "get", w->name, root_sel,
                                publisher_sel};
        FILE *out = tmpfile(); ASSERT(out != NULL);
        int saved = dup(STDOUT_FILENO), rc = -1;
        ASSERT(saved >= 0 && fflush(stdout) == 0 &&
               dup2(fileno(out), STDOUT_FILENO) >= 0);
        bool handled = zcl_app_front_door_try(asf_spec("app.get"), words, 6, 3,
                                              w->j.b_datadir, &rc);
        (void)fflush(stdout);
        bool restored = dup2(saved, STDOUT_FILENO) >= 0;
        close(saved);
        rewind(out);
        size_t n = fread(text, 1, sizeof(text) - 1u, out);
        text[n] = '\0';
        fclose(out);
        ASSERT(handled && restored && rc == 0);
        const char *next =
            strstr(text, "nothing changed (no terminal to ask). next: ");
        ASSERT(next != NULL);
        ASSERT(strstr(next, "-datadir=") != NULL);
        ASSERT(strstr(next, w->j.b_datadir) != NULL);
        ASSERT(strstr(next, w->name) != NULL);
        ASSERT(strstr(next, root_sel) != NULL);
        ASSERT(strstr(next, publisher_sel) != NULL);
        ASSERT(strstr(next, " --yes") != NULL);
        ASSERT(tag_remove_plan_stage());
        PASS();
    } _test_next:;
    return failures;
}

static int tag_endpoint_limit(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: endpoint budget gives an exact next offer selector") {
        struct asf_leaf l;
        char offer[65];
        const struct tag_post_spec post = {g_tag.text, "apps", FLEET_BOARD_KIND_OFFER, false};
        tag_board_reset();
        for (int i = 0; i < 5; i++)
            ASSERT(tag_board_add_as(&post, 30 + i, (uint8_t)(0x40 + i)));
        g_tag.fetch_failures = 4;
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "name", w->name));
        bool answered = asf_exec("app.get", &l);
        g_tag.fetch_failures = 0;
        ASSERT(answered);
        ASSERT(asf_refusal(&l, "ATTEMPT_LIMIT"));
        ASSERT(strstr(asf_get(&l, "next_offer"), "-datadir=") != NULL);
        ASSERT(strstr(asf_get(&l, "next_offer"), w->j.b_datadir) != NULL);
        const char *selector = strstr(asf_get(&l, "next_offer"), "--offer=");
        ASSERT(selector && strlen(selector + 8) == 64);
        (void)snprintf(offer, sizeof(offer), "%s", selector + 8);
        asf_close(&l);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "name", w->name));
        ASSERT(json_push_kv_str(&l.in, "root", w->offer.root));
        ASSERT(json_push_kv_str(&l.in, "publisher", w->offer.publisher));
        ASSERT(json_push_kv_str(&l.in, "offer_id", offer));
        ASSERT(asf_pass("app.get", &l));
        ASSERT(strcmp(asf_get(&l, "offer_id"), offer) == 0);
        asf_close(&l);
        ASSERT(tag_remove_plan_stage());
        PASS();
    } _test_next:;
    g_tag.fetch_failures = 0;
    return failures;
}

static int tag_independent_fallback(struct tag_world *w, bool corrupt)
{
    int failures = 0;
    TEST("app get: exact-root fetch falls back from unavailable or corrupt first holder to an independent holder") {
        struct zcl_app_offer first = w->offer, second = w->offer;
        char a[TAG_TEXT], b[TAG_TEXT];
        /* A distinct endpoint and signing host hold the same source identity. */
        second.onion[0] = second.onion[0] == 'a' ? 'b' : 'a';
        if (corrupt) first.sha256[0] = first.sha256[0] == 'a' ? 'b' : 'a';
        ASSERT(zcl_app_offer_format(&first, a, sizeof(a)));
        ASSERT(zcl_app_offer_format(&second, b, sizeof(b)));
        const struct tag_post_spec author = {a, "apps", FLEET_BOARD_KIND_OFFER, false};
        const struct tag_post_spec peer = {b, "apps", FLEET_BOARD_KIND_OFFER, false};
        tag_board_reset();
        ASSERT(tag_board_add_as(&peer, 60, 0x6b));
        ASSERT(tag_board_add_as(&author, 30, 0x5a));
        int fetches = g_tag.fetches, offers = g_tag.offers, posts = g_tag.posts;
        g_tag.fetch_failures = corrupt ? 0 : 1;
        struct asf_leaf leaf; asf_open(&leaf);
        bool input = json_push_kv_str(&leaf.in, "datadir", w->j.b_datadir) &&
            json_push_kv_str(&leaf.in, "name", w->name) &&
            json_push_kv_str(&leaf.in, "root", w->offer.root) &&
            json_push_kv_str(&leaf.in, "publisher", w->offer.publisher);
        bool passed = input && asf_pass("app.get", &leaf);
        bool exact = !strcmp(asf_get(&leaf, "package_root"), w->offer.root);
        asf_close(&leaf); g_tag.fetch_failures = 0;
        ASSERT(passed && exact);
        ASSERT_EQ(g_tag.fetches, fetches + 2);
        ASSERT(!strncmp(g_tag.fetch_peer, second.onion, strlen(second.onion)));
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT(tag_remove_plan_stage());
        PASS();
    } _test_next:;
    g_tag.fetch_failures = 0;
    return failures;
}

static bool tag_exact_input(struct asf_leaf *l, const struct tag_world *w,
                            const char *id, const char *root, const char *publisher)
{
    return json_push_kv_str(&l->in, "datadir", w->j.b_datadir) &&
        json_push_kv_str(&l->in, "name", w->name) &&
        json_push_kv_str(&l->in, "root", root) &&
        json_push_kv_str(&l->in, "publisher", publisher) &&
        json_push_kv_str(&l->in, "offer_id", id);
}

static bool tag_exact_rejected(struct tag_world *w, const char *id,
                               const char *root, const char *publisher)
{
    struct asf_leaf l; asf_open(&l);
    int fetches = g_tag.fetches;
    bool ok = tag_exact_input(&l, w, id, root, publisher) && asf_exec("app.get", &l) &&
        l.out.status != ZCL_COMMAND_STATUS_PASSED && !l.out.error.mutated &&
        g_tag.fetches == fetches;
    asf_close(&l); return ok;
}

static int tag_exact_refusals(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: exact lookup refuses wrong, expired, forged and unavailable posts before fetch") {
        char id[65];
        const char *wrong = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const char *wrong_pub = "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const struct tag_post_spec bad[] = {
            {g_tag.text, "other", FLEET_BOARD_KIND_OFFER, false},
            {g_tag.text, "apps", FLEET_BOARD_KIND_OFFER, true},
            {g_tag.text, "apps", FLEET_BOARD_KIND_OFFER, false},
        };
        tag_board_reset(); ASSERT(tag_board_valid(w, 30));
        (void)snprintf(id, sizeof(id), "%s", json_get_str(json_get(json_at(&g_tag.board, 0), "id")));
        ASSERT(tag_exact_rejected(w, id, wrong, w->offer.publisher));
        ASSERT(tag_exact_rejected(w, id, w->offer.root, wrong_pub));
        g_tag.show_mode = 2; ASSERT(tag_exact_rejected(w, wrong, w->offer.root, w->offer.publisher));
        g_tag.show_mode = 1; ASSERT(tag_exact_rejected(w, id, w->offer.root, w->offer.publisher));
        g_tag.show_mode = 0;
        for (size_t i = 0; i < 3; ++i) {
            tag_board_reset(); ASSERT(tag_board_add(&bad[i], i == 2 ? 90000 : 30));
            (void)snprintf(id, sizeof(id), "%s", json_get_str(json_get(json_at(&g_tag.board, 0), "id")));
            ASSERT(tag_exact_rejected(w, id, w->offer.root, w->offer.publisher));
        }
        PASS();
    } _test_next:;
    g_tag.show_mode = 0;
    return failures;
}

static bool tag_saturate_board(void)
{
    for (size_t i = 1; i < ZCL_APP_OFFER_ROWS_MAX; ++i) {
        struct json_value invalid; json_init(&invalid); json_set_object(&invalid);
        bool added = json_push_back(&g_tag.board, &invalid); json_free(&invalid);
        if (!added) return false;
    }
    return true;
}

static int tag_exact_offer(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: exact signed offer survives a saturated catalog") {
        struct asf_leaf l;
        char id[65], token[33], plan[65];
        tag_board_reset();
        ASSERT(tag_board_valid(w, 30));
        (void)snprintf(id, sizeof(id), "%s", json_get_str(json_get(json_at(&g_tag.board, 0), "id")));
        ASSERT(tag_saturate_board());
        int lists = g_tag.catalog_lists, shows = g_tag.shows, fetches = g_tag.fetches;
        asf_open(&l);
        ASSERT(tag_exact_input(&l, w, id, w->offer.root, w->offer.publisher));
        ASSERT(asf_pass("app.get", &l));
        ASSERT(tag_build_metadata(&l, "makefile"));
        ASSERT(!strcmp(asf_get(&l, "offer_id"), id));
        ASSERT(g_tag.catalog_lists == lists && g_tag.shows == shows + 1 && g_tag.fetches == fetches + 1);
        (void)snprintf(token, sizeof(token), "%s", asf_get(&l, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&l, "plan_id"));
        ASSERT(strlen(token) == 32 && strlen(plan) == 64);
        ASSERT(json_push_kv_str(&l.in, "token", token) &&
               json_push_kv_str(&l.in, "plan_id", plan) && json_push_kv_bool(&l.in, "confirm", true));
        zcl_command_reply_free(&l.out); zcl_command_reply_init(&l.out, "zcl.app_get.v1");
        bool received = asf_exec("app.get", &l) && l.out.status == ZCL_COMMAND_STATUS_PASSED;
        long pid = (long)json_get_int(json_get(&l.out.data, "pid"));
        bool stopped = pid > 0 && asf_alive_then_stop(pid);
        if (!received || !stopped || g_tag.catalog_lists != lists || g_tag.shows != shows + 2)
            printf("exact confirmed: received=%d stopped=%d pid=%ld lists=%d/%d shows=%d/%d code=%s message=%s\n",
                   received, stopped, pid, g_tag.catalog_lists, lists, g_tag.shows, shows + 2,
                   l.out.error.code, l.out.error.message);
        ASSERT(received && stopped && g_tag.catalog_lists == lists && g_tag.shows == shows + 2);
        ASSERT(tag_build_metadata(&l, "makefile"));
        asf_close(&l);
        PASS();
    } _test_next:;
    return failures;
}

static int tag_exact_tests(struct tag_world *w)
{
    int failures = tag_exact_refusals(w);
    return failures ? failures : tag_exact_offer(w);
}

/* B's front door refuses with `code` without asking, keeping nothing. */
static bool tag_b_refused(const struct tag_world *w, const char *code)
{
    static struct asf_door run;
    asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name,
                 ZCL_CLI_CONFIRM_ASK, &run);
    bool ok = run.rc != 0 && !run.asked && strstr(run.text, code) != NULL &&
              tag_glob(w->j.b_datadir, "copies/*") == 0 &&
              tag_glob(w->j.b_datadir, ".app-get-*") == 0;
    if (!ok)
        printf("  [want %s before any prompt: rc=%d asked=%d]\n%s", code,
               run.rc, run.asked, run.text);
    return ok;
}

static int tag_refusals(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: a wrong sha256, root or publisher, or a tampered entry, "
         "is refused before any prompt") {
        const char *other_root =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const char *other_key =
            "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.tamper = true;
        ASSERT(tag_b_refused(w, "SHA256_MISMATCH"));
        g_tag.tamper = false;
        ASSERT(tag_board_variant(w, w->offer.root, other_root, false));
        ASSERT(tag_b_refused(w, "ROOT_MISMATCH"));
        ASSERT(tag_board_variant(w, w->offer.publisher, other_key, false));
        ASSERT(tag_b_refused(w, "PUBLISHER_MISMATCH"));
        ASSERT(tag_board_variant(w, "\"size\"", "\"size\"", true));
        ASSERT(tag_b_refused(w, "NOT_IN_CATALOG"));
        PASS();
    } _test_next:;
    return failures;
}

static int tag_b_plan(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: the plan fetches the entry's carrier from its onion, "
         "verifies it and retains only the private staged carrier") {
        struct asf_leaf l;
        int fetches = g_tag.fetches;
        int offers = g_tag.offers;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir) &&
               json_push_kv_str(&l.in, "name", w->name));
        ASSERT(asf_pass("app.get", &l));
        ASSERT_EQ(g_tag.fetches, fetches + 1);
        ASSERT(tag_build_metadata(&l, "makefile"));
        ASSERT_EQ(g_tag.offers, offers);
        ASSERT(strcmp(g_tag.fetch_root, TAG_CARRIER) == 0);
        ASSERT(strcmp(g_tag.fetch_peer, TAG_ENDPOINT) == 0);
        ASSERT(strncmp(g_tag.fetch_out, w->j.b_datadir,
                       strlen(w->j.b_datadir)) == 0);
        /* receive-copy's own verify of the handed file named A's root,
         * publisher and the copy it would make */
        ASSERT(strcmp(asf_get(&l, "package_root"), w->offer.root) == 0);
        ASSERT(strcmp(asf_get(&l, "publisher_fingerprint"),
                      w->offer.publisher) == 0);
        ASSERT(strcmp(asf_get(&l, "sha256"), g_tag.sha) == 0);
        ASSERT(strcmp(asf_get(&l, "copy"), "tinyapp-1") == 0);
        ASSERT(strlen(asf_get(&l, "plan_id")) == 64);
        ASSERT(!asf_flag(&l, "executed"));
        asf_close(&l);
        ASSERT_EQ(tag_glob(w->j.b_datadir, "copies/*"), 0u);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 1u);
        char stage_dir[TAG_PATH];
        struct stat stage_stat;
        ASSERT(tag_current_stage_dir(stage_dir, sizeof(stage_dir)));
        ASSERT(stat(stage_dir, &stage_stat) == 0 && S_ISDIR(stage_stat.st_mode) &&
               (stage_stat.st_mode & 07777) == 0700);
        ASSERT(tag_remove_plan_stage());
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        PASS();
    } _test_next:;
    return failures;
}

struct tag_consumer {
    int calls, mode; char path[TAG_PATH], directory[TAG_PATH], saved[TAG_PATH], foreign[TAG_PATH];
    bool moved, linked; const struct tag_world *world;
};
static bool tag_replace_stage(struct tag_consumer *c, const char *path)
{
    if (strlen(path) >= sizeof(c->directory)) return false;
    memcpy(c->directory, path, strlen(path) + 1);
    char *slash = strrchr(c->directory, '/');
    if (!slash) return false;
    *slash = 0;
    int n = snprintf(c->saved, sizeof(c->saved), "%s.saved", c->directory);
    if (n <= 0 || (size_t)n >= sizeof(c->saved) || rename(c->directory, c->saved)) return false;
    c->moved = true;
    if (symlink(c->foreign, c->directory)) return false;
    c->linked = true; return true;
}
static bool tag_consume(void *context, const char *path,
    const struct app_receive_identity *identity, struct zcl_command_reply *reply, bool *host_original)
{
    (void)host_original;
    struct tag_consumer *c = context; char root[65], publisher[67], release[65];
    ++c->calls; (void)snprintf(c->path, sizeof(c->path), "%s", path);
    zcl_hex_encode(identity->package_root, 32, root);
    zcl_hex_encode(identity->publisher, 33, publisher);
    zcl_hex_encode(identity->release_id, 32, release);
    if (access(path, R_OK) || strcmp(root, c->world->offer.root) ||
        strcmp(publisher, c->world->offer.publisher)) return false;
    struct asf_leaf verify; asf_open(&verify);
    bool verified = json_push_kv_str(&verify.in, "file", path) &&
        asf_pass("zcode.package.bundle.verify", &verify) &&
        !strcmp(release, asf_get(&verify, "release_id"));
    asf_close(&verify);
    if (!verified) return false;
    if (c->mode == 3) return tag_replace_stage(c, path);
    if (c->mode) {
        zcl_package_copy_fail(reply, "TEST_CONSUMER", c->mode == 2, "fixture refusal", "fixture");
        return false;
    }
    return json_push_kv_str(&reply->data, "status", "canceled");
}
static bool tag_foreign_unchanged(const struct tag_consumer *c)
{
    char sentinel[TAG_PATH], text[15] = {0}; struct stat st;
    int n = snprintf(sentinel, sizeof(sentinel), "%s/offer.z23share", c->foreign);
    if (n <= 0 || (size_t)n >= sizeof(sentinel) || lstat(sentinel, &st) ||
        !S_ISREG(st.st_mode) || st.st_size != 14) return false;
    FILE *f = fopen(sentinel, "rb"); if (!f) return false;
    size_t read = fread(text, 1, 14, f); bool ok = read == 14 && !strcmp(text, "foreign stays\n");
    return fclose(f) == 0 && ok;
}
static bool tag_replacement_cleanup(struct tag_consumer *c)
{
    bool ok = true; char saved_file[TAG_PATH];
    if (c->linked && unlink(c->directory) != 0) ok = false;
    if (c->moved) {
        int n = snprintf(saved_file, sizeof(saved_file), "%s/offer.z23share", c->saved);
        if (n <= 0 || (size_t)n >= sizeof(saved_file) || unlink(saved_file) || rmdir(c->saved)) ok = false;
    }
    return ok;
}
static bool tag_replacement_refused(bool done, const struct tag_consumer *c,
    const struct zcl_command_reply *reply)
{
    struct stat st;
    return !done && c->calls == 1 && c->moved && c->linked &&
        reply->status != ZCL_COMMAND_STATUS_PASSED && reply->error.mutated &&
        !strcmp(reply->error.code, "TEMP_CLEANUP_FAILED") &&
        lstat(c->directory, &st) == 0 && S_ISLNK(st.st_mode) && tag_foreign_unchanged(c);
}
static bool tag_stage_replacement(struct tag_world *w, const struct zcl_app_offer_row *row)
{
    char tmp[TAG_PATH], canonical[PATH_MAX];
    struct tag_consumer c = {.world = w, .mode = 3};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
    bool ok = test_mkdtemp(tmp, sizeof(tmp), "app_get_foreign") && realpath(tmp, canonical) &&
        strlen(canonical) < sizeof(c.foreign);
    if (ok) memcpy(c.foreign, canonical, strlen(canonical) + 1);
    ok = ok &&
        asf_put(c.foreign, "offer.z23share", "foreign stays\n");
    if (ok) {
        bool done = app_get_stage_consume(row, w->j.b_datadir, tag_consume, &c, &reply);
        ok = tag_replacement_refused(done, &c, &reply);
    }
    if (!tag_replacement_cleanup(&c)) ok = false;
    zcl_command_reply_free(&reply); return ok;
}
static bool tag_scratch_replace(void *context, const char *path, long pid)
{
    struct tag_consumer *c = context;
    if (pid <= 1 || kill((pid_t)pid, 0) != 0) return false;
    ++c->calls; return tag_replace_stage(c, path);
}
static int tag_scratch_replacement(struct tag_world *w)
{
    int failures = 0; char tmp[TAG_PATH], canonical[PATH_MAX];
    struct tag_consumer c = {.world = w}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_get.stage.v1"); bool reaped = false;
    TEST("live worker scratch replacement is refused after child is reaped") {
        ASSERT(test_mkdtemp(tmp, sizeof(tmp), "app_network_foreign") && realpath(tmp, canonical));
        ASSERT(strlen(canonical) < sizeof(c.foreign)); memcpy(c.foreign, canonical, strlen(canonical) + 1);
        ASSERT(asf_put(c.foreign, "offer.z23share", "foreign stays\n"));
        bool done = zcl_test_app_network_scratch_replace(w->j.b_datadir, tag_scratch_replace, &c, &reaped, &reply);
        ASSERT(reaped && tag_replacement_refused(done, &c, &reply)); PASS();
    } _test_next:;
    if (!tag_replacement_cleanup(&c)) ++failures;
    zcl_command_reply_free(&reply); return failures;
}
static bool tag_stage_attempt(struct tag_world *w, const struct zcl_app_offer_row *row,
    int mode, const char *failure)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
    struct tag_consumer c = {.world = w, .mode = mode};
    bool ok = app_get_stage_consume(row, w->j.b_datadir, tag_consume, &c, &reply);
    const char *status = json_get_str(json_get(&reply.data, "status"));
    bool result = failure ? !ok && !strcmp(reply.error.code, failure) :
        ok && reply.status == ZCL_COMMAND_STATUS_PASSED && status && !strcmp(status, "canceled");
    result = result && reply.error.mutated == (mode == 2) &&
        c.calls == (failure && strcmp(failure, "TEST_CONSUMER") ? 0 : 1) &&
        (!c.path[0] || access(c.path, F_OK) != 0) && tag_glob(w->j.b_datadir, ".app-get-*") == 0;
    zcl_command_reply_free(&reply); return result;
}
static bool tag_stage_variant(struct tag_world *w, const char *from, const char *to,
    const char *failure)
{
    struct zcl_app_offer_row rows[4]; size_t count = 0; struct zcl_command_reply why;
    if (!tag_board_variant(w, from, to, false)) return false;
    bool ok = zcl_app_offer_catalog(rows, 4, &count, &why);
    zcl_command_reply_free(&why);
    return ok && count == 1 && tag_stage_attempt(w, &rows[0], 0, failure);
}
static int tag_stage_consumer(struct tag_world *w)
{
    int failures = 0; struct zcl_app_offer_row rows[4]; size_t count = 0;
    struct zcl_command_reply why;
    TEST("app get stages the exact fresh offer for one consumer and cleans up") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u);
        int lists = g_tag.catalog_lists, shows = g_tag.shows;
        ASSERT(tag_stage_attempt(w, &rows[0], 0, NULL));
        ASSERT_EQ(g_tag.catalog_lists, lists); ASSERT_EQ(g_tag.shows, shows + 1);
        ASSERT(tag_stage_attempt(w, &rows[0], 1, "TEST_CONSUMER"));
        ASSERT(tag_stage_attempt(w, &rows[0], 2, "TEST_CONSUMER"));
        ASSERT(tag_stage_replacement(w, &rows[0]));
        struct zcl_app_offer_row stale = rows[0];
        stale.offer.root[0] = stale.offer.root[0] == '0' ? '1' : '0';
        ASSERT(tag_stage_attempt(w, &stale, 0, "OFFER_CHANGED"));
        g_tag.tamper = true;
        ASSERT(tag_stage_attempt(w, &rows[0], 0, "SHA256_MISMATCH"));
        g_tag.tamper = false;
        ASSERT(tag_stage_variant(w, w->offer.root,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ROOT_MISMATCH"));
        ASSERT(tag_stage_variant(w, w->offer.publisher,
            "02bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "PUBLISHER_MISMATCH"));
        PASS();
    } _test_next:;
    g_tag.tamper = false; return failures;
}
static bool tag_consume_bytes(void *context, const char *path,
    const struct app_receive_identity *identity, struct zcl_command_reply *reply)
{
    bool host_original = false;
    return tag_consume(context, path, identity, reply, &host_original) && !host_original;
}
static int tag_stage_bytes(struct tag_world *w)
{
    int failures = 0; struct zcl_app_offer_row rows[4]; size_t count = 0;
    struct zcl_command_reply why, reply; struct tag_consumer c = {.world = w};
    TEST("verified network bytes stage through Receive identity and reject oversize") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u); zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        ASSERT(app_get_stage_consume_bytes(&rows[0], w->j.b_datadir, g_tag.bytes, g_tag.len,
            tag_consume_bytes, &c, &reply));
        ASSERT_EQ(c.calls, 1); ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT(!c.path[0] || access(c.path, F_OK) != 0); zcl_command_reply_free(&reply);
        memset(&c, 0, sizeof(c)); c.world = w;
        struct zcl_app_offer_row oversized = rows[0]; oversized.offer.size = (int64_t)VCS_BUNDLE_MAX_BYTES + 1;
        zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        ASSERT(!app_get_stage_consume_bytes(&oversized, w->j.b_datadir, g_tag.bytes,
            VCS_BUNDLE_MAX_BYTES + 1u, tag_consume_bytes, &c, &reply));
        ASSERT_EQ(c.calls, 0); ASSERT(!reply.error.mutated && !strcmp(reply.error.code, "BAD_INPUT"));
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u); zcl_command_reply_free(&reply);
        uint8_t *bad = malloc(g_tag.len); ASSERT(bad && g_tag.len > 0);
        memcpy(bad, g_tag.bytes, g_tag.len); bad[g_tag.len / 2] ^= 1u;
        zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        bool accepted = app_get_stage_consume_bytes(&rows[0], w->j.b_datadir, bad, g_tag.len,
            tag_consume_bytes, &c, &reply); free(bad);
        ASSERT(!accepted && !reply.error.mutated && !strcmp(reply.error.code, "SHA256_MISMATCH"));
        ASSERT_EQ(c.calls, 0); ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}
static int tag_stage_unsafe_parent(struct tag_world *w)
{
    int failures = 0; char root[TAG_PATH], canonical[PATH_MAX], parent[TAG_PATH], profile[TAG_PATH];
    struct zcl_app_offer_row rows[4]; size_t count = 0; struct zcl_command_reply why, reply;
    struct tag_consumer c = {.world = w};
    TEST("Discover staging refuses writable or symlink profile ancestors before fetching") {
        ASSERT(test_mkdtemp(root, sizeof(root), "app_get_unsafe") && realpath(root, canonical));
        ASSERT(snprintf(parent, sizeof(parent), "%s/parent", canonical) < (int)sizeof(parent));
        ASSERT(snprintf(profile, sizeof(profile), "%s/profile", parent) < (int)sizeof(profile));
        ASSERT(mkdir(parent, 0700) == 0 && chmod(parent, 0775) == 0);
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u); int fetches = g_tag.fetches;
        zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        ASSERT(!app_get_stage_consume(&rows[0], profile, tag_consume, &c, &reply));
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED &&
            !strcmp(reply.error.code, "UNSAFE_RECEIVE_PARENT") && !reply.error.mutated);
        zcl_command_reply_free(&reply); ASSERT(chmod(parent, 0700) == 0);
        ASSERT(symlink(canonical, profile) == 0);
        zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        ASSERT(!app_get_stage_consume(&rows[0], profile, tag_consume, &c, &reply));
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED &&
            !reply.error.mutated && c.calls == 0 && g_tag.fetches == fetches);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}
struct tag_discover {
    int cards, receive, home, errors, detail, browser;
    char error_title[128];
    bool keep, kept, cleanup_swap, oversized_share, fail_error_view, recovery_shown, host_original, host_prompted, host_identity, fail_host_result;
    bool report_rebuild, report_prompted, report_count_visible, close_keep, report_result, fetch_close, fetch_presenter_fail;
    bool report_result_unavailable, report_result_count, report_result_one, report_result_two, report_result_publish; int comparison_mode;
    bool cancel_after_error, share_canceled, host_stop_visible;
    struct zcl_command_reply *reply; char first_result[8192], image[65]; long pid; uint64_t start;
    struct tag_consumer swap;
};
extern void app_discover_test_evidence_hook(void (*)(const struct zcl_app_offer_row *, const struct json_value *, const struct json_value *));
static bool tag_rebuild_controls_seen, tag_rebuild_controls_ok;
static int tag_comparison_seed_mode;
static bool tag_comparison_seed_ok;
static void tag_rebuild_evidence_controls(const struct zcl_app_offer_row *, const struct json_value *, const struct json_value *);
static void tag_comparison_seed(const struct zcl_app_offer_row *, const struct json_value *, const struct json_value *);
static void tag_discover_diagnostic(const struct zcl_command_reply *reply, const char *continuation)
{
    if (continuation && !strcmp(continuation, "failed")) {
        const struct json_value *error = json_get(&reply->data, "continuation_error");
        const char *code = zcl_package_copy_str(error, "code");
        printf("  [discover continuation=%.32s error=%.64s]\n", continuation, code ? code : "unknown");
        const struct json_value *operations = json_get(&reply->data, "operations");
        for (size_t i = 0; operations && i < json_size(operations); ++i) {
            const struct json_value *op = json_at(operations, i);
            const char *status = zcl_package_copy_str(op, "status");
            const char *excerpt = zcl_package_copy_str(op, "error_excerpt");
            printf("  [discover operation=%zu status=%.32s excerpt=%.160s]\n", i,
                   status ? status : "unknown", excerpt ? excerpt : "");
        }
    }
}
static void tag_discover_capture(struct tag_discover *d)
{
    if (!d->reply || d->first_result[0] || !json_get(&d->reply->data, "continuation")) return;
    const char *continuation = zcl_package_copy_str(&d->reply->data, "continuation");
    d->kept = continuation && !strcmp(continuation, "kept");
    tag_discover_diagnostic(d->reply, continuation);
    (void)json_write(&d->reply->data, d->first_result, sizeof(d->first_result));
    const struct json_value *ops = json_get(&d->reply->data, "operations");
    for (size_t i = 0; ops && i < json_size(ops); ++i) {
        const struct json_value *op = json_at(ops, i), *pid = json_get(op, "pid");
        const char *start = zcl_package_copy_str(op, "start_token");
        const char *image = zcl_package_copy_str(op, "image_sha3");
        if (pid && pid->type == JSON_INT && json_get_int(pid) > 1 && start && image && strlen(image) == 64) {
            d->pid = (long)json_get_int(pid); d->start = strtoull(start, NULL, 10);
            memcpy(d->image, image, sizeof(d->image));
        }
    }
}
struct tag_xdg { char *config, *state; bool entered; };
static bool tag_xdg_enter(struct tag_xdg *x, const char *home)
{
    const char *config = getenv("XDG_CONFIG_HOME"), *state = getenv("XDG_STATE_HOME");
    x->config = config ? strdup(config) : NULL; x->state = state ? strdup(state) : NULL;
    if ((config && !x->config) || (state && !x->state)) { free(x->config); free(x->state); return false; }
    x->entered = true;
    return setenv("XDG_CONFIG_HOME", home, 1) == 0 && setenv("XDG_STATE_HOME", home, 1) == 0;
}
static void tag_xdg_leave(struct tag_xdg *x)
{
    if (!x->entered) return;
    if (x->config) (void)setenv("XDG_CONFIG_HOME", x->config, 1); else (void)unsetenv("XDG_CONFIG_HOME");
    if (x->state) (void)setenv("XDG_STATE_HOME", x->state, 1); else (void)unsetenv("XDG_STATE_HOME");
    free(x->config); free(x->state);
}
static bool tag_discover_library_layout(const struct zcl_present_model_v1 *model, bool detail)
{
    if (detail) return model->action_count == 4u && strstr(model->summary, "tinyapp");
    if (model->action_count != 4u || !strstr(model->summary, "tinyapp") ||
        strcmp(model->actions[0].id, "choose")) return false;
    if (!strcmp(model->actions[1].id, "create"))
        return !strcmp(model->actions[2].id, "home") &&
            !strcmp(model->actions[3].id, "recover-copies");
    return !strcmp(model->actions[1].id, "previous") &&
        !strcmp(model->actions[2].id, "create") &&
        !strcmp(model->actions[3].id, "home");
}
static bool tag_discover_library_card(struct tag_discover *d, const struct zcl_present_model_v1 *model,
    struct zcl_present_window_event_v1 *event)
{
    bool detail = !strcmp(model->actions[0].id, "open");
    if (!tag_discover_library_layout(model, detail)) {
        printf("[discover library layout rejected: request=%.*s actions=%u",
               (int)sizeof(model->request_id), model->request_id, model->action_count);
        for (uint32_t i = 0; i < model->action_count && i < ZCL_PRESENT_MODEL_ACTIONS_MAX; ++i)
            printf(" %.*s", (int)sizeof(model->actions[i].id), model->actions[i].id);
        printf("]\n");
        return false;
    }
    if (detail) ++d->detail;
    else ++d->browser;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    const char *wanted;
    if (d->cancel_after_error && d->errors && !d->share_canceled)
        wanted = detail ? "share" : "choose";
    else wanted = detail ? (d->oversized_share ? "share" : "back") : "home";
    for (uint32_t i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, wanted)) { event->action_index = i; return true; }
    return false;
}
static bool tag_discover_error_card(struct tag_discover *d, struct zcl_present_window_event_v1 *event)
{
    ++d->errors;
    if (d->fail_error_view) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = 0; return true;
}
static bool tag_discover_share_menu(const struct tag_discover *d,
    const struct zcl_present_model_v1 *model, struct zcl_present_window_event_v1 *event)
{
    if (!d->oversized_share && !d->cancel_after_error) return false;
    const char *id = d->share_canceled ? "share-back" : "share-file";
    unsigned i = 0;
    while (i < model->action_count && strcmp(model->actions[i].id, id)) ++i;
    if (i == model->action_count) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    event->action_index = i; return true;
}
static bool tag_discover_home(struct tag_discover *d, const struct zcl_present_model_v1 *model,
    struct zcl_present_window_event_v1 *event)
{
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    const char *id = d->home ? "cancel" : "discover";
    if ((d->cancel_after_error && d->errors && !d->share_canceled) ||
        (d->cleanup_swap && d->home == 1)) id = "myapps";
    else if (d->keep && d->home == 1 && d->pid > 0 && d->kept) { g_tag.tamper = true; id = "discover"; }
    unsigned i = 0;
    while (i < model->action_count && strcmp(model->actions[i].id, id)) ++i;
    if (i == model->action_count) return false;
    event->action_index = i;
    ++d->home; return true;
}
static bool tag_discover_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_discover *d = context; (void)copy;
    tag_discover_capture(d);
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    if (!strcmp(model->request_id, "library-home")) return tag_discover_home(d, model, event);
    if (!d->home && !strncmp(model->request_id, "library-", 8)) {
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_ACTION;
        for (unsigned i = 0; i < model->action_count; ++i)
            if (!strcmp(model->actions[i].id, "home")) { event->action_index = i; return true; }
        return false;
    }
    if (!strcmp(model->request_id, "library-discover-options")) {
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = 0; return true;
    }
    if (!strcmp(model->request_id, "library-share-options"))
        return tag_discover_share_menu(d, model, event);
    if (d->keep && !strncmp(model->request_id, "library-", 8) && strcmp(model->request_id, "library-error"))
        return tag_discover_library_card(d, model, event);
    if (!strcmp(model->request_id, "discover-error")) {
        (void)snprintf(d->error_title, sizeof(d->error_title), "%s", model->title);
        return tag_discover_error_card(d, event);
    }
    if (strcmp(model->request_id, "discover-0")) return false;
    ++d->cards; event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = 0; return true;
}
static bool tag_discover_visit_pages(const struct zcl_present_window_live_view_v1 *live, uint32_t count)
{
    bool redraw = false, close = false;
    if (count > 1) {
        struct zcl_present_window_event_v1 early = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = 3};
        live->owner.update(live->owner.context, &early, true, &redraw, &close);
        if (close) return false;
    }
    for (uint32_t i = 1; i < count; ++i) {
        struct zcl_present_input_v1 input = {.key = ZCL_PRESENT_INPUT_TEXT, .character = '3'};
        uint32_t focus = 0, action = 0;
        if (!live->input(live->owner.context, &input, &focus, &action) || action != 2) return false;
        struct zcl_present_window_event_v1 e = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = action};
        live->owner.update(live->owner.context, &e, true, &redraw, &close);
        if (close) return false;
    }
    return true;
}
static bool tag_discover_confirm(struct tag_discover *d, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    bool redraw = false, close = false;
    if (d->close_keep && !strcmp(model->title, "Preview opened")) {
        struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_DISMISSED};
        live->owner.update(live->owner.context, &event, true, &redraw, &close); return close;
    }
    uint32_t count = 0;
    if (!zcl_present_model_page_count_v1(model, &count, why, cap) || !tag_discover_visit_pages(live, count)) return false;
    struct zcl_present_input_v1 input = {.key = ZCL_PRESENT_INPUT_TEXT, .character = '4'};
    uint32_t focus = 0, action = 0;
    if (!live->input(live->owner.context, &input, &focus, &action) || action != 3) return false;
    struct zcl_present_window_event_v1 e = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = action};
    live->owner.update(live->owner.context, &e, true, &redraw, &close);
    if (close && d->cleanup_swap && !strcmp(model->title, "Preview opened") &&
        !tag_replace_stage(&d->swap, g_tag.fetch_out)) return false;
    return close;
}
static bool tag_discover_host_choice(struct tag_discover *d, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    d->host_prompted = true;
    struct zcl_app_offer original; char pub[17], root_prefix[17];
    if (!zcl_app_offer_parse(g_tag.text, strlen(g_tag.text), &original)) return false;
    (void)snprintf(pub, sizeof(pub), "%.16s", original.publisher);
    (void)snprintf(root_prefix, sizeof(root_prefix), "%.16s", original.root);
    bool name = false, publisher = false, root = false;
    for (unsigned i = 0; i < model->item_count; ++i) {
        name |= strstr(model->items[i].value, original.name) != NULL;
        publisher |= strstr(model->items[i].value, pub) != NULL;
        root |= strstr(model->items[i].value, root_prefix) != NULL;
    }
    d->host_identity = name && publisher && root;
    if (d->host_original) return tag_discover_confirm(d, model, live, why, cap);
    bool redraw = false, close = false;
    struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_DISMISSED};
    live->owner.update(live->owner.context, &event, true, &redraw, &close); return close;
}
static bool tag_discover_report_choice(struct tag_discover *d, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    d->report_prompted = true;
    bool keys = false, snapshot = false, unavailable = false;
    for (unsigned i = 0; i < model->item_count; ++i) {
        keys |= strstr(model->items[i].value, d->comparison_mode == 2 || d->comparison_mode == 4 ? "2 distinct" : "0 distinct") != NULL;
        snapshot |= strstr(model->items[i].value, "snapshot") != NULL;
        unavailable |= strstr(model->items[i].value, "unavailable") != NULL;
    }
    if (d->report_rebuild) {
        bool shown = tag_discover_confirm(d, model, live, why, cap);
        d->report_count_visible = shown && keys && snapshot;
        if (d->comparison_mode == 4) g_tag.malformed_board = true;
        return shown;
    }
    uint32_t pages = 0;
    if (!zcl_present_model_page_count_v1(model, &pages, why, cap) || !tag_discover_visit_pages(live, pages)) return false;
    d->report_count_visible = d->comparison_mode == 3 ? unavailable && !keys : keys && snapshot;
    bool redraw = false, close = false;
    struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_DISMISSED};
    live->owner.update(live->owner.context, &event, true, &redraw, &close); return close;
}
static bool tag_fetch_present(struct tag_discover *d, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_live_view_v1 *live)
{
        if (!strstr(model->summary, "Downloading and checking")) return false;
        if (tag_require_fetch_progress) {
            int64_t end = platform_time_monotonic_ms() + 30000;
            while (!atomic_load(&tag_fetch_progress_entered) && platform_time_monotonic_ms() < end) platform_sleep_ms(1);
            if (!atomic_load(&tag_fetch_progress_entered)) { atomic_store(&tag_fetch_progress_release, true); return false; }
        }
        atomic_store(&tag_fetch_progress_seen, true);
        bool redraw = false, close = false;
        if (d->fetch_close) {
            live->owner.update(live->owner.context, NULL, true, &redraw, &close);
            if (close || !redraw || !strstr(model->summary, "Waiting for the current download")) {
                atomic_store(&tag_fetch_progress_release, true); return false;
            }
        }
        atomic_store(&tag_fetch_progress_release, true);
        if (d->fetch_presenter_fail) return false;
        while (!close) { live->owner.update(live->owner.context, NULL, false, &redraw, &close); if (!close) platform_sleep_ms(1); }
        return true;
}
static void tag_discover_report_result(struct tag_discover *d, const struct zcl_present_model_v1 *model)
{
    d->report_result = true;
    for (unsigned i = 0; i < model->item_count; ++i) {
        if (strstr(model->items[i].value, "unavailable")) d->report_result_unavailable = true;
        if (strstr(model->items[i].value, "0 distinct")) d->report_result_count = true;
        if (strstr(model->items[i].value, "1 distinct")) d->report_result_one = true;
        if (strstr(model->items[i].value, "2 distinct")) d->report_result_two = true;
    }
    for (unsigned i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, "publish")) d->report_result_publish = true;
}
static bool tag_host_stop_visible(const struct zcl_present_model_v1 *model, const char *copy)
{
    char text[4700] = {0}; size_t used = 0; bool found = false;
    if (!copy || !strstr(copy, "host stop ")) return false;
    for (uint32_t i = 0; i < model->item_count; ++i) {
        const char *part = model->items[i].value;
        if (!found) {
            if (strncmp(part, "Stop command: ", 14)) continue;
            part += 14; found = true;
        } else {
            if (strncmp(part, "  ", 2)) break;
            part += 2;
        }
        size_t n = strlen(part); if (n >= sizeof(text) - used) return false;
        memcpy(text + used, part, n + 1); used += n;
    }
    return found && !strcmp(text, copy);
}
static int tag_host_stop_fallback(void)
{
    int failures = 0; char long_stop[3000], why[256];
    memset(long_stop, 'x', sizeof(long_stop) - 1); long_stop[sizeof(long_stop) - 1] = 0;
    const char *cases[] = {"z23 --datadir='/tmp/\xc3\xa9' host stop --generation=1", long_stop, NULL, ""};
    TEST("Unsupported or missing hosting stop text preserves a complete result hint") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            struct zcl_present_model_v1 model, expected;
            zcl_present_model_init_v1(&model, ZCL_PRESENT_MODEL_STATUS_CARD);
            (void)snprintf(model.request_id, sizeof(model.request_id), "host-stop-fallback");
            (void)snprintf(model.title, sizeof(model.title), "Hosting result");
            expected = model;
            ASSERT(app_confirm_field(&expected, "Stop: ", i < 2 ?
                "Press C to copy the stop command." : "No confirmed stop command is available."));
            ASSERT(app_discover_host_stop_fields(&model, cases[i]));
            ASSERT(zcl_present_model_validate_v1(&model, why, sizeof(why)));
            ASSERT_EQ(model.item_count, expected.item_count);
            ASSERT(!memcmp(model.items, expected.items, sizeof(model.items)));
            for (uint32_t j = model.item_count; j < ZCL_PRESENT_MODEL_ITEMS_MAX; ++j)
                ASSERT_EQ(model.items[j].value[0], 0);
        }
        ASSERT_EQ(strlen(long_stop), sizeof(long_stop) - 1);
        PASS();
    } _test_next:;
    return failures;
}
static bool tag_discover_host_result(struct tag_discover *d,
    const struct zcl_present_model_v1 *model, const struct zcl_present_window_pages_v1 *pages)
{
    if (strcmp(model->request_id, "discover-host-result")) return true;
    if (d->fail_host_result) return false;
    d->host_stop_visible = pages && pages->page_count &&
        tag_host_stop_visible(model, pages->pages[0].copy_text);
    return true;
}
static bool tag_discover_receive(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    struct tag_discover *d = context; (void)pages;
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    if (!strcmp(model->request_id, "discover-fetch-progress")) return tag_fetch_present(d, model, live);
    if (!tag_discover_host_result(d, model, pages)) return false;
    if (!strcmp(model->request_id, "discover-rebuild-result")) tag_discover_report_result(d, model);
    if (!strcmp(model->request_id, "discover-report-rebuild")) return tag_discover_report_choice(d, model, live, why, cap);
    if (!strcmp(model->request_id, "library-recovery")) d->recovery_shown = true;
    ++d->receive; bool redraw = false, close = false;
    if (!strcmp(model->request_id, "discover-host-original")) return tag_discover_host_choice(d, model, live, why, cap);
    if (d->keep && (!strcmp(model->request_id, "receive-copy") || model->action_count == 0)) {
        int64_t end = platform_time_monotonic_ms() + 60000;
        do {
            live->owner.update(live->owner.context, NULL, false, &redraw, &close);
            if (close) return true;
            platform_sleep_ms(1); /* real-clock: wait for this owner's actual worker */
        } while (platform_time_monotonic_ms() < end);
        return false;
    }
    if (d->keep) return tag_discover_confirm(d, model, live, why, cap);
    struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_DISMISSED};
    live->owner.update(live->owner.context, &event, true, &redraw, &close); return close;
}
static int tag_discover_fetch_close(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; struct tag_discover d = {0};
    TEST("Closing a pending Discover fetch waits, cleans up and never starts Receive") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        atomic_store(&tag_fetch_progress_seen, false); atomic_store(&tag_fetch_progress_release, false); atomic_store(&tag_fetch_progress_entered, false); atomic_store(&tag_fetch_progress_timeout, false);
        tag_require_fetch_progress = true; d.fetch_close = true;
        int offers = g_tag.offers, posts = g_tag.posts;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        (void)app_discover_run(w->j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL);
        tag_require_fetch_progress = false;
        ASSERT(atomic_load(&tag_fetch_progress_seen)); ASSERT(!atomic_load(&tag_fetch_progress_timeout)); ASSERT_EQ(d.receive, 0);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT(!strcmp(zcl_package_copy_str(&reply.data, "status"), "canceled"));
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    }
    TEST("A failed fetch progress presenter waits for worker cleanup and refuses Receive") {
        ASSERT(tag_board_variant(w, NULL, NULL, false)); memset(&d, 0, sizeof(d));
        atomic_store(&tag_fetch_progress_seen, false); atomic_store(&tag_fetch_progress_release, false); atomic_store(&tag_fetch_progress_entered, false); atomic_store(&tag_fetch_progress_timeout, false);
        tag_require_fetch_progress = true; d.fetch_presenter_fail = true;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        (void)app_discover_run(w->j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL);
        tag_require_fetch_progress = false;
        ASSERT(atomic_load(&tag_fetch_progress_seen)); ASSERT(!atomic_load(&tag_fetch_progress_timeout)); ASSERT_EQ(d.receive, 0);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    }
    TEST("A failed selected carrier fetch reports failure without Receive or staging") {
        ASSERT(tag_board_variant(w, NULL, NULL, false)); memset(&d, 0, sizeof(d));
        atomic_store(&tag_fetch_progress_seen, false); atomic_store(&tag_fetch_progress_release, false); atomic_store(&tag_fetch_progress_entered, false); atomic_store(&tag_fetch_progress_timeout, false);
        tag_require_fetch_progress = true; g_tag.fetch_failures = 1;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        (void)app_discover_run(w->j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL);
        tag_require_fetch_progress = false; g_tag.fetch_failures = 0;
        ASSERT(atomic_load(&tag_fetch_progress_seen)); ASSERT(!atomic_load(&tag_fetch_progress_timeout)); ASSERT_EQ(d.receive, 0);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT(!strcmp(d.error_title, "Selected app"));
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    tag_require_fetch_progress = false; atomic_store(&tag_fetch_progress_release, true);
    return failures;
}
struct tag_rpc_fetch { struct json_value input; struct zcl_command_reply reply; };
static atomic_bool tag_rpc_profile_ok;
static const char *tag_rpc_expected_profile;
static char *tag_fetch_rpc_profile(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "fleet_bundle_fetch")) return NULL;
    atomic_store(&tag_fetch_progress_entered, true);
    int64_t end = platform_time_monotonic_ms() + 30000;
    while (!atomic_load(&tag_fetch_progress_release) && platform_time_monotonic_ms() < end) platform_sleep_ms(1);
    atomic_store(&tag_rpc_profile_ok, !strcmp(node_rpc_client_datadir(), tag_rpc_expected_profile) &&
        node_rpc_client_port() == 19381 && atomic_load(&tag_fetch_progress_release));
    return strdup("{\"ok\":false,\"code\":\"TEST_REFUSED\",\"message\":\"fixture refusal\"}");
}
static bool tag_actual_fetch(void *context)
{
    struct tag_rpc_fetch *f = context;
    return zcl_app_inner_call("fleet.bundle.fetch", &f->input, &f->reply, NULL);
}
static int tag_fetch_native_profile(struct tag_world *w)
{
    int failures = 0; struct tag_discover d = {0}; struct tag_rpc_fetch f;
    char out[TAG_PATH];
    char *old = strdup(zcl_native_command_datadir()); int port = zcl_native_command_rpc_port();
    json_init(&f.input); json_set_object(&f.input); zcl_command_reply_init(&f.reply, "zcl.test");
    TEST("Fetch progress worker preserves the actual native RPC profile") {
        int n = snprintf(out, sizeof(out), "%s/profile-fetch.z23share", w->root);
        ASSERT(n > 0 && (size_t)n < sizeof(out));
        ASSERT(old && json_push_kv_str(&f.input, "root", TAG_CARRIER) &&
            json_push_kv_str(&f.input, "sha256", TAG_CARRIER) &&
            json_push_kv_str(&f.input, "out", out) &&
            json_push_kv_int(&f.input, "size", 64) && json_push_kv_int(&f.input, "timeout_s", 1));
        atomic_store(&tag_fetch_progress_entered, false); atomic_store(&tag_fetch_progress_release, false);
        atomic_store(&tag_rpc_profile_ok, false); tag_require_fetch_progress = true;
        tag_rpc_expected_profile = strcmp(old, w->j.a_datadir) ? w->j.a_datadir : w->j.b_datadir;
        zcl_native_bridge_bind_rpc(tag_rpc_expected_profile, 19381); node_rpc_client_set_test_hook(tag_fetch_rpc_profile);
        enum app_fetch_progress_result result = app_fetch_progress_run(tag_actual_fetch, &f, tag_discover_receive, &d);
        node_rpc_client_set_test_hook(NULL); zcl_native_bridge_bind_rpc(old, port); tag_require_fetch_progress = false;
        if (result != APP_FETCH_FAILED || !atomic_load(&tag_rpc_profile_ok))
            fprintf(stderr, "native fetch fixture: result=%d code=%.80s message=%.160s\n",
                (int)result, f.reply.error.code, f.reply.error.message);
        ASSERT_EQ(result, APP_FETCH_FAILED); ASSERT(atomic_load(&tag_rpc_profile_ok)); PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL); if (old) zcl_native_bridge_bind_rpc(old, port);
    tag_require_fetch_progress = false; atomic_store(&tag_fetch_progress_release, true);
    free(old); json_free(&f.input); zcl_command_reply_free(&f.reply); return failures;
}
static int tag_discover_cancel(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; struct tag_discover d = {0};
    TEST("Discover reviews the selected verified offer and native Receive can cancel without hosting") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        int offers = g_tag.offers, posts = g_tag.posts;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL));
        ASSERT_EQ(d.cards, 1); ASSERT_EQ(d.receive, 1); ASSERT(!d.host_prompted);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT(!strcmp(zcl_package_copy_str(&reply.data, "status"), "canceled"));
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        ASSERT_EQ(tag_glob(w->j.b_datadir, "copies/*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    }
    TEST("Discover displays progress while its selected carrier fetch is pending") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        memset(&d, 0, sizeof(d)); atomic_store(&tag_fetch_progress_seen, false); atomic_store(&tag_fetch_progress_release, false); atomic_store(&tag_fetch_progress_entered, false); atomic_store(&tag_fetch_progress_timeout, false);
        tag_require_fetch_progress = true;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        (void)app_discover_run(w->j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL);
        tag_require_fetch_progress = false;
        ASSERT(atomic_load(&tag_fetch_progress_seen)); ASSERT(!atomic_load(&tag_fetch_progress_timeout));
        ASSERT_EQ(d.receive, 1); ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}

/* Exercise the real board RPC and frame ingestion without opening a socket. */
static bool tag_stored_offer_transfer(const uint8_t key[32], const uint8_t signer[32])
{
    uint8_t frame[FLEET_BOARD_FRAME_MAX]; size_t len = 0;
    struct db_fleet_board_post row, received; struct fleet_board_post decoded;
    bool stored = false;
    return db_fleet_board_post_find(&g_real_board.source, key, &row) &&
        row.post.kind == FLEET_BOARD_KIND_OFFER && row.post.scope == FLEET_BOARD_SCOPE_PUBLIC &&
        !strcmp(row.post.room, "apps") && !strcmp(row.post.text, g_tag.text) &&
        !memcmp(row.post.host_pubkey, signer, 32) && fleet_board_post_verify(&row.post) == FLEET_BOARD_OK &&
        fleet_board_frame_encode_post(&row.post, frame, sizeof(frame), &len) == FLEET_BOARD_OK &&
        fleet_board_frame_decode_post(frame, len, &decoded) == FLEET_BOARD_OK &&
        db_fleet_board_post_ingest(&g_real_board.destination, &decoded,
            (int64_t)platform_time_wall_unix(), &stored) == FLEET_BOARD_OK && stored &&
        db_fleet_board_post_find(&g_real_board.destination, key, &received) &&
        !memcmp(received.post.id, key, 32) && !memcmp(received.post.host_pubkey, signer, 32) &&
        !strcmp(received.post.text, g_tag.text);
}

static bool tag_stored_offer(char id[65], char host[65])
{
    struct json_value in, out; json_init(&in); json_init(&out); json_set_object(&in);
    uint8_t key[32], signer[32];
    bool ok = tag_real_board_open() &&
        json_push_kv_str(&in, "kind", "offer") && json_push_kv_str(&in, "room", "apps") &&
        json_push_kv_str(&in, "scope", "public") && json_push_kv_str(&in, "text", g_tag.text) &&
        tag_real_board_rpc("post", &in, &out);
    const char *posted = json_get_str(json_get(&out, "id"));
    ok = ok && posted && strlen(posted) == 64 && fleet_board_id_from_hex(posted, key) &&
        boot_fleet_board_public_identity(signer) && tag_stored_offer_transfer(key, signer);
    if (ok) { memcpy(id, posted, 65); zcl_hex_encode(signer, 32, host); }
    json_free(&out); json_free(&in); return ok;
}

static int tag_stored_offer_catalog(struct tag_world *w)
{
    int failures = 0; char id[65] = {0}, host[65] = {0};
    struct zcl_app_offer_row rows[4]; size_t count = 0;
    struct zcl_command_reply why, reply; struct tag_discover d = {0};
    const char *home = getenv("HOME"); char *saved_home = home ? strdup(home) : NULL;
    if (home && !saved_home) return 1;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Discover reviews an offer stored and ingested by the real private board") {
        ASSERT(tag_stored_offer(id, host));
        g_real_board.list_offers = true;
        int fetches = g_tag.fetches, offers = g_tag.offers, posts = g_tag.posts;
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u);
        ASSERT_EQ(g_tag.fetches, fetches);
        ASSERT(!strcmp(rows[0].post_id, id) && !strcmp(rows[0].host, host));
        ASSERT(!strcmp(rows[0].offer.root, w->offer.root) &&
               !strcmp(rows[0].offer.publisher, w->offer.publisher));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL));
        ASSERT_EQ(d.cards, 1); ASSERT_EQ(d.receive, 1);
        ASSERT(!strcmp(g_tag.shown_id, id));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT_EQ(g_tag.fetches, fetches + 1); ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        ASSERT_EQ(tag_glob(w->j.b_datadir, "copies/*"), 0u);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); tag_real_board_close();
    if (saved_home ? setenv("HOME", saved_home, 1) != 0 : unsetenv("HOME") != 0) failures++;
    free(saved_home); return failures;
}
static int tag_library_discover(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; struct tag_discover d = {0};
    struct app_launch_env env; char why[256]; struct tag_xdg x = {0};
    TEST("My Apps home enters Discover and returns after native Receive cancel") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        ASSERT(tag_xdg_enter(&x, w->j.b_home));
        ASSERT(app_launch_env_from_process(&env, why, sizeof(why)));
        int offers = g_tag.offers, posts = g_tag.posts;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        zcl_test_app_library_discover(&env, w->j.b_datadir, &reply,
            tag_discover_card, tag_discover_receive, &d);
        ASSERT_EQ(d.home, 2); ASSERT_EQ(d.cards, 1); ASSERT_EQ(d.receive, 1);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT_EQ(tag_glob(w->j.b_datadir, "copies/*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    }
    TEST("Discover refusal shows one error then Back returns to the home menu") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        memset(&d, 0, sizeof(d)); g_tag.tamper = true;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        zcl_test_app_library_discover(&env, w->j.b_datadir, &reply,
            tag_discover_card, tag_discover_receive, &d);
        g_tag.tamper = false;
        ASSERT_EQ(d.home, 2); ASSERT_EQ(d.cards, 1); ASSERT_EQ(d.errors, 1); ASSERT_EQ(d.receive, 0);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT(!strcmp(d.error_title, "Selected app"));
        ASSERT(!strcmp(reply.error.code, "SHA256_MISMATCH"));
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    g_tag.tamper = false;
    tag_xdg_leave(&x);
    return failures;
}
struct tag_input_retry { unsigned mode, forms, notices, jobs, cards; };
static bool tag_input_retry_form(void *context, char out[257], bool *submitted, char *why, size_t cap)
{
    struct tag_input_retry *f = context; (void)why; (void)cap;
    if (++f->forms > 2) return false;
    *submitted = !(f->mode == 3 && f->forms == 2);
    if (f->forms == 1) snprintf(out, 257, "incomplete-app-link");
    else snprintf(out, 257, "http://%s/board/apps/v1", TAG_ONION);
    return true;
}
static bool tag_input_retry_job(void *context, const char *mode, const char *url, const char *carrier,
    const struct zcl_app_offer_row *selected, struct app_network_job_result *result,
    struct zcl_command_reply *reply)
{
    struct tag_input_retry *f = context; struct app_network_link link; (void)reply;
    ++f->jobs;
    if (f->forms != 2 || strcmp(mode, "catalog") || carrier || selected ||
        !app_network_link_parse(url, &link) || link.exact) return false;
    result->error = APP_NETWORK_OK; return true;
}
static bool tag_input_retry_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_input_retry *f = context; (void)copy;
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    if (!strcmp(model->request_id, "app-network-notice")) {
        ++f->notices;
        if (f->notices != 1 || f->jobs || strcmp(model->title, "App link not recognized") ||
            model->action_count != 2 || strcmp(model->actions[0].id, "back") ||
            strcmp(model->actions[1].id, "continue") || strcmp(model->actions[1].label, "Retry")) return false;
        event->action_index = f->mode == 1 ? 0 : 1;
        if (f->mode == 2) event->outcome = ZCL_PRESENT_WINDOW_DISMISSED;
        return true;
    }
    ++f->cards;
    for (uint32_t i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, "back")) { event->action_index = i; return true; }
    return false;
}
static int tag_input_retry_case(struct tag_world *w, unsigned mode)
{
    int failures = 0; struct tag_input_retry f = {.mode = mode}; bool shown = false;
    struct zcl_command_reply reply;
    struct app_network_test_hooks hooks = {.form = tag_input_retry_form, .job = tag_input_retry_job};
    TEST("invalid shared links can be corrected or canceled without fetching invalid input") {
        int offers = g_tag.offers, posts = g_tag.posts, enables = g_tag.enables;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!zcl_test_app_network_open_link(w->j.b_datadir, tag_input_retry_card, NULL,
            &f, &reply, &shown, &hooks));
        ASSERT_EQ(f.notices, 1u); ASSERT_EQ(f.forms, mode == 1 || mode == 2 ? 1u : 2u);
        ASSERT_EQ(f.jobs, mode == 0 ? 1u : 0u); ASSERT_EQ(f.cards, mode == 0 ? 1u : 0u);
        ASSERT_EQ(shown, mode == 1 || mode == 2);
        ASSERT(!reply.error.mutated);
        if (mode == 1 || mode == 2) ASSERT(!strcmp(reply.error.code, "BAD_INPUT"));
        else ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts); ASSERT_EQ(g_tag.enables, enables);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}
struct tag_catalog_navigation { struct zcl_app_offer_row row; unsigned jobs, cards, notices; };
static bool tag_catalog_form(void *context, char out[257], bool *submitted, char *why, size_t cap)
{
    (void)context; (void)why; (void)cap;
    int n = snprintf(out, 257, "http://%s/board/apps/v1", TAG_ONION);
    *submitted = n > 0 && n < 257; return *submitted;
}
static bool tag_catalog_job(void *context, const char *mode, const char *url, const char *carrier,
    const struct zcl_app_offer_row *selected, struct app_network_job_result *result,
    struct zcl_command_reply *reply)
{
    struct tag_catalog_navigation *f = context; struct app_network_link link; (void)reply;
    if (strcmp(mode, "catalog") || selected || carrier || !app_network_link_parse(url, &link) || link.exact) return false;
    if (++f->jobs > 2) return false;
    result->error = APP_NETWORK_OK; result->rows[0] = f->row;
    result->count = f->jobs == 1 ? 2 : 1; result->incomplete = f->jobs == 1;
    result->rows[1] = f->row;
    (void)snprintf(result->rows[0].offer.name, sizeof(result->rows[0].offer.name), "%s",
        f->jobs == 1 ? "first/app" : "refreshed/app");
    (void)snprintf(result->rows[1].offer.name, sizeof(result->rows[1].offer.name), "second/app");
    return true;
}
static bool tag_catalog_refreshed(const struct zcl_present_model_v1 *model)
{
    for (uint32_t i = 0; i < model->item_count; ++i)
        if (!strcmp(model->items[i].value, "App: refreshed/app")) return true;
    return false;
}
static bool tag_catalog_cards(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_catalog_navigation *f = context; (void)copy;
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    if (!strcmp(model->request_id, "app-network-notice")) {
        ++f->notices; event->action_index = 1;
        return !strcmp(model->title, "Some offers shown") && strstr(model->summary, "not a complete list");
    }
    static const char *const actions[] = {"next", "previous", "next", "refresh", "back"};
    static const char *const ids[] = {"discover-0", "discover-1", "discover-0", "discover-1", "discover-0"};
    if (f->cards >= 5 || strcmp(model->request_id, ids[f->cards])) return false;
    if (f->cards == 4 && !tag_catalog_refreshed(model)) return false;
    uint32_t selected = model->action_count;
    for (uint32_t i = 0; i < model->action_count; ++i) {
        const char *id = model->actions[i].id;
        if (!strcmp(model->request_id, "discover-0") && !strcmp(id, "previous")) return false;
        if (!strcmp(id, actions[f->cards])) selected = i;
    }
    if (selected == model->action_count) return false;
    ++f->cards; event->action_index = selected; return true;
}
static int tag_catalog_navigation_case(struct tag_world *w)
{
    int failures = 0; struct tag_catalog_navigation f = {0};
    struct zcl_command_reply why, reply; size_t count = 0; bool shown = false;
    struct zcl_app_offer_row rows[4];
    TEST("network Discover refreshes populated results and preserves the incomplete-sample notice") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u); f.row = rows[0];
        struct app_network_test_hooks hooks = {.form = tag_catalog_form, .job = tag_catalog_job};
        int offers = g_tag.offers, posts = g_tag.posts, enables = g_tag.enables;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!zcl_test_app_network_open_link(w->j.b_datadir, tag_catalog_cards, NULL,
            &f, &reply, &shown, &hooks));
        ASSERT_EQ(f.cards, 5u); ASSERT_EQ(f.jobs, 2u); ASSERT_EQ(f.notices, 1u);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts); ASSERT_EQ(g_tag.enables, enables);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}
struct tag_stage_retry { struct zcl_app_offer_row row; unsigned jobs, notices, phase; bool direct, pins, catalog_fail; };
static bool tag_stage_form(void *context, char out[257], bool *submitted, char *why, size_t cap)
{
    struct tag_stage_retry *f = context; (void)why; (void)cap;
    int n = f->direct ? snprintf(out, 257, "http://%s/board/apps/v1/%s", TAG_ONION, f->row.post_id) :
        snprintf(out, 257, "http://%s/board/apps/v1", TAG_ONION);
    *submitted = n > 0 && n < 257; return *submitted;
}
static bool tag_stage_pins(const struct tag_stage_retry *f, const char *mode,
    const struct app_network_link *link, const char *carrier, const struct zcl_app_offer_row *selected)
{
    return link->exact && !strcmp(link->post_id, f->row.post_id) &&
        (f->direct ? (!strcmp(mode, "direct") && !selected && !carrier) :
         (!strcmp(mode, "carrier") && selected && carrier && !strcmp(carrier, TAG_ONION) &&
          !strcmp(selected->post_id, f->row.post_id) && !strcmp(selected->offer.root, f->row.offer.root) &&
          !strcmp(selected->offer.sha256, f->row.offer.sha256) &&
          !strcmp(selected->offer.publisher, f->row.offer.publisher)));
}
static bool tag_stage_job(void *context, const char *mode, const char *url, const char *carrier,
    const struct zcl_app_offer_row *selected, struct app_network_job_result *result,
    struct zcl_command_reply *reply)
{
    struct tag_stage_retry *f = context; struct app_network_link link;
    if (!app_network_link_parse(url, &link)) return false;
    if (!strcmp(mode, "catalog") && !f->catalog_fail) { result->rows[0] = f->row; result->count = 1; return true; }
    if (!f->catalog_fail) f->pins = f->pins && tag_stage_pins(f, mode, &link, carrier, selected);
    ++f->jobs; result->error = APP_NETWORK_UNAVAILABLE; result->protocol_valid = true;
    result->diagnostic_valid = true; result->diagnostic.phase = f->phase;
    result->diagnostic.transport_ok = true; result->diagnostic.last_http_status = 404;
    return zcl_test_app_network_failure_reply(result, reply);
}
static bool tag_stage_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_stage_retry *f = context; (void)copy;
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    if (!strcmp(model->request_id, "app-network-notice")) {
        const char *message = f->phase == APP_NET_PHASE_BOARD ?
            (f->catalog_fail ? "Could not retrieve the app list." : "Could not retrieve the signed offer.") :
            f->phase == APP_NET_PHASE_NONE ? "Try again, or ask for a share file." : "Could not retrieve the app file.";
        if (strcmp(model->title, "Could not retrieve app") || model->action_count != 2 || strcmp(model->actions[0].label, "Back") ||
            strcmp(model->actions[1].label, "Retry") || !strstr(model->summary, message)) return false;
        event->action_index = f->notices++ == 0 ? 1 : 0; return true;
    }
    for (uint32_t i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, "review")) { event->action_index = i; return true; }
    return false;
}
static int tag_stage_case(struct tag_world *w, unsigned phase, bool direct, bool catalog_fail)
{
    int failures = 0; struct zcl_command_reply why, reply; size_t count = 0; bool shown = false;
    struct zcl_app_offer_row rows[4]; struct tag_stage_retry f = {.phase = phase, .direct = direct, .pins = true, .catalog_fail = catalog_fail};
    TEST("network retry reports the failed stage and preserves the selected offer") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u); f.row = rows[0];
        struct app_network_test_hooks hooks = {.form = tag_stage_form, .job = tag_stage_job};
        int offers = g_tag.offers, posts = g_tag.posts, fetches = g_tag.fetches;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!zcl_test_app_network_open_link(w->j.b_datadir, tag_stage_card, NULL, &f, &reply, &shown, &hooks));
        ASSERT_EQ(f.jobs, 2u); ASSERT_EQ(f.notices, 2u); ASSERT(f.pins && shown && !reply.error.mutated);
        const struct json_value *worker = json_get(json_get(&reply.data, "failure_facts"), "worker");
        ASSERT(worker && json_get_int(json_get(worker, "http_status")) == 404 &&
            json_get_bool(json_get(worker, "transport_ok")));
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts); ASSERT_EQ(g_tag.fetches, fetches);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}
#define TAG_TOR_GUI_POST "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
struct tag_tor_gui { unsigned scenario, jobs, notices; bool pins; };
static bool tag_tor_gui_form(void *context, char out[257], bool *submitted, char *why, size_t cap)
{
    (void)context; (void)why; (void)cap;
    int n = snprintf(out, 257, "http://%s/board/apps/v1/%s", TAG_ONION, TAG_TOR_GUI_POST);
    *submitted = n > 0 && n < 257; return *submitted;
}
static bool tag_tor_gui_job(void *context, const char *mode, const char *url, const char *carrier,
    const struct zcl_app_offer_row *selected, struct app_network_job_result *result,
    struct zcl_command_reply *reply)
{
    struct tag_tor_gui *f = context; struct app_network_link link;
    f->pins = f->pins && !strcmp(mode, "direct") && !carrier && !selected &&
        app_network_link_parse(url, &link) && link.exact && !strcmp(link.post_id, TAG_TOR_GUI_POST);
    ++f->jobs; result->error = f->scenario == 6 ? APP_NETWORK_UNAVAILABLE : APP_NETWORK_TIMEOUT;
    result->protocol_valid = f->scenario != 1; result->diagnostic_valid = f->scenario != 2;
    result->diagnostic.phase = f->scenario == 3 ? APP_NET_PHASE_NONE : APP_NET_PHASE_TOR;
    result->diagnostic.attempts = f->scenario == 4 ? 1 : 0;
    result->diagnostic.elapsed_ms = f->scenario == 5 ? 119999 : 120000;
    return zcl_test_app_network_failure_reply(result, reply);
}
static bool tag_tor_gui_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_tor_gui *f = context; (void)copy;
    if (!zcl_present_model_validate_v1(model, why, cap) || strcmp(model->request_id, "app-network-notice") ||
        model->action_count != 2 || strcmp(model->actions[0].label, "Back") || strcmp(model->actions[1].label, "Retry")) return false;
    bool deadline = f->scenario == 0;
    if ((strcmp(model->title, "Tor not ready") == 0) != deadline ||
        (strstr(model->summary, "Check connectivity") != NULL) != deadline ||
        zcl_present_canvas_text_width(model->summary, strlen(model->summary), 15u) > 636u) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = f->notices++ == 0 ? 1 : 0;
    return true;
}
static int tag_tor_gui_case(struct tag_world *w, unsigned scenario)
{
    int failures = 0; struct zcl_command_reply reply; bool shown = false;
    struct tag_tor_gui f = {.scenario = scenario, .pins = true};
    TEST("shared app reports only a proven Tor bootstrap deadline") {
        struct app_network_test_hooks hooks = {.form = tag_tor_gui_form, .job = tag_tor_gui_job};
        int posts = g_tag.posts, offers = g_tag.offers, fetches = g_tag.fetches;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!zcl_test_app_network_open_link(w->j.b_datadir, tag_tor_gui_card, NULL, &f, &reply, &shown, &hooks));
        ASSERT_EQ(f.jobs, 2u); ASSERT_EQ(f.notices, 2u); ASSERT(f.pins && shown && !reply.error.mutated);
        ASSERT_EQ(g_tag.posts, posts); ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.fetches, fetches);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    return failures;
}
struct tag_link_fixture { struct tag_discover discover; struct zcl_app_offer_row row; unsigned homes, jobs, errors, mode; bool action_error_title; };
static bool tag_link_form(void *context, char out[257], bool *submitted, char *why, size_t cap)
{
    struct tag_link_fixture *f = context; (void)why; (void)cap;
    int n = snprintf(out, 257, "http://%s/board/apps/v1/%s", TAG_ONION, f->row.post_id);
    *submitted = n > 0 && n < 257; return *submitted;
}
static bool tag_link_discover_actions(const struct zcl_present_model_v1 *model, char *why, size_t cap)
{
    return zcl_present_model_validate_v1(model, why, cap) && model->action_count == 4 &&
        !strcmp(model->actions[0].id, "catalog") && !strcmp(model->actions[1].id, "open-link") &&
        !strcmp(model->actions[2].id, "discover-back") && !strcmp(model->actions[3].id, "recover-copies");
}
static bool tag_link_cards(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_link_fixture *f = context;
    if (!strcmp(model->request_id, "library-discover-options")) {
        if (!tag_link_discover_actions(model, why, cap)) return false;
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = 1; return true;
    }
    if (!strcmp(model->request_id, "library-home")) {
        if (!zcl_present_model_validate_v1(model, why, cap) || model->action_count != 4 ||
            strcmp(model->actions[1].id, "discover")) return false;
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = f->homes++ ? 3 : 1;
        f->discover.home = f->homes; return true;
    }
    if (!strcmp(model->request_id, "library-error")) {
        ++f->errors; f->action_error_title = !strcmp(model->title, "Could not complete this action");
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = 0; return true;
    }
    return tag_discover_card(&f->discover, model, copy, event, why, cap);
}
static bool tag_link_receive(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    struct tag_link_fixture *f = context;
    return tag_discover_receive(&f->discover, model, pages, live, why, cap);
}
static bool tag_link_selected(const struct tag_link_fixture *f, const char *carrier,
    const struct zcl_app_offer_row *selected)
{
    return selected && carrier && !strcmp(carrier, TAG_ONION) &&
        !strcmp(selected->post_id, f->row.post_id) && !strcmp(selected->offer.sha256, f->row.offer.sha256);
}
static bool tag_link_bytes(struct app_network_job_result *result)
{
    result->bytes = malloc(g_tag.len); if (!result->bytes) return false;
    memcpy(result->bytes, g_tag.bytes, g_tag.len); result->len = g_tag.len; return true;
}
static bool tag_link_frame(const struct tag_link_fixture *f, char *out, size_t cap)
{
    struct fleet_board_post *p = zcl_calloc(1, sizeof(*p), "test.link.post");
    if (!p) return false;
    uint8_t sk[32], pk[32], wire[4096]; size_t len = 0;
    tag_identity(sk, pk, 0x5a);
    p->kind = FLEET_BOARD_KIND_OFFER; p->scope = FLEET_BOARD_SCOPE_PUBLIC;
    p->created_at = (uint64_t)f->row.created_at; p->ttl = 86400;
    snprintf(p->room, sizeof(p->room), "apps"); snprintf(p->agent, sizeof(p->agent), "app.publish");
    snprintf(p->text, sizeof(p->text), "%s", g_tag.text); p->text_len = (uint32_t)strlen(p->text);
    bool ok = fleet_board_post_sign(p, sk, pk) == FLEET_BOARD_OK &&
        fleet_board_frame_encode_post(p, wire, sizeof(wire), &len) == FLEET_BOARD_OK && len * 2u + 1u <= cap;
    if (ok) zcl_hex_encode(wire, len, out);
    free(p); return ok;
}
static bool tag_link_job(void *context, const char *mode, const char *url, const char *carrier,
    const struct zcl_app_offer_row *selected, struct app_network_job_result *result,
    struct zcl_command_reply *reply)
{
    struct tag_link_fixture *f = context; (void)reply;
    struct app_network_link parsed;
    if (!app_network_link_parse(url, &parsed) || !parsed.exact || strcmp(parsed.post_id, f->row.post_id)) return false;
    ++f->jobs; result->error = APP_NETWORK_OK;
    if (f->mode == 1) { result->cancelled = true; (void)json_push_kv_str(&reply->data, "status", "canceled"); return false; }
    if (f->mode == 2) { zcl_package_copy_fail(reply, "TEMP_CLEANUP_FAILED", true, "Private cleanup failed.", "fixture"); return false; }
    if (!strcmp(mode, "direct") && !selected && !carrier) {
        if (!tag_link_frame(f, result->frame, sizeof(result->frame))) return false;
        return tag_link_bytes(result);
    }
    if (!strcmp(mode, "exact") && !selected && !carrier) { result->rows[0] = f->row; result->count = 1; return true; }
    if (strcmp(mode, "carrier") || !tag_link_selected(f, carrier, selected)) return false;
    return tag_link_bytes(result);
}
static int tag_library_link_cancel(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply why, reply; struct app_launch_env env; char message[256];
    struct tag_link_fixture f = {0}; struct zcl_app_offer_row rows[4]; size_t count = 0; struct tag_xdg x = {0};
    struct tag_world fresh = *w; struct stat st;
    char *home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool had_home = getenv("HOME") != NULL;
    TEST("My Apps opens the exact link and native Receive cancel keeps nothing") {
        ASSERT(!had_home || home); ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why); ASSERT_EQ(count, 1u); f.row = rows[0];
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_link_first_use"));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root));
        ASSERT(rmdir(fresh.j.b_datadir) == 0 && chmod(fresh.j.b_home, 0755) == 0);
        ASSERT(setenv("HOME", fresh.j.b_home, 1) == 0 && tag_xdg_enter(&x, fresh.j.b_home));
        ASSERT(app_launch_env_from_process(&env, message, sizeof(message)));
        struct app_network_test_hooks hooks = {.form = tag_link_form, .job = tag_link_job, .receive = tag_link_receive};
        int offers = g_tag.offers, posts = g_tag.posts;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        zcl_test_app_library_network(&env, fresh.j.b_datadir, &reply, tag_link_cards, NULL, &f, &hooks);
        ASSERT_EQ(f.homes, 2u); ASSERT_EQ(f.jobs, 1u); ASSERT_EQ(f.discover.receive, 1);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT(lstat(fresh.j.b_datadir, &st) != 0 && errno == ENOENT);
        ASSERT_EQ(tag_glob(fresh.j.b_home, ".app-get-*"), 0u); zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    tag_xdg_leave(&x); if (home) { (void)setenv("HOME", home, 1); free(home); } else if (!had_home) (void)unsetenv("HOME");
    return failures;
}
static int tag_library_link_fault(struct tag_world *w, unsigned mode)
{
    int failures = 0; struct zcl_command_reply why, reply; struct app_launch_env env; char message[256];
    struct tag_link_fixture f = {.mode = mode}; struct zcl_app_offer_row rows[4]; size_t count = 0; struct tag_xdg x = {0};
    char *home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool had_home = getenv("HOME") != NULL;
    TEST("link cancellation or uncertain cleanup does not retry or lose mutation") {
        ASSERT(!had_home || home); ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why); ASSERT_EQ(count, 1u); f.row = rows[0];
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0 && tag_xdg_enter(&x, w->j.b_home));
        ASSERT(app_launch_env_from_process(&env, message, sizeof(message)));
        struct app_network_test_hooks hooks = {.form = tag_link_form, .job = tag_link_job, .receive = tag_link_receive};
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        zcl_test_app_library_network(&env, w->j.b_datadir, &reply, tag_link_cards, NULL, &f, &hooks);
        ASSERT_EQ(f.jobs, 1u); ASSERT_EQ(f.discover.receive, 0);
        if (mode == 1) ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated && f.homes == 2 && !f.errors);
        else ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && reply.error.mutated &&
            !strcmp(reply.error.code, "TEMP_CLEANUP_FAILED") && f.homes == 1 && f.errors == 1 && f.action_error_title);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    tag_xdg_leave(&x); if (home) { (void)setenv("HOME", home, 1); free(home); } else if (!had_home) (void)unsetenv("HOME");
    return failures;
}
static bool tag_link_late_worker(void *context, const struct app_network_job_args *args,
    struct app_network_job_result *result)
{
    struct tag_link_fixture *f = context; ++f->jobs;
    if (args->network != zcl_native_command_network()) return false;
    result->rows[0] = f->row; result->count = 1; result->error = APP_NETWORK_OK; return true;
}
static bool tag_link_late_notice(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    (void)context; (void)pages;
    if (!zcl_present_model_validate_v1(model, why, cap) || strcmp(model->request_id, "app-network-progress")) return false;
    bool redraw = false, close = false; int64_t end = platform_time_monotonic_ms() + 5000;
    while (!close && platform_time_monotonic_ms() < end) {
        live->owner.update(live->owner.context, NULL, false, &redraw, &close);
        if (!close) platform_sleep_ms(1); /* real-clock: test completion barrier */
    }
    if (!close) return false;
    live->owner.update(live->owner.context, NULL, true, &redraw, &close); return close;
}
static int tag_library_link_late_cancel(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply why, reply; struct app_launch_env env; char message[256];
    struct tag_link_fixture f = {0}; struct zcl_app_offer_row rows[4]; size_t count = 0; struct tag_xdg x = {0};
    char *home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool had_home = getenv("HOME") != NULL;
    TEST("closing after worker completion still cancels before Receive") {
        ASSERT(!had_home || home); ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why); ASSERT_EQ(count, 1u); f.row = rows[0];
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0 && tag_xdg_enter(&x, w->j.b_home));
        ASSERT(app_launch_env_from_process(&env, message, sizeof(message)));
        struct app_network_test_hooks hooks = {.form = tag_link_form, .worker = tag_link_late_worker, .receive = tag_link_receive};
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        zcl_test_app_library_network(&env, w->j.b_datadir, &reply, tag_link_cards, tag_link_late_notice, &f, &hooks);
        ASSERT_EQ(f.jobs, 1u); ASSERT_EQ(f.discover.receive, 0); ASSERT_EQ(f.homes, 2u);
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-network-*"), 0u);
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    tag_xdg_leave(&x); if (home) { (void)setenv("HOME", home, 1); free(home); } else if (!had_home) (void)unsetenv("HOME");
    return failures;
}
static bool tag_profile_canceled(const struct zcl_command_reply *reply, const struct tag_discover *d,
    const char *node, const char *stage_parent)
{
    return reply->status == ZCL_COMMAND_STATUS_PASSED && !reply->error.mutated && d->receive == 1 &&
        !strcmp(zcl_native_command_datadir(), node) &&
        !strncmp(g_tag.fetch_out, stage_parent, strlen(stage_parent));
}
static int tag_library_profile(struct tag_world *w)
{
    int failures = 0; struct tag_world fresh = *w; struct tag_xdg x = {0};
    struct tag_discover d = {0}; struct app_launch_env env; char why[256];
    bool had_home = getenv("HOME") != NULL;
    char *old_home = had_home ? strdup(getenv("HOME")) : NULL;
    char *old_node = strdup(zcl_native_command_datadir()); int old_port = zcl_native_command_rpc_port();
    struct json_value input; json_init(&input); json_set_object(&input);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("My Apps uses its explicit app profile while the node target stays separate") {
        ASSERT((!had_home || old_home) && old_node && test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_profile"));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root));
        ASSERT(rmdir(fresh.j.b_datadir) == 0 && chmod(fresh.j.b_home, 0755) == 0);
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false) && setenv("HOME", fresh.j.b_home, 1) == 0);
        ASSERT(tag_xdg_enter(&x, fresh.j.b_home) && app_launch_env_from_process(&env, why, sizeof(why)));
        zcl_native_bridge_bind_rpc(w->j.a_datadir, 0);
        ASSERT(json_push_kv_str(&input, "datadir", fresh.j.b_datadir));
        g_tag.fetch_out[0] = 0; int offers = g_tag.offers, posts = g_tag.posts;
        zcl_test_app_library_request(&env, &request, &reply, tag_discover_card, tag_discover_receive, &d);
        struct stat st;
        ASSERT(tag_profile_canceled(&reply, &d, w->j.a_datadir, fresh.j.b_home));
        ASSERT(lstat(fresh.j.b_datadir, &st) != 0 && errno == ENOENT);
        ASSERT_EQ(tag_glob(fresh.j.b_home, ".app-get-*"), 0u);
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts); PASS();
    }
    TEST("My Apps without an app profile retains the bound node datadir") {
        json_free(&input); json_init(&input); json_set_object(&input);
        zcl_command_reply_free(&reply); zcl_command_reply_init(&reply, "zcl.app_open.v1");
        memset(&d, 0, sizeof(d)); g_tag.fetch_out[0] = 0;
        int offers = g_tag.offers, posts = g_tag.posts;
        zcl_test_app_library_request(&env, &request, &reply, tag_discover_card, tag_discover_receive, &d);
        ASSERT(tag_profile_canceled(&reply, &d, w->j.a_datadir, w->j.a_datadir));
        ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts); PASS();
    } _test_next:;
    if (old_node) { zcl_native_bridge_bind_rpc(old_node, old_port); free(old_node); }
    tag_xdg_leave(&x);
    if (old_home) { (void)setenv("HOME", old_home, 1); free(old_home); }
    else if (!had_home) (void)unsetenv("HOME");
    zcl_command_reply_free(&reply); json_free(&input); return failures;
}
static bool tag_kept_selection(const struct app_launch_env *env,
    struct app_selection *selection)
{
    struct app_selection_routes routes;
    return app_selection_routes_load(env->state_dir, &routes) == APP_SELECTION_OK && routes.count == 1 &&
        app_selection_load(env->state_dir, routes.names[0], selection) == APP_SELECTION_OK;
}
static bool tag_stop_receipt(const struct tag_discover *d, const char *datadir)
{
    if (!d->pid) return true;
    char image[TAG_PATH], resolved[PATH_MAX], actual[APP_LAUNCH_PATH_MAX]; uint64_t start = 0;
    int n = snprintf(image, sizeof(image), "%s/app_build/images/%s", datadir, d->image);
    return n > 0 && (size_t)n < sizeof(image) && realpath(image, resolved) &&
        app_proc_identity(d->pid, actual, &start) && start == d->start &&
        !strcmp(actual, resolved) && asf_alive_then_stop(d->pid);
}
static bool tag_first_use_cancel(struct tag_world *fresh)
{
    struct tag_discover cancel = {0}; struct zcl_command_reply reply; struct stat st;
    int offers = g_tag.offers, posts = g_tag.posts;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    bool ok = !app_discover_run(fresh->j.b_datadir, tag_discover_card, tag_discover_receive, &cancel, &reply, NULL) &&
        reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        lstat(fresh->j.b_datadir, &st) != 0 && errno == ENOENT &&
        tag_glob(fresh->j.b_home, ".app-get-*") == 0 && g_tag.offers == offers && g_tag.posts == posts;
    zcl_command_reply_free(&reply); return ok;
}
static bool tag_fixture_worker(const struct tag_world *w, char worker[PATH_MAX])
{
    char input[PATH_MAX];
    int n = snprintf(input, sizeof(input), "%s/build/bin/z23-dev", w->saved_cwd);
    return n > 0 && (size_t)n < sizeof(input) && realpath(input, worker);
}
static bool tag_rebuild_post_identity(const struct tag_world *, const struct tag_discover *);
static bool tag_link_rebuild_result(const struct tag_world *w, const struct tag_link_fixture *f,
                                    const struct zcl_command_reply *reply, int mode, int posts)
{
    if (!f->discover.pid || reply->status != ZCL_COMMAND_STATUS_PASSED) return false;
    if (mode == 2) return !f->discover.report_prompted && g_tag.posts == posts;
    if (!f->discover.report_prompted || !f->discover.report_count_visible) return false;
    if (mode == 1) return g_tag.posts == posts + 1 && tag_rebuild_post_identity(w, &f->discover);
    return g_tag.posts == posts;
}
static bool tag_link_cached_second(struct tag_link_fixture *f, struct zcl_command_reply *reply,
    const struct app_network_test_hooks *hooks, const char *datadir, int posts, bool *shown)
{
    zcl_command_reply_free(reply); zcl_command_reply_init(reply, "zcl.app_open.v1");
    if (!tag_stop_receipt(&f->discover, datadir)) return false;
    memset(&f->discover, 0, sizeof(f->discover)); f->discover.keep = true; f->discover.reply = reply;
    bool done = zcl_test_app_network_open_link(datadir, tag_link_cards, tag_link_receive, f, reply, shown, hooks);
    tag_discover_capture(&f->discover);
    const char *status = zcl_package_copy_str(&reply->data, "rebuild_report");
    return done && status && strstr(status, "cached image") && f->discover.report_result &&
        !f->discover.report_prompted && !f->discover.report_result_publish && g_tag.posts == posts;
}
static bool tag_real_board_for_mode(int mode)
{ return mode != 0 && mode != 1 ? true : tag_real_board_open(); }

static bool tag_real_board_result_for_mode(int mode, const struct tag_discover *d)
{
    if (mode == 0) return !g_real_board.transferred;
    if (mode == 1) return g_real_board.transferred && d->report_result_one;
    return true;
}

static int tag_link_rebuild_choice(struct tag_world *w, int mode)
{
    int failures = 0; struct zcl_command_reply reply, why; struct tag_link_fixture f = {0};
    struct zcl_app_offer_row rows[4]; size_t count = 0; struct tag_world fresh = *w; char worker[PATH_MAX];
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool fixture_ready = false, shown = false;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Direct link offers an optional signed rebuild report after a real fresh build") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_link_rebuild"));
        ASSERT(tag_fixture_worker(w, worker)); ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root));
        fixture_ready = true; ASSERT(tag_board_variant(&fresh, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why); ASSERT_EQ(count, 1u);
        f.row = rows[0]; f.discover.keep = true; f.discover.reply = &reply;
        ASSERT(tag_real_board_for_mode(mode));
        f.discover.report_rebuild = mode == 1; f.discover.close_keep = mode == 2;
        f.discover.comparison_mode = mode == 3 ? 3 : mode == 4 ? 2 : 0;
        ASSERT(setenv("HOME", fresh.j.b_home, 1) == 0);
        int posts = g_tag.posts;
        struct app_network_test_hooks hooks = {.form = tag_link_form, .job = tag_link_job,
            .receive = tag_link_receive, .worker_path = worker};
        tag_comparison_seed_mode = f.discover.comparison_mode; tag_comparison_seed_ok = false;
        if (mode == 3 || mode == 4) app_discover_test_evidence_hook(tag_comparison_seed);
        bool done = zcl_test_app_network_open_link(fresh.j.b_datadir, tag_link_cards, tag_link_receive,
            &f, &reply, &shown, &hooks);
        app_discover_test_evidence_hook(NULL);
        tag_discover_capture(&f.discover);
        ASSERT(done && tag_link_rebuild_result(w, &f, &reply, mode, posts));
        ASSERT(tag_real_board_result_for_mode(mode, &f.discover));
        if (mode == 3 || mode == 4) ASSERT(tag_comparison_seed_ok);
        if (mode == 5) ASSERT(tag_link_cached_second(&f, &reply, &hooks, fresh.j.b_datadir, posts, &shown));
        PASS();
    } _test_next:;
    app_discover_test_evidence_hook(NULL); g_tag.malformed_board = false;
    tag_real_board_close();
    if (fixture_ready && !tag_stop_receipt(&f.discover, fresh.j.b_datadir)) ++failures;
    zcl_command_reply_free(&reply);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); } else (void)unsetenv("HOME");
    return failures;
}
static bool tag_host_failure_wire(struct zcl_command_reply *reply, const char *expected_carrier)
{
    char wire[32768]; const struct zcl_command_spec *spec = asf_spec("app.library");
    size_t n = spec ? zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, reply, wire, sizeof(wire)) : 0;
    struct json_value decoded; json_init(&decoded);
    bool parsed = n && n < sizeof(wire) && json_read(&decoded, wire, n);
    const struct json_value *facts = json_get(json_get(&decoded, "error"), "facts");
    const char *host = zcl_package_copy_str(facts, "hosting_host"), *carrier = zcl_package_copy_str(facts, "hosting_carrier");
    bool retained = parsed && json_get_bool(json_get(facts, "hosting_enabled")) && host && carrier &&
        !strcmp(host, TAG_LOCAL_HOST) && !strcmp(carrier, expected_carrier) &&
        json_get_int(json_get(facts, "hosting_generation")) == 1;
    json_free(&decoded); return retained;
}
static int tag_host_result_failure(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply;
    struct tag_discover d = {.keep = true, .host_original = true, .fail_host_result = true};
    struct tag_world fresh = *w; char worker[PATH_MAX];
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool fixture_ready = false;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Discover preserves enabled hosting identity when its result cannot be displayed") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_host_result"));
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root)); fixture_ready = true;
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false) && setenv("HOME", fresh.j.b_home, 1) == 0);
        d.reply = &reply;
        ASSERT(!app_discover_run_test(fresh.j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL, worker));
        tag_discover_capture(&d);
        ASSERT(d.host_prompted && d.pid > 0 && reply.error.mutated && !strcmp(reply.error.code, "HOSTING_RESULT_UNAVAILABLE"));
        ASSERT_EQ(d.errors, 1); ASSERT(!strcmp(d.error_title, "Hosting result"));
        ASSERT(tag_host_failure_wire(&reply, fresh.offer.carrier)); PASS();
    } _test_next:;
    if (fixture_ready && !tag_stop_receipt(&d, fresh.j.b_datadir)) ++failures;
    zcl_command_reply_free(&reply);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); } else (void)unsetenv("HOME");
    return failures;
}
static bool tag_comparison_case_result(const struct tag_discover *d, int mode, int posts)
{
    if (!tag_comparison_seed_ok || !d->report_prompted || !d->report_count_visible) return false;
    if (mode == 4) return d->report_result && d->report_result_unavailable &&
        !d->report_result_count && !d->report_result_two && g_tag.posts == posts + 1;
    return !d->report_result && g_tag.posts == posts;
}
static bool tag_unconfirmed_report(const struct tag_discover *d, const struct zcl_command_reply *reply, int posts)
{
    const char *status = zcl_package_copy_str(&reply->data, "rebuild_report");
    const char *retry = zcl_package_copy_str(&reply->data, "rebuild_retry");
    return d->report_prompted && d->report_result && g_tag.posts == posts + 1 &&
        status && strstr(status, "publication unconfirmed") && retry &&
        strstr(retry, "fleet board post --kind=result") && strstr(retry, g_tag.result_text);
}
static bool tag_rebuild_case_result(const struct tag_discover *d, const struct zcl_command_reply *reply,
    int mode, int posts)
{
    if (!d->pid || !reply->error.mutated || reply->status != ZCL_COMMAND_STATUS_PASSED) return false;
    const char *continuation = zcl_package_copy_str(&reply->data, "continuation");
    if (mode == 0) return !d->report_prompted && g_tag.posts == posts && continuation &&
        !strcmp(continuation, "previewed");
    if (mode >= 2) return tag_comparison_case_result(d, mode, posts);
    return tag_unconfirmed_report(d, reply, posts);
}
static int tag_rebuild_case(struct tag_world *w, int mode)
{
    int failures = 0; struct zcl_command_reply reply;
    struct tag_discover d = {.keep = true, .close_keep = mode == 0,
        .report_rebuild = mode == 1 || mode == 4, .comparison_mode = mode};
    struct tag_world fresh = *w; char worker[PATH_MAX];
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool fixture_ready = false;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Discover keeps Close and uncertain report outcomes distinct") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_report"));
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root)); fixture_ready = true;
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false) && setenv("HOME", fresh.j.b_home, 1) == 0);
        int posts = g_tag.posts; g_tag.fail_result_post = mode == 1; d.reply = &reply;
        tag_comparison_seed_mode = mode; tag_comparison_seed_ok = false;
        if (mode >= 2) app_discover_test_evidence_hook(tag_comparison_seed);
        bool done = app_discover_run_test(fresh.j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL, worker);
        app_discover_test_evidence_hook(NULL);
        g_tag.fail_result_post = false; tag_discover_capture(&d);
        ASSERT(done && tag_rebuild_case_result(&d, &reply, mode, posts)); PASS();
    } _test_next:;
    app_discover_test_evidence_hook(NULL); g_tag.fail_result_post = false; g_tag.malformed_board = false;
    if (fixture_ready && !tag_stop_receipt(&d, fresh.j.b_datadir)) ++failures;
    zcl_command_reply_free(&reply);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); } else (void)unsetenv("HOME");
    return failures;
}
static int tag_cached_comparison(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; struct tag_discover d = {.keep = true};
    struct tag_world fresh = *w; char worker[PATH_MAX]; bool fixture_ready = false;
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Discover shows cached comparison without asking to publish") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_cached_comparison"));
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root)); fixture_ready = true;
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false) && setenv("HOME", fresh.j.b_home, 1) == 0);
        int posts = g_tag.posts; d.reply = &reply;
        ASSERT(app_discover_run_test(fresh.j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL, worker));
        tag_discover_capture(&d); ASSERT(d.report_prompted && !d.report_result && tag_stop_receipt(&d, fresh.j.b_datadir));
        zcl_command_reply_free(&reply); zcl_command_reply_init(&reply, "zcl.app_open.v1");
        memset(&d, 0, sizeof(d)); d.keep = true; d.reply = &reply;
        ASSERT(app_discover_run_test(fresh.j.b_datadir, tag_discover_card, tag_discover_receive, &d, &reply, NULL, worker));
        tag_discover_capture(&d);
        const char *status = zcl_package_copy_str(&reply.data, "rebuild_report");
        ASSERT(status && strstr(status, "cached image") && d.report_result && d.report_result_count &&
            !d.report_prompted && !d.report_result_publish && g_tag.posts == posts); PASS();
    } _test_next:;
    if (fixture_ready && !tag_stop_receipt(&d, fresh.j.b_datadir)) ++failures;
    zcl_command_reply_free(&reply);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); } else (void)unsetenv("HOME");
    return failures;
}
static ssize_t tag_wait_read(int fd, void *buf, size_t size, int timeout_ms)
{
    struct pollfd p = {.fd = fd, .events = POLLIN | POLLHUP}; int n;
    do { n = poll(&p, 1, timeout_ms); } while (n < 0 && errno == EINTR);
    if (n <= 0) return -1;
    ssize_t got; do { got = read(fd, buf, size); } while (got < 0 && errno == EINTR);
    return got;
}
static pid_t tag_wait_child(pid_t child, int *status)
{
    pid_t waited = -1;
    if (child > 0) do { waited = waitpid(child, status, 0); } while (waited < 0 && errno == EINTR);
    return waited;
}
static bool tag_record_worker(bool have_pid, pid_t worker, char executable[APP_LAUNCH_PATH_MAX], uint64_t *start)
{
    return have_pid && worker > 1 && app_proc_identity((long)worker, executable, start);
}
static void tag_kill_same_worker(pid_t worker, const char *executable, uint64_t start)
{
    char current[APP_LAUNCH_PATH_MAX]; uint64_t now = 0;
    if (app_proc_identity((long)worker, current, &now) && now == start && !strcmp(current, executable))
        (void)kill(worker, SIGKILL);
}
static void tag_lifeline_intermediate(int event_pipe[2], int pid_pipe[2])
{
    close(event_pipe[0]); close(pid_pipe[0]); pid_t worker = fork();
    if (!worker) {
        close(pid_pipe[1]); struct app_network_lifeline guard;
        if (!app_network_lifeline_start(&guard, (uint64_t)getppid(), 5000)) _exit(2);
        if (write(event_pipe[1], "R", 1) != 1) _exit(2);
        for (;;) pause();
    }
    if (write(pid_pipe[1], &worker, sizeof(worker)) != (ssize_t)sizeof(worker)) _exit(2);
    close(pid_pipe[1]); close(event_pipe[1]); for (;;) pause();
}
static bool tag_lifeline_normal(void)
{
    int fds[2]; if (pipe(fds)) return false;
    pid_t child = fork();
    if (!child) {
        close(fds[0]); struct app_network_lifeline guard;
        bool ok = app_network_lifeline_start(&guard, (uint64_t)getppid(), 5000) && app_network_lifeline_stop(&guard);
        if (ok) ok = write(fds[1], "D", 1) == 1;
        _exit(ok ? 0 : 2);
    }
    close(fds[1]); char byte = 0;
    bool done = child > 0 && tag_wait_read(fds[0], &byte, 1, 3000) == 1 && byte == 'D';
    if (child > 0 && !done) (void)kill(child, SIGKILL);
    int status = 0; pid_t waited = tag_wait_child(child, &status);
    close(fds[0]); return done && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
static bool tag_lifeline_deadline(void)
{
    int fds[2]; if (pipe(fds)) return false;
    pid_t child = fork();
    if (!child) {
        close(fds[0]); struct app_network_lifeline guard;
        if (!app_network_lifeline_start(&guard, (uint64_t)getppid(), 300)) _exit(2);
        if (write(fds[1], "R", 1) != 1) _exit(2);
        for (;;) pause();
    }
    close(fds[1]); char byte = 0;
    bool ready = child > 0 && tag_wait_read(fds[0], &byte, 1, 3000) == 1 && byte == 'R';
    bool eof = ready && tag_wait_read(fds[0], &byte, 1, 3000) == 0;
    if (child > 0 && !eof) (void)kill(child, SIGKILL);
    int status = 0; pid_t waited = tag_wait_child(child, &status);
    close(fds[0]); return ready && eof && waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 124;
}
static bool tag_lifeline_wait_eof(int fd)
{
    char byte = 0; ssize_t after = tag_wait_read(fd, &byte, 1, 7000);
    if (after == 1) after = tag_wait_read(fd, &byte, 1, 3000);
    return after == 0;
}
static bool tag_wait_child_bounded(pid_t child, int *status, unsigned timeout_ms)
{
    int64_t start = platform_time_monotonic_ms(); if (start < 0) return false;
    int64_t end = start + timeout_ms;
    for (;;) {
        pid_t got = waitpid(child, status, WNOHANG);
        if (got == child) return true;
        if (got < 0 && errno != EINTR) return false;
        int64_t now = platform_time_monotonic_ms(); if (now < 0 || now >= end) return false;
        platform_sleep_ms(10); /* real-clock: owned child completion bound */
    }
}
static void tag_lifeline_blocked_child(int data[2], int ready[2])
{
    close(data[0]); close(ready[0]); struct app_network_lifeline guard;
    if (!app_network_lifeline_start(&guard, (uint64_t)getppid(), 300)) _exit(2);
    if (write(ready[1], "R", 1) != 1) _exit(2);
    close(ready[1]); char bytes[4096] = {0};
    for (;;) if (write(data[1], bytes, sizeof(bytes)) < 0 && errno != EINTR) _exit(3);
}
static bool tag_lifeline_blocked_output(void)
{
    int data[2], ready[2]; if (pipe(data)) return false;
    if (pipe(ready)) { close(data[0]); close(data[1]); return false; }
    pid_t child = fork();
    if (!child) tag_lifeline_blocked_child(data, ready);
    close(data[1]); close(ready[1]); char byte = 0;
    bool armed = child > 0 && tag_wait_read(ready[0], &byte, 1, 3000) == 1 && byte == 'R';
    int status = 0; bool exited = armed && tag_wait_child_bounded(child, &status, 3000);
    if (child > 0 && !exited) { (void)kill(child, SIGKILL); (void)tag_wait_child(child, &status); }
    close(ready[0]); close(data[0]);
    return armed && exited && WIFEXITED(status) && WEXITSTATUS(status) == 124;
}
struct tag_failing_clock { atomic_bool zero; };
static int64_t tag_clock_sample(void *context)
{
    struct tag_failing_clock *clock = context;
    return atomic_load_explicit(&clock->zero, memory_order_acquire) ? 0 : 1000000000LL;
}
static void tag_lifeline_clock_child(int ready[2], bool zero_first)
{
    close(ready[0]); struct tag_failing_clock clock; atomic_init(&clock.zero, zero_first);
    clock_iface_t iface = {.now_monotonic_ns = tag_clock_sample, .now_wall_ms = tag_clock_sample, .self = &clock};
    clock_set_default(&iface); struct app_network_lifeline guard;
    bool armed = app_network_lifeline_start(&guard, (uint64_t)getppid(), 5000);
    if (zero_first) { if (armed || write(ready[1], "R", 1) != 1) _exit(2); _exit(0); }
    if (!armed || write(ready[1], "R", 1) != 1) _exit(2);
    atomic_store_explicit(&clock.zero, true, memory_order_release);
    for (;;) pause();
}
static bool tag_lifeline_clock_failure(bool zero_first)
{
    int ready[2]; if (pipe(ready)) return false;
    pid_t child = fork();
    if (!child) tag_lifeline_clock_child(ready, zero_first);
    close(ready[1]); char byte = 0;
    bool ready_seen = child > 0 && tag_wait_read(ready[0], &byte, 1, 3000) == 1 && byte == 'R';
    int status = 0; bool exited = ready_seen && tag_wait_child_bounded(child, &status, 3000);
    if (child > 0 && !exited) { (void)kill(child, SIGKILL); (void)tag_wait_child(child, &status); }
    close(ready[0]);
    return ready_seen && exited && WIFEXITED(status) && WEXITSTATUS(status) == (zero_first ? 0 : 124);
}
static bool tag_lifeline_parent_loss(void)
{
    int event_pipe[2], pid_pipe[2]; if (pipe(event_pipe)) return false;
    if (pipe(pid_pipe)) { close(event_pipe[0]); close(event_pipe[1]); return false; }
    pid_t parent = fork();
    if (!parent) tag_lifeline_intermediate(event_pipe, pid_pipe);
    close(event_pipe[1]); close(pid_pipe[1]); pid_t worker = -1; char byte = 0;
    bool have_pid = parent > 0 && tag_wait_read(pid_pipe[0], &worker, sizeof(worker), 3000) == sizeof(worker) && worker > 1;
    bool ready = have_pid && tag_wait_read(event_pipe[0], &byte, 1, 3000) == 1 && byte == 'R';
    char executable[APP_LAUNCH_PATH_MAX] = {0}; uint64_t start = 0;
    bool identity = tag_record_worker(have_pid, worker, executable, &start);
    if (parent > 0) (void)kill(parent, SIGKILL);
    int status = 0; pid_t waited = tag_wait_child(parent, &status);
    bool eof = tag_lifeline_wait_eof(event_pipe[0]);
    if (!eof && identity) tag_kill_same_worker(worker, executable, start);
    close(event_pipe[0]); close(pid_pipe[0]);
    return ready && identity && waited == parent && WIFSIGNALED(status) && eof;
}
static int tag_lifeline(void)
{
    int failures = 0;
    TEST("network lifeline joins normally") { ASSERT(tag_lifeline_normal()); PASS(); }
    TEST("network lifeline refuses zero clock at start and during watch") {
        ASSERT(tag_lifeline_clock_failure(true)); ASSERT(tag_lifeline_clock_failure(false)); PASS();
    }
    TEST("network lifeline stops an armed worker at its hard deadline") { ASSERT(tag_lifeline_deadline()); PASS(); }
    TEST("network lifeline stops a worker blocked writing its reply") { ASSERT(tag_lifeline_blocked_output()); PASS(); }
    TEST("network lifeline closes worker pipe after its armed parent dies") { ASSERT(tag_lifeline_parent_loss()); PASS(); } _test_next:;
    return failures;
}
static bool tag_directory_empty(const char *path)
{
    DIR *d = opendir(path); if (!d) return false;
    bool empty = true; struct dirent *entry;
    while ((entry = readdir(d)))
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) { empty = false; break; }
    closedir(d); return empty;
}
static bool tag_worker_missing_capture(const char *const argv[])
{
    struct app_network_job_args args = {.mode = "direct", .timeout_ms = 1000};
    struct app_network_job_result result = {.error = APP_NETWORK_UNAVAILABLE};
    return !zcl_test_app_network_job_capture(&args, argv, &result) && result.launched && result.reaped &&
        result.exit_observed && result.exit_code == 2 && result.eof && !result.timed_out &&
        !result.overflow && !result.protocol_valid;
}
static int tag_worker_invalid(struct tag_world *w)
{
    int failures = 0; char worker[PATH_MAX], home[TAG_PATH], url[257], bytes[256], parent[32];
    char *old = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    bool had_home = getenv("HOME") != NULL, made = false;
    TEST("reserved network worker rejects malformed invocation before node startup") {
        ASSERT(!had_home || old); ASSERT(tag_fixture_worker(w, worker));
        ASSERT(test_mkdtemp(home, sizeof(home), "app_network_worker")); made = true;
        ASSERT(setenv("HOME", home, 1) == 0);
        ASSERT(snprintf(url, sizeof(url), "http://%s/board/apps/v1/%064d", TAG_ONION, 0) > 0);
        snprintf(parent, sizeof(parent), "%llu", (unsigned long long)getpid());
        const char *missing[] = {worker, "--app-network-worker", NULL};
        const char *extra[] = {worker, "--app-network-worker", "invalid", NULL};
        const char *malformed[] = {worker, "--app-network-worker", "carrier", url, TAG_ONION,
            "{bad", home, "0", "0", "1234", "1000", "v1", parent, "main", NULL};
        struct zcl_spawn_binary_observation out;
        ASSERT(!zcl_spawn_capture_binary(missing, bytes, sizeof(bytes), 5000, &out).ok && out.exit_observed && out.exit_code == 2);
        ASSERT(!zcl_spawn_capture_binary(extra, bytes, sizeof(bytes), 5000, &out).ok && out.exit_observed && out.exit_code == 2);
        ASSERT(!zcl_spawn_capture_binary(malformed, bytes, sizeof(bytes), 5000, &out).ok &&
            out.exit_observed && out.exit_code == 2);
        ASSERT(tag_worker_missing_capture(missing));
        ASSERT(tag_directory_empty(home)); PASS();
    } _test_next:;
    if (old) { (void)setenv("HOME", old, 1); free(old); } else if (!had_home) (void)unsetenv("HOME");
    if (made && rmdir(home) != 0) ++failures;
    return failures;
}
static bool tag_worker_binding(const char *root, struct stat *st)
{
    char dir[PATH_MAX], file[PATH_MAX];
    int a = snprintf(dir, sizeof(dir), "%s/zcode", root);
    int b = snprintf(file, sizeof(file), "%s/chain-binding.v1", dir);
    if (a <= 0 || (size_t)a >= sizeof(dir) || b <= 0 || (size_t)b >= sizeof(file) ||
        stat(root, st) || mkdir(dir, 0700)) return false;
    FILE *fp = fopen(file, "w");
    if (!fp) return false;
    bool ok = fputs("invalid binding\n", fp) >= 0;
    return fclose(fp) == 0 && ok;
}
static bool tag_worker_refused(const char *root, const char *output)
{
    char torlog[PATH_MAX]; struct stat unused;
    struct app_network_job_args args = {.mode = "direct"};
    struct app_network_job_result result = {0};
    bool refused = !zcl_test_app_network_job_parse(output, strlen(output), &args, &result);
    int t = snprintf(torlog, sizeof(torlog), "%s/tor.log", root);
    return refused && result.protocol_valid && result.diagnostic_valid && result.error == APP_NETWORK_STORE_REFUSED &&
        result.diagnostic.phase == APP_NET_PHASE_STORE && result.diagnostic.attempts == 0 &&
        t > 0 && (size_t)t < sizeof(torlog) && lstat(torlog, &unused) != 0 && errno == ENOENT;
}
static bool tag_worker_chain_call(const char *worker, const char *root, const struct stat *st,
    const char *network, bool valid)
{
    char url[257], dev[32], ino[32], parent[32], output[256];
    if (snprintf(url, sizeof(url), "http://%s/board/apps/v1/%064d", TAG_ONION, 0) <= 0) return false;
    (void)snprintf(dev, sizeof(dev), "%llu", (unsigned long long)st->st_dev);
    (void)snprintf(ino, sizeof(ino), "%llu", (unsigned long long)st->st_ino);
    (void)snprintf(parent, sizeof(parent), "%llu", (unsigned long long)getpid());
    const char *args[] = {worker, "--app-network-worker", "direct", url, "-", "-", root,
        dev, ino, "1234", "1000", "v1", parent, network, NULL};
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(args, output, sizeof(output) - 1, 5000, &observed);
    if (!observed.exit_observed || observed.timed_out || observed.overflow) return false;
    if (!valid) return !result.ok && observed.exit_code == 2 && observed.output_len == 0;
    output[observed.output_len] = 0;
    return result.ok && observed.exit_code == 0 && tag_worker_refused(root, output);
}
static int tag_worker_chain(struct tag_world *w)
{
    int failures = 0; char worker[PATH_MAX], root[TAG_PATH] = ""; struct stat st;
    TEST("cold network worker selects a validated chain and refuses the store before Tor") {
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(test_mkdtemp(root, sizeof(root), "app_network_chain"));
        ASSERT(tag_worker_binding(root, &st));
        ASSERT(!strcmp(an_scratch_chain_token(CHAIN_MAIN), "main"));
        ASSERT(!strcmp(an_scratch_chain_token(CHAIN_TESTNET), "test"));
        ASSERT(!strcmp(an_scratch_chain_token(CHAIN_REGTEST), "regtest"));
        ASSERT(!an_scratch_chain_token(CHAIN_MAX_NETWORK_TYPES));
        ASSERT(tag_worker_chain_call(worker, root, &st, "main", true));
        ASSERT(tag_worker_chain_call(worker, root, &st, "test", true));
        ASSERT(tag_worker_chain_call(worker, root, &st, "regtest", true));
        ASSERT(tag_worker_chain_call(worker, root, &st, "invalid", false));
        ASSERT(tag_worker_chain_call(worker, root, &st, NULL, false));
        PASS();
    } _test_next:;
    if (root[0] && test_rm_rf_recursive(root) != 0) ++failures;
    return failures;
}
static void tag_share_prepared_same(void *context, const struct app_selection *selection,
                                    struct zcl_command_reply *reply)
{
    (void)context; char version[65]; zcl_hex_encode(selection->version, 32, version);
    if (!json_push_kv_str(&reply->data, "version", version))
        zcl_package_copy_fail(reply, "ALLOC", false, "Cannot record prepared selection", "fixture");
}
static void tag_cancelled_share(void *context, const struct app_selection *selection,
                                const char *path, struct zcl_command_reply *reply)
{
    struct tag_discover *d = context; (void)selection; (void)path;
    d->share_canceled = true;
    if (!json_push_kv_str(&reply->data, "status", "canceled"))
        zcl_package_copy_fail(reply, "ALLOC", false, "Cannot record cancellation", "fixture");
}
static bool tag_rebuild_post_identity(const struct tag_world *w, const struct tag_discover *d)
{
    struct json_value report; json_init(&report);
    bool ok = json_read(&report, g_tag.result_text, strlen(g_tag.result_text));
    const char *schema = zcl_package_copy_str(&report, "schema"), *publisher = zcl_package_copy_str(&report, "publisher");
    const char *root = zcl_package_copy_str(&report, "release_root"), *image = zcl_package_copy_str(&report, "image");
    ok = ok && schema && publisher && root && image && !strcmp(schema, "zcl.app_rebuild.v1") &&
        !strcmp(publisher, w->offer.publisher) && !strcmp(root, w->offer.root) && !strcmp(image, d->image);
    json_free(&report); return ok && d->report_result;
}
static void tag_discover_failure_diagnostic(const struct tag_discover *d, const struct zcl_command_reply *reply,
    char *wire, size_t capacity)
{
    if (d->pid && d->detail == 3 && d->errors == 1) return;
    wire[0] = 0; (void)json_write(&reply->data, wire, capacity);
    printf("  [discover diagnostic: receive=%d home=%d detail=%d errors=%d code=%s message=%s first=%s final=%s]\n",
        d->receive, d->home, d->detail, d->errors, reply->error.code, reply->error.message, d->first_result, wire);
}
static int tag_library_kept_failure(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; struct tag_discover d = {.keep = true, .cancel_after_error = true, .host_original = true, .report_rebuild = true};
    struct app_launch_env env; char why[256], wire[32768], worker[PATH_MAX];
    struct app_selection selection = {0}; struct tag_xdg x = {0};
    struct tag_world fresh = *w; char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    bool fixture_ready = false;
    TEST("Discover keeps the exact received app then preserves its compact reference on later failure") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_discover"));
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root));
        fixture_ready = true;
        ASSERT(rmdir(fresh.j.b_datadir) == 0 && chmod(fresh.j.b_home, 0755) == 0);
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false)); ASSERT(setenv("HOME", fresh.j.b_home, 1) == 0);
        ASSERT(tag_xdg_enter(&x, fresh.j.b_home));
        ASSERT(app_launch_env_from_process(&env, why, sizeof(why)));
        ASSERT(tag_first_use_cancel(&fresh));
        int offers = g_tag.offers, enables = g_tag.enables, posts = g_tag.posts;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        d.reply = &reply;
        tag_rebuild_controls_seen = tag_rebuild_controls_ok = false;
        app_discover_test_evidence_hook(tag_rebuild_evidence_controls);
        zcl_test_app_library_discover_worker_share(&env, fresh.j.b_datadir, &reply,
            tag_discover_card, tag_discover_receive, &d, worker, tag_share_prepared_same, tag_cancelled_share);
        app_discover_test_evidence_hook(NULL);
        g_tag.tamper = false;
        tag_discover_capture(&d);
        tag_discover_failure_diagnostic(&d, &reply, wire, sizeof(wire));
        ASSERT(d.pid > 0); ASSERT(tag_rebuild_controls_seen && tag_rebuild_controls_ok); ASSERT(d.report_prompted); ASSERT(d.report_count_visible); ASSERT_EQ(g_tag.posts, posts + 1);
        ASSERT(tag_rebuild_post_identity(w, &d));
        ASSERT(d.host_prompted && d.host_identity); ASSERT(d.host_stop_visible); ASSERT_EQ(g_tag.offers, offers + 1);
        ASSERT_EQ(g_tag.enables, enables + 1); ASSERT(strstr(g_tag.enable_text, w->offer.root));
        ASSERT(tag_kept_selection(&env, &selection));
        ASSERT_EQ(d.detail, 3); ASSERT(d.share_canceled); ASSERT_EQ(d.errors, 1);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && reply.error.mutated);
        ASSERT(!strcmp(reply.error.code, "SHA256_MISMATCH"));
        const struct json_value *facts = json_get(&reply.data, "failure_facts");
        const struct json_value *kept = json_get(facts, "historical_keep");
        ASSERT(kept && !strcmp(zcl_package_copy_str(kept, "name"), selection.app));
        ASSERT(json_get_int(json_get(kept, "selection_revision")) == (int64_t)selection.revision);
        const struct zcl_command_spec *spec = asf_spec("app.library");
        ASSERT(spec);
        size_t n = zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &reply, wire, sizeof(wire));
        ASSERT(n && n < sizeof(wire) && strstr(wire, "historical_keep") && strstr(wire, selection.app));
        zcl_command_reply_free(&reply); PASS();
    } _test_next:;
    app_discover_test_evidence_hook(NULL);
    g_tag.tamper = false;
    if (fixture_ready && !tag_stop_receipt(&d, fresh.j.b_datadir)) ++failures;
    tag_xdg_leave(&x);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); }
    else (void)unsetenv("HOME");
    return failures;
}
static bool tag_kept_reference(const struct json_value *kept, const struct app_selection *selection)
{
    char version[65], image[65], record[65];
    zcl_hex_encode(selection->version, 32, version); zcl_hex_encode(selection->image, 32, image);
    zcl_hex_encode(selection->record, 32, record);
    const char *name = zcl_package_copy_str(kept, "name"), *v = zcl_package_copy_str(kept, "version");
    const char *i = zcl_package_copy_str(kept, "image_sha3"), *r = zcl_package_copy_str(kept, "record_id");
    const struct json_value *revision = json_get(kept, "selection_revision");
    return name && v && i && r && revision && revision->type == JSON_INT &&
        !strcmp(name, selection->app) && !strcmp(v, version) && !strcmp(i, image) &&
        !strcmp(r, record) && json_get_int(revision) == (int64_t)selection->revision;
}
/* This is a real same-session Discover/Receive/Keep, followed by a real
 * local save and draft preview/Keep; only the window presenter is scripted. */
struct tag_second_keep {
    struct tag_discover first, second;
    struct app_launch_env *env;
    struct app_selection prior, current;
    char head[65]; unsigned step, mode;
    int lists_before_guard;
    bool edited, card, share, guard_requested;
};
static bool tag_second_save(struct tag_second_keep *s, const char *text, char version[65])
{
    if (!asf_put(s->prior.copy, "include/tiny.h", text)) return false;
    struct asf_leaf leaf; asf_open(&leaf);
    bool ok = json_push_kv_str(&leaf.in, "dir", s->prior.copy) &&
        asf_plan_confirm("zcode.package.version.save", &leaf);
    if (ok) (void)snprintf(version, 65, "%s", asf_get(&leaf, "version"));
    asf_close(&leaf); return ok && strlen(version) == 64;
}
static bool tag_second_edit(struct tag_second_keep *s)
{
    if (!tag_kept_selection(s->env, &s->prior)) return false;
    struct json_value first; json_init(&first);
    bool ok = json_read(&first, s->first.first_result, strlen(s->first.first_result)) &&
        tag_kept_reference(json_get(&first, "kept"), &s->prior);
    json_free(&first);
    if (!ok || !tag_second_save(s, "#define TINY_NAME \"tinyapp-edited\"\n", s->head)) return false;
    char prior[65]; zcl_hex_encode(s->prior.version, 32, prior);
    return strcmp(s->head, prior) != 0;
}
static bool tag_second_action(const struct zcl_present_model_v1 *model,
    struct zcl_present_window_event_v1 *event, const char *id)
{
    for (unsigned i = 0; i < model->action_count; ++i) if (!strcmp(model->actions[i].id, id)) {
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = i; return true;
    }
    return false;
}
static bool tag_second_updated_card(struct tag_second_keep *s,
    const struct zcl_present_model_v1 *model, struct zcl_present_window_event_v1 *event)
{
    tag_discover_capture(&s->second);
    struct app_selection saved; uint8_t head[32];
    s->card = tag_kept_selection(s->env, &saved) && zcl_hex_decode_lower(s->head, head, sizeof(head)) &&
        saved.revision == s->prior.revision + 1 && !memcmp(saved.version, head, sizeof(head));
    if (s->card) s->current = saved;
    return s->card && tag_second_action(model, event, "share");
}
static bool tag_second_followup(struct tag_second_keep *s, const struct zcl_present_model_v1 *model,
    struct zcl_present_window_event_v1 *event)
{
    if (!strcmp(model->request_id, "library-error")) {
        event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
        event->outcome = ZCL_PRESENT_WINDOW_DISMISSED; return true;
    }
    if (!strcmp(model->request_id, "library-share-options")) {
        s->share = true;
        if (!s->mode) {
            event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
            event->outcome = ZCL_PRESENT_WINDOW_DISMISSED; return true;
        }
        if (!s->first.share_canceled) return tag_second_action(model, event, "share-file");
        if (s->mode == 1) {
            event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
            event->outcome = ZCL_PRESENT_WINDOW_DISMISSED; return true;
        }
        return tag_second_action(model, event, "share-back");
    }
    if (!strcmp(model->request_id, "library-home")) {
        s->lists_before_guard = g_tag.lists;
        s->guard_requested = true;
        return tag_second_action(model, event, "discover");
    }
    if (!strcmp(model->request_id, "library-discover-options")) {
        s->lists_before_guard = g_tag.lists;
        return tag_second_action(model, event, "catalog");
    }
    if (model->action_count && !strcmp(model->actions[0].id, "open"))
        return tag_second_action(model, event, "back");
    return tag_second_action(model, event, "home");
}
static bool tag_second_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_second_keep *s = context;
    tag_discover_capture(&s->first);
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    if (s->first.kept && !s->edited && model->action_count && !strcmp(model->actions[0].id, "open")) {
        s->edited = tag_second_edit(s);
        return s->edited && tag_second_action(model, event, "back");
    }
    if (!s->edited) return tag_discover_card(&s->first, model, copy, event, why, cap);
    if (s->card) return tag_second_followup(s, model, event);
    if (s->step == 0) { ++s->step; return tag_second_action(model, event, "choose"); }
    if (s->step == 1) { ++s->step; return tag_second_action(model, event, "change-options"); }
    if (s->step == 2) { ++s->step; return tag_second_action(model, event, "draft"); }
    return tag_second_updated_card(s, model, event);
}
static bool tag_second_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    struct tag_second_keep *s = context;
    return tag_discover_receive(&s->first, model, pages, live, why, cap);
}
static bool tag_second_setup(struct tag_world *w, struct tag_world *fresh, struct tag_xdg *x,
    struct app_launch_env *env, char worker[PATH_MAX], char why[256], bool *fixture_ready)
{
    if (!test_mkdtemp(fresh->root, sizeof(fresh->root), "app_get_two_keeps") ||
        !tag_fixture_worker(w, worker) || !asf_journey_init(&fresh->j, "tinyapp", w->repo, fresh->root)) return false;
    *fixture_ready = true;
    return rmdir(fresh->j.b_datadir) == 0 && chmod(fresh->j.b_home, 0755) == 0 &&
        tag_board_variant(fresh, NULL, NULL, false) && setenv("HOME", fresh->j.b_home, 1) == 0 &&
        tag_xdg_enter(x, fresh->j.b_home) && app_launch_env_from_process(env, why, 256);
}
static bool tag_second_cleanup(struct tag_second_keep *s, const struct tag_world *fresh,
    struct tag_xdg *x, bool fixture_ready, bool captured, char *saved_home)
{
    bool ok = true;
    if (fixture_ready && (s->second.pid != s->first.pid || s->second.start != s->first.start) &&
        !tag_stop_receipt(&s->second, fresh->j.b_datadir)) ok = false;
    if (fixture_ready && !tag_stop_receipt(&s->first, fresh->j.b_datadir)) ok = false;
    tag_xdg_leave(x);
    if (captured && (saved_home ? setenv("HOME", saved_home, 1) : unsetenv("HOME"))) ok = false;
    free(saved_home); return ok;
}
static bool tag_second_two_complete(const struct tag_second_keep *s)
{
    return s->first.kept && s->edited && s->second.kept && s->card &&
        s->share && s->first.pid > 0 && s->second.pid > 0 && s->first.pid != s->second.pid;
}
static bool tag_second_outcome(const struct tag_second_keep *s, const struct zcl_command_reply *reply)
{
    if (!tag_second_two_complete(s)) return false;
    if (!s->mode) return reply->status == ZCL_COMMAND_STATUS_PASSED && reply->error.mutated;
    if (s->mode == 1) return reply->status == ZCL_COMMAND_STATUS_PASSED && reply->error.mutated && s->first.share_canceled;
    return reply->status != ZCL_COMMAND_STATUS_PASSED && reply->error.mutated &&
        !strcmp(reply->error.code, "RECOVERY_TOO_LARGE") && s->guard_requested &&
        s->first.share_canceled && s->lists_before_guard == g_tag.lists;
}
static bool tag_second_facts(const struct tag_second_keep *s, const struct json_value *facts)
{
    const struct json_value *prior = json_get(facts, "historical_keep");
    const struct json_value *second = json_get(facts, s->mode ? "historical_draft_keep" : "kept");
    if (!tag_kept_reference(second, &s->current)) return false;
    if (prior) return tag_kept_reference(prior, &s->prior);
    return s->mode > 1 && json_get_bool(json_get(facts, "details_unavailable"));
}
static bool tag_second_wire(const struct tag_second_keep *s, struct zcl_command_reply *reply)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = asf_spec("app.library");
    char wire[32768u + 1u]; /* app.library's complete success envelope. */
    struct zcl_command_budget_fixture budget = {.budget_bytes = spec ? (size_t)spec->budget_bytes : 0};
    if (s->mode > 1) budget.budget_bytes = ZCL_COMMAND_ERROR_BUDGET;
    size_t n = spec ? zcl_command_registry_test_reply_wire_fixture(reg, spec, reply, &budget, wire, sizeof(wire)) : 0;
    struct json_value doc; json_init(&doc);
    bool ok = n && n <= budget.budget_bytes && n < sizeof(wire) && json_read(&doc, wire, n);
    const struct json_value *container = s->mode > 1 ? json_get(json_get(&doc, "error"), "facts") : json_get(&doc, "data");
    ok = ok && tag_second_facts(s, container);
    json_free(&doc); return ok;
}
static int tag_second_keep_case(struct tag_world *w, unsigned mode)
{
    int failures = 0; struct tag_world fresh = *w; struct tag_xdg x = {0};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
    struct app_launch_env env; char why[256], worker[PATH_MAX];
    struct tag_second_keep s = {.first = {.keep = true, .reply = &reply}, .second = {.reply = &reply}, .env = &env, .mode = mode};
    const char *home = getenv("HOME"); char *saved_home = home ? strdup(home) : NULL; bool captured = !home || saved_home;
    bool fixture_ready = false;
    TEST("Discover Receive Keep then draft Keep returns to the new selected card") {
        ASSERT(captured && tag_second_setup(w, &fresh, &x, &env, worker, why, &fixture_ready));
        int posts = g_tag.posts, enables = g_tag.enables;
        zcl_test_app_library_discover_worker_share(&env, fresh.j.b_datadir, &reply,
            tag_second_card, tag_second_present, &s, worker, tag_share_prepared_same, tag_cancelled_share);
        tag_discover_capture(&s.first);
        tag_discover_capture(&s.second);
        printf("  two Keeps: first=%d edited=%d step=%u second=%d card=%d share=%d status=%d code=%s\n",
            s.first.kept, s.edited, s.step, s.second.kept, s.card, s.share, reply.status, reply.error.code);
        ASSERT(tag_second_outcome(&s, &reply));
        ASSERT(tag_second_facts(&s, mode > 1 ? json_get(&reply.data, "failure_facts") : &reply.data));
        ASSERT(tag_second_wire(&s, &reply));
        ASSERT_EQ(g_tag.posts, posts); ASSERT_EQ(g_tag.enables, enables);
        PASS();
    } _test_next:;
    if (!tag_second_cleanup(&s, &fresh, &x, fixture_ready, captured, saved_home)) ++failures;
    zcl_command_reply_free(&reply); return failures;
}
static int tag_second_keep_cases(struct tag_world *w)
{
    int failures = tag_second_keep_case(w, 0);
    failures += tag_second_keep_case(w, 1);
    failures += tag_second_keep_case(w, 2);
    return failures;
}
static void tag_oversized_share(void *context, const struct app_selection *selection,
    const char *path, struct zcl_command_reply *reply)
{
    (void)context; (void)selection; (void)path;
    char large[2100], evidence[256], message[192];
    memset(large, '\\', sizeof(large) - 1); large[sizeof(large) - 1] = 0;
    memset(evidence, '\\', sizeof(evidence) - 1); evidence[sizeof(evidence) - 1] = 0;
    memset(message, '\\', sizeof(message) - 1); message[sizeof(message) - 1] = 0;
    struct json_value facts; json_init(&facts); json_set_object(&facts);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
        "FIXTURE_OVERSIZED", "share", false, true, message, evidence);
    memset(reply->error.next_action, '\\', sizeof(reply->error.next_action) - 1);
    reply->error.next_action[sizeof(reply->error.next_action) - 1] = 0;
    memset(reply->error.current_state, '\\', sizeof(reply->error.current_state) - 1);
    reply->error.current_state[sizeof(reply->error.current_state) - 1] = 0;
    memset(reply->error.failure_id, '\\', sizeof(reply->error.failure_id) - 1);
    reply->error.failure_id[sizeof(reply->error.failure_id) - 1] = 0;
    (void)json_push_kv_str(&facts, "destination", large);
    (void)json_push_kv_str(&facts, "secondary", "still available");
    (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
}
static bool tag_cleanup_recovery_wire(struct zcl_command_reply *reply,
    const struct app_selection *selection)
{
    char wire[32768]; const struct zcl_command_spec *spec = asf_spec("app.library");
    if (!spec || !zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, reply, wire, sizeof(wire))) return false;
    struct json_value decoded; json_init(&decoded);
    bool parsed = json_read(&decoded, wire, strlen(wire));
    const struct json_value *kept = json_get(json_get(json_get(&decoded, "error"), "facts"), "historical_keep");
    bool matched = parsed && tag_kept_reference(kept, selection); json_free(&decoded); return matched;
}
static bool tag_oversized_recovery_wire(struct zcl_command_reply *reply,
    const struct app_selection *selection)
{
    char wire[3073]; const struct zcl_command_spec *spec = asf_spec("app.library");
    char evidence[40]; memset(evidence, '\\', sizeof(evidence) - 1); evidence[39] = '\0';
    struct zcl_command_budget_fixture fixture = {.authority_evidence = evidence,
        .debited_zat = INT64_MAX, .remaining_zat = INT64_MAX, .elapsed_us = INT64_MAX,
        .budget_bytes = ZCL_COMMAND_ERROR_BUDGET, .presented = true, .alias = true};
    if (!spec || !zcl_command_registry_test_reply_wire_fixture(zcl_command_catalog(), spec,
        reply, &fixture, wire, sizeof(wire))) return false;
    struct json_value decoded; json_init(&decoded);
    bool parsed = json_read(&decoded, wire, strlen(wire));
    const struct json_value *facts = json_get(json_get(&decoded, "error"), "facts");
    const char *message = zcl_package_copy_str(json_get(&decoded, "error"), "message");
    const char *secondary = zcl_package_copy_str(facts, "secondary");
    bool matched = parsed && tag_kept_reference(json_get(facts, "historical_keep"), selection) &&
        json_get_bool(json_get(facts, "details_unavailable")) && !json_get(facts, "destination") &&
        secondary && !strcmp(secondary, "still available") && message && strlen(message) == 191;
    json_free(&decoded); return matched;
}
static int tag_library_oversized_failure(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
    struct tag_discover d = {.keep = true, .oversized_share = true};
    struct tag_world fresh = *w; struct tag_xdg x = {0}; struct app_launch_env env;
    struct app_selection selection = {0}; char why[256], worker[PATH_MAX];
    char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL; bool fixture_ready = false;
    TEST("Keep survives a later oversized failure with exact bounded recovery") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_oversized"));
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root)); fixture_ready = true;
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false) && setenv("HOME", fresh.j.b_home, 1) == 0);
        ASSERT(tag_xdg_enter(&x, fresh.j.b_home) && app_launch_env_from_process(&env, why, sizeof(why)));
        int offers = g_tag.offers, enables = g_tag.enables, posts = g_tag.posts;
        d.reply = &reply;
        zcl_test_app_library_discover_worker_share(&env, fresh.j.b_datadir, &reply,
            tag_discover_card, tag_discover_receive, &d, worker, tag_share_prepared_same, tag_oversized_share);
        tag_discover_capture(&d);
        ASSERT(d.pid > 0 && d.kept && d.detail == 1 && tag_kept_selection(&env, &selection));
        ASSERT(d.host_prompted && d.host_identity && d.report_prompted); ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.enables, enables); ASSERT_EQ(g_tag.posts, posts);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && reply.error.mutated &&
            !strcmp(reply.error.code, "FIXTURE_OVERSIZED"));
        ASSERT(tag_oversized_recovery_wire(&reply, &selection)); PASS();
    } _test_next:;
    if (fixture_ready && !tag_stop_receipt(&d, fresh.j.b_datadir)) ++failures;
    zcl_command_reply_free(&reply); tag_xdg_leave(&x);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); }
    else (void)unsetenv("HOME");
    return failures;
}
static bool tag_cleanup_foreign(struct tag_discover *d, const char *root)
{
    char foreign[TAG_PATH], canonical[PATH_MAX];
    int n = snprintf(foreign, sizeof(foreign), "%s/foreign", root);
    if (n <= 0 || (size_t)n >= sizeof(foreign) || mkdir(foreign, 0700) ||
        !realpath(foreign, canonical) || strlen(canonical) >= sizeof(d->swap.foreign)) return false;
    memcpy(d->swap.foreign, canonical, strlen(canonical) + 1);
    return asf_put(d->swap.foreign, "offer.z23share", "foreign stays\n");
}
static bool tag_cleanup_navigation(const struct tag_discover *d, bool fail_error_view)
{
    return fail_error_view ? (d->recovery_shown && d->browser == 0 && d->home == 1) :
        (!d->recovery_shown && d->browser == 1 && d->home == 3);
}
static bool tag_cleanup_outcome(const struct tag_discover *d, bool fail_error_view,
    const struct app_launch_env *env, struct app_selection *selection,
    const struct zcl_command_reply *reply)
{
    return d->pid > 0 && d->kept && d->swap.moved && d->swap.linked && d->errors == 1 &&
        tag_cleanup_navigation(d, fail_error_view) &&
        tag_kept_selection(env, selection) && tag_foreign_unchanged(&d->swap) &&
        reply->status != ZCL_COMMAND_STATUS_PASSED && reply->error.mutated &&
        !strcmp(reply->error.code, "TEMP_CLEANUP_FAILED");
}
static int tag_library_cleanup_failure_case(struct tag_world *w, bool fail_error_view)
{
    int failures = 0; struct zcl_command_reply reply;
    struct tag_discover d = {.keep = true, .cleanup_swap = true, .fail_error_view = fail_error_view, .host_original = true};
    struct app_launch_env env; struct app_selection selection = {0}; struct tag_xdg x = {0};
    char why[256], worker[PATH_MAX];
    struct tag_world fresh = *w; char *saved_home = getenv("HOME") ? strdup(getenv("HOME")) : NULL;
    bool fixture_ready = false; zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Keep survives a replaced staging path with one cleanup error and exact recovery") {
        ASSERT(test_mkdtemp(fresh.root, sizeof(fresh.root), "app_get_cleanup"));
        ASSERT(tag_fixture_worker(w, worker));
        ASSERT(asf_journey_init(&fresh.j, "tinyapp", w->repo, fresh.root)); fixture_ready = true;
        ASSERT(tag_cleanup_foreign(&d, fresh.root));
        ASSERT(tag_board_variant(&fresh, NULL, NULL, false) && setenv("HOME", fresh.j.b_home, 1) == 0);
        ASSERT(tag_xdg_enter(&x, fresh.j.b_home) && app_launch_env_from_process(&env, why, sizeof(why)));
        int offers = g_tag.offers, enables = g_tag.enables;
        d.reply = &reply;
        zcl_test_app_library_discover_worker(&env, fresh.j.b_datadir, &reply,
            tag_discover_card, tag_discover_receive, &d, worker);
        tag_discover_capture(&d);
        ASSERT(tag_cleanup_outcome(&d, fail_error_view, &env, &selection, &reply));
        ASSERT(d.host_prompted); ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.enables, enables);
        ASSERT(tag_cleanup_recovery_wire(&reply, &selection)); PASS();
    } _test_next:;
    if (fixture_ready && !tag_stop_receipt(&d, fresh.j.b_datadir)) ++failures;
    if (!tag_replacement_cleanup(&d.swap)) ++failures;
    zcl_command_reply_free(&reply); tag_xdg_leave(&x);
    if (saved_home) { (void)setenv("HOME", saved_home, 1); free(saved_home); }
    else (void)unsetenv("HOME");
    return failures;
}
static int tag_library_cleanup_failure(struct tag_world *w)
{
    int failures = tag_library_cleanup_failure_case(w, false);
    return failures ? failures : tag_library_cleanup_failure_case(w, true);
}
struct tag_discover_empty { unsigned calls; bool error, recover; const char *summary; };
static bool tag_discover_empty_guidance(const struct zcl_present_model_v1 *model)
{
    return !strcmp(model->summary, "No verified apps. Link: Back > Discover apps > Open a shared app. File: open .z23share with Z23.") &&
        zcl_present_canvas_text_width(model->summary, strlen(model->summary), 15u) <= 636u &&
        model->action_count == 2 && !strcmp(model->actions[0].id, "refresh") &&
        !strcmp(model->actions[1].id, "back");
}
static bool tag_discover_empty_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct tag_discover_empty *d = context; (void)copy;
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    if (d->error ? strcmp(model->request_id, "discover-error") : strcmp(model->request_id, "discover-0")) return false;
    if (d->error && (strcmp(model->title, "Discover unavailable") ||
                     !d->summary || strcmp(model->summary, d->summary))) return false;
    if (!d->error && !tag_discover_empty_guidance(model)) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    event->action_index = d->calls++ ? 1 : 0;
    if (d->error && d->recover) { g_tag.malformed_board = false; g_tag.catalog_error = NULL; d->error = false; }
    return true;
}
/* ── `app discover`: first-contact discovery by link ──────────────────── */
/* The stub publisher every catalog row carries, as 66 lowercase hex. */
#define TAG_DISCOVER_PUB \
    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

struct tag_discover_stub {
    unsigned jobs;
    bool catalog_url_ok, direct_url_ok;
    char expected[65];
    enum app_network_error direct_error;
    const char *frame;
};
static bool tag_discover_job(void *context, const struct app_network_job_args *args,
                             struct app_network_job_result *result)
{
    struct tag_discover_stub *d = context;
    ++d->jobs;
    if (!strcmp(args->mode, "catalog")) {
        d->catalog_url_ok = !strcmp(args->url, "http://" TAG_ONION "/board/apps/v1") &&
            !args->selected && !args->carrier_onion;
        struct zcl_app_offer_row *row = &result->rows[0];
        memset(row, 0, sizeof(*row));
        (void)snprintf(row->offer.name, sizeof(row->offer.name), "rem/game");
        (void)snprintf(row->offer.root, sizeof(row->offer.root), "%s", TAG_CARRIER);
        (void)snprintf(row->offer.carrier, sizeof(row->offer.carrier), "%s", TAG_CARRIER);
        (void)snprintf(row->offer.sha256, sizeof(row->offer.sha256), "%s", TAG_CARRIER);
        (void)snprintf(row->offer.onion, sizeof(row->offer.onion), "%s", TAG_ONION);
        row->offer.size = 4096;
        (void)snprintf(row->offer.publisher, sizeof(row->offer.publisher),
                       "%s", TAG_DISCOVER_PUB);
        (void)snprintf(row->post_id, sizeof(row->post_id),
                       "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        row->created_at = platform_time_wall_unix() - 90;
        result->rows[1] = *row;
        (void)snprintf(result->rows[1].post_id, sizeof(result->rows[1].post_id),
                       "1111111111111111111111111111111111111111111111111111111111111111");
        (void)snprintf(result->rows[1].offer.onion, sizeof(result->rows[1].offer.onion),
                       "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:8033");
        result->rows[2] = *row;
        result->count = 3;
        result->error = APP_NETWORK_OK;
        result->protocol_valid = true;
        return true;
    }
    if (!strcmp(args->mode, "direct")) {
        d->direct_url_ok = !strncmp(args->url,
            "http://" TAG_ONION "/board/apps/v1/",
            sizeof("http://" TAG_ONION "/board/apps/v1/") - 1u) &&
            strlen(args->url) ==
                sizeof("http://" TAG_ONION "/board/apps/v1/") - 1u + 64u &&
            !strcmp(args->url + sizeof("http://" TAG_ONION "/board/apps/v1/") - 1u, d->expected);
        result->error = d->direct_error;
        result->protocol_valid = true;
        if (d->frame) (void)snprintf(result->frame, sizeof(result->frame), "%s", d->frame);
        return d->direct_error == APP_NETWORK_OK;
    }
    return false;
}

static struct json_value *tag_discover_input(const char *link, const char *offer,
                                             bool yes)
{
    struct json_value *in = calloc(1, sizeof(*in));
    if (!in) return NULL;
    json_init(in);
    json_set_object(in);
    if (!json_push_kv_str(in, "link", link) || !json_push_kv_str(in, "datadir", g_discover_datadir) ||
        (offer && !json_push_kv_str(in, "offer", offer)) ||
        (yes && !json_push_kv_bool(in, "yes", true))) {
        json_free(in); free(in); return NULL;
    }
    return in;
}

/* Registry-driven: the listing stores nothing and answers in the app get
 * catalog shape; refusals never reach the network child. */
#define TAG_DISCOVER_OFFER \
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

/* One registry-driven `app discover` call through the leaf's own handler. */
static bool tag_discover_call(const struct zcl_command_spec *spec,
                              const char *link, const char *offer, bool yes,
                              struct zcl_command_reply *reply)
{
    zcl_command_reply_init(reply, spec->output_schema);
    struct json_value *in = tag_discover_input(link, offer, yes);
    if (!in) return false;
    struct zcl_command_request request = {.input = in, .spec = spec,
                                          .invoked_name = spec->path};
    spec->handler(&request, reply);
    json_free(in); free(in);
    return true;
}

static bool tag_discover_line_matches(const char *line, const char *id)
{
    const char *field = line ? strstr(line, "offer=") : NULL;
    return field && !strcmp(field + 6, id) && !strncmp(line, "rem/game ", 9) &&
        strstr(line, "c0ffee00c0ffee00") && strstr(line, "ago");
}

/* Capture the selectable ID from the rendered listing, not from fixture state. */
static bool tag_discover_line_ok(const struct zcl_command_reply *reply, char selected[65])
{
    static const char second_id[] = "1111111111111111111111111111111111111111111111111111111111111111";
    const struct json_value *lines = json_get(&reply->data, "lines");
    if (!lines || lines->type != JSON_ARR || json_size(lines) != 2) return false;
    const char *first = json_get_str(json_at(lines, 0));
    const char *second = json_get_str(json_at(lines, 1));
    if (!tag_discover_line_matches(first, TAG_DISCOVER_OFFER) ||
        !tag_discover_line_matches(second, second_id)) return false;
    memcpy(selected, strstr(second, "offer=") + 6, 65); return true;
}

/* The string fields of one structured offer, exactly as the goal's clients
 * select by: name, both fingerprints, the package root, the offer id and
 * the onion the listing was fetched from. */
static bool tag_discover_offer_fields(const struct json_value *offer,
                                      const char *id)
{
    char shortfp[20];
    return zcl_app_short_fingerprint(TAG_DISCOVER_PUB, shortfp) &&
        !strcmp(json_get_str(json_get(offer, "name")), "rem/game") &&
        !strcmp(json_get_str(json_get(offer, "short_fingerprint")), shortfp) &&
        !strcmp(json_get_str(json_get(offer, "publisher")), TAG_DISCOVER_PUB) &&
        !strcmp(json_get_str(json_get(offer, "package_root")), TAG_CARRIER) &&
        !strcmp(json_get_str(json_get(offer, "offer_id")), id) &&
        !strcmp(json_get_str(json_get(offer, "source")), TAG_ONION);
}

/* One structured offer: every field well formed, with a live age in
 * seconds (never a negative clock skew). */
static bool tag_discover_offer_swarm_ok(const struct json_value *offer)
{
    const struct json_value *seeders = json_get(offer, "seeder_count");
    const struct json_value *bytes = json_get(offer, "carrier_bytes");
    const char *tr = json_get_str(json_get(offer, "transport"));
    return tr && !strcmp(tr, "tor") &&
        seeders && seeders->type == JSON_INT && json_get_int(seeders) == 2 &&
        bytes && bytes->type == JSON_INT && json_get_int(bytes) == 4096;
}

static bool tag_discover_offer_ok(const struct json_value *offers,
                                  size_t index, const char *id)
{
    const struct json_value *offer = json_at(offers, index);
    const struct json_value *created = json_get(offer, "created_at");
    const struct json_value *age = json_get(offer, "age_s");
    int64_t age_s = age && age->type == JSON_INT ? json_get_int(age) : -1;
    return offer && offer->type == JSON_OBJ &&
        created && created->type == JSON_INT &&
        json_get_int(created) > 0 && age_s >= 90 && age_s <= 120 &&
        tag_discover_offer_swarm_ok(offer) &&
        tag_discover_offer_fields(offer, id);
}

/* data.offers: the structured twin of data.lines, one object per distinct
 * signed post in the same order, so cross-device clients never parse the
 * display text. */
static bool tag_discover_offers_ok(const struct zcl_command_reply *reply)
{
    static const char second_id[] = "1111111111111111111111111111111111111111111111111111111111111111";
    const struct json_value *offers = json_get(&reply->data, "offers");
    return offers && offers->type == JSON_ARR && json_size(offers) == 2 &&
        tag_discover_offer_ok(offers, 0, TAG_DISCOVER_OFFER) &&
        tag_discover_offer_ok(offers, 1, second_id);
}

/* The listing shape: same lines as the app get catalog, nothing stored. */
static bool tag_discover_listing_ok(const struct zcl_command_spec *spec,
                                    struct tag_discover_stub *stub,
                                    int posts, int offers, char selected[65])
{
    struct zcl_command_reply reply;
    if (!tag_discover_call(spec, TAG_ONION, NULL, false, &reply)) return false;
    const struct json_value *count = json_get(&reply.data, "count");
    const struct json_value *stored = json_get(&reply.data, "stored");
    bool ok = reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        stub->jobs == 1u && stub->catalog_url_ok &&
        g_tag.posts == posts && g_tag.offers == offers &&
        count && count->type == JSON_INT && json_get_int(count) == 2 &&
        stored && stored->type == JSON_BOOL && !json_get_bool(stored) &&
        tag_discover_line_ok(&reply, selected) &&
        tag_discover_offers_ok(&reply);
    zcl_command_reply_free(&reply);
    return ok;
}

/* One refusal shape: nothing fetched, the named code, not mutated. */
static bool tag_discover_refused(const struct zcl_command_spec *spec,
                                 struct tag_discover_stub *stub, const char *link,
                                 const char *offer, bool yes, const char *code)
{
    struct zcl_command_reply reply;
    if (!tag_discover_call(spec, link, offer, yes, &reply)) return false;
    bool ok = reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        !strcmp(reply.error.code, code) && stub->jobs == 0u;
    zcl_command_reply_free(&reply);
    return ok;
}

/* A dead or lying endpoint reports the existing APP_NETWORK_* shape. */
static bool tag_discover_timeout_ok(const struct zcl_command_spec *spec,
                                    struct tag_discover_stub *stub, const char *selected)
{
    stub->jobs = 0;
    stub->direct_error = APP_NETWORK_TIMEOUT;
    (void)snprintf(stub->expected, sizeof(stub->expected), "%s", selected);
    struct zcl_command_reply reply;
    if (!tag_discover_call(spec, TAG_ONION, selected, true, &reply))
        return false;
    bool ok = reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        !strcmp(reply.error.code, "NETWORK_TIMEOUT") && stub->jobs == 1u &&
        stub->direct_url_ok;
    zcl_command_reply_free(&reply);
    return ok;
}

static char tag_ingest_response[256];
static bool tag_ingest_no_response;
static char *tag_ingest_rpc(const char *method, const char *params)
{
    (void)params;
    if (tag_ingest_no_response) return NULL;
    return strdup(!strcmp(method, "fleet_board_ingest") ? tag_ingest_response : "null");
}

static bool tag_discover_ingest_case(const struct zcl_command_spec *spec,
    struct tag_discover_stub *stub, const struct tag_net *frame, const char *response_id,
    const char *stored, bool accepted)
{
    struct zcl_command_reply reply; stub->jobs = 0;
    stub->direct_error = APP_NETWORK_OK; stub->frame = frame->frame;
    (void)snprintf(stub->expected, sizeof(stub->expected), "%s", frame->id);
    (void)snprintf(tag_ingest_response, sizeof(tag_ingest_response),
        "{\"ok\":true,\"id\":\"%s\",\"stored\":%s}", response_id, stored);
    if (!tag_discover_call(spec, TAG_ONION, frame->id, true, &reply)) return false;
    const struct json_value *value = json_get(&reply.data, "stored");
    bool ok = stub->jobs == 1 && stub->direct_url_ok;
    if (accepted) ok = ok && reply.status == ZCL_COMMAND_STATUS_PASSED &&
        value && value->type == JSON_BOOL && json_get_bool(value) == !strcmp(stored, "true") &&
        !strcmp(tag_in(&reply.data, "offer_id"), frame->id);
    else ok = ok && reply.status != ZCL_COMMAND_STATUS_PASSED && reply.error.mutated &&
        !json_get(&reply.data, "offer_id") && !json_get(&reply.data, "next");
    zcl_command_reply_free(&reply); return ok;
}

static bool tag_discover_ingest_raw(const struct zcl_command_spec *spec,
    const struct tag_net *frame, const char *raw, const char *code, bool mutated)
{
    struct zcl_command_reply reply;
    tag_ingest_no_response = !raw;
    if (raw) (void)snprintf(tag_ingest_response, sizeof(tag_ingest_response), "%s", raw);
    bool called = tag_discover_call(spec, TAG_ONION, frame->id, true, &reply);
    tag_ingest_no_response = false;
    if (!called) return false;
    bool ok = reply.status != ZCL_COMMAND_STATUS_PASSED &&
        !strcmp(reply.error.code, code) && reply.error.mutated == mutated &&
        !json_get(&reply.data, "offer_id") && !json_get(&reply.data, "next");
    zcl_command_reply_free(&reply); return ok;
}

static int tag_discover_ingest_receipts(const struct zcl_command_spec *spec,
                                        struct tag_discover_stub *stub)
{
    int failures = 0; struct tag_net frame = {0};
    node_rpc_client_set_test_hook(tag_ingest_rpc);
    TEST("app discover: validates the ingest ID and preserves duplicate status") {
        ASSERT(tag_net_init(&frame, 64));
        ASSERT(tag_discover_ingest_case(spec, stub, &frame, frame.id, "true", true));
        ASSERT(tag_discover_ingest_case(spec, stub, &frame,
            "1111111111111111111111111111111111111111111111111111111111111111", "true", false));
        ASSERT(tag_discover_ingest_case(spec, stub, &frame, frame.id, "false", true));
        ASSERT(tag_discover_ingest_case(spec, stub, &frame, frame.id, "null", false));
        ASSERT(tag_discover_ingest_raw(spec, &frame, NULL, "BOARD_UNREADABLE", true));
        ASSERT(tag_discover_ingest_raw(spec, &frame, "{bad", "BOARD_UNREADABLE", true));
        ASSERT(tag_discover_ingest_raw(spec, &frame, "{\"ok\":false,\"message\":\"refused\"}",
                                       "BOARD_REFUSED", false));
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL); stub->frame = NULL;
    free(frame.bytes); free(frame.manifest); return failures;
}

static int tag_discover_command(struct tag_world *w)
{
    int failures = 0;
    TEST("app discover: lists a stranger's room, refuses every ambiguous shape") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), "app.discover", NULL);
        ASSERT(spec && spec->handler);
        static struct tag_discover_stub stub;
        memset(&stub, 0, sizeof(stub));
        (void)snprintf(g_discover_datadir, sizeof(g_discover_datadir), "%s", w->j.b_datadir);
        zcl_test_app_discover_job = tag_discover_job;
        zcl_test_app_discover_job_context = &stub;
        int posts = g_tag.posts, offers = g_tag.offers;

        char selected[65] = {0};
        ASSERT(tag_discover_listing_ok(spec, &stub, posts, offers, selected));
        stub.jobs = 0; /* the refusals below must never fetch */

        /* A full link names one offer: without --offer it must not fetch. */
        char link[200];
        ASSERT(snprintf(link, sizeof(link), "http://%s/board/apps/v1/%s",
                        TAG_ONION, TAG_DISCOVER_OFFER) > 0);
        ASSERT(tag_discover_refused(spec, &stub, link, NULL, false, "BAD_INPUT"));
        ASSERT(tag_discover_refused(spec, &stub, link, selected, true, "BAD_INPUT"));
        ASSERT(tag_discover_refused(spec, &stub, link, TAG_DISCOVER_OFFER, false, "CONFIRM_REQUIRED"));

        /* host:port parses, but the default-port fetch refuses it up front. */
        ASSERT(snprintf(link, sizeof(link), "%s:28133", TAG_ONION) > 0);
        ASSERT(tag_discover_refused(spec, &stub, link, NULL, false, "BAD_INPUT"));

        /* Ingesting a fetched offer writes the board: --yes is required and
         * the fetch itself must not run without it. */
        ASSERT(tag_discover_refused(spec, &stub, TAG_ONION, TAG_DISCOVER_OFFER,
                                    false, "CONFIRM_REQUIRED"));

        /* A dead or lying endpoint reports the existing APP_NETWORK_* shape. */
        ASSERT(tag_discover_timeout_ok(spec, &stub, selected));
        failures += tag_discover_ingest_receipts(spec, &stub);

        zcl_test_app_discover_job = NULL;
        zcl_test_app_discover_job_context = NULL;
        PASS();
    } _test_next:;
    zcl_test_app_discover_job = NULL;
    zcl_test_app_discover_job_context = NULL;
    return failures;
}

static bool tag_discover_network_message(const struct zcl_command_spec *spec,
                                         struct tag_discover_stub *stub,
                                         enum app_network_error error,
                                         const char *code, const char *message,
                                         const char *action)
{
    struct zcl_command_reply reply;
    stub->direct_error = error;
    if (!tag_discover_call(spec, TAG_ONION, TAG_DISCOVER_OFFER, true, &reply)) return false;
    bool ok = !reply.error.mutated && !strcmp(reply.error.code, code) &&
        strstr(reply.error.message, message) != NULL &&
        !strcmp(reply.error.next_action, action);
    zcl_command_reply_free(&reply);
    return ok;
}

static int tag_discover_network_messages(struct tag_world *w)
{
    int failures = 0;
    TEST("app discover: connection and invalid reply give distinct guidance") {
        const struct zcl_command_spec *spec =
            zcl_command_registry_find(zcl_command_catalog(), "app.discover", NULL);
        static struct tag_discover_stub stub;
        ASSERT(spec && spec->handler);
        memset(&stub, 0, sizeof(stub));
        (void)snprintf(g_discover_datadir, sizeof(g_discover_datadir), "%s", w->j.b_datadir);
        zcl_test_app_discover_job = tag_discover_job;
        zcl_test_app_discover_job_context = &stub;
        ASSERT(tag_discover_network_message(spec, &stub, APP_NETWORK_TIMEOUT,
                                            "NETWORK_TIMEOUT", "timed out", "try again later"));
        ASSERT(tag_discover_network_message(spec, &stub, APP_NETWORK_UNAVAILABLE,
                                            "NETWORK_UNAVAILABLE", "connection could not", "check the link and try again"));
        ASSERT(tag_discover_network_message(spec, &stub, APP_NETWORK_INVALID_RESPONSE,
                                            "INVALID_SIGNED_RESPONSE", "invalid or unverifiable", "ask the publisher for a fresh link"));
        ASSERT(tag_discover_network_message(spec, &stub, APP_NETWORK_CANCELLED,
                                            "NETWORK_UNAVAILABLE", "canceled", "start discovery again when ready"));
        PASS();
    } _test_next:;
    zcl_test_app_discover_job = NULL;
    zcl_test_app_discover_job_context = NULL;
    return failures;
}

static int tag_discover_empty_cases(struct tag_world *w)
{
    int failures = 0; struct zcl_command_reply reply; struct tag_discover_empty d = {0};
    TEST("Discover distinguishes empty catalog from unreadable and supports retry then Back") {
        tag_board_reset(); zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_empty_card, NULL, &d, &reply, NULL));
        ASSERT_EQ(d.calls, 2); ASSERT(!reply.error.mutated); zcl_command_reply_free(&reply);
        d.calls = 0; d.error = true; d.summary = "The catalog response could not be verified. Retry or return to My Apps."; g_tag.malformed_board = true;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_empty_card, NULL, &d, &reply, NULL));
        ASSERT_EQ(d.calls, 2); ASSERT(!reply.error.mutated);
        ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !strcmp(reply.error.code, "CATALOG_INCOMPLETE"));
        const struct zcl_command_spec *spec = asf_spec("app.library"); char wire[32768];
        ASSERT(spec && zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, &reply, wire, sizeof(wire)));
        ASSERT(strstr(wire, "CATALOG_INCOMPLETE")); zcl_command_reply_free(&reply);
        d = (struct tag_discover_empty){.error = true, .recover = true,
            .summary = "The catalog response could not be verified. Retry or return to My Apps."}; g_tag.malformed_board = true;
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_empty_card, NULL, &d, &reply, NULL));
        ASSERT_EQ(d.calls, 2); ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        zcl_command_reply_free(&reply);
        static const char *const codes[] = {"NODE_UNAVAILABLE", "OTHER_REMOTE_FAILURE", "BOARD_UNREADABLE"};
        static const char *const summaries[] = {
            "The selected node did not answer. Check your node profile and connection, then retry.",
            "The catalog could not be read. Retry or return to My Apps.",
            "Could not read offers from this node. Check its connection and profile, then Retry."};
        for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
            d = (struct tag_discover_empty){.error = true, .summary = summaries[i]};
            g_tag.catalog_error = codes[i]; zcl_command_reply_init(&reply, "zcl.app_open.v1");
            ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_empty_card, NULL, &d, &reply, NULL));
            ASSERT_EQ(d.calls, 2); ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
            ASSERT(!strcmp(reply.error.code, codes[i]));
            zcl_command_reply_free(&reply);
        }
        d = (struct tag_discover_empty){.error = true, .recover = true, .summary = summaries[0]};
        g_tag.catalog_error = codes[0]; zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(!app_discover_run(w->j.b_datadir, tag_discover_empty_card, NULL, &d, &reply, NULL));
        ASSERT_EQ(d.calls, 2); ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        zcl_command_reply_free(&reply);
        g_tag.catalog_error = NULL; g_tag.malformed_board = false; PASS();
    } _test_next:;
    g_tag.catalog_error = NULL; g_tag.malformed_board = false; return failures;
}

/* Make <datadir>/.app-get-<token> shaped exactly like the leaf's staging,
 * with `content` as its staged carrier and an mtime `age_s` seconds old. */
static bool tag_orphan_make(const char *datadir, const char *token, mode_t mode,
                            int64_t age_s, const char *content)
{
    char dir[TAG_PATH], file[TAG_PATH];
    int n = snprintf(dir, sizeof(dir), "%s/.app-get-%s", datadir, token);
    if (n <= 0 || (size_t)n >= sizeof(dir) || mkdir(dir, 0700) != 0 ||
        chmod(dir, mode) != 0)
        return false;
    bool ok = true;
    if (content) {
        int f = snprintf(file, sizeof(file), "%s/offer.z23share", dir);
        FILE *out = f > 0 && (size_t)f < sizeof(file) ? fopen(file, "wb") : NULL;
        ok = out && fwrite(content, 1, strlen(content), out) == strlen(content) &&
             fclose(out) == 0;
    }
    if (age_s > 0) {
        struct timespec cold[2];
        cold[0].tv_sec = cold[1].tv_sec = platform_time_wall_unix() - age_s;
        cold[0].tv_nsec = cold[1].tv_nsec = 0;
        ok = utimensat(AT_FDCWD, dir, cold, AT_SYMLINK_NOFOLLOW) == 0 && ok;
    }
    return ok;
}
static bool tag_orphan_gone(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}
static bool tag_orphan_dir(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}
static bool tag_orphan_rmdir(const char *dir)
{
    char file[TAG_PATH];
    int n = snprintf(file, sizeof(file), "%s/offer.z23share", dir);
    return n > 0 && (size_t)n < sizeof(file) && unlink(file) == 0 && rmdir(dir) == 0;
}
#define TAG_ORPHAN_OLD "11111111111111111111111111111111"
#define TAG_ORPHAN_LIVE "22222222222222222222222222222222"
#define TAG_ORPHAN_WIDE "33333333333333333333333333333333"
#define TAG_ORPHAN_LINK "44444444444444444444444444444444"
#define TAG_ORPHAN_EXTRA "55555555555555555555555555555555"
static bool tag_orphan_path(const char *d, const char *tok, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/.app-get-%s", d, tok);
    return n > 0 && (size_t)n < cap;
}
/* The extra-content orphan: a day-cold private dir holding its carrier
 * PLUS one more file. The sweep must leave the whole directory — carrier
 * and stray file alike — exactly as it found it. */
static bool tag_orphan_extra_file(const char *d, char *out, size_t cap)
{
    char dir[TAG_PATH];
    if (!tag_orphan_path(d, TAG_ORPHAN_EXTRA, dir, sizeof(dir))) return false;
    int n = snprintf(out, cap, "%s/notes.txt", dir);
    return n > 0 && (size_t)n < cap;
}
/* Drop `path` to `unix` seconds ago (the day-cold stamp for orphans). */
static bool tag_orphan_cool(const char *path)
{
    struct timespec cold[2];
    cold[0].tv_sec = cold[1].tv_sec = platform_time_wall_unix() - 26 * 3600;
    cold[0].tv_nsec = cold[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, path, cold, AT_SYMLINK_NOFOLLOW) == 0;
}
/* Write the stray file beside the carrier and re-cool the dir the stray
 * write re-warmed. */
static bool tag_orphan_extra_stray(const char *d)
{
    char stray[TAG_PATH];
    FILE *out;
    if (!tag_orphan_extra_file(d, stray, sizeof(stray))) return false;
    out = fopen(stray, "wb");
    if (!(out && fwrite("stray\n", 1, 6, out) == 6 && fclose(out) == 0))
        return false;
    char dir[TAG_PATH];
    return tag_orphan_path(d, TAG_ORPHAN_EXTRA, dir, sizeof(dir)) &&
           tag_orphan_cool(dir);
}
/* A cold symlink-shaped leaf pointing at the sentinel: never followed. */
static bool tag_orphan_link_make(const char *d, char *linked, size_t linked_cap,
                                 const char *sentinel)
{
    int n = snprintf(linked, linked_cap, "%s/.app-get-%s", d, TAG_ORPHAN_LINK);
    return n > 0 && (size_t)n < linked_cap && symlink(sentinel, linked) == 0 &&
           tag_orphan_cool(linked);
}
static bool tag_orphan_fixture(const char *d, char *linked, size_t linked_cap,
                               char *sentinel, size_t sentinel_cap)
{
    int n = snprintf(sentinel, sentinel_cap, "%s/orphan-sentinel.txt", d);
    if (n <= 0 || (size_t)n >= sentinel_cap) return false;
    FILE *out = fopen(sentinel, "wb");
    bool wrote = out && fwrite("stay\n", 1, 5, out) == 5 && fclose(out) == 0;
    if (!wrote) return false;
    if (!tag_orphan_make(d, TAG_ORPHAN_OLD, 0700, 26 * 3600, "stale carrier\n") ||
        !tag_orphan_make(d, TAG_ORPHAN_LIVE, 0700, 0, "live carrier\n") ||
        !tag_orphan_make(d, TAG_ORPHAN_WIDE, 0755, 26 * 3600, "foreign mode\n") ||
        !tag_orphan_make(d, TAG_ORPHAN_EXTRA, 0700, 26 * 3600, "staged carrier\n") ||
        !tag_orphan_make(d, "short", 0700, 26 * 3600, "wrong shape\n"))
        return false;
    return tag_orphan_extra_stray(d) &&
           tag_orphan_link_make(d, linked, linked_cap, sentinel);
}
static bool tag_orphan_removed(const char *d)
{
    char dir[TAG_PATH];
    return tag_orphan_path(d, TAG_ORPHAN_OLD, dir, sizeof(dir)) &&
           tag_orphan_gone(dir);
}
static bool tag_orphan_kept(const char *d, const char *tok)
{
    char dir[TAG_PATH];
    return tag_orphan_path(d, tok, dir, sizeof(dir)) && tag_orphan_dir(dir);
}
static bool tag_orphan_link_kept(const char *linked)
{
    struct stat st;
    return lstat(linked, &st) == 0 && S_ISLNK(st.st_mode);
}
static bool tag_orphan_sentinel_kept(const char *sentinel)
{
    char text[8] = {0};
    FILE *in = fopen(sentinel, "rb");
    size_t got = in ? fread(text, 1, sizeof(text) - 1u, in) : 0;
    return in && fclose(in) == 0 && got == 5 && strcmp(text, "stay\n") == 0;
}
static bool tag_orphan_file_kept(const char *path, const char *text)
{
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    char buf[16] = {0};
    FILE *in = fopen(path, "rb");
    size_t got = in ? fread(buf, 1, sizeof(buf) - 1u, in) : 0;
    return in && fclose(in) == 0 && got == strlen(text) && strcmp(buf, text) == 0;
}
/* The extra-content orphan stayed whole: directory, carrier and stray
 * file all exactly as the fixture left them. */
static bool tag_orphan_extra_kept(const char *d)
{
    char dir[TAG_PATH], carrier[TAG_PATH], stray[TAG_PATH];
    int n, c;
    if (!tag_orphan_path(d, TAG_ORPHAN_EXTRA, dir, sizeof(dir))) return false;
    n = snprintf(stray, sizeof(stray), "%s/notes.txt", dir);
    c = snprintf(carrier, sizeof(carrier), "%s/offer.z23share", dir);
    return tag_orphan_dir(dir) &&
        c > 0 && (size_t)c < sizeof(carrier) &&
        tag_orphan_file_kept(carrier, "staged carrier\n") &&
        n > 0 && (size_t)n < sizeof(stray) && tag_orphan_file_kept(stray, "stray\n");
}
static bool tag_orphan_drop(const char *d, const char *tok)
{
    char dir[TAG_PATH];
    return tag_orphan_path(d, tok, dir, sizeof(dir)) && tag_orphan_rmdir(dir);
}
static bool tag_orphan_extra_drop(const char *d)
{
    char dir[TAG_PATH], stray[TAG_PATH];
    int n;
    if (!tag_orphan_path(d, TAG_ORPHAN_EXTRA, dir, sizeof(dir))) return false;
    n = snprintf(stray, sizeof(stray), "%s/notes.txt", dir);
    return n > 0 && (size_t)n < sizeof(stray) && unlink(stray) == 0 &&
        tag_orphan_rmdir(dir);
}
static bool tag_orphan_clean(const char *d, const char *linked, const char *sentinel)
{
    return tag_orphan_extra_drop(d) && tag_orphan_drop(d, TAG_ORPHAN_LIVE) &&
        tag_orphan_drop(d, TAG_ORPHAN_WIDE) && tag_orphan_drop(d, "short") &&
        unlink(linked) == 0 && unlink(sentinel) == 0 &&
        tag_glob(d, ".app-get-*") == 0u;
}
static int tag_orphan_sweep(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: a day-old orphan .app-get- staging dir is swept; fresh, "
         "misshaped, permissive, linked and extra-content entries stay") {
        const char *d = w->j.b_datadir;
        char linked[TAG_PATH], sentinel[TAG_PATH];
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(tag_orphan_fixture(d, linked, sizeof(linked), sentinel, sizeof(sentinel)));
        struct asf_leaf l;
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", d));
        ASSERT(asf_pass("app.get", &l));
        asf_close(&l);
        ASSERT(tag_orphan_removed(d));                 /* orphan swept, file and all */
        ASSERT(tag_orphan_kept(d, TAG_ORPHAN_LIVE));   /* fresh: untouched */
        ASSERT(tag_orphan_kept(d, TAG_ORPHAN_WIDE));   /* permissive: untouched */
        ASSERT(tag_orphan_kept(d, "short"));           /* misshaped: untouched */
        ASSERT(tag_orphan_extra_kept(d));              /* extra content: dir whole */
        ASSERT(tag_orphan_link_kept(linked));          /* link never followed */
        ASSERT(tag_orphan_sentinel_kept(sentinel));    /* link target intact */
        ASSERT(tag_orphan_clean(d, linked, sentinel)); /* no staging left behind */
        PASS();
    } _test_next:;
    return failures;
}
/* The room entries stage under the profile anchor, not the get datadir, so
 * each entry must sweep its own anchor; the sweep keeps the same guards
 * (exact shape, day cold, 0700, euid) it has in the CLI leaf. */
static bool tag_orphan_room_checks(const char *d, char *linked, const char *sentinel)
{
    return tag_orphan_removed(d) &&                /* orphan swept, file and all */
        tag_orphan_kept(d, TAG_ORPHAN_LIVE) &&     /* fresh: untouched */
        tag_orphan_kept(d, TAG_ORPHAN_WIDE) &&     /* permissive: untouched */
        tag_orphan_kept(d, "short") &&             /* misshaped: untouched */
        tag_orphan_extra_kept(d) &&                /* extra content: dir whole */
        tag_orphan_link_kept(linked) &&            /* link never followed */
        tag_orphan_sentinel_kept(sentinel);        /* link target intact */
}
static int tag_orphan_sweep_discover(struct tag_world *w)
{
    int failures = 0; struct zcl_app_offer_row rows[4]; size_t count = 0;
    struct zcl_command_reply why, reply;
    TEST("app get: the Discover receive sweeps a day-old orphan beside the "
         "profile; fresh, misshaped, permissive, linked and extra-content entries stay") {
        const char *d = w->j.b_datadir;
        char linked[TAG_PATH], sentinel[TAG_PATH];
        struct tag_consumer c = {.world = w};
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u);
        ASSERT(tag_orphan_fixture(d, linked, sizeof(linked), sentinel, sizeof(sentinel)));
        zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        bool done = app_get_stage_consume(&rows[0], d, tag_consume, &c, &reply);
        bool passed = done && reply.status == ZCL_COMMAND_STATUS_PASSED && c.calls == 1;
        zcl_command_reply_free(&reply);
        ASSERT(passed);
        ASSERT(tag_orphan_room_checks(d, linked, sentinel));
        ASSERT(tag_orphan_clean(d, linked, sentinel)); /* no staging left behind */
        PASS();
    } _test_next:;
    return failures;
}
static int tag_orphan_sweep_bytes(struct tag_world *w)
{
    int failures = 0; struct zcl_app_offer_row rows[4]; size_t count = 0;
    struct zcl_command_reply why, reply;
    TEST("app get: the direct-link byte receive sweeps a day-old orphan beside "
         "the profile; fresh, misshaped, permissive, linked and extra-content entries stay") {
        const char *d = w->j.b_datadir;
        char linked[TAG_PATH], sentinel[TAG_PATH];
        struct tag_consumer c = {.world = w};
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u);
        ASSERT(tag_orphan_fixture(d, linked, sizeof(linked), sentinel, sizeof(sentinel)));
        zcl_command_reply_init(&reply, "zcl.app_get.stage.v1");
        bool done = app_get_stage_consume_bytes(&rows[0], d, g_tag.bytes, g_tag.len,
            tag_consume_bytes, &c, &reply);
        bool passed = done && reply.status == ZCL_COMMAND_STATUS_PASSED && c.calls == 1;
        zcl_command_reply_free(&reply);
        ASSERT(passed);
        ASSERT(tag_orphan_room_checks(d, linked, sentinel));
        ASSERT(tag_orphan_clean(d, linked, sentinel)); /* no staging left behind */
        PASS();
    } _test_next:;
    return failures;
}

/* The open-link worker scratch <anchor>/.app-network-<token> gets the same
 * guarded day-old sweep as the .app-get- staging beside the same anchor:
 * exact shape, day cold, 0700, euid, links never followed, and the sweep
 * never fails the journey. */
#define TAG_NET_ORPHAN_OLD "66666666666666666666666666666666"
#define TAG_NET_ORPHAN_LIVE "77777777777777777777777777777777"
#define TAG_NET_ORPHAN_WIDE "88888888888888888888888888888888"
#define TAG_NET_ORPHAN_LINK "99999999999999999999999999999999"
#define TAG_NET_ORPHAN_SHORT "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" /* 30 hex: wrong shape */
/* Make <datadir>/.app-network-<token> shaped like the worker's scratch,
 * holding a fetched carrier store, with an mtime `age_s` seconds old. */
static bool tag_net_orphan_make(const char *datadir, const char *token,
                                mode_t mode, int64_t age_s)
{
    char dir[TAG_PATH], store[TAG_PATH], file[TAG_PATH];
    int n = snprintf(dir, sizeof(dir), "%s/.app-network-%s", datadir, token);
    int s = snprintf(store, sizeof(store), "%s/store", dir);
    int f = snprintf(file, sizeof(file), "%s/carrier.bin", store);
    if (n <= 0 || (size_t)n >= sizeof(dir) || s <= 0 || (size_t)s >= sizeof(store) ||
        f <= 0 || (size_t)f >= sizeof(file) || mkdir(dir, 0700) != 0 ||
        chmod(dir, mode) != 0 || mkdir(store, 0700) != 0)
        return false;
    FILE *out = fopen(file, "wb");
    bool ok = out && fwrite("carrier\n", 1, 8, out) == 8 && fclose(out) == 0;
    if (age_s > 0) {
        struct timespec cold[2];
        cold[0].tv_sec = cold[1].tv_sec = platform_time_wall_unix() - age_s;
        cold[0].tv_nsec = cold[1].tv_nsec = 0;
        ok = utimensat(AT_FDCWD, dir, cold, AT_SYMLINK_NOFOLLOW) == 0 && ok;
    }
    return ok;
}
static bool tag_net_orphan_path(const char *d, const char *tok, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/.app-network-%s", d, tok);
    return n > 0 && (size_t)n < cap;
}
static bool tag_net_orphan_store_kept(const char *d, const char *tok)
{
    char dir[TAG_PATH], store[TAG_PATH];
    if (!tag_net_orphan_path(d, tok, dir, sizeof(dir))) return false;
    int n = snprintf(store, sizeof(store), "%s/store/carrier.bin", dir);
    if (n <= 0 || (size_t)n >= sizeof(store)) return false;
    struct stat st;
    return stat(dir, &st) == 0 && S_ISDIR(st.st_mode) && access(store, R_OK) == 0;
}
static bool tag_net_orphan_kept(const char *d, const char *tok)
{
    char dir[TAG_PATH];
    if (!tag_net_orphan_path(d, tok, dir, sizeof(dir))) return false;
    struct stat st;
    return stat(dir, &st) == 0 && S_ISDIR(st.st_mode);
}
/* The link leaf stays a link and its sentinel target stays untouched. */
static bool tag_net_orphan_link_make(const char *d, char *linked, size_t linked_cap,
                                     char *sentinel, size_t sentinel_cap)
{
    int s = snprintf(sentinel, sentinel_cap, "%s/net-orphan-sentinel", d);
    if (s <= 0 || (size_t)s >= sentinel_cap || mkdir(sentinel, 0700) != 0) return false;
    int n = snprintf(linked, linked_cap, "%s/.app-network-%s", d, TAG_NET_ORPHAN_LINK);
    if (n <= 0 || (size_t)n >= linked_cap || symlink(sentinel, linked) != 0) return false;
    struct timespec cold[2];
    cold[0].tv_sec = cold[1].tv_sec = platform_time_wall_unix() - 26 * 3600;
    cold[0].tv_nsec = cold[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, linked, cold, AT_SYMLINK_NOFOLLOW) == 0;
}
static bool tag_net_orphan_fixture(const char *d, char *linked, size_t linked_cap,
                                   char *sentinel, size_t sentinel_cap)
{
    return tag_net_orphan_make(d, TAG_NET_ORPHAN_OLD, 0700, 26 * 3600) &&
        tag_net_orphan_make(d, TAG_NET_ORPHAN_LIVE, 0700, 0) &&
        tag_net_orphan_make(d, TAG_NET_ORPHAN_WIDE, 0755, 26 * 3600) &&
        tag_net_orphan_make(d, TAG_NET_ORPHAN_SHORT, 0700, 26 * 3600) &&
        tag_net_orphan_link_make(d, linked, linked_cap, sentinel, sentinel_cap);
}
static bool tag_net_orphan_link_kept(const char *linked, const char *sentinel)
{
    struct stat st;
    return lstat(linked, &st) == 0 && S_ISLNK(st.st_mode) &&
        stat(sentinel, &st) == 0 && S_ISDIR(st.st_mode);
}
static bool tag_net_orphan_clean(const char *d, const char *linked, const char *sentinel)
{
    char dir[TAG_PATH], store[TAG_PATH], file[TAG_PATH];
    /* The day-old orphan is already gone on a green run; on a failing run
     * it must not outlive the test. Tolerant: absent or non-empty is fine. */
    if (tag_net_orphan_path(d, TAG_NET_ORPHAN_OLD, dir, sizeof(dir)))
        (void)rmdir(dir);
    if (!tag_net_orphan_path(d, TAG_NET_ORPHAN_LIVE, dir, sizeof(dir))) return false;
    int s = snprintf(store, sizeof(store), "%s/store", dir);
    int f = snprintf(file, sizeof(file), "%s/store/carrier.bin", dir);
    return f > 0 && (size_t)f < sizeof(file) && s > 0 && (size_t)s < sizeof(store) &&
        unlink(file) == 0 && rmdir(store) == 0 && rmdir(dir) == 0 &&
        tag_net_orphan_path(d, TAG_NET_ORPHAN_WIDE, dir, sizeof(dir)) && rmdir(dir) == 0 &&
        tag_net_orphan_path(d, TAG_NET_ORPHAN_SHORT, dir, sizeof(dir)) && rmdir(dir) == 0 &&
        unlink(linked) == 0 && rmdir(sentinel) == 0;
}
static bool tag_net_orphan_worker(void *context, const struct app_network_job_args *args,
    struct app_network_job_result *result)
{
    (void)context; (void)args;
    result->error = APP_NETWORK_CHANGED_OFFER; /* not retryable: exactly one job */
    return true;
}
static int tag_network_orphan_sweep(struct tag_world *w)
{
    int failures = 0; struct zcl_app_offer_row rows[4]; size_t count = 0;
    struct zcl_command_reply why; struct tag_link_fixture f = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_open.v1"); /* freed below on every path */
    bool shown = false;
    TEST("app open-link sweeps a day-old .app-network- scratch orphan beside the "
         "profile; fresh, misshaped, permissive and linked entries stay") {
        const char *d = w->j.b_datadir;
        char linked[TAG_PATH], sentinel[TAG_PATH];
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(zcl_app_offer_catalog(rows, 4, &count, &why)); zcl_command_reply_free(&why);
        ASSERT_EQ(count, 1u); f.row = rows[0];
        ASSERT(tag_net_orphan_fixture(d, linked, sizeof(linked), sentinel, sizeof(sentinel)));
        struct app_network_test_hooks hooks = {.form = tag_link_form,
            .worker = tag_net_orphan_worker, .receive = tag_link_receive};
        zcl_command_reply_init(&reply, "zcl.app_open.v1");
        (void)zcl_test_app_network_open_link(d, tag_link_cards, tag_link_late_notice,
            &f, &reply, &shown, &hooks);
        char old[TAG_PATH];
        ASSERT(tag_net_orphan_path(d, TAG_NET_ORPHAN_OLD, old, sizeof(old)));
        struct stat st;
        ASSERT(lstat(old, &st) != 0 && errno == ENOENT); /* swept, store and all */
        ASSERT(tag_net_orphan_store_kept(d, TAG_NET_ORPHAN_LIVE)); /* fresh: untouched */
        ASSERT(tag_net_orphan_kept(d, TAG_NET_ORPHAN_WIDE));       /* permissive: untouched */
        ASSERT(tag_net_orphan_kept(d, TAG_NET_ORPHAN_SHORT));      /* misshaped: untouched */
        ASSERT(tag_net_orphan_link_kept(linked, sentinel));        /* link never followed */
        PASS();
    } _test_next:;
    char linked[TAG_PATH], sentinel[TAG_PATH];
    if (tag_net_orphan_path(w->j.b_datadir, TAG_NET_ORPHAN_LINK, linked, sizeof(linked)) &&
        snprintf(sentinel, sizeof(sentinel), "%s/net-orphan-sentinel", w->j.b_datadir) > 0)
        (void)tag_net_orphan_clean(w->j.b_datadir, linked, sentinel);
    zcl_command_reply_free(&reply);
    return failures;
}

static int tag_failed_fetch_cleanup(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: failed fetch removes partial output and permits retry") {
        struct asf_leaf l;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.fetch_partial = true;
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "name", w->name));
        bool executed = asf_exec("app.get", &l);
        g_tag.fetch_partial = false;
        ASSERT(executed);
        ASSERT(asf_refusal(&l, "STUB_FAILED"));
        asf_close(&l);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        asf_open(&l);
        ASSERT(json_push_kv_str(&l.in, "datadir", w->j.b_datadir));
        ASSERT(json_push_kv_str(&l.in, "name", w->name));
        ASSERT(asf_pass("app.get", &l));
        asf_close(&l);
        ASSERT(tag_remove_plan_stage());
        PASS();
    } _test_next:;
    g_tag.fetch_partial = false;
    return failures;
}

static int tag_b_get(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: get NAME asks once with A's full fingerprint and root, "
         "then receives, builds and opens") {
        static struct asf_door run;
        char copy[TAG_PATH];
        struct stat st;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get",
                     w->name, ZCL_CLI_CONFIRM_ASK, &run);
        bool stopped = asf_alive_then_stop(asf_door_pid(run.text));
        ASSERT_EQ(run.rc, 0);
        ASSERT(run.asked);
        ASSERT(strstr(run.question, w->offer.publisher) != NULL);
        ASSERT(strstr(run.question, w->offer.root) != NULL);
        ASSERT(strstr(run.question, "public") != NULL);
        ASSERT(strstr(run.question, "pin") != NULL);
        ASSERT(strstr(run.text, "rebuild_report") != NULL);
        ASSERT(strstr(g_tag.result_text, "zcl.app_rebuild.v1") != NULL);
        ASSERT(strstr(run.text, "hosting_status: recurring hosting enabled") != NULL);
        ASSERT(strstr(run.text, "\n  hosting_generation: 1\n") != NULL);
        ASSERT(strstr(run.text, "app host status") != NULL && strstr(run.text, TAG_LOCAL_HOST));
        ASSERT(strstr(run.text, "app host stop") != NULL && strstr(run.text, w->j.b_datadir));
        struct zcl_app_offer hosted;
        ASSERT(zcl_app_offer_parse(g_tag.enable_text, strlen(g_tag.enable_text), &hosted));
        ASSERT(!strcmp(hosted.name, w->offer.name) && !strcmp(hosted.root, w->offer.root));
        ASSERT(!strcmp(hosted.publisher, w->offer.publisher) && !strcmp(hosted.carrier, w->offer.carrier));
        ASSERT(!strcmp(hosted.sha256, w->offer.sha256) && hosted.size == w->offer.size);
        ASSERT(stopped);
        (void)snprintf(copy, sizeof(copy), "%s/copies/tinyapp-1",
                       w->j.b_datadir);
        ASSERT(stat(copy, &st) == 0 && S_ISDIR(st.st_mode));
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        PASS();
    } _test_next:;
    return failures;
}

static bool tag_matching_fields(const struct json_value *a, const char *ak,
    const struct json_value *b, const char *bk)
{
    const char *x = zcl_package_copy_str(a, ak), *y = zcl_package_copy_str(b, bk);
    return x && y && !strcmp(x, y);
}
static const struct json_value *tag_passed_data(const struct json_value *wire, const char *command)
{
    const char *actual = zcl_package_copy_str(wire, "command");
    const char *status = zcl_package_copy_str(wire, "status");
    const struct json_value *ok = json_get(wire, "ok"), *data = json_get(wire, "data");
    return actual && !strcmp(actual, command) && status && !strcmp(status, "passed") &&
        ok && ok->type == JSON_BOOL && json_get_bool(ok) && data && data->type == JSON_OBJ ? data : NULL;
}
static bool tag_observation_tuple(const struct json_value *receive, const struct json_value *build,
    const struct json_value *opened, const struct json_value *result)
{
    return tag_matching_fields(receive, "version", build, "version") &&
        tag_matching_fields(receive, "version", opened, "head_version") &&
        tag_matching_fields(receive, "package_root", build, "package_root") &&
        tag_matching_fields(build, "package_root", opened, "package_root") &&
        tag_matching_fields(build, "image_sha3", opened, "image_sha3") &&
        tag_matching_fields(opened, "image_sha3", result, "image_sha3") &&
        tag_matching_fields(receive, "destination", opened, "copy_dir");
}
static bool tag_build_observation_flags(const struct json_value *build, bool cached)
{
    const struct json_value *hit = json_get(build, "cache_hit");
    const struct json_value *made = json_get(build, "make_ran");
    const struct json_value *mode = json_get(build, "confinement");
    return hit && hit->type == JSON_BOOL && json_get_bool(hit) == cached &&
        made && made->type == JSON_BOOL && json_get_bool(made) != cached &&
        mode && mode->type == JSON_STR && json_get_str(mode) && json_get_str(mode)[0];
}
static bool tag_open_observation(const struct json_value *opened)
{
    const char *proof = zcl_package_copy_str(opened, "mapped_proof");
    const struct json_value *executed = json_get(opened, "executed"), *alive = json_get(opened, "settled_alive");
    return proof && (!strcmp(proof, "fexecve_inode") || !strcmp(proof, "proc_exe_triple") || !strcmp(proof, "cdhash_suspended")) &&
        executed && executed->type == JSON_BOOL && json_get_bool(executed) &&
        alive && alive->type == JSON_BOOL && json_get_bool(alive);
}
static bool tag_check_observations(const struct zcl_command_reply *reply, const char *datadir, bool cached)
{
    const struct json_value *receive = tag_passed_data(json_get(&reply->data, "receive_observation"), "zcode.package.bundle.receive");
    const struct json_value *build = tag_passed_data(json_get(&reply->data, "build_observation"), "app.build");
    const struct json_value *opened = tag_passed_data(json_get(&reply->data, "open_observation"), "app.run.copy");
    return receive && build && opened && datadir &&
        tag_observation_tuple(receive, build, opened, &reply->data) &&
        tag_build_observation_flags(build, cached) && tag_open_observation(opened);
}
static bool tag_library_wire(struct zcl_command_reply *reply, bool failure)
{
    char wire[16385];
    const struct zcl_command_spec *spec = asf_spec("app.library");
    size_t n = 0;
    if (spec && failure) n = zcl_command_registry_test_reply_wire(zcl_command_catalog(), spec, reply, wire, sizeof(wire));
    else if (spec) {
        struct zcl_command_budget_fixture fixture = {0}; size_t usable = 0;
        if (!zcl_command_registry_test_success_budget(spec, reply, &fixture, &usable, wire, sizeof(wire), &n)) n = 0;
    }
    struct json_value doc; json_init(&doc);
    bool ok = n && json_read(&doc, wire, n);
    if (failure) {
        const struct json_value *facts = json_get(json_get(&doc, "error"), "facts");
        ok = ok && json_get_str(json_get(facts, "destination")) && json_get_bool(json_get(facts, "executed"));
    } else ok = ok && json_get(json_get(&doc, "data"), "open_observation");
    json_free(&doc); return ok;
}
static int tag_recovery_serialization(void)
{
    int failures = 0;
    TEST("My Apps: nested recovery facts survive bounded failure serialization") {
        struct json_value inner, facts; json_init(&inner); json_set_object(&inner);
        json_init(&facts); json_set_object(&facts);
        struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
        ASSERT(json_push_kv_str(&facts, "destination", "/fixture/received") &&
            json_push_kv_bool(&facts, "executed", true) && json_push_kv(&inner, "failure_facts", &facts));
        ASSERT(zcl_app_copy_recovery(&reply.data, &inner));
        zcl_command_reply_fail(&reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "INNER_FAILED", "receive", false, true, "Inspect the received copy.", "fixture");
        ASSERT(tag_library_wire(&reply, true));
        zcl_command_reply_free(&reply); json_free(&facts); json_free(&inner); PASS();
    } _test_next:;
    return failures;
}
static int tag_recovery_limits(void)
{
    int failures = 0;
    TEST("My Apps: oversized recovery refuses without inventing a partial path") {
        char path[2001], copy[257]; memset(path, 'a', sizeof(path) - 1); path[sizeof(path) - 1] = 0;
        memset(copy, 1, sizeof(copy) - 1); copy[sizeof(copy) - 1] = 0;
        struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
        struct json_value facts; json_init(&facts); json_set_object(&facts);
        ASSERT(json_push_kv_str(&facts, "destination", path) && json_push_kv_str(&facts, "copy", copy) &&
            json_push_kv_int(&facts, "pid", 123) &&
            json_push_kv_bool(&facts, "executed", true) && json_push_kv(&reply.data, "failure_facts", &facts));
        zcl_command_reply_fail(&reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "INNER_FAILED", "receive", false, true, "Inspect the received copy.", "fixture");
        zcl_app_bound_committed_result(NULL, &reply, "app.library");
        char wire[ZCL_COMMAND_ERROR_BUDGET + 1];
        size_t n = zcl_command_registry_test_reply_wire(zcl_command_catalog(), asf_spec("app.library"), &reply, wire, sizeof(wire));
        ASSERT(n && n <= ZCL_COMMAND_ERROR_BUDGET && strstr(wire, "INNER_FAILED") &&
            strstr(wire, "Recovery details are unavailable") && reply.error.mutated &&
            json_get_int(json_get(&reply.data, "pid")) == 123 && json_get_bool(json_get(&reply.data, "executed")) &&
            !json_get(&reply.data, "copy"));
        zcl_command_reply_free(&reply); json_free(&facts); PASS();
    }
    TEST("My Apps: oversized unrelated facts are removed before serialization") {
        char extra[2001]; memset(extra, 'x', sizeof(extra) - 1); extra[sizeof(extra) - 1] = 0;
        struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_open.v1");
        struct json_value facts; json_init(&facts); json_set_object(&facts);
        ASSERT(json_push_kv_str(&facts, "destination", "/fixture/received") &&
            json_push_kv_bool(&facts, "executed", true) && json_push_kv_str(&facts, "extra", extra) &&
            json_push_kv(&reply.data, "failure_facts", &facts));
        zcl_command_reply_fail(&reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_FAILED,
            "INNER_FAILED", "receive", false, true, "Inspect the received copy.", "fixture");
        zcl_app_bound_committed_result(NULL, &reply, "app.library");
        ASSERT(tag_library_wire(&reply, true));
        ASSERT(!json_get(json_get(&reply.data, "failure_facts"), "extra"));
        zcl_command_reply_free(&reply); json_free(&facts); PASS();
    } _test_next:;
    return failures;
}
static bool tag_get_plan_ids(const struct asf_leaf *leaf, char token[33], char plan[65], char offer[65])
{
    const char *t = asf_get(leaf, "token"), *p = asf_get(leaf, "plan_id"), *o = asf_get(leaf, "offer_id");
    if (strlen(t) != 32 || strlen(p) != 64 || strlen(o) != 64) return false;
    memcpy(token, t, 33); memcpy(plan, p, 65); memcpy(offer, o, 65); return true;
}
static struct json_value *tag_json_member(struct json_value *object, const char *name)
{
    if (!object || object->type != JSON_OBJ) return NULL;
    for (size_t i = 0; i < object->num_children; ++i)
        if (!strcmp(object->keys[i], name)) return &object->children[i];
    return NULL;
}
static void tag_rebuild_evidence_controls(const struct zcl_app_offer_row *row,
    const struct json_value *build, const struct json_value *opened)
{
    int posts = g_tag.posts; tag_rebuild_controls_seen = true;
    struct json_value box; json_init(&box); json_set_object(&box);
    bool ok = json_push_kv(&box, "build", build) && json_push_kv(&box, "open", opened);
    struct json_value *copy = tag_json_member(&box, "build"), *open = tag_json_member(&box, "open");
    struct json_value *copy_data = tag_json_member(copy, "data");
    struct json_value *made = tag_json_member(copy_data, "make_ran"), *open_copy = tag_json_member(open, "data");
    struct json_value *image = tag_json_member(open_copy, "image_sha3");
    struct zcl_app_rebuild observation;
    if (ok) ok = made && image && app_get_rebuild_prepare(row, copy, open, &observation) == APP_GET_REBUILD_FRESH;
    if (ok) { json_set_bool(made, false); ok = app_get_rebuild_prepare(row, copy, open, &observation) == APP_GET_REBUILD_CACHED; }
    if (ok) { json_set_str(image, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        ok = app_get_rebuild_prepare(row, copy, open, &observation) == APP_GET_REBUILD_INVALID; }
    tag_rebuild_controls_ok = ok && g_tag.posts == posts;
    json_free(&box);
}
static void tag_comparison_seed(const struct zcl_app_offer_row *row,
    const struct json_value *build, const struct json_value *opened)
{
    struct zcl_app_rebuild observation;
    tag_comparison_seed_ok = app_get_rebuild_prepare(row, build, opened, &observation) == APP_GET_REBUILD_FRESH;
    if (!tag_comparison_seed_ok) return;
    if (tag_comparison_seed_mode == 3) { g_tag.malformed_board = true; return; }
    char text[TAG_TEXT];
    tag_comparison_seed_ok = zcl_app_rebuild_format(&observation, text, sizeof(text));
    const struct tag_post_spec match = {text, "apps", FLEET_BOARD_KIND_RESULT, false};
    if (tag_comparison_seed_ok)
        tag_comparison_seed_ok = tag_board_add_as(&match, 10, 0x6b) && tag_board_add_as(&match, 9, 0x6c);
}
static int tag_get_observations(struct tag_world *w, const char *datadir, bool cached)
{
    int failures = 0; struct asf_leaf leaf; bool opened = false; struct tag_discover child = {0};
    char token[33], plan[65], offer[65];
    TEST("app get: real receive, build and open observations retain exact identities") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        asf_open(&leaf); opened = true;
        ASSERT(json_push_kv_str(&leaf.in, "datadir", datadir) &&
            json_push_kv_str(&leaf.in, "name", w->name));
        ASSERT(asf_pass("app.get", &leaf));
        ASSERT(tag_get_plan_ids(&leaf, token, plan, offer));
        ASSERT(tag_build_metadata(&leaf, "makefile"));
        zcl_command_reply_free(&leaf.out); zcl_command_reply_init(&leaf.out, "zcl.app_get.v1");
        ASSERT(json_push_kv_str(&leaf.in, "token", token) && json_push_kv_str(&leaf.in, "offer_id", offer) &&
            json_push_kv_str(&leaf.in, "plan_id", plan) && json_push_kv_bool(&leaf.in, "confirm", true));
        bool passed = asf_pass("app.get", &leaf);
        const struct json_value *p = json_get(&leaf.out.data, "pid");
        const struct json_value *observation = json_get(json_get(&leaf.out.data, "open_observation"), "data");
        const char *start = zcl_package_copy_str(observation, "start_token");
        const char *image = zcl_package_copy_str(observation, "image_sha3");
        if (p && p->type == JSON_INT && start && image && strlen(image) == 64) {
            child.pid = (long)json_get_int(p); child.start = strtoull(start, NULL, 10);
            memcpy(child.image, image, sizeof(child.image));
        }
        ASSERT(passed && child.pid > 1 && child.start);
        ASSERT(tag_build_metadata(&leaf, "makefile"));
        ASSERT(tag_check_observations(&leaf.out, datadir, cached));
        ASSERT(tag_library_wire(&leaf.out, false));
        PASS();
    } _test_next:;
    if (child.pid > 1 && !tag_stop_receipt(&child, datadir)) ++failures;
    if (opened) asf_close(&leaf);
    return failures;
}

static bool tag_owned_child_running(pid_t pid)
{
    siginfo_t info = {0};
    int rc;
    do rc = waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT);
    while (rc < 0 && errno == EINTR);
    return rc == 0 && info.si_pid == 0;
}

static bool tag_receive_child_fallback(const struct asf_leaf *leaf, const char *datadir,
                                       struct tag_discover *child)
{
    const struct json_value *p = json_get(&leaf->out.data, "pid");
    const struct json_value *build = json_get(json_get(&leaf->out.data, "build_observation"), "data");
    const char *image = zcl_package_copy_str(build, "image_sha3");
    uint8_t digest[32]; char path[TAG_PATH], resolved[PATH_MAX], actual[APP_LAUNCH_PATH_MAX];
    if (!p || p->type != JSON_INT || json_get_int(p) <= 1 || !image || strlen(image) != 64 ||
        !zcl_hex_decode_lower(image, digest, sizeof(digest))) return false;
    int n = snprintf(path, sizeof(path), "%s/app_build/images/%s", datadir, image);
    uint64_t start = 0; long pid = (long)json_get_int(p);
    if (n <= 0 || (size_t)n >= sizeof(path) || !tag_owned_child_running((pid_t)pid) || !realpath(path, resolved) ||
        !app_proc_identity(pid, actual, &start) || !start || strcmp(actual, resolved)) return false;
    child->pid = pid; child->start = start; memcpy(child->image, image, sizeof(child->image));
    return true;
}

static void tag_receive_child(const struct asf_leaf *leaf, const char *datadir,
                              struct tag_discover *child, bool use_open)
{
    const struct json_value *p = json_get(&leaf->out.data, "pid");
    const struct json_value *observation = json_get(json_get(&leaf->out.data, "open_observation"), "data");
    const char *start = zcl_package_copy_str(observation, "start_token");
    const char *image = zcl_package_copy_str(observation, "image_sha3");
    if (use_open && p && p->type == JSON_INT && start && image && strlen(image) == 64) {
        child->pid = (long)json_get_int(p); child->start = strtoull(start, NULL, 10);
        memcpy(child->image, image, sizeof(child->image));
    }
    /* A top-level PID can survive an unavailable open observation. */
    if (!child->pid || !child->start) (void)tag_receive_child_fallback(leaf, datadir, child);
}

static bool tag_receive_observations(const char *datadir, const char *file, bool cached)
{
    struct asf_leaf leaf; asf_open(&leaf);
    bool ok = json_push_kv_str(&leaf.in, "datadir", datadir) &&
        json_push_kv_str(&leaf.in, "file", file) && asf_pass("app.receive-copy", &leaf);
    char plan[65] = "";
    if (ok) {
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&leaf, "plan_id"));
        ok = strlen(plan) == 64 && json_push_kv_str(&leaf.in, "plan_id", plan) &&
            json_push_kv_bool(&leaf.in, "confirm", true);
    }
    if (ok) {
        zcl_command_reply_free(&leaf.out); zcl_command_reply_init(&leaf.out, "zcl.app_receive.v1");
        ok = asf_pass("app.receive-copy", &leaf);
    }
    struct tag_discover child = {0};
    /* Exercise missing-open cleanup on the cached case after retaining the real reply. */
    tag_receive_child(&leaf, datadir, &child, !cached);
    if (ok) ok = child.pid > 1 && child.start && tag_check_observations(&leaf.out, datadir, cached);
    if (child.pid > 1 && !tag_stop_receipt(&child, datadir)) ok = false;
    asf_close(&leaf); return ok;
}

static bool tag_receive_observation_cases(struct tag_world *w)
{
    char datadir[TAG_PATH], file[TAG_PATH];
    int n = snprintf(datadir, sizeof(datadir), "%s/receive-observation", w->root);
    int m = snprintf(file, sizeof(file), "%s/observation.z23share", w->root);
    if (n <= 0 || (size_t)n >= sizeof(datadir) || m <= 0 || (size_t)m >= sizeof(file) ||
        mkdir(datadir, 0700) != 0) return false;
    FILE *out = fopen(file, "wb");
    if (!out) return false;
    bool wrote = fwrite(g_tag.bytes, 1, g_tag.len, out) == g_tag.len;
    if (fclose(out) != 0 || !wrote) return false;
    return tag_receive_observations(datadir, file, false) &&
        tag_receive_observations(datadir, file, true);
}
static int tag_confirm_single_fetch(struct tag_world *w)
{
    int failures = 0;
    struct asf_leaf leaf;
    bool opened = false;
    char token[33], plan[65], offer[65];
    long child = 0;
    TEST("app get: confirm reuses the planned carrier without a second fetch") {
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        asf_open(&leaf);
        opened = true;
        ASSERT(json_push_kv_str(&leaf.in, "datadir", w->j.b_datadir) &&
            json_push_kv_str(&leaf.in, "name", w->name));
        int fetches = g_tag.fetches;
        ASSERT(asf_pass("app.get", &leaf));
        ASSERT(tag_get_plan_ids(&leaf, token, plan, offer));
        ASSERT_EQ(g_tag.fetches, fetches + 1);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 1u);
        zcl_command_reply_free(&leaf.out);
        zcl_command_reply_init(&leaf.out, "zcl.app_get.v1");
        ASSERT(json_push_kv_str(&leaf.in, "token", token) &&
            json_push_kv_str(&leaf.in, "offer_id", offer) &&
            json_push_kv_str(&leaf.in, "plan_id", plan) &&
            json_push_kv_bool(&leaf.in, "confirm", true));
        ASSERT(asf_pass("app.get", &leaf));
        ASSERT_EQ(g_tag.fetches, fetches + 1);
        const struct json_value *pid = json_get(&leaf.out.data, "pid");
        if (pid && pid->type == JSON_INT) child = (long)json_get_int(pid);
        ASSERT(child > 1);
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        PASS();
    } _test_next:;
    if (child > 1) (void)asf_alive_then_stop(child);
    if (opened) asf_close(&leaf);
    return failures;
}

static int tag_door_single_fetch(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: the front door completes plan and confirm with one fetch") {
        char text[8192];
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        const char *words[5] = {"z23", "app", "get", w->name, "--yes"};
        int fetches = g_tag.fetches;
        FILE *out = tmpfile();
        ASSERT(out != NULL);
        int saved = dup(STDOUT_FILENO), rc = -1;
        ASSERT(saved >= 0 && fflush(stdout) == 0 &&
               dup2(fileno(out), STDOUT_FILENO) >= 0);
        bool handled = zcl_app_front_door_try(asf_spec("app.get"), words, 5, 3,
                                              w->j.b_datadir, &rc);
        (void)fflush(stdout);
        bool restored = dup2(saved, STDOUT_FILENO) >= 0;
        close(saved);
        rewind(out);
        size_t n = fread(text, 1, sizeof(text) - 1u, out);
        text[n] = '\0';
        fclose(out);
        ASSERT(handled && restored);
        ASSERT_EQ(g_tag.fetches, fetches + 1);
        ASSERT_EQ(rc, 0);
        ASSERT(strstr(text, "download window closed") == NULL);
        ASSERT(strstr(text, "opened ") != NULL);
        long pid = asf_door_pid(text);
        ASSERT(pid > 1 && asf_alive_then_stop(pid));
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        PASS();
    } _test_next:;
    return failures;
}

static int tag_b_journeys(struct tag_world *w)
{
    int failures = tag_b_get(w);
    if (!failures) failures += tag_confirm_single_fetch(w);
    if (!failures) failures += tag_door_single_fetch(w);
    if (!failures) failures += tag_get_observations(w, w->j.b_datadir, true);
    char fresh[TAG_PATH];
    int n = snprintf(fresh, sizeof(fresh), "%s/observation-fresh", w->root);
    if (!failures && (n <= 0 || (size_t)n >= sizeof(fresh) || mkdir(fresh, 0700) != 0)) return 1;
    if (!failures) failures += tag_get_observations(w, fresh, false);
    if (!failures) failures += tag_get_observations(w, fresh, true);
    if (!failures && !tag_receive_observation_cases(w)) ++failures;
    return failures;
}

static bool tag_pages_board(struct tag_world *w, char target[65])
{
    tag_board_reset();
    if (!tag_board_valid(w, 0)) return false;
    int64_t now = json_get_int(json_get(json_at(&g_tag.board, 0), "created_at"));
    for (size_t i = 1; i <= 511; ++i) {
        struct json_value p; json_init(&p); json_set_object(&p);
        char id[65]; (void)snprintf(id, sizeof(id), "%064zx", 10000u - i);
        int64_t age = i == 256 ? 255 : (int64_t)i;
        bool ok = json_push_kv_int(&p, "created_at", now - age) &&
            json_push_kv_str(&p, "id", id) && json_push_back(&g_tag.board, &p);
        json_free(&p); if (!ok) return false;
    }
    const struct tag_post_spec s = {g_tag.text, "apps", FLEET_BOARD_KIND_OFFER, false};
    if (!w->offer.root[0] || !tag_board_add_at(&s, now - 512, 0x5a)) return false;
    (void)snprintf(target, 65, "%s", tag_in(json_at(&g_tag.board, 512), "id"));
    return strlen(target) == 64;
}
struct tag_paged_discover {
    struct tag_discover receive;
    unsigned step, errors;
    int mode;
    bool consent;
};

static int tag_paged_action(const struct zcl_present_model_v1 *m, const char *id)
{
    for (unsigned i = 0; i < m->action_count; i++)
        if (!strcmp(m->actions[i].id, id)) return (int)i;
    return -1;
}

static bool tag_paged_empty(const struct zcl_present_model_v1 *m)
{
    int next = tag_paged_action(m, "next"), previous = tag_paged_action(m, "previous");
    return tag_paged_action(m, "review") < 0 && tag_paged_action(m, "back") >= 0 &&
        next >= 0 && previous >= 0 && !strcmp(m->actions[next].label, "More apps") &&
        !strcmp(m->actions[previous].label, "Previous page");
}

static const char *tag_paged_retry_action(struct tag_paged_discover *d,
    const struct zcl_present_model_v1 *model)
{
    static const char *const actions[] = {"next", "next", "review"};
    if (d->step >= sizeof(actions) / sizeof(actions[0])) return NULL;
    if (d->step == 1 && !tag_paged_empty(model)) return NULL;
    return actions[d->step++];
}

static bool tag_paged_card(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    static const char *const actions[] = {"next", "next", "previous", "previous", "next",
        "next", "refresh", "next", "next", "review"};
    struct tag_paged_discover *d = context; (void)copy;
    if (!zcl_present_model_validate_v1(model, why, cap)) return false;
    const char *action;
    if (!strcmp(model->request_id, "discover-error")) {
        d->errors++;
        if (d->errors > 1) return false;
        if (d->mode == 5) { g_tag.page_mode = 1; action = "retry"; }
        else action = "back";
    }
    else if (d->mode == 5) {
        action = tag_paged_retry_action(d, model);
        if (!action) return false;
    }
    else if (d->mode == 3) { d->step++; action = "next"; }
    else {
        if (d->step >= sizeof(actions) / sizeof(actions[0])) return false;
        bool empty = d->step == 1 || d->step == 3 || d->step == 5 || d->step == 8;
        if (empty ? !tag_paged_empty(model) : tag_paged_action(model, "review") < 0) return false;
        action = actions[d->step++];
    }
    int i = tag_paged_action(model, action);
    if (i < 0) return false;
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION; event->action_index = (unsigned)i;
    return true;
}

static bool tag_paged_receive(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    struct tag_paged_discover *d = context;
    if (!strcmp(model->title, "Receive this app copy?"))
        d->consent = tag_paged_action(model, "receive") >= 0 && tag_paged_action(model, "cancel") >= 0;
    return tag_discover_receive(&d->receive, model, pages, live, why, cap);
}

static int tag_paged_discover_case(struct tag_world *w, int mode)
{
    int failures = 0;
    struct zcl_command_reply reply;
    struct tag_paged_discover d = {.mode = mode};
    char target[65] = {0};
    zcl_command_reply_init(&reply, "zcl.app_open.v1");
    TEST("Discover pages across filtered results and preserves Receive consent") {
        tag_page_clock_shift = mode == 5; tag_page_clock_calls = 0;
        ASSERT(tag_pages_board(w, target));
        if (mode == 5) {
            ASSERT_EQ(tag_page_clock_calls, 1u);
            ASSERT_EQ(json_get_int(json_get(json_at(&g_tag.board, 512), "created_at")),
                      tag_page_clock_base - 512);
        }
        tag_page_clock_shift = false;
        ASSERT(setenv("HOME", w->j.b_home, 1) == 0);
        int offers = g_tag.offers, posts = g_tag.posts, enables = g_tag.enables;
        int shows = g_tag.shows, fetches = g_tag.fetches;
        g_tag.shown_id[0] = 0; g_tag.page_mode = mode == 5 ? 3 : mode;
        tag_retry_cursor = (typeof(tag_retry_cursor)){.active = mode == 5};
        bool received = app_discover_run(w->j.b_datadir, tag_paged_card, tag_paged_receive, &d, &reply, NULL);
        printf("  discover pages: mode=%d steps=%u errors=%u receive=%d consent=%d shown=%s target=%s\n",
               mode, d.step, d.errors, d.receive.receive, d.consent, g_tag.shown_id, target);
        ASSERT(!received); ASSERT_EQ(g_tag.offers, offers); ASSERT_EQ(g_tag.posts, posts);
        ASSERT_EQ(g_tag.enables, enables); ASSERT(!d.receive.host_prompted);
        if (mode == 1 || mode == 5) {
            ASSERT_EQ(d.step, mode == 5 ? 3 : 10); ASSERT_EQ(d.errors, mode == 5 ? 1 : 0);
            if (mode == 5) {
                ASSERT(tag_retry_cursor.calls >= 2 && tag_retry_cursor.same);
            }
            ASSERT_EQ(d.receive.receive, 1);
            ASSERT(d.consent && !strcmp(g_tag.shown_id, target));
            ASSERT_EQ(g_tag.shows, shows + 1); ASSERT_EQ(g_tag.fetches, fetches + 1);
            ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
            ASSERT(!strcmp(zcl_package_copy_str(&reply.data, "status"), "canceled"));
        } else {
            ASSERT_EQ(d.errors, 1); ASSERT_EQ(d.receive.receive, 0);
            if (mode == 3) {
                ASSERT_EQ(d.step, 1);
            }
            ASSERT(!d.consent);
            ASSERT_EQ(g_tag.shows, shows); ASSERT_EQ(g_tag.fetches, fetches);
            ASSERT(reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
            ASSERT(!strcmp(reply.error.code, "CATALOG_INCOMPLETE"));
        }
        PASS();
    } _test_next:;
    tag_page_clock_shift = false;
    g_tag.page_mode = 0; tag_retry_cursor.active = false; zcl_command_reply_free(&reply);
    return failures;
}

static int tag_public_pages(struct tag_world *w)
{
    int failures = 0;
    TEST("app catalog page: malformed, repeated and unsupported cursors refuse") {
        struct zcl_app_offer_row *rows = calloc(ZCL_APP_OFFER_ROWS_MAX, sizeof(*rows));
        struct zcl_app_offer_page page; struct zcl_command_reply why; char target[65];
        ASSERT(rows && tag_pages_board(w, target));
        g_tag.page_mode = 1;
        ASSERT(zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why));
        struct zcl_app_offer_position cursor = page.next; ASSERT(page.has_more);
        zcl_command_reply_free(&why);
        g_tag.page_mode = 3;
        ASSERT(!zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, &cursor, &page, &why));
        ASSERT(!strcmp(why.error.code, "CATALOG_INCOMPLETE")); zcl_command_reply_free(&why);
        g_tag.page_mode = 2;
        ASSERT(!zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why));
        zcl_command_reply_free(&why);
        g_tag.page_mode = 4;
        ASSERT(!zcl_app_offer_catalog_page(rows, ZCL_APP_OFFER_ROWS_MAX, NULL, &page, &why));
        g_tag.page_mode = 0; zcl_command_reply_free(&why); free(rows);
        PASS();
    } _test_next:;
    g_tag.page_mode = 0; return failures;
}

static int tag_rebuild_outcomes(struct tag_world *w)
{
    int failures = 0;
    TEST("app rebuild: a cached get counts observations but does not claim a fresh build") {
        static struct asf_door run; int posts = g_tag.posts;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get",
                     w->name, ZCL_CLI_CONFIRM_ASK, &run);
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "cached image") != NULL);
        ASSERT(strstr(run.text, "matching signing keys") != NULL);
        ASSERT_EQ(g_tag.posts, posts); ASSERT(asf_alive_then_stop(asf_door_pid(run.text)));
        PASS();
    }
    TEST("app rebuild: board failure preserves the opened copy and provides an exact retry") {
        static struct asf_door run; char home[TAG_PATH], datadir[TAG_PATH];
        ASSERT(snprintf(home, sizeof(home), "%s/fail-home", w->root) > 0);
        ASSERT(snprintf(datadir, sizeof(datadir), "%s/datadir", home) > 0);
        ASSERT(mkdir(home, 0700) == 0 && mkdir(datadir, 0700) == 0);
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.fail_result_post = true;
        asf_door_run(home, home, datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.fail_result_post = false;
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "publication unconfirmed") != NULL);
        ASSERT(strstr(run.text, "fleet board post --kind=result") != NULL);
        ASSERT(strstr(run.text, "matching signing keys") != NULL);
        ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    } _test_next:;
    g_tag.fail_result_post = false; return failures;
}

static int tag_rebuild_open_failure(struct tag_world *w)
{
    int failures = 0;
    TEST("app rebuild: open failure retains the successful build report") {
        static struct asf_door run; char home[TAG_PATH], datadir[TAG_PATH];
        ASSERT(asf_put(w->j.a_copy, "src/main.c", "int main(void) { return 0; }\n"));
        asf_door_run(w->j.a_home, w->j.a_home, w->j.a_datadir, "save", w->j.copy, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT_EQ(run.rc, 0);
        asf_door_run(w->j.a_home, w->j.a_home, w->j.a_datadir, "publish", w->j.copy, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT_EQ(run.rc, 0);
        ASSERT(zcl_app_offer_parse(g_tag.text, strlen(g_tag.text), &w->offer));
        (void)snprintf(w->name, sizeof(w->name), "%s", w->offer.name);
        ASSERT(snprintf(home, sizeof(home), "%s/exit-home", w->root) > 0);
        ASSERT(snprintf(datadir, sizeof(datadir), "%s/datadir", home) > 0);
        ASSERT(mkdir(home, 0700) == 0 && mkdir(datadir, 0700) == 0);
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        asf_door_run(home, home, datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        ASSERT(run.rc != 0); ASSERT(strstr(run.text, "APP_EXITED:") != NULL);
        ASSERT(strstr(run.text, "Do not receive it again.") == NULL);
        ASSERT(strstr(run.text, " app build ") == NULL);
        ASSERT(strstr(run.text, "rebuild_report: published") != NULL);
        ASSERT(strstr(run.text, "destination: ") != NULL);
        ASSERT(strstr(run.text, "earlier step already changed") != NULL);
        ASSERT(strstr(run.text, "hosting_status: recurring hosting enabled") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

static bool tag_recovery_plan(struct json_value *input, const char *datadir, const char *copy)
{
    struct asf_leaf build; asf_open(&build);
    char expected[TAG_PATH];
    int n = snprintf(expected, sizeof(expected), "%s/copies/%s", datadir, copy);
    bool ok = json_copy_checked(&build.in, input) && asf_pass("app.build", &build) &&
        n > 0 && (size_t)n < sizeof(expected) &&
        !strcmp(asf_get(&build, "stage"), "plan") &&
        !strcmp(asf_get(&build, "authorization"), "received_trusted") &&
        !strcmp(asf_get(&build, "copy"), expected) &&
        !asf_flag(&build, "executed") && !asf_flag(&build, "make_ran");
    asf_close(&build); return ok;
}

static bool tag_recovery_input(const char *wire, const char *datadir, const char *copy)
{
    struct json_value input; json_init(&input);
    bool ok = json_read(&input, wire, strlen(wire)) && input.type == JSON_OBJ &&
        !strcmp(tag_in(&input, "copy"), copy) && !strcmp(tag_in(&input, "datadir"), datadir) &&
        !json_get(&input, "confirm") && !json_get(&input, "accept_execution");
    if (ok) ok = tag_recovery_plan(&input, datadir, copy);
    json_free(&input); return ok;
}

static bool tag_build_recovery_next(const struct asf_leaf *leaf, const char *datadir)
{
    if (leaf->out.status == ZCL_COMMAND_STATUS_PASSED ||
        strcmp(leaf->out.error.code, "BUILD_FAILED") || !leaf->out.error.mutated ||
        !asf_flag(leaf, "received") || asf_flag(leaf, "open_attempted")) return false;
    const char *copy = asf_get(leaf, "copy");
    if (!copy || !copy[0]) return false;
    for (size_t i = 0; i < leaf->out.next_count; ++i) {
        if (strcmp(leaf->out.next[i].command, "app.build")) continue;
        return tag_recovery_input(leaf->out.next[i].input_json, datadir, copy);
    }
    return false;
}

static bool tag_recovery_confirm_input(struct asf_leaf *leaf, const char *command)
{
    char plan[65] = "", token[33] = "", offer[65] = "";
    (void)snprintf(plan, sizeof(plan), "%s", asf_get(leaf, "plan_id"));
    if (!strcmp(command, "app.get")) {
        (void)snprintf(token, sizeof(token), "%s", asf_get(leaf, "token"));
        (void)snprintf(offer, sizeof(offer), "%s", asf_get(leaf, "offer_id"));
    }
    bool ok = strlen(plan) == 64 && json_push_kv_str(&leaf->in, "plan_id", plan) &&
        json_push_kv_bool(&leaf->in, "confirm", true) &&
        (!token[0] || json_push_kv_str(&leaf->in, "token", token)) &&
        (strcmp(command, "app.get") ||
         (strlen(offer) == 64 && json_push_kv_str(&leaf->in, "offer_id", offer)));
    printf("  [%s recovery plan_id_len=%zu token_len=%zu input_ok=%d]\n",
           command, strlen(plan), strlen(token), ok);
    return ok;
}

static bool tag_recovery_committed(struct asf_leaf *leaf, const char *command)
{
    zcl_command_reply_free(&leaf->out); zcl_command_reply_init(&leaf->out, "zcl.app_get.v1");
    bool ran = asf_exec(command, leaf);
    bool committed = ran && leaf->out.status != ZCL_COMMAND_STATUS_PASSED &&
        !strcmp(leaf->out.error.code, "BUILD_FAILED") && leaf->out.error.mutated &&
        asf_flag(leaf, "received") && !asf_flag(leaf, "open_attempted") &&
        asf_get(leaf, "copy")[0] != 0;
    printf("  [%s recovery confirm ran=%d status=%d error=%s mutated=%d received=%d open=%d next=%zu]\n",
           command, ran, (int)leaf->out.status, leaf->out.error.code,
           leaf->out.error.mutated, asf_flag(leaf, "received"),
           asf_flag(leaf, "open_attempted"), leaf->out.next_count);
    return committed;
}

static bool tag_build_failure_next(const char *datadir, const char *command,
                                   const char *target, bool *committed)
{
    *committed = false;
    struct asf_leaf leaf; asf_open(&leaf);
    const char *key = !strcmp(command, "app.get") ? "name" : "file";
    bool ok = json_push_kv_str(&leaf.in, "datadir", datadir) &&
        json_push_kv_str(&leaf.in, key, target) && asf_pass(command, &leaf);
    for (size_t i = 0; ok && i < leaf.out.next_count; ++i)
        if (!strcmp(leaf.out.next[i].command, "app.build")) ok = false;
    printf("  [%s recovery plan ok=%d status=%d error=%s]\n", command, ok,
           (int)leaf.out.status, leaf.out.error.code);
    if (ok) ok = tag_recovery_confirm_input(&leaf, command);
    if (ok) {
        *committed = tag_recovery_committed(&leaf, command);
        ok = *committed && tag_build_recovery_next(&leaf, datadir);
    }
    asf_close(&leaf); return ok;
}

static bool tag_human_build_hint(const char *text, const char *datadir)
{
    const char *start = strstr(text, "\ncopy: ");
    if (!start) return false;
    start += strlen("\ncopy: ");
    const char *end = strchr(start, '\n');
    if (!end || end == start || (size_t)(end - start) >= TAG_PATH) return false;
    char copy[TAG_PATH], hint[2 * TAG_PATH + 64], line[2 * TAG_PATH + 72];
    memcpy(copy, start, (size_t)(end - start)); copy[end - start] = '\0';
    if (!zcl_app_hint(hint, sizeof(hint), datadir, "build %s", copy)) return false;
    int n = snprintf(line, sizeof(line), "next: %s\n", hint);
    return n > 0 && (size_t)n < sizeof(line) && strstr(text, line) != NULL;
}

static int tag_rehost_build_failure(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: build failure keeps and hosts the verified received copy") {
        static struct asf_door run; char home[TAG_PATH], datadir[TAG_PATH];
        ASSERT(asf_put(w->j.a_copy, "src/main.c", "#error deliberate_build_failure\n"));
        asf_door_run(w->j.a_home, w->j.a_home, w->j.a_datadir, "save", w->j.copy, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT_EQ(run.rc, 0);
        asf_door_run(w->j.a_home, w->j.a_home, w->j.a_datadir, "publish", w->j.copy, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT_EQ(run.rc, 0);
        ASSERT(zcl_app_offer_parse(g_tag.text, strlen(g_tag.text), &w->offer));
        (void)snprintf(w->name, sizeof(w->name), "%s", w->offer.name);
        ASSERT(snprintf(home, sizeof(home), "%s/build fail 'home", w->root) > 0);
        ASSERT(snprintf(datadir, sizeof(datadir), "%s/datadir", home) > 0);
        ASSERT(mkdir(home, 0700) == 0 && mkdir(datadir, 0700) == 0);
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        asf_door_run(home, home, datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        ASSERT(run.rc != 0); ASSERT(strstr(run.text, "BUILD_FAILED:") != NULL);
        ASSERT(strstr(run.text, "Do not receive it again.") != NULL);
        ASSERT(tag_human_build_hint(run.text, datadir));
        ASSERT(strstr(run.text, "destination: ") != NULL);
        ASSERT(strstr(run.text, "hosting_status: recurring hosting enabled") != NULL);
        ASSERT(strstr(run.text, "earlier step already changed") != NULL);
        char get_data[TAG_PATH], receive_data[TAG_PATH], file[TAG_PATH];
        ASSERT(snprintf(get_data, sizeof(get_data), "%s/get-next", w->root) > 0 && mkdir(get_data, 0700) == 0);
        ASSERT(snprintf(receive_data, sizeof(receive_data), "%s/receive-next", w->root) > 0 && mkdir(receive_data, 0700) == 0);
        ASSERT(snprintf(file, sizeof(file), "%s/next.z23share", w->root) > 0);
        FILE *out = fopen(file, "wb"); ASSERT(out != NULL);
        bool wrote = fwrite(g_tag.bytes, 1, g_tag.len, out) == g_tag.len;
        ASSERT(fclose(out) == 0 && wrote);
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        bool get_committed = false, receive_committed = false;
        bool get_next = tag_build_failure_next(get_data, "app.get", w->name, &get_committed);
        bool receive_next = tag_build_failure_next(receive_data, "app.receive-copy", file, &receive_committed);
        printf("  [build recovery next: get=%d receive=%d]\n", get_next, receive_next);
        ASSERT(get_committed); ASSERT(receive_committed);
        ASSERT(get_next); ASSERT(receive_next);
        char human_data[TAG_PATH];
        ASSERT(snprintf(human_data, sizeof(human_data), "%s/receive human 'data", w->root) > 0 &&
               mkdir(human_data, 0700) == 0);
        asf_door_run(home, home, human_data, "open", file, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT(run.rc != 0); ASSERT(strstr(run.text, "BUILD_FAILED:") != NULL);
        ASSERT(tag_human_build_hint(run.text, human_data));
        PASS();
    } _test_next:;
    return failures;
}

static int tag_rehost_failures(struct tag_world *w)
{
    int failures = 0;
    TEST("app get: host enable reply requires explicit success and exact typed identity") {
        ASSERT(tag_host_reply_case("\"ok\":true,", TAG_LOCAL_HOST, TAG_CARRIER, "1"));
        ASSERT(!tag_host_reply_case("", TAG_LOCAL_HOST, TAG_CARRIER, "1"));
        ASSERT(!tag_host_reply_case("\"ok\":false,", TAG_LOCAL_HOST, TAG_CARRIER, "1"));
        ASSERT(!tag_host_reply_case("\"ok\":true,", "bad", TAG_CARRIER, "1"));
        ASSERT(!tag_host_reply_case("\"ok\":true,", TAG_LOCAL_HOST, "bad", "1"));
        ASSERT(!tag_host_reply_case("\"ok\":true,", TAG_LOCAL_HOST, TAG_CARRIER, "\"1\""));
        ASSERT(!tag_host_reply_case("\"ok\":true,", TAG_LOCAL_HOST, TAG_CARRIER, "0"));
        ASSERT(tag_host_missing_hint());
        PASS();
    }
    TEST("app get: recurring intent retains the original signed offer identity") {
        static struct asf_door run; struct zcl_app_offer hosted;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.onion_changed = true;
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.onion_changed = false;
        ASSERT_EQ(run.rc, 0); ASSERT(zcl_app_offer_parse(g_tag.enable_text, strlen(g_tag.enable_text), &hosted));
        ASSERT(!strcmp(hosted.publisher, w->offer.publisher) && !strcmp(hosted.root, w->offer.root));
        ASSERT(!strcmp(hosted.carrier, w->offer.carrier) && !strcmp(hosted.sha256, w->offer.sha256));
        ASSERT(!strcmp(hosted.onion, w->offer.onion));
        ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    }
    TEST("app get: unavailable onion still records recurring hosting intent") {
        static struct asf_door run; int offers = g_tag.offers, posts = g_tag.posts;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.onion_unavailable = true;
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.onion_unavailable = false;
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "recurring hosting enabled") != NULL);
        ASSERT_EQ(g_tag.offers, offers + 1); ASSERT_EQ(g_tag.posts, posts);
        ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    }
    TEST("app get: endpoint change after pin retains recurring intent") {
        static struct asf_door run; int posts = g_tag.posts;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.change_after_offer = true;
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.change_after_offer = false; g_tag.onion_changed = false;
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "recurring hosting enabled") != NULL);
        ASSERT_EQ(g_tag.posts, posts); ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    }
    TEST("app get: mismatched offered carrier is never advertised") {
        static struct asf_door run; int posts = g_tag.posts;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.bad_host_offer = true;
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.bad_host_offer = false;
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "carrier pin was refused or unconfirmed") != NULL);
        ASSERT_EQ(g_tag.posts, posts); ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    }
    TEST("app get: unconfirmed host enable keeps the pin and gives retry") {
        static struct asf_door run;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.fail_host_post = true;
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.fail_host_post = false;
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "carrier pinned; recurring hosting unconfirmed") != NULL);
        ASSERT(strstr(run.text, "app get ") != NULL && strstr(run.text, w->j.b_datadir));
        ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    }
    TEST("app get: failed hosting report preserves the started copy and mutation") {
        static struct asf_door run;
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.fail_host_output_alloc = true;
        asf_door_run(w->j.b_home, w->j.b_home, w->j.b_datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.fail_host_output_alloc = false;
        zcl_alloc_fault_clear();
        bool stopped = asf_alive_then_stop(asf_door_pid(run.text));
        ASSERT(run.rc != 0 && strstr(run.text, "HOSTING_RESULT_UNAVAILABLE") != NULL);
        ASSERT(strstr(run.text, "copy:") && strstr(run.text, "earlier step already changed"));
        ASSERT(stopped); PASS();
    }
    TEST("app get: changed staged bytes are never pinned") {
        static struct asf_door run; char home[TAG_PATH], datadir[TAG_PATH];
        int offers = g_tag.offers, posts = g_tag.posts;
        ASSERT(snprintf(home, sizeof(home), "%s/changed-home", w->root) > 0);
        ASSERT(snprintf(datadir, sizeof(datadir), "%s/datadir", home) > 0);
        ASSERT(mkdir(home, 0700) == 0 && mkdir(datadir, 0700) == 0);
        ASSERT(tag_board_variant(w, NULL, NULL, false));
        g_tag.change_staged_after_receive = true;
        asf_door_run(home, home, datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
        g_tag.change_staged_after_receive = false;
        ASSERT_EQ(run.rc, 0); ASSERT(strstr(run.text, "no pin attempted: staged carrier changed") != NULL);
        ASSERT_EQ(g_tag.offers, offers);
        /* The verified rebuild report triggers this corruption seam. No
         * carrier offer may follow that result post. */
        ASSERT_EQ(g_tag.posts, posts + 1); ASSERT_STR_EQ(g_tag.kind, "result");
        ASSERT(asf_alive_then_stop(asf_door_pid(run.text))); PASS();
    } _test_next:;
    g_tag.onion_unavailable = g_tag.onion_changed = g_tag.change_after_offer = false;
    g_tag.bad_host_offer = g_tag.fail_host_post = g_tag.change_staged_after_receive = false;
    return failures;
}

static int tag_mcp(void)
{
    int failures = 0;
    TEST("app get: MCP refuses app.publish and app.get (owner authority)") {
        ASSERT(asf_mcp_refuses_owner("app.publish", "copy", "tinyapp-1"));
        ASSERT(asf_mcp_refuses_owner("app.get", "name", "tinyapp"));
        PASS();
    } _test_next:;
    return failures;
}

/* This fixture's tiny app has no windows. A synthetic display supplies only
 * the desktop-session signal inherited by the real worker, not GUI proof. */
#if defined(__linux__)
struct tag_display { char *display, *wayland; bool captured; };
static bool tag_display_enter(struct tag_display *saved)
{
    const char *display = getenv("DISPLAY"), *wayland = getenv("WAYLAND_DISPLAY");
    saved->display = display ? strdup(display) : NULL;
    saved->wayland = wayland ? strdup(wayland) : NULL;
    if ((display && !saved->display) || (wayland && !saved->wayland)) return false;
    saved->captured = true;
    return setenv("DISPLAY", ":synthetic-app-get", 1) == 0 && unsetenv("WAYLAND_DISPLAY") == 0;
}
static bool tag_display_leave(struct tag_display *saved)
{
    if (!saved->captured) { free(saved->display); free(saved->wayland); return true; }
    bool ok = saved->display ? setenv("DISPLAY", saved->display, 1) == 0 : unsetenv("DISPLAY") == 0;
    if (saved->wayland ? setenv("WAYLAND_DISPLAY", saved->wayland, 1) != 0 : unsetenv("WAYLAND_DISPLAY") != 0)
        ok = false;
    free(saved->display); free(saved->wayland); return ok;
}
#endif
static int tag_link_rebuild_cases(struct tag_world *w)
{
    int failures = 0;
    for (int mode = 0; mode <= 5 && !failures; mode++) failures += tag_link_rebuild_choice(w, mode);
    return failures;
}
static int tag_keep_cases(struct tag_world *w)
{
    zcl_native_bridge_ensure_rpc();
    char old_dir[512];
    (void)snprintf(old_dir, sizeof(old_dir), "%s", zcl_native_command_datadir());
    int old_port = zcl_native_command_rpc_port();
    zcl_native_bridge_bind_rpc(w->j.b_datadir, 19381);
#if defined(__linux__)
    struct tag_display saved = {0}; bool ready = tag_display_enter(&saved);
#else
    bool ready = true;
#endif
    int failures = ready ? tag_second_keep_cases(w) : 1;
    if (!failures) failures += tag_library_kept_failure(w);
    if (!failures) failures += tag_link_rebuild_cases(w);
    if (!failures) failures += tag_rebuild_case(w, false);
    if (!failures) failures += tag_rebuild_case(w, true);
    if (!failures) failures += tag_rebuild_case(w, 2);
    if (!failures) failures += tag_rebuild_case(w, 3);
    if (!failures) failures += tag_rebuild_case(w, 4);
    if (!failures) failures += tag_cached_comparison(w);
    if (!failures) failures += tag_host_result_failure(w);
    if (!failures) failures += tag_library_cleanup_failure(w);
    if (!failures) failures += tag_library_oversized_failure(w);
#if defined(__linux__)
    if (!tag_display_leave(&saved)) ++failures;
#endif
    zcl_native_bridge_bind_rpc(old_dir, old_port);
    return failures;
}

static bool tag_tor_deadline_job(void *context, const struct app_network_job_args *args,
                                 struct app_network_job_result *result)
{
    (void)args;
    unsigned scenario = *(unsigned *)context;
    result->error = APP_NETWORK_TIMEOUT;
    result->protocol_valid = scenario != 1;
    result->diagnostic_valid = scenario != 2;
    result->diagnostic = (struct app_network_diagnostic){
        .phase = scenario == 3 ? APP_NET_PHASE_BOARD : APP_NET_PHASE_TOR,
        .elapsed_ms = scenario == 5 ? 119999u : 120000u, .attempts = scenario == 4 ? 1u : 0u};
    return false;
}
static bool tag_tor_deadline_case(const struct zcl_command_spec *spec, unsigned scenario)
{
    struct zcl_command_reply reply;
    zcl_test_app_discover_job_context = &scenario;
    if (!tag_discover_call(spec, TAG_ONION, TAG_DISCOVER_OFFER, true, &reply)) return false;
    bool stated = strstr(reply.error.message, "Tor did not become ready") != NULL;
    bool ok = reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        !strcmp(reply.error.code, "NETWORK_TIMEOUT") && stated == (scenario == 0);
    if (scenario == 0) ok = ok && strstr(reply.error.next_action, "connectivity") != NULL;
    zcl_command_reply_free(&reply); return ok;
}
static int tag_tor_deadline_cases(struct tag_world *w)
{
    int failures = 0;
    TEST("discover reports only validated zero-attempt Tor deadline") {
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.discover", NULL);
        ASSERT(spec && spec->handler);
        (void)snprintf(g_discover_datadir, sizeof(g_discover_datadir), "%s", w->j.b_datadir);
        zcl_test_app_discover_job = tag_tor_deadline_job;
        for (unsigned i = 0; i < 6; ++i) ASSERT(tag_tor_deadline_case(spec, i));
        PASS();
    } _test_next:;
    zcl_test_app_discover_job = NULL; zcl_test_app_discover_job_context = NULL;
    return failures;
}

static int tag_reseed_cases(struct tag_world *w)
{
    int failures = tag_independent_fallback(w, false);
    if (!failures) failures += tag_independent_fallback(w, true);
    if (!failures) failures += tag_rehost_failures(w);
    if (!failures) failures += tag_rebuild_open_failure(w);
    if (!failures) failures += tag_rehost_build_failure(w);
    if (!failures) failures += tag_public_pages(w);
    if (!failures) failures += tag_paged_discover_case(w, 1);
    if (!failures) failures += tag_paged_discover_case(w, 2);
    if (!failures) failures += tag_paged_discover_case(w, 3);
    if (!failures) failures += tag_paged_discover_case(w, 5);
    return failures;
}

static bool tag_tcp_route_input(struct asf_leaf *leaf, const struct tag_world *w)
{
    return json_push_kv_str(&leaf->in, "copy", w->j.copy) &&
        json_push_kv_str(&leaf->in, "datadir", w->j.a_datadir) &&
        json_push_kv_str(&leaf->in, "endpoint", TAG_TCP_ENDPOINT) &&
        json_push_kv_str(&leaf->in, "peer_identity", TAG_LOCAL_HOST);
}

static bool tag_tcp_confirm_input(struct asf_leaf *leaf, const struct tag_world *w,
    const char *token, const char *plan)
{
    json_free(&leaf->in);
    json_init(&leaf->in);
    json_set_object(&leaf->in);
    zcl_command_reply_free(&leaf->out);
    zcl_command_reply_init(&leaf->out, "zcl.test.app_get.v1");
    return tag_tcp_route_input(leaf, w) &&
        json_push_kv_str(&leaf->in, "token", token) &&
        json_push_kv_str(&leaf->in, "plan_id", plan) &&
        json_push_kv_bool(&leaf->in, "confirm", true);
}

static bool tag_tcp_offer_valid(struct tag_world *w)
{
    struct zcl_app_offer_row row = {0};
    bool ok = zcl_app_offer_parse_row(&row, g_tag.text, strlen(g_tag.text)) &&
        row.has_v2 && !strcmp(row.offer_v2.route.transport, "tcp") &&
        !strcmp(row.offer_v2.route.endpoint, TAG_TCP_ENDPOINT) &&
        !strcmp(row.offer_v2.route.peer_identity, TAG_LOCAL_HOST) &&
        !row.offer.onion[0] && json_size(&g_tag.board) == 1;
    if (ok) {
        w->offer = row.offer;
        (void)snprintf(w->name, sizeof(w->name), "%s", row.offer.name);
    }
    return ok;
}

static bool tag_tcp_publish(struct tag_world *w)
{
    struct asf_leaf leaf;
    bool restored = asf_put(w->j.a_copy, "src/main.c", k_tag_main);
    asf_open(&leaf);
    g_tag.onion_unavailable = true;
    bool ok = restored && tag_tcp_route_input(&leaf, w);
    int transports = g_tag.offers + g_tag.posts + g_tag.fetches;
    if (ok) ok = asf_pass("app.publish", &leaf) &&
        !strcmp(asf_get(&leaf, "offer_schema"), ZCL_APP_OFFER_V2_SCHEMA) &&
        g_tag.offers + g_tag.posts + g_tag.fetches == transports;
    if (ok) {
        char token[33], plan[65];
        (void)snprintf(token, sizeof(token), "%s", asf_get(&leaf, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&leaf, "plan_id"));
        ok = tag_tcp_confirm_input(&leaf, w, token, plan);
    }
    if (ok) ok = asf_pass("app.publish", &leaf);
    g_tag.onion_unavailable = false;
    ok = ok && tag_tcp_offer_valid(w);
    asf_close(&leaf);
    return ok;
}

static bool tag_swarm_tcp_endpoints_ok(const struct tag_world *w)
{
    struct zcl_app_offer_row rows[4];
    memset(rows, 0, sizeof(rows));
    for (size_t i = 0; i < 4; i++) {
        rows[i].offer = w->offer;
        rows[i].has_v2 = (i < 3);
        (void)snprintf(rows[i].offer_v2.route.transport,
                       sizeof(rows[i].offer_v2.route.transport),
                       "%s", i < 3 ? "tcp" : "tor");
    }
    (void)snprintf(rows[0].offer_v2.route.peer_identity, 65,
                   "1111111111111111111111111111111111111111111111111111111111111111");
    (void)snprintf(rows[0].offer_v2.route.endpoint, 64, "198.51.100.10:8033");
    (void)snprintf(rows[1].offer_v2.route.peer_identity, 65,
                   "2222222222222222222222222222222222222222222222222222222222222222");
    (void)snprintf(rows[1].offer_v2.route.endpoint, 64, "198.51.100.20:8033");
    (void)snprintf(rows[2].offer_v2.route.peer_identity, 65,
                   "3333333333333333333333333333333333333333333333333333333333333333");
    (void)snprintf(rows[2].offer_v2.route.endpoint, 64, "198.51.100.10:8033");
    (void)snprintf(rows[3].offer.onion, sizeof(rows[3].offer.onion), "%s", TAG_ENDPOINT);
    struct json_value in;
    json_init(&in); json_set_object(&in);
    bool ok = zcl_app_offer_push_swarm_peers(&rows[0], rows, 4u, &in);
    const struct json_value *peers = json_get(&in, "peers");
    const struct json_value *eps = json_get(&in, "endpoints");
    ok = ok && peers && peers->type == JSON_ARR && json_size(peers) == 3u &&
         eps && eps->type == JSON_ARR && json_size(eps) == 1u &&
         !strcmp(json_get_str(json_at(eps, 0)), "198.51.100.20:8033");
    json_free(&in);
    return ok;
}

static bool tag_swarm_peers_filter_ok(const struct tag_world *w)
{
    struct zcl_app_offer_row rows[3];
    memset(rows, 0, sizeof(rows));
    rows[0].offer = w->offer;
    (void)snprintf(rows[0].offer.onion, sizeof(rows[0].offer.onion), "%s", TAG_ENDPOINT);
    rows[1] = rows[0]; /* duplicate seeder must be deduplicated */
    rows[2] = rows[0]; /* different carrier must be excluded */
    rows[2].offer.carrier[0] = (rows[2].offer.carrier[0] == 'a') ? 'b' : 'a';
    (void)snprintf(rows[2].offer.onion, sizeof(rows[2].offer.onion),
                   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion:8033");
    struct json_value in;
    json_init(&in); json_set_object(&in);
    bool ok = zcl_app_offer_push_swarm_peers(&rows[0], rows, 3u, &in) &&
              json_get(&in, "peers") == NULL &&
              json_get(&in, "endpoints") == NULL;
    json_free(&in);
    return ok && tag_swarm_tcp_endpoints_ok(w);
}

static bool tag_mixed_route_prefers_tcp(const struct tag_world *w)
{
    struct asf_leaf leaf;
    asf_open(&leaf);
    int fetches = g_tag.fetches;
    bool ok = tag_swarm_peers_filter_ok(w) &&
        json_push_kv_str(&leaf.in, "datadir", w->j.b_datadir) &&
        json_push_kv_str(&leaf.in, "name", w->name) &&
        json_push_kv_str(&leaf.in, "root", w->offer.root) &&
        json_push_kv_str(&leaf.in, "publisher", w->offer.publisher) &&
        asf_pass("app.get", &leaf) &&
        !strcmp(asf_get(&leaf, "offer_schema"), ZCL_APP_OFFER_V2_SCHEMA) &&
        g_tag.fetches == fetches + 1 &&
        !strcmp(g_tag.fetch_peer, TAG_NOISE_PEER) &&
        !strcmp(g_tag.fetch_endpoint, TAG_TCP_ENDPOINT) &&
        g_tag.fetch_peers_count == 1u &&
        !strcmp(g_tag.fetch_first_extra_peer, TAG_ENDPOINT);
    asf_close(&leaf);
    return ok && tag_remove_plan_stage();
}

static bool tag_mixed_route_fallback(struct tag_world *w)
{
    struct zcl_app_offer legacy = w->offer;
    (void)snprintf(legacy.onion, sizeof(legacy.onion), "%s", TAG_ENDPOINT);
    char text[TAG_TEXT];
    bool ok = zcl_app_offer_format(&legacy, text, sizeof(text));
    const struct tag_post_spec post = {text, "apps", FLEET_BOARD_KIND_OFFER, false};
    /* Place the Tor v1 offer STRICTLY NEWER than the TCP v2 offer (index 0
     * on the board) to prove automatic app.get still prefers direct TCP first
     * and falls back to Tor only when direct fails. */
    if (ok) ok = tag_board_add_at(&post, tag_board_clock() + 10, 0x5a);
    if (ok) ok = tag_mixed_route_prefers_tcp(w);
    struct asf_leaf leaf;
    asf_open(&leaf);
    int fetches = g_tag.fetches;
    g_tag.fetch_failures = 1;
    ok = ok && json_push_kv_str(&leaf.in, "datadir", w->j.b_datadir) &&
        json_push_kv_str(&leaf.in, "name", w->name) &&
        json_push_kv_str(&leaf.in, "root", w->offer.root) &&
        json_push_kv_str(&leaf.in, "publisher", w->offer.publisher) &&
        asf_pass("app.get", &leaf);
    g_tag.fetch_failures = 0;
    ok = ok && g_tag.fetches == fetches + 2 &&
        !strcmp(g_tag.fetch_peer, TAG_ENDPOINT) && !g_tag.fetch_endpoint[0];
    asf_close(&leaf);
    return ok && tag_remove_plan_stage();
}

static bool tag_tcp_plan_discloses_hosting(const struct asf_leaf *leaf)
{
    return asf_flag(leaf, "carrier_staged") &&
        asf_flag(leaf, "pin_received_carrier") &&
        asf_flag(leaf, "public_hosting_if_ready") &&
        asf_flag(leaf, "recurring_hosting");
}

static bool tag_tcp_confirm_enabled_hosting(const struct asf_leaf *leaf,
    const struct tag_world *w, int enables_before)
{
    return g_tag.enables == enables_before + 1 &&
        json_get_int(json_get(&leaf->out.data, "hosting_generation")) == 1 &&
        !strcmp(asf_get(leaf, "hosting_carrier"), w->offer.carrier) &&
        !strcmp(asf_get(leaf, "hosting_status"),
                "recurring hosting enabled; advertisement waits for node readiness");
}

static bool tag_tcp_get_plan(struct asf_leaf *leaf, const struct tag_world *w,
    int64_t minimum, char token[33], char plan[65], char offer[65])
{
    asf_open(leaf);
    bool ok = json_push_kv_str(&leaf->in, "datadir", w->j.b_datadir) &&
        json_push_kv_str(&leaf->in, "name", w->name) &&
        json_push_kv_str(&leaf->in, "root", w->offer.root) &&
        json_push_kv_str(&leaf->in, "publisher", w->offer.publisher) &&
        (!minimum || json_push_kv_int(&leaf->in, "min_rebuilders", minimum));
    if (ok) ok = asf_pass("app.get", leaf);
    return ok && tag_get_plan_ids(leaf, token, plan, offer) &&
        tag_tcp_plan_discloses_hosting(leaf) &&
        !strcmp(g_tag.fetch_peer, TAG_NOISE_PEER) &&
        !strcmp(g_tag.fetch_endpoint, TAG_TCP_ENDPOINT) &&
        tag_glob(w->j.b_datadir, ".app-get-*") == 1u;
}

static long tag_tcp_confirm(struct asf_leaf *leaf, const char *token,
    const char *plan, const char *offer, int64_t minimum)
{
    bool ok = json_push_kv_str(&leaf->in, "token", token) &&
        json_push_kv_str(&leaf->in, "offer_id", offer) &&
        json_push_kv_str(&leaf->in, "plan_id", plan) &&
        json_push_kv_bool(&leaf->in, "confirm", true) &&
        (!minimum || json_get(&leaf->in, "min_rebuilders") ||
            json_push_kv_int(&leaf->in, "min_rebuilders", minimum));
    zcl_command_reply_free(&leaf->out);
    zcl_command_reply_init(&leaf->out, "zcl.app_get.v1");
    if (!ok || !asf_exec("app.get", leaf)) return -1;
    const struct json_value *pid = json_get(&leaf->out.data, "pid");
    return pid && pid->type == JSON_INT ? (long)json_get_int(pid) : 0;
}

static bool tag_rebuild_wires(const struct json_value *build,
    struct json_value *build_wire, struct json_value *open_wire,
    struct json_value *open_data)
{
    json_init(build_wire); json_set_object(build_wire);
    json_init(open_wire); json_set_object(open_wire);
    json_init(open_data); json_set_object(open_data);
    return build && json_push_kv_str(build_wire, "command", "app.build") &&
        json_push_kv_str(build_wire, "status", "passed") &&
        json_push_kv_bool(build_wire, "ok", true) &&
        json_push_kv(build_wire, "data", build) &&
        json_push_kv_str(open_data, "image_sha3", tag_in(build, "image_sha3")) &&
        json_push_kv(open_data, "version", json_get(build, "version")) &&
        json_push_kv(open_data, "package_root", json_get(build, "package_root")) &&
        json_push_kv_str(open_wire, "command", "app.open") &&
        json_push_kv_str(open_wire, "status", "passed") &&
        json_push_kv_bool(open_wire, "ok", true) &&
        json_push_kv(open_wire, "data", open_data);
}

static char tag_quorum_seed[TAG_TEXT];

static bool tag_rebuild_text(const struct asf_leaf *leaf, char text[TAG_TEXT])
{
    const struct json_value *build = json_get(&leaf->out.data, "build");
    struct json_value build_wire, open_wire, open_data;
    bool ok = tag_rebuild_wires(build, &build_wire, &open_wire, &open_data);
    struct zcl_app_offer_row row = {0};
    struct zcl_app_rebuild observation;
    if (ok) ok = zcl_app_offer_parse_row(&row, g_tag.text, strlen(g_tag.text));
    if (ok) {
        enum app_get_rebuild_state state = app_get_rebuild_prepare(&row, &build_wire,
            &open_wire, &observation);
        ok = state != APP_GET_REBUILD_INVALID &&
            zcl_app_rebuild_format(&observation, text, TAG_TEXT);
    }
    json_free(&build_wire); json_free(&open_wire); json_free(&open_data);
    return ok;
}

static bool tag_seed_independent_rebuilds(const struct asf_leaf *leaf)
{
    tag_quorum_seed[0] = '\0';
    bool ok = tag_rebuild_text(leaf, tag_quorum_seed);
    const struct tag_post_spec post = {tag_quorum_seed, "apps", FLEET_BOARD_KIND_RESULT, false};
    if (ok) ok = tag_board_add_as(&post, 10, 0x6b) && tag_board_add_as(&post, 9, 0x6c);
    return ok;
}

static bool tag_stage_attack(const struct tag_world *w, unsigned mode)
{
    if (mode == 0) return tag_change_staged();
    if (mode == 1) return unlink(g_tag.fetch_out) == 0;
    char foreign[TAG_PATH];
    int n = snprintf(foreign, sizeof(foreign), "%s/foreign-carrier", w->root);
    if (n <= 0 || (size_t)n >= sizeof(foreign)) return false;
    FILE *out = fopen(foreign, "wbx");
    bool ok = out && fwrite(g_tag.bytes, 1, g_tag.len, out) == g_tag.len;
    if (out && fclose(out) != 0) ok = false;
    return ok && unlink(g_tag.fetch_out) == 0 && symlink(foreign, g_tag.fetch_out) == 0;
}

static int tag_tcp_quorum_single_fetch(struct tag_world *w)
{
    int failures = 0;
    struct asf_leaf leaf;
    bool opened = false;
    long child = 0;
    TEST("app offer v2: TCP get is single-fetch and quorum gates execution") {
        ASSERT(tag_tcp_publish(w));
        ASSERT(tag_mixed_route_fallback(w));
        char token[33], plan[65], offer[65];
        int fetches = g_tag.fetches;
        opened = true;
        ASSERT(tag_tcp_get_plan(&leaf, w, 2, token, plan, offer));
        long refused = tag_tcp_confirm(&leaf, token, plan, offer, 2);
        ASSERT(refused == 0 && asf_refusal(&leaf, "REBUILD_QUORUM_UNMET"));
        ASSERT_EQ(g_tag.fetches, fetches + 1);
        ASSERT(asf_flag(&leaf, "received"));
        ASSERT(json_get(&leaf.out.data, "build") != NULL);
        ASSERT(!json_get(&leaf.out.data, "open_attempted"));
        ASSERT(!json_get(&leaf.out.data, "executed"));
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        ASSERT(tag_seed_independent_rebuilds(&leaf));
        asf_close(&leaf); opened = false;

        fetches = g_tag.fetches;
        int enables = g_tag.enables;
        opened = true;
        ASSERT(tag_tcp_get_plan(&leaf, w, 2, token, plan, offer));
        child = tag_tcp_confirm(&leaf, token, plan, offer, 2);
        if (child <= 1 || leaf.out.status != ZCL_COMMAND_STATUS_PASSED)
            fprintf(stderr, "tcp quorum admit: code=%s message=%s quorum=%s independent=%lld report=%s count=%s\n",
                leaf.out.error.code, leaf.out.error.message,
                json_get_str(json_get(&leaf.out.data, "rebuild_quorum")),
                (long long)json_get_int(json_get(&leaf.out.data, "independent_rebuilders")),
                json_get_str(json_get(&leaf.out.data, "rebuild_report")),
                json_get_str(json_get(&leaf.out.data, "rebuild_count_status")));
        ASSERT(child > 1 && leaf.out.status == ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(g_tag.fetches, fetches + 1);
        ASSERT(tag_tcp_confirm_enabled_hosting(&leaf, w, enables));
        ASSERT_EQ(json_get_int(json_get(&leaf.out.data, "independent_rebuilders")), 2);
        ASSERT_STR_EQ(json_get_str(json_get(&leaf.out.data, "rebuild_quorum")), "satisfied");
        ASSERT(asf_alive_then_stop(child)); child = 0;
        ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
        asf_close(&leaf); opened = false;

        for (unsigned attack = 0; attack < 3; ++attack) {
            fetches = g_tag.fetches;
            opened = true;
            ASSERT(tag_tcp_get_plan(&leaf, w, 0, token, plan, offer));
            ASSERT(tag_stage_attack(w, attack));
            long pid = tag_tcp_confirm(&leaf, token, plan, offer, 0);
            ASSERT(pid == 0 && asf_refusal(&leaf, "SHA256_MISMATCH"));
            ASSERT_EQ(g_tag.fetches, fetches + 1);
            ASSERT(!json_get(&leaf.out.data, "open_attempted"));
            ASSERT(!json_get(&leaf.out.data, "executed"));
            ASSERT_EQ(tag_glob(w->j.b_datadir, ".app-get-*"), 0u);
            asf_close(&leaf); opened = false;
        }
        PASS();
    } _test_next:;
    if (child > 1) (void)asf_alive_then_stop(child);
    if (opened) asf_close(&leaf);
    return failures;
}

/* The exact published release can travel unsealed or under different
 * SLH-DSA keys. Keep the publisher, package and source identical. */
struct tag_sealed {
    char file[TAG_PATH], datadir[TAG_PATH], home[TAG_PATH], signer[65], plan[65];
};

static bool tag_seal_share(const struct tag_world *w, const struct tag_stub *original,
                           const char *file, uint8_t variant, char signer[65])
{
    struct vcs_package_share share;
    const char *why = NULL;
    uint8_t seed[72] = {variant}, pk[appb_key_size], sk[appb_secret_size], fingerprint[32];
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.app_get.v1");
    bool ok = vcs_package_share_load(&share, original->bytes, original->len, &why) &&
        zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof(seed),
            pk, sizeof(pk), sk, sizeof(sk)) == ZCL_SLHDSA_OK &&
        zcl_package_bundle_write_pq(file, w->j.a_copy, share.tree, &share.wires, sk, &reply);
    memory_cleanse(sk, sizeof(sk));
    if (ok) {
        appb_publisher_fingerprint(pk, fingerprint);
        zcl_hex_encode(fingerprint, sizeof(fingerprint), signer);
    }
    zcl_command_reply_free(&reply);
    vcs_package_share_cleanup(&share);
    return ok;
}

static bool tag_sealed_plan(struct tag_sealed *s)
{
    struct asf_leaf l; asf_open(&l);
    bool ok = json_push_kv_str(&l.in, "datadir", s->datadir) &&
        json_push_kv_str(&l.in, "file", s->file) && asf_pass("app.receive-copy", &l) &&
        asf_flag(&l, "pq_verified") && !strcmp(asf_get(&l, "pq_signer_fingerprint"), s->signer) &&
        !json_get(&l.out.data, "next") && strlen(asf_get(&l, "plan_id")) == 64;
    if (ok) memcpy(s->plan, asf_get(&l, "plan_id"), 65);
    asf_close(&l); return ok;
}

static bool tag_sealed_reject(const struct tag_sealed *s, const char *pin, const char *code)
{
    struct asf_leaf l; asf_open(&l);
    bool ok = json_push_kv_str(&l.in, "datadir", s->datadir) &&
        json_push_kv_str(&l.in, "file", s->file) &&
        json_push_kv_str(&l.in, "plan_id", s->plan) && json_push_kv_bool(&l.in, "confirm", true) &&
        (!pin || json_push_kv_str(&l.in, "trust_pq_signer", pin)) &&
        asf_exec("app.receive-copy", &l) && asf_refusal(&l, code) && !l.out.error.mutated &&
        tag_directory_empty(s->datadir);
    asf_close(&l); return ok;
}

static bool tag_sealed_board(const struct tag_world *w, const struct tag_sealed *s)
{
    if (!zcl_read_whole_file(s->file, ZCL_APP_OFFER_SIZE_MAX,
                             &g_tag.bytes, &g_tag.len, "test.app_get.sealed")) return false;
    struct zcl_app_offer offer = w->offer;
    tag_sha(g_tag.bytes, g_tag.len, g_tag.sha);
    memcpy(offer.sha256, g_tag.sha, sizeof(g_tag.sha));
    offer.size = (int64_t)g_tag.len;
    return zcl_app_offer_format(&offer, g_tag.text, sizeof(g_tag.text)) &&
        tag_board_variant(w, NULL, NULL, false);
}

static bool tag_sealed_swaps(const struct tag_world *w, const struct tag_stub *original,
                             const struct tag_sealed *s)
{
    char kept[TAG_PATH], other[65];
    int n = snprintf(kept, sizeof(kept), "%s/reviewed.z23share", w->root);
    return n > 0 && (size_t)n < sizeof(kept) && rename(s->file, kept) == 0 &&
        tag_seal_share(w, original, s->file, 2, other) && strcmp(s->signer, other) &&
        tag_sealed_reject(s, s->signer, "PLAN_MISMATCH") && unlink(s->file) == 0 &&
        zcl_native_source_bundle_write_exclusive(s->file, original->bytes, original->len) ==
            PLATFORM_DIRECTORY_OK && tag_sealed_reject(s, s->signer, "PLAN_MISMATCH") &&
        rename(kept, s->file) == 0;
}

static bool tag_sealed_open(const struct tag_world *w, const struct tag_sealed *s)
{
    static struct asf_door run;
    char dst[TAG_PATH];
    int n = snprintf(dst, sizeof(dst), "%s/local-profile", w->root);
    if (n <= 0 || (size_t)n >= sizeof(dst) || mkdir(dst, 0700)) return false;
    asf_door_run(s->home, s->home, dst, "open", s->file, ZCL_CLI_CONFIRM_PLAN_ONLY, &run);
    if (run.rc || run.asked || !strstr(run.text, s->signer) || !tag_directory_empty(dst)) return false;
    asf_door_run(s->home, s->home, dst, "open", s->file, ZCL_CLI_CONFIRM_ASK, &run);
    long child = asf_door_pid(run.text);
    bool opened = child > 1 && asf_alive_then_stop(child);
    return opened && !run.rc && run.asked && strstr(run.question, s->signer);
}

static bool tag_sealed_get_unpinned(const struct tag_world *w, const struct tag_sealed *s)
{
    struct asf_leaf leaf; asf_open(&leaf);
    char token[33], plan[65], offer[65];
    bool ok = json_push_kv_str(&leaf.in, "datadir", s->datadir) &&
        json_push_kv_str(&leaf.in, "name", w->name) && asf_pass("app.get", &leaf) &&
        tag_get_plan_ids(&leaf, token, plan, offer) && asf_flag(&leaf, "pq_verified") &&
        !strcmp(asf_get(&leaf, "pq_signer_fingerprint"), s->signer);
    if (ok) {
        long child = tag_tcp_confirm(&leaf, token, plan, offer, 0);
        if (child > 1) (void)asf_alive_then_stop(child);
        ok = !child && asf_refusal(&leaf, "TRUST_MISMATCH") && !leaf.out.error.mutated &&
             tag_directory_empty(s->datadir) && !g_tag.enables;
    }
    asf_close(&leaf); return ok;
}

static bool tag_sealed_get(const struct tag_world *w, const struct tag_sealed *s)
{
    static struct asf_door run;
    int fetches = g_tag.fetches;
    asf_door_run(s->home, s->home, s->datadir, "get", w->name, ZCL_CLI_CONFIRM_ASK, &run);
    long child = asf_door_pid(run.text);
    bool opened = child > 1 && asf_alive_then_stop(child);
    return !run.rc && opened && run.asked && strstr(run.question, s->signer) &&
        g_tag.fetches == fetches + 1 && !tag_glob(s->datadir, ".app-get-*");
}

static int tag_sealed_routes(const struct tag_world *w)
{
    static struct tag_stub original;
    static struct asf_door run;
    struct tag_sealed s = {0};
    struct tag_xdg x = {0};
    int failures = 0;
    char cwd[PATH_MAX], home[PATH_MAX];
    const char *prior = getenv("HOME");
    if (!getcwd(cwd, sizeof(cwd)) || !prior || strlen(prior) >= sizeof(home))
        return 1;
    memcpy(home, prior, strlen(prior) + 1u);
    original = g_tag;
    memset(&g_tag, 0, sizeof(g_tag));
    TEST("sealed share needs signer approval before receive and opens once from a verified Get") {
        (void)snprintf(s.file, sizeof(s.file), "%s/sealed.z23share", w->root);
        (void)snprintf(s.datadir, sizeof(s.datadir), "%s/sealed-profile", w->root);
        (void)snprintf(s.home, sizeof(s.home), "%s/sealed-home", w->root);
        ASSERT(mkdir(s.home, 0700) == 0 && tag_xdg_enter(&x, s.home));
        ASSERT(mkdir(s.datadir, 0700) == 0);
        ASSERT(tag_seal_share(w, &original, s.file, 1, s.signer));
        asf_door_run(s.home, s.home, s.datadir, "open", s.file, ZCL_CLI_CONFIRM_YES, &run);
        ASSERT(run.rc != 0 && !run.asked && strstr(run.text, s.signer));
        ASSERT(tag_directory_empty(s.datadir));
        ASSERT(tag_sealed_plan(&s));
        ASSERT(tag_sealed_reject(&s, NULL, "TRUST_MISMATCH"));
        ASSERT(tag_sealed_reject(&s, w->offer.root, "TRUST_MISMATCH"));
        ASSERT(tag_sealed_swaps(w, &original, &s));
        ASSERT(tag_sealed_open(w, &s));
        ASSERT(tag_sealed_board(w, &s));
        ASSERT(tag_sealed_get_unpinned(w, &s));
        ASSERT(tag_sealed_get(w, &s));
        PASS();
    } _test_next:;
    free(g_tag.bytes); json_free(&g_tag.board);
    g_tag = original;
    tag_xdg_leave(&x);
    if (chdir(cwd) != 0 || setenv("HOME", home, 1) != 0) ++failures;
    return failures;
}

static int tag_world_cases(struct tag_world *w)
{
    int failures = tag_sealed_routes(w);
    failures += tag_stored_offer_catalog(w);
    failures += tag_catalog(w);
    failures += tag_dropped(w);
    failures += tag_identity_selection(w);
    failures += tag_get_plan_hint(w);
    failures += tag_endpoint_limit(w);
    failures += tag_refusals(w);
    failures += tag_b_plan(w);
    failures += tag_stage_consumer(w);
    failures += tag_scratch_replacement(w);
    failures += tag_stage_bytes(w);
    failures += tag_stage_unsafe_parent(w);
    failures += tag_tor_deadline_cases(w);
    for (unsigned i = 0; i < 7; ++i) failures += tag_tor_gui_case(w, i);
    failures += tag_discover_cancel(w);
    failures += tag_discover_fetch_close(w);
    failures += tag_fetch_native_profile(w);
    failures += tag_library_discover(w);
    failures += tag_catalog_navigation_case(w);
    failures += tag_stage_case(w, APP_NET_PHASE_BOARD, false, false);
    failures += tag_stage_case(w, APP_NET_PHASE_SLICE, false, false);
    failures += tag_stage_case(w, APP_NET_PHASE_MANIFEST, true, false);
    failures += tag_stage_case(w, APP_NET_PHASE_BOARD, false, true);
    failures += tag_stage_case(w, APP_NET_PHASE_NONE, true, false);
    for (unsigned mode = 0; mode < 4; ++mode) failures += tag_input_retry_case(w, mode);
    failures += tag_library_link_cancel(w);
    failures += tag_library_link_fault(w, 1);
    failures += tag_library_link_fault(w, 2);
    failures += tag_library_link_late_cancel(w);
    failures += tag_library_profile(w);
    failures += tag_worker_invalid(w);
    failures += tag_worker_chain(w);
    failures += tag_lifeline();
    failures += tag_discover_empty_cases(w);
    if (failures == 0) failures += tag_keep_cases(w);
    failures += tag_failed_fetch_cleanup(w);
    failures += tag_orphan_sweep(w);
    failures += tag_orphan_sweep_discover(w);
    failures += tag_orphan_sweep_bytes(w);
    failures += tag_network_orphan_sweep(w);
    failures += tag_b_journeys(w);
    if (failures == 0) failures += tag_exact_tests(w);
    if (failures == 0) failures += tag_rebuild_outcomes(w);
    if (failures == 0) failures += tag_reseed_cases(w);
    return failures;
}
static int tag_tcp_auto_identity_publish(struct tag_world *w)
{
    int failures = 0;
    struct asf_leaf leaf;
    bool opened = false;
    TEST("app publish: endpoint alone auto-fills local Noise peer_identity") {
        ASSERT(asf_put(w->j.a_copy, "src/main.c", k_tag_main));
        tag_board_reset();
        asf_open(&leaf); opened = true;
        g_tag.onion_unavailable = true;
        g_tag.noise_id_unavailable = true;
        ASSERT(json_push_kv_str(&leaf.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&leaf.in, "datadir", w->j.a_datadir));
        ASSERT(json_push_kv_str(&leaf.in, "endpoint", TAG_TCP_ENDPOINT));
        ASSERT(asf_exec("app.publish", &leaf) && asf_refusal(&leaf, "BAD_ROUTE"));
        asf_close(&leaf); opened = false;

        g_tag.noise_id_unavailable = false;
        asf_open(&leaf); opened = true;
        ASSERT(json_push_kv_str(&leaf.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&leaf.in, "datadir", w->j.a_datadir));
        ASSERT(json_push_kv_str(&leaf.in, "endpoint", TAG_TCP_ENDPOINT));
        ASSERT(asf_pass("app.publish", &leaf));
        ASSERT_STR_EQ(asf_get(&leaf, "offer_schema"), ZCL_APP_OFFER_V2_SCHEMA);
        ASSERT_STR_EQ(asf_get(&leaf, "peer_identity"), TAG_LOCAL_HOST);
        char token[33], plan[65];
        (void)snprintf(token, sizeof(token), "%s", asf_get(&leaf, "token"));
        (void)snprintf(plan, sizeof(plan), "%s", asf_get(&leaf, "plan_id"));
        asf_close(&leaf); opened = false;

        asf_open(&leaf); opened = true;
        ASSERT(json_push_kv_str(&leaf.in, "copy", w->j.copy));
        ASSERT(json_push_kv_str(&leaf.in, "datadir", w->j.a_datadir));
        ASSERT(json_push_kv_str(&leaf.in, "endpoint", TAG_TCP_ENDPOINT));
        ASSERT(json_push_kv_str(&leaf.in, "token", token));
        ASSERT(json_push_kv_str(&leaf.in, "plan_id", plan));
        ASSERT(json_push_kv_bool(&leaf.in, "confirm", true));
        ASSERT(asf_pass("app.publish", &leaf));
        ASSERT(tag_tcp_offer_valid(w));
        asf_close(&leaf); opened = false;
        PASS();
    } _test_next:;
    g_tag.onion_unavailable = false;
    g_tag.noise_id_unavailable = false;
    if (opened) asf_close(&leaf);
    return failures;
}

static int tag_late_world(struct tag_world *w)
{
    int failures = tag_discover_command(w);
    failures += tag_discover_network_messages(w);
    if (!failures) failures += tag_tcp_auto_identity_publish(w);
    if (!failures) failures += tag_tcp_quorum_single_fetch(w);
    return failures;
}

int test_app_get(void);
int test_app_get(void)
{
    static struct tag_world w;
    int failures = 0;
    printf("app get (publish to room apps, get by identity)...\n");
    failures += tag_network_link();
    failures += tag_network_link_bare();
    failures += tag_network_ipc();
    failures += tag_network_diagnostics();
    failures += tag_network_diagnostic_protocol();
    failures += tag_network_retry();
    failures += tag_network_test();
    failures += tag_process_observation();
    failures += tag_host_stop_fallback();
    failures += tag_recovery_serialization();
    failures += tag_recovery_limits();
    memset(&g_tag, 0, sizeof(g_tag));
    failures += tag_busy_onion_bridge();
    failures += tag_board_refusal_bridge();
    failures += tag_offline_catalog_recovery();
    failures += tag_composed_tasks_verifier();
    failures += tag_composed_tasks_stale();
    failures += tag_composed_recovery_full();
    failures += tag_offline_unsafe_profile();
    tag_board_reset();
    zcl_app_offer_set_call(tag_call);
    failures += tag_rebuild_catalog();
    failures += tag_catalog_independent();
    zcl_app_offer_set_call(NULL);
    failures += tag_mcp();
    if (!tag_world_init(&w, false)) {
        printf("  FAIL: app get world setup\n");
        return failures + 1;
    }
    zcl_app_offer_set_call(tag_call);
    failures += tag_a_plan(&w);
    if (failures == 0)
        failures += tag_publish_collision(&w);
    if (failures == 0)
        failures += tag_publish_onion_change(&w);
    if (failures == 0)
        failures += tag_publish_onion_dirty(&w);
    if (failures == 0)
        failures += tag_publish_source_change(&w);
    if (failures == 0)
        failures += tag_publish_unknown(&w);
    if (failures == 0)
        failures += tag_a_publish(&w);
    if (failures == 0) failures += tag_publish_qr(&w);
    if (failures == 0) failures += tag_publish_long_name(&w);
    if (failures == 0) failures += tag_published_continuation(&w);
    if (failures == 0) failures += tag_world_cases(&w);
    failures += tag_late_world(&w);
    zcl_app_offer_set_call(NULL);
    json_free(&g_tag.board);
    free(g_tag.bytes);
    if (chdir(w.saved_cwd) != 0 ||
        (w.saved_home[0] && setenv("HOME", w.saved_home, 1) != 0))
        failures++;
    return failures;
}

#endif

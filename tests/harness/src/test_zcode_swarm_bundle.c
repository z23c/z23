/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * zcode_swarm scenario checks for `fleet bundle offer` / `fleet bundle
 * fetch` (tools/command/native_fleet_bundle.c): a bounded file (a git
 * bundle) moves from one node to another as an ordinary unsigned content.v2
 * package over the UNCHANGED swarm wire — two real engines, two real stores,
 * no network, no Tor. Covers byte-identical round trips at 1 B, 1 MiB + 1 B
 * (two chunks) and 5 MiB; the sha256 mismatch that writes nothing; the
 * over-cap, existing-out and IP-literal-peer refusals; and that the blob
 * surface and its 8 KiB cap are unchanged. */

#include "test/test_core.h"

#include "base/hex.h"
#include "command/native_command.h"
#include "command/native_fleet_bundle.h"
#include "config/command_catalog.h"
#include "config/boot_zcode_dht.h"
#include "controllers/rpc_client.h"
#include "platform/clock.h"
#include "kernel/command_registry.h"
#include "command/native_fleet_offer.h"
#include "platform/time_compat.h"
#include "test/fleet_board_two_node_fixture.h"
#include "json/json.h"
#include "rpc/server.h"
#include "util/util.h"
#include "vcs/blob_store.h"
#include "vcs/bundle_carry.h"
#include "vcs/package_content.h"
#include "vcs/package_public_shape.h"
#include "../../../contexts/commons/modules/vcs/src/package_swarm_priv.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm.h"
#include "vcs/package_swarm_node.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "test/test_zcode_swarm_priv.h"

#define BUNDLE_SEEDER_HANDLE 7u  /* the seeder's handle for the leecher */
#define BUNDLE_LEECH_HANDLE 9u   /* the leecher's handle for the seeder */
#define BUNDLE_ROUNDS 96
#define BUNDLE_ONION \
    "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion"
#define BUNDLE_NOISE_FP \
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define BUNDLE_NOISE_PEER "noise:" BUNDLE_NOISE_FP

struct bundle_pair {
    struct sw_node seed;
    struct sw_node leech;
};

static void bundle_fill(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)((i * 131u + 7u) ^ (i >> 8) ^ (i >> 17));
}

static bool bundle_write_file(const char *path, const uint8_t *buf,
                              size_t len)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return false;
    bool ok = fwrite(buf, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

static bool bundle_pair_open(struct bundle_pair *p, const char *tag)
{
    char a[32], b[32];
    (void)snprintf(a, sizeof(a), "%sseed", tag);
    (void)snprintf(b, sizeof(b), "%sleech", tag);
    memset(p, 0, sizeof(*p));
    if (!sw_node_open(&p->seed, a, sw_score_contributor) ||
        !sw_node_open(&p->leech, b, sw_score_contributor))
        return false;
    uint8_t key_seed[33], key_leech[33];
    sw_key(81, key_leech);
    sw_key(82, key_seed);
    return vcs_swarm_engine_peer_add(p->seed.engine, BUNDLE_SEEDER_HANDLE,
                                     key_leech) &&
           vcs_swarm_engine_peer_add(p->leech.engine, BUNDLE_LEECH_HANDLE,
                                     key_seed);
}

static void bundle_pair_close(struct bundle_pair *p)
{
    sw_node_close(&p->seed);
    sw_node_close(&p->leech);
    test_rm_rf_recursive(p->seed.datadir);
    test_rm_rf_recursive(p->leech.datadir);
}

/* Deliver every queued frame from `from` for `to` and feed any DATA reply
 * back. */
static void bundle_deliver(struct sw_node *from, uint64_t from_handle_for_to,
                           struct sw_node *to, uint64_t to_handle_for_from,
                           uint64_t now)
{
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0;
    uint64_t target = 0;
    while (vcs_swarm_engine_next_outbound(from->engine, from_handle_for_to,
                                          &target, frame, &frame_len)) {
        struct vcs_swarm_frame_result served = vcs_swarm_engine_handle_frame(
            to->engine, to_handle_for_from, frame, frame_len, SW_DAY, now);
        if (served.reply && served.reply_len > 0) {
            struct vcs_swarm_frame_result got = vcs_swarm_engine_handle_frame(
                from->engine, from_handle_for_to, served.reply,
                served.reply_len, SW_DAY, now);
            free(got.reply);
        }
        free(served.reply);
    }
}

static void bundle_make_path(char *out, size_t cap, const struct sw_node *n,
                             const char *leaf)
{
    (void)snprintf(out, cap, "%s/%s", n->datadir, leaf);
}

static bool bundle_offer_buf(struct bundle_pair *p, uint8_t *orig, size_t len,
                             struct zcl_fleet_bundle_outcome *o)
{
    bundle_fill(orig, len);
    char path[1200];
    bundle_make_path(path, sizeof(path), &p->seed, "offered.bundle");
    if (!bundle_write_file(path, orig, len))
        return false;
    if (zcl_fleet_bundle_offer(p->seed.store, p->seed.engine, path, o) !=
        ZCL_FLEET_BUNDLE_DONE)
        return false;
    bundle_deliver(&p->seed, BUNDLE_SEEDER_HANDLE, &p->leech,
                   BUNDLE_LEECH_HANDLE, 1);
    return true;
}

/* Offer `len` pattern bytes from the seeder and drain its ANNOUNCE. */
static bool bundle_offer(struct bundle_pair *p, size_t len,
                         struct zcl_fleet_bundle_outcome *o, uint8_t **orig)
{
    *orig = malloc(len);
    return *orig && bundle_offer_buf(p, *orig, len, o);
}

/* Drive the leecher's fetch step against the seeder until it ends. */
static enum zcl_fleet_bundle_status bundle_fetch_loop(
    struct bundle_pair *p, struct zcl_fleet_bundle_fetch_args *a,
    struct zcl_fleet_bundle_outcome *o)
{
    enum zcl_fleet_bundle_status st = ZCL_FLEET_BUNDLE_PENDING;
    for (int round = 0; round < BUNDLE_ROUNDS; round++) {
        a->day = SW_DAY;
        a->now = (uint64_t)(round + 2);
        st = zcl_fleet_bundle_fetch_step(p->leech.store, p->leech.engine, a,
                                         o);
        if (st != ZCL_FLEET_BUNDLE_PENDING)
            return st;
        a->continuation = true;
        vcs_swarm_engine_tick(p->leech.engine, SW_DAY, a->now);
        bundle_deliver(&p->leech, BUNDLE_LEECH_HANDLE, &p->seed,
                       BUNDLE_SEEDER_HANDLE, a->now);
    }
    return st;
}

static bool bundle_file_equals(const char *path, const uint8_t *want,
                               size_t len, bool *mode_0600)
{
    struct stat st;
    if (stat(path, &st) != 0 || (size_t)st.st_size != len)
        return false;
    *mode_0600 = (st.st_mode & 0777) == 0600;
    uint8_t *got = malloc(len);
    FILE *f = got ? fopen(path, "rb") : NULL;
    bool same = f && fread(got, 1, len, f) == len &&
                memcmp(got, want, len) == 0;
    if (f)
        fclose(f);
    free(got);
    return same;
}

static void bundle_args(struct zcl_fleet_bundle_fetch_args *a,
                        const struct zcl_fleet_bundle_outcome *offered,
                        const char *out_path)
{
    memset(a, 0, sizeof(*a));
    memcpy(a->root, offered->root, 32);
    memcpy(a->sha256, offered->sha256, 32);
    a->size = offered->size;
    a->out_path = out_path;
}

static int bundle_case_terminal_continuation(void)
{
    int failures = 0;
    struct bundle_pair p;
    struct zcl_fleet_bundle_outcome offered, out;
    uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "bterminal") || !bundle_offer(&p, 3000, &offered, &orig)) {
        free(orig); bundle_pair_close(&p); return 1;
    }
    char path[1200]; bundle_make_path(path, sizeof(path), &p.leech, "terminal.bundle");
    struct zcl_fleet_bundle_fetch_args a; bundle_args(&a, &offered, path);
    a.day = SW_DAY; a.now = 2;
    a.continuation = true;
    SW_CHECK("bundle terminal: missing continuation refuses without starting",
        zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine, &a, &out) == ZCL_FLEET_BUNDLE_REFUSED &&
        !strcmp(out.code, "DOWNLOAD_GONE"));
    a.continuation = false;
    SW_CHECK("bundle terminal: explicit start registers download",
        zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine, &a, &out) == ZCL_FLEET_BUNDLE_PENDING);
    for (unsigned i = 0; i <= VCS_SWARM_MAX_CHUNK_ATTEMPTS; ++i) {
        uint64_t now = 2u + i * (VCS_SWARM_REQUEST_TIMEOUT_TICKS + 1u);
        vcs_swarm_engine_tick(p.leech.engine, SW_DAY, now);
    }
    struct vcs_swarm_download_status status;
    SW_CHECK("bundle terminal: real engine exhausted manifest attempts",
        vcs_swarm_engine_download_status(p.leech.engine, a.root, &status) &&
        status.state == VCS_SWARM_DL_FAILED && status.rule &&
        !strcmp(status.rule, "manifest-attempts-exhausted"));
    a.continuation = true;
    SW_CHECK("bundle terminal: continuation preserves terminal rule",
        zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine, &a, &out) == ZCL_FLEET_BUNDLE_REFUSED &&
        !strcmp(out.code, "DOWNLOAD_FAILED") && !strcmp(out.message, "manifest-attempts-exhausted"));
    SW_CHECK("bundle terminal: continuation leaves engine failed and output absent",
        vcs_swarm_engine_download_status(p.leech.engine, a.root, &status) &&
        status.state == VCS_SWARM_DL_FAILED && access(path, F_OK) != 0);
    a.continuation = false;
    SW_CHECK("bundle terminal: explicit retry starts clean",
        zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine, &a, &out) == ZCL_FLEET_BUNDLE_PENDING &&
        vcs_swarm_engine_download_status(p.leech.engine, a.root, &status) && status.state != VCS_SWARM_DL_FAILED);
    free(orig); bundle_pair_close(&p); return failures;
}

static int bundle_case_delayed_provider(void)
{
    int failures = 0; struct bundle_pair p; struct zcl_fleet_bundle_outcome offered, out;
    uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "bdelayed") || !bundle_offer(&p, 3000, &offered, &orig)) {
        free(orig); bundle_pair_close(&p); return 1;
    }
    uint8_t key[33]; sw_key(82, key);
    vcs_swarm_engine_peer_drop(p.leech.engine, BUNDLE_LEECH_HANDLE);
    bool added = vcs_swarm_engine_peer_add(p.leech.engine, BUNDLE_LEECH_HANDLE, key);
    char path[1200]; bundle_make_path(path, sizeof(path), &p.leech, "delayed.bundle");
    struct zcl_fleet_bundle_fetch_args a; bundle_args(&a, &offered, path);
    a.day = SW_DAY; a.now = 1;
    SW_CHECK("bundle delayed: starts before provider is bound", added &&
        zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine, &a, &out) == ZCL_FLEET_BUNDLE_PENDING);
    vcs_swarm_engine_tick(p.leech.engine, SW_DAY, 2);
    struct vcs_package_swarm_object want;
    SW_CHECK("bundle delayed: no unannounced peer selected", sw_drain_wants(&p.leech, BUNDLE_LEECH_HANDLE, &want, 1) == 0);
    uint64_t provider = BUNDLE_LEECH_HANDLE;
    a.providers = &provider; a.provider_count = 1; a.continuation = true;
    bool mode_ok = false;
    SW_CHECK("bundle delayed: continuation binds provider and verifies output",
        bundle_fetch_loop(&p, &a, &out) == ZCL_FLEET_BUNDLE_DONE &&
        bundle_file_equals(path, orig, 3000, &mode_ok) && mode_ok);
    free(orig); bundle_pair_close(&p); return failures;
}

static unsigned g_bundle_poll_calls, g_bundle_board_calls;
static bool g_bundle_poll_valid;
static struct bundle_pair *g_bundle_poll_pair;

static char *bundle_rpc_wire(const struct json_value *v)
{
    size_t len = json_write(v, NULL, 0);
    char *wire = len ? malloc(len + 1u) : NULL;
    if (wire && !json_write(v, wire, len + 1u)) { free(wire); return NULL; }
    return wire;
}

static bool bundle_poll_request_valid(const char *method, const struct json_value *v)
{
    if (strcmp(method, "fleet_bundle_fetch") || v->type != JSON_ARR || json_size(v) != 1) return false;
    const struct json_value *input = json_at(v, 0);
    const struct json_value *continuation = json_get(input, "continuation");
    return g_bundle_poll_calls == 0 ? !continuation :
        continuation && continuation->type == JSON_BOOL && json_get_bool(continuation);
}

static bool bundle_poll_board_probe(const char *params)
{
    struct json_value v = {0};
    bool ok = json_read(&v, params, strlen(params)) && v.type == JSON_ARR && json_size(&v) == 1;
    const char *op = ok ? json_get_str(json_get(json_at(&v, 0), "op")) : NULL;
    ok = ok && g_bundle_poll_calls == 0 && g_bundle_board_calls++ == 0 && op && !strcmp(op, "bundle_find");
    json_free(&v);
    return ok;
}

static char *bundle_poll_rpc(const char *method, const char *params)
{
    if (!strcmp(method, "fleet_board")) {
        g_bundle_poll_valid = g_bundle_poll_valid && bundle_poll_board_probe(params);
        return NULL;
    }
    struct json_value v = {0};
    bool parsed = json_read(&v, params, strlen(params));
    g_bundle_poll_valid = g_bundle_poll_valid && parsed && bundle_poll_request_valid(method, &v);
    if (g_bundle_poll_calls == 0) {
        const char *argv[] = {"z23-test", "-packagehost=1"};
        ParseParameters(2, argv); SetDataDir(g_bundle_poll_pair->leech.datadir);
        g_bundle_poll_valid = g_bundle_poll_valid && vcs_package_store_open_global();
        vcs_swarm_engine_set_global(g_bundle_poll_pair->leech.engine);
    }
    struct rpc_table table; rpc_table_init(&table); boot_fleet_bundle_register_rpc(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "fleet_bundle_fetch");
    struct json_value out = {0};
    bool called = cmd && cmd->actor(&v, false, &out);
    g_bundle_poll_valid = g_bundle_poll_valid && called;
    if (g_bundle_poll_calls++ == 0 && called) {
        struct bundle_pair *p = g_bundle_poll_pair;
        vcs_swarm_engine_tick(p->leech.engine, SW_DAY, 2);
        bundle_deliver(&p->leech, BUNDLE_LEECH_HANDLE, &p->seed, BUNDLE_SEEDER_HANDLE, 2);
        for (unsigned i = 0; i <= VCS_SWARM_MAX_CHUNK_ATTEMPTS; ++i)
            vcs_swarm_engine_tick(p->leech.engine, SW_DAY, 3u + i * (VCS_SWARM_REQUEST_TIMEOUT_TICKS + 1u));
    }
    char *wire = bundle_rpc_wire(&out);
    json_free(&out); json_free(&v); return wire;
}

static int bundle_case_command_poll(void)
{
    int failures = 0; struct bundle_pair p; struct zcl_fleet_bundle_outcome offered; uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "bpoll") || !bundle_offer(&p, 3000, &offered, &orig)) {
        free(orig); bundle_pair_close(&p); return 1;
    }
    char path[1200]; bundle_make_path(path, sizeof(path), &p.leech, "absent.bundle");
    struct json_value input = {0}; json_set_object(&input);
    char root[65], sha[65]; zcl_hex_encode(offered.root, 32, root); zcl_hex_encode(offered.sha256, 32, sha);
    json_push_kv_str(&input, "root", root); json_push_kv_str(&input, "sha256", sha);
    json_push_kv_int(&input, "size", offered.size); json_push_kv_str(&input, "out", path);
    struct zcl_command_request request = {.input = &input}; struct zcl_command_reply reply;
    g_bundle_poll_calls = 0; g_bundle_board_calls = 0; g_bundle_poll_valid = true; g_bundle_poll_pair = &p;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    node_rpc_client_set_test_hook(bundle_poll_rpc);
    zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    SW_CHECK("bundle poll: continuation forwarded and terminal failure preserved",
        g_bundle_poll_valid && g_bundle_poll_calls == 2 && !strcmp(reply.error.code, "DOWNLOAD_FAILED") &&
        !strcmp(reply.error.message, "chunk-attempts-exhausted") && access(path, F_OK) != 0);
    zcl_command_reply_free(&reply);
    node_rpc_client_set_test_hook(NULL); vcs_swarm_engine_set_global(NULL); vcs_package_store_close_global();
    const char *reset[] = {"z23-test"}; ParseParameters(1, reset); SetDataDir("");
    json_push_kv_str(&input, "continuation", "true");
    struct rpc_table table; rpc_table_init(&table); boot_fleet_bundle_register_rpc(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "fleet_bundle_fetch");
    struct json_value params = {0}, out = {0}; json_set_array(&params);
    bool pushed = json_push_back(&params, &input);
    bool called = pushed && cmd && cmd->actor(&params, false, &out);
    const char *code = json_get_str(json_get(&out, "code"));
    SW_CHECK("bundle RPC: non-boolean continuation refused", called && code && !strcmp(code, "BAD_CONTINUATION"));
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "fleet.bundle.fetch", NULL);
    struct json_value public_input = {0}; json_set_object(&public_input);
    json_push_kv_str(&public_input, "root", root); json_push_kv_str(&public_input, "sha256", sha);
    json_push_kv_int(&public_input, "size", offered.size); json_push_kv_str(&public_input, "out", path);
    json_push_kv_bool(&public_input, "continuation", true); char why[256];
    SW_CHECK("bundle public registry rejects private continuation", spec && !zcl_command_registry_input_validate(spec, &public_input, why, sizeof(why)));
    json_free(&public_input); json_free(&out); json_free(&params); json_free(&input); free(orig); bundle_pair_close(&p);
    return failures;
}

static int bundle_local_calls, bundle_add_calls, bundle_local_mode;
static char *bundle_local_rpc(const char *method, const char *params)
{
    if (!strcmp(method, "addnode")) {
        ++bundle_add_calls;
        return strdup("{\"error\":\"disabled\"}");
    }
    if (!strcmp(method, "fleet_bundle_fetch_local")) {
        ++bundle_local_calls;
        if (bundle_local_mode == 1) return strdup("{\"ok\":false,\"code\":\"LOCAL_MISS\",\"message\":\"missing\",\"retryable\":false,\"mutated\":false}");
        if (bundle_local_mode == 2) return strdup("{\"code\":-32601,\"message\":\"Method not found\",\"method\":\"fleet_bundle_fetch_local\"}");
        if (bundle_local_mode == 3) return strdup("{\"ok\":\"false\",\"code\":\"LOCAL_MISS\"}");
        if (bundle_local_mode == 4) return strdup("{\"ok\":false,\"code\":\"SHA256_MISMATCH\",\"message\":\"mismatch\",\"retryable\":false,\"mutated\":false}");
        if (bundle_local_mode == 5) return strdup("{\"ok\":true,\"data\":{\"state\":\"complete\"}}");
        if (bundle_local_mode == 6) return strdup("{\"ok\":false,\"code\":\"LOCAL_MISS\",\"message\":\"missing\",\"retryable\":false,\"mutated\":true}");
        if (bundle_local_mode == 7) return strdup("{\"code\":-32601,\"message\":\"Method not found\",\"method\":\"other\"}");
        struct json_value value = {0};
        bool ok = json_read(&value, params, strlen(params)) && value.type == JSON_ARR &&
            json_get_bool(json_get(json_at(&value, 0), "local_only")) &&
            !json_get(json_at(&value, 0), "peer");
        struct json_value body = {0}, data = {0}; json_set_object(&body); json_set_object(&data);
        if (ok) {
            const struct json_value *in = json_at(&value, 0);
            json_push_kv_str(&data, "state", "complete");
            json_push_kv(&data, "root", json_get(in, "root"));
            json_push_kv(&data, "sha256", json_get(in, "sha256"));
            json_push_kv(&data, "path", json_get(in, "out"));
            json_push_kv(&data, "size", json_get(in, "size"));
            json_push_kv_bool(&body, "ok", true); json_push_kv(&body, "data", &data);
        }
        char *wire = bundle_rpc_wire(&body);
        json_free(&data); json_free(&body); json_free(&value); return wire;
    }
    return NULL;
}

static int bundle_local_no_store(const struct zcl_command_request *request)
{
    int failures = 0; struct zcl_command_reply reply;
    bundle_local_calls = bundle_add_calls = 0;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    zcl_native_fleet_bundle_fetch_local(request, &reply);
    SW_CHECK("bundle local handler: absent resident store never calls RPC",
        !bundle_local_calls && !bundle_add_calls && !strcmp(reply.error.code, "HOSTING_DISABLED") &&
        reply.status == ZCL_COMMAND_STATUS_FAILED && !reply.error.mutated);
    zcl_command_reply_free(&reply); return failures;
}

static int bundle_local_bridge_noise(const char *root, const char *sha,
                                     const char *path)
{
    int failures = 0;
    struct json_value input = {0};
    json_set_object(&input);
    json_push_kv_str(&input, "root", root); json_push_kv_str(&input, "sha256", sha);
    json_push_kv_int(&input, "size", 1); json_push_kv_str(&input, "out", path);
    json_push_kv_str(&input, "peer", BUNDLE_NOISE_PEER);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    bundle_local_mode = 0; bundle_local_calls = bundle_add_calls = 0;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    SW_CHECK("bundle bridge: cached Noise offer needs no resident selector support",
        bundle_local_calls == 1 && bundle_add_calls == 0 &&
        reply.status == ZCL_COMMAND_STATUS_PASSED);
    zcl_command_reply_free(&reply);
    bundle_local_mode = 1; bundle_local_calls = bundle_add_calls = 0;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    SW_CHECK("bundle bridge: direct noise peer skips addnode on local miss",
        bundle_local_calls == 1 && bundle_add_calls == 0 &&
        reply.status == ZCL_COMMAND_STATUS_FAILED &&
        !strcmp(reply.error.code, "NODE_UNAVAILABLE"));
    zcl_command_reply_free(&reply);
    json_free(&input);
    return failures;
}

static int bundle_case_local_bridge(void)
{
    int failures = 0;
    struct bundle_pair pair;
    if (!bundle_pair_open(&pair, "blocal")) return 1;
    char path[1200]; bundle_make_path(path, sizeof(path), &pair.leech, "local.bundle");
    struct json_value input = {0}; json_set_object(&input);
    char root[65], sha[65]; memset(root, 'a', 64); root[64] = 0;
    memset(sha, 'b', 64); sha[64] = 0;
    json_push_kv_str(&input, "root", root); json_push_kv_str(&input, "sha256", sha);
    json_push_kv_int(&input, "size", 1); json_push_kv_str(&input, "out", path);
    json_push_kv_str(&input, "peer", BUNDLE_ONION);
    struct zcl_command_request request = {.input = &input}; struct zcl_command_reply reply;
    bundle_local_calls = bundle_add_calls = bundle_local_mode = 0;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    node_rpc_client_set_test_hook(bundle_local_rpc);
    zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    SW_CHECK("bundle bridge: cached step precedes peer admission", bundle_local_calls == 1 &&
        bundle_add_calls == 0 && reply.status == ZCL_COMMAND_STATUS_PASSED);
    zcl_command_reply_free(&reply);
    for (int mode = 1; mode <= 7; ++mode) {
        bundle_local_mode = mode; bundle_local_calls = bundle_add_calls = 0;
        zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
        zcl_native_handle_fleet_bundle_fetch(&request, &reply);
        SW_CHECK("bundle bridge: only typed miss or legacy method absence admits peer",
            bundle_local_calls == 1 && bundle_add_calls == (mode <= 2 ? 1 : 0) &&
            reply.status == ZCL_COMMAND_STATUS_FAILED &&
            (mode != 4 || !strcmp(reply.error.code, "SHA256_MISMATCH")) &&
            (mode != 5 || reply.error.mutated) && (mode != 6 || reply.error.mutated));
        zcl_command_reply_free(&reply);
    }
    failures += bundle_local_no_store(&request);
    failures += bundle_local_bridge_noise(root, sha, path);
    node_rpc_client_set_test_hook(NULL); json_free(&input);
    bundle_pair_close(&pair);
    return failures;
}

static bool bundle_status_observed(const uint8_t root[32], uint64_t count,
                                   uint64_t bytes)
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    struct json_value input = {0};
    json_set_object(&input);
    json_push_kv_str(&input, "root", hex);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.zcode_package_peers.v1");
    zcl_native_handle_zcode_package_peers(&request, &reply);
    const char *peer = json_get_str(json_get(&reply.data, "last_served_peer"));
    const struct json_value *possession = json_get(&reply.data, "possession");
    int64_t at = json_get_int(json_get(&reply.data, "last_served_at"));
    bool ok = reply.status == ZCL_COMMAND_STATUS_PASSED && peer && at >= 0 &&
        json_get_int(json_get(&reply.data, "served_count")) == (int64_t)count &&
        json_get_bool(json_get(possession, "pinned")) &&
        json_get_bool(json_get(possession, "complete")) &&
        json_get_int(json_get(&reply.data, "last_served_bytes")) == (int64_t)bytes &&
        (count ? strlen(peer) == 16 && at > 0 : !*peer && at == 0);
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int bundle_case_served_receipt(void)
{
    int failures = 0;
    struct bundle_pair p;
    struct zcl_fleet_bundle_outcome offered, got;
    uint8_t orig[VCS_PACKAGE_CHUNK_BYTES + 1u];
    if (!bundle_pair_open(&p, "bserved") ||
        !bundle_offer_buf(&p, orig, sizeof(orig), &offered)) {
        bundle_pair_close(&p);
        return 1;
    }
    const char *argv[] = {"z23-test", "-packagehost=1"};
    ParseParameters(2, argv);
    SetDataDir(p.seed.datadir);
    bool opened = vcs_package_store_open_global();
    vcs_swarm_engine_set_global(p.seed.engine);
    SW_CHECK("bundle served: an unfetched offer reports zero receipts",
             opened && bundle_status_observed(offered.root, 0, 0));
    struct swarm_peer *peer = &p.seed.engine->peers[0];
    struct vcs_package_swarm_object want = {.file_index = 0};
    memcpy(want.package_root, offered.root, 32);
    vcs_swarm_serve_note_object(p.seed.engine, peer, &want, false, 2);
    vcs_swarm_serve_note_object(p.seed.engine, peer, &want, false, 3);
    vcs_swarm_serve_note_object(p.seed.engine, peer, &want, true, 4);
    SW_CHECK("bundle served: duplicate partial chunks and manifest stay incomplete",
             bundle_status_observed(offered.root, 0, 0));
    want.chunk_index = 1;
    vcs_swarm_serve_note_object(p.seed.engine, peer, &want, false, 5);
    SW_CHECK("bundle served: all unique chunks complete one receipt",
             bundle_status_observed(offered.root, 1, sizeof(orig)));
    char path[1200];
    bundle_make_path(path, sizeof(path), &p.leech, "served.bundle");
    struct zcl_fleet_bundle_fetch_args args;
    bundle_args(&args, &offered, path);
    SW_CHECK("bundle served: the pinned bundle transfers",
             bundle_fetch_loop(&p, &args, &got) == ZCL_FLEET_BUNDLE_DONE);
    SW_CHECK("bundle served: a repeated full transfer does not duplicate its receipt",
             bundle_status_observed(offered.root, 1, sizeof(orig)));
    for (uint64_t i = 0; i < VCS_SWARM_SERVED_RECEIPT_CAP; ++i) {
        peer->id = 1000 + i;
        want.chunk_index = 0;
        vcs_swarm_serve_note_object(p.seed.engine, peer, &want, true, 10 + i);
        vcs_swarm_serve_note_object(p.seed.engine, peer, &want, false, 10 + i);
        want.chunk_index = 1;
        vcs_swarm_serve_note_object(p.seed.engine, peer, &want, false, 10 + i);
    }
    peer->id = BUNDLE_SEEDER_HANDLE;
    struct vcs_swarm_served_status before, after;
    bool have_before = vcs_swarm_engine_served_status(
        p.seed.engine, offered.root, &before);
    SW_CHECK("bundle served: 64 newer receipts evict the original",
             have_before && p.seed.engine->served_evicted > 0 &&
             before.served_count == VCS_SWARM_SERVED_RECEIPT_CAP &&
             before.last_served_at == 73);
    want.chunk_index = 0;
    vcs_swarm_serve_note_object(p.seed.engine, peer, &want, false, 1000);
    SW_CHECK("bundle served: a stray chunk cannot recreate an evicted receipt",
             vcs_swarm_engine_served_status(p.seed.engine, offered.root, &after) &&
             after.served_count == before.served_count &&
             after.last_served_at == before.last_served_at);
    vcs_swarm_engine_set_global(NULL);
    vcs_package_store_close_global();
    const char *reset[] = {"z23-test"};
    ParseParameters(1, reset);
    SetDataDir("");
    bundle_pair_close(&p);
    return failures;
}

static int bundle_case_chunk_hashes(void)
{
    int failures = 0;
    const size_t width = VCS_PACKAGE_CHUNK_BYTES;
    const size_t len = 4u * width + 137u;
    uint8_t *bytes = malloc(len);
    if (!bytes)
        return 1;
    bundle_fill(bytes, len);
    uint8_t hashes[5 * 32], expected[5 * 32];
    SW_CHECK("bundle: empty input has no chunks",
             vcs_package_content_hash_chunks(NULL, 0, NULL, 0));
    SW_CHECK("bundle: reject an inconsistent chunk count or missing storage",
             !vcs_package_content_hash_chunks(bytes, len, hashes, 4) &&
             !vcs_package_content_hash_chunks(bytes, 3 * width, hashes, 4) &&
             !vcs_package_content_hash_chunks(NULL, len, hashes, 5) &&
             !vcs_package_content_hash_chunks(bytes, len, NULL, 5));
    bool ok = true;
    for (size_t i = 0; i < 4; i++)
        ok = ok && vcs_package_chunk_hash(bytes + i * width, width, expected + i * 32);
    SW_CHECK("bundle: complete batch and short tail match ordered scalar hashes",
             ok && vcs_package_chunk_hash(bytes + 4 * width, 137, expected + 4 * 32) &&
             vcs_package_content_hash_chunks(bytes, len, hashes, 5) &&
             memcmp(hashes, expected, sizeof(expected)) == 0);
    SW_CHECK("bundle: one byte in the fourth lane matches the scalar hash",
             ok && vcs_package_chunk_hash(bytes + 3 * width, 1, expected + 3 * 32) &&
             vcs_package_content_hash_chunks(bytes, 3 * width + 1, hashes, 4) &&
             memcmp(hashes, expected, 4 * 32) == 0);
    free(bytes);
    return failures;
}

/* One round trip of `len` bytes; also pins the public shape to BUNDLE. */
static int bundle_case_roundtrip(const char *name, const char *tag,
                                 size_t len)
{
    int failures = 0;
    struct bundle_pair p;
    struct zcl_fleet_bundle_outcome offered, got;
    uint8_t *orig = NULL;
    char label[96], out_path[1200];
    if (!bundle_pair_open(&p, tag) || !bundle_offer(&p, len, &offered, &orig)) {
        printf("  zcode_swarm: bundle %s fixture... FAIL\n", name);
        free(orig);
        bundle_pair_close(&p);
        return 1;
    }
    struct vcs_package_public_verdict verdict;
    (void)snprintf(label, sizeof(label), "bundle %s: seeder serves it as shape bundle", name);
    SW_CHECK(label, vcs_package_public_shape_classify(
                        p.seed.store, offered.root, &verdict) ==
                        VCS_PACKAGE_PUBLIC_BUNDLE);
    struct zcl_fleet_bundle_fetch_args a;
    bundle_make_path(out_path, sizeof(out_path), &p.leech, "received.bundle");
    bundle_args(&a, &offered, out_path);
    enum zcl_fleet_bundle_status st = bundle_fetch_loop(&p, &a, &got);
    bool mode_ok = false;
    (void)snprintf(label, sizeof(label), "bundle %s: fetch completes", name);
    SW_CHECK(label, st == ZCL_FLEET_BUNDLE_DONE);
    (void)snprintf(label, sizeof(label), "bundle %s: out is byte-identical", name);
    SW_CHECK(label, st == ZCL_FLEET_BUNDLE_DONE &&
                        bundle_file_equals(out_path, orig, len, &mode_ok) &&
                        got.size == len &&
                        memcmp(got.sha256, offered.sha256, 32) == 0);
    (void)snprintf(label, sizeof(label), "bundle %s: out is mode 0600", name);
    SW_CHECK(label, mode_ok);
    free(orig);
    bundle_pair_close(&p);
    return failures;
}

/* sha256 / size / shape / existing-out refusals against a complete store. */
static int bundle_case_refresh_refusal(struct sw_node *n,
                                       struct vcs_package_store *writer,
                                       const uint8_t old_root[32], const char *path)
{
    int failures = 0;
    static const uint8_t later[] = "another writer blob";
    static const uint8_t refused[] = "new offer after missing manifest";
    uint8_t later_root[32], refused_root[32];
    char manifest[1200], hex[65];
    struct zcl_fleet_bundle_outcome offered;
    struct vcs_package_store_status status;
    zcl_hex_encode(old_root, 32, hex);
    (void)snprintf(manifest, sizeof(manifest), "%s/zcode/manifests/%s", n->datadir, hex);
    bool advanced = vcs_package_store_refresh(writer) &&
        vcs_blob_put_to(writer, later, sizeof(later) - 1, later_root) == VCS_BLOB_OK;
    bool removed = advanced && unlink(manifest) == 0 &&
        bundle_write_file(path, refused, sizeof(refused) - 1) &&
        vcs_bundle_root_of(refused, sizeof(refused) - 1, refused_root) == VCS_BUNDLE_OK;
    enum zcl_fleet_bundle_status refusal = removed
        ? zcl_fleet_bundle_offer(n->store, n->engine, path, &offered)
        : ZCL_FLEET_BUNDLE_DONE;
    SW_CHECK("bundle: refresh refuses missing previously observed manifest",
             removed && refusal == ZCL_FLEET_BUNDLE_REFUSED && offered.mutated &&
             strcmp(offered.code, "STORE_REFRESH_REFUSED") == 0 &&
             !vcs_package_store_package_status(n->store, refused_root, &status));
    return failures;
}

static bool bundle_offered_verified(struct vcs_package_store *store,
                                    const struct zcl_fleet_bundle_outcome *offered,
                                    const uint8_t *payload, size_t size)
{
    struct vcs_package_store_status status;
    uint8_t got[64];
    size_t len = 0;
    return size <= sizeof(got) &&
        vcs_package_store_package_status(store, offered->root, &status) &&
        status.complete && status.pinned &&
        vcs_bundle_get_from(store, offered->root, got, sizeof(got), &len) == VCS_BUNDLE_OK &&
        len == size && memcmp(got, payload, len) == 0;
}

static int bundle_case_foreign_writer(void)
{
    int failures = 0;
    struct sw_node n = {0};
    struct vcs_package_store *writer = NULL;
    static const uint8_t old[] = "observed prior blob";
    static const uint8_t moved[] = "other writer blob";
    static const uint8_t payload[] = "offer after foreign write";
    uint8_t old_root[32], moved_root[32];
    char path[1200];
    struct zcl_fleet_bundle_outcome offered;
    bool ready = sw_node_open(&n, "foreign-offer", sw_score_contributor);
    if (ready) ready = vcs_blob_put_to(n.store, old, sizeof(old) - 1, old_root) == VCS_BLOB_OK;
    if (ready) writer = vcs_package_store_open(n.datadir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    if (ready) ready = writer && vcs_blob_put_to(writer, moved, sizeof(moved) - 1, moved_root) == VCS_BLOB_OK;
    bundle_make_path(path, sizeof(path), &n, "foreign.bundle");
    if (ready) ready = bundle_write_file(path, payload, sizeof(payload) - 1);
    enum zcl_fleet_bundle_status st = ready
        ? zcl_fleet_bundle_offer(n.store, n.engine, path, &offered)
        : ZCL_FLEET_BUNDLE_REFUSED;
    SW_CHECK("bundle: immediate offer refreshes after foreign writer",
             ready && st == ZCL_FLEET_BUNDLE_DONE &&
             bundle_offered_verified(n.store, &offered, payload, sizeof(payload) - 1));
    if (ready && st == ZCL_FLEET_BUNDLE_DONE)
        failures += bundle_case_refresh_refusal(&n, writer, old_root, path);
    vcs_package_store_close(writer);
    sw_node_close(&n);
    if (n.datadir[0]) test_rm_rf_recursive(n.datadir);
    return failures;
}

static int bundle_case_refusals(void)
{
    int failures = 0;
    struct bundle_pair p;
    struct zcl_fleet_bundle_outcome offered, o;
    uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "brf") ||
        !bundle_offer(&p, 3000, &offered, &orig)) {
        printf("  zcode_swarm: bundle refusal fixture... FAIL\n");
        free(orig);
        bundle_pair_close(&p);
        return 1;
    }
    char out_path[1200];
    struct zcl_fleet_bundle_fetch_args a;
    bundle_make_path(out_path, sizeof(out_path), &p.leech, "never.bundle");

    bundle_args(&a, &offered, out_path);
    a.sha256[0] ^= 0x01;
    SW_CHECK("bundle: a sha256 mismatch is refused",
             bundle_fetch_loop(&p, &a, &o) == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "SHA256_MISMATCH") == 0);
    SW_CHECK("bundle: a sha256 mismatch writes nothing",
             access(out_path, F_OK) != 0);

    bundle_args(&a, &offered, out_path);
    a.size = offered.size + 1u;
    SW_CHECK("bundle: a wrong size is refused",
             zcl_fleet_bundle_fetch_step(p.seed.store, p.seed.engine, &a,
                                         &o) == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "SIZE_MISMATCH") == 0 &&
             access(out_path, F_OK) != 0);

    bundle_args(&a, &offered, out_path);
    a.size = 0;
    SW_CHECK("bundle: size 0 is refused and the refusal names where the number comes from",
             zcl_fleet_bundle_fetch_step(p.seed.store, p.seed.engine, &a,
                                         &o) == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "BAD_SIZE") == 0 &&
             strstr(o.message, "byte count the offer reports") != NULL);
    a.size = (uint64_t)VCS_BUNDLE_MAX_BYTES + 1u;
    SW_CHECK("bundle: a size over 5 MiB is refused with the same guidance",
             zcl_fleet_bundle_fetch_step(p.seed.store, p.seed.engine, &a,
                                         &o) == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "BAD_SIZE") == 0 &&
             strstr(o.message, "byte count the offer reports") != NULL);

    bundle_args(&a, &offered, out_path);
    char existing[1200];
    bundle_make_path(existing, sizeof(existing), &p.seed, "offered.bundle");
    a.out_path = existing;
    SW_CHECK("bundle: an existing out is refused and left alone",
             zcl_fleet_bundle_fetch_step(p.seed.store, p.seed.engine, &a,
                                         &o) == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "OUT_EXISTS") == 0);
    {
        bool unused = false;
        SW_CHECK("bundle: the existing out kept its bytes",
                 bundle_file_equals(existing, orig, 3000, &unused));
    }
    free(orig);
    bundle_pair_close(&p);
    return failures;
}

static int bundle_local_verify(struct bundle_pair *p, struct zcl_fleet_bundle_fetch_args *a,
                               const char *path, const uint8_t *orig)
{
    int failures = 0; struct zcl_fleet_bundle_outcome o;
    a->sha256[0] ^= 1;
    SW_CHECK("bundle local-only: bad hash refuses without output",
        zcl_fleet_bundle_fetch_step(p->seed.store, p->seed.engine, a, &o) == ZCL_FLEET_BUNDLE_REFUSED &&
        !strcmp(o.code, "SHA256_MISMATCH") && access(path, F_OK) != 0);
    a->sha256[0] ^= 1; ++a->size;
    SW_CHECK("bundle local-only: wrong size refuses without output",
        zcl_fleet_bundle_fetch_step(p->seed.store, p->seed.engine, a, &o) == ZCL_FLEET_BUNDLE_REFUSED &&
        !strcmp(o.code, "SIZE_MISMATCH") && access(path, F_OK) != 0);
    --a->size;
    bool written = bundle_write_file(path, orig, 3000), mode_ok = false;
    SW_CHECK("bundle local-only: existing output is not replaced", written &&
        zcl_fleet_bundle_fetch_step(p->seed.store, p->seed.engine, a, &o) == ZCL_FLEET_BUNDLE_REFUSED &&
        !strcmp(o.code, "OUT_EXISTS") && bundle_file_equals(path, orig, 3000, &mode_ok));
    (void)unlink(path); mode_ok = false;
    SW_CHECK("bundle local-only: complete root is verified and written",
        zcl_fleet_bundle_fetch_step(p->seed.store, p->seed.engine, a, &o) == ZCL_FLEET_BUNDLE_DONE &&
        bundle_file_equals(path, orig, 3000, &mode_ok) && mode_ok);
    return failures;
}

static int bundle_case_local_only(void)
{
    int failures = 0; struct bundle_pair p; struct zcl_fleet_bundle_outcome offered, o;
    uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "bloc") || !bundle_offer(&p, 3000, &offered, &orig)) {
        free(orig); bundle_pair_close(&p); return 1;
    }
    char path[1200]; bundle_make_path(path, sizeof(path), &p.leech, "local.bundle");
    struct zcl_fleet_bundle_fetch_args a; bundle_args(&a, &offered, path); a.local_only = true;
    SW_CHECK("bundle local-only: missing root refuses without output",
        zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine, &a, &o) == ZCL_FLEET_BUNDLE_REFUSED &&
        !strcmp(o.code, "LOCAL_MISS") && !o.mutated && access(path, F_OK) != 0);
    struct vcs_swarm_download_status ds = {0};
    SW_CHECK("bundle local-only: missing root starts no download",
        vcs_swarm_engine_download_status(p.leech.engine, a.root, &ds) && ds.state == VCS_SWARM_DL_INACTIVE);
    failures += bundle_local_verify(&p, &a, path, orig);
    free(orig); bundle_pair_close(&p); return failures;
}

static void bundle_local_rpc_input(struct json_value *input,
    const struct zcl_fleet_bundle_outcome *offered, const char *path, int mode)
{
    char root[65], sha[65]; zcl_hex_encode(offered->root, 32, root); zcl_hex_encode(offered->sha256, 32, sha);
    json_set_object(input); json_push_kv_str(input, "root", root); json_push_kv_str(input, "sha256", sha);
    json_push_kv_int(input, "size", offered->size); json_push_kv_str(input, "out", path);
    if (mode == 1) json_push_kv_bool(input, "local_only", false);
    if (mode == 2) json_push_kv_str(input, "local_only", "true");
    if (mode == 3) json_push_kv_bool(input, "local_only", true);
}

static int bundle_local_rpc_mode(const struct rpc_command *cmd, bool opened,
    const struct zcl_fleet_bundle_outcome *offered, const char *path, const uint8_t *orig, int mode)
{
    int failures = 0;
    struct json_value input = {0}, params = {0}, out = {0};
    bundle_local_rpc_input(&input, offered, path, mode); json_set_array(&params);
    bool called = opened && cmd && json_push_back(&params, &input) && cmd->actor(&params, false, &out);
    const char *code = json_get_str(json_get(&out, "code")); bool mode_ok = false;
    SW_CHECK("bundle local RPC: validates mode and uses verified resident store", called &&
        (mode == 3 ? json_get_bool(json_get(&out, "ok")) && bundle_file_equals(path, orig, 3000, &mode_ok) && mode_ok :
         code && !strcmp(code, "BAD_LOCAL_ONLY") && access(path, F_OK) != 0));
    if (mode == 3) {
        const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "fleet.bundle.fetch", NULL);
        char why[256];
        SW_CHECK("bundle public schema rejects private local-only input", spec &&
            !zcl_command_registry_input_validate(spec, &input, why, sizeof(why)));
    }
    json_free(&out); json_free(&params); json_free(&input); return failures;
}

static int bundle_case_local_rpc(void)
{
    int failures = 0; struct bundle_pair p; struct zcl_fleet_bundle_outcome offered; uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "blrpc") || !bundle_offer(&p, 3000, &offered, &orig)) {
        free(orig); bundle_pair_close(&p); return 1;
    }
    const char *argv[] = {"z23-test", "-packagehost=1"}; ParseParameters(2, argv);
    SetDataDir(p.seed.datadir); bool opened = vcs_package_store_open_global();
    struct rpc_table table; rpc_table_init(&table); boot_fleet_bundle_register_rpc(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "fleet_bundle_fetch_local");
    char path[1200]; bundle_make_path(path, sizeof(path), &p.seed, "rpc-local.bundle");
    for (int mode = 0; mode < 4; ++mode)
        failures += bundle_local_rpc_mode(cmd, opened, &offered, path, orig, mode);
    vcs_package_store_close_global(); const char *reset[] = {"z23-test"}; ParseParameters(1, reset); SetDataDir("");
    free(orig); bundle_pair_close(&p); return failures;
}

/* A blob root is not a bundle: the fetch refuses it by shape. */
static int bundle_case_blob_is_not_bundle(void)
{
    int failures = 0;
    struct bundle_pair p;
    memset(&p, 0, sizeof(p));
    if (!bundle_pair_open(&p, "bbl")) {
        printf("  zcode_swarm: bundle blob fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    uint8_t blob[300], root[32];
    memset(blob, 0x5a, sizeof(blob));
    SW_CHECK("blob: put still works",
             vcs_blob_put_to(p.seed.store, blob, sizeof(blob), root) ==
                 VCS_BLOB_OK);
    struct zcl_fleet_bundle_fetch_args a;
    memset(&a, 0, sizeof(a));
    memcpy(a.root, root, 32);
    a.size = sizeof(blob);
    char out_path[1200];
    bundle_make_path(out_path, sizeof(out_path), &p.seed, "blobout");
    a.out_path = out_path;
    struct zcl_fleet_bundle_outcome o;
    SW_CHECK("bundle: a blob root is refused as not a bundle",
             zcl_fleet_bundle_fetch_step(p.seed.store, p.seed.engine, &a,
                                         &o) == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "NOT_A_BUNDLE") == 0 &&
             access(out_path, F_OK) != 0);
    bundle_pair_close(&p);
    return failures;
}

/* The blob surface and its 8192 cap are untouched. */
static int bundle_case_blob_cap_unchanged(void)
{
    int failures = 0;
    uint8_t big[VCS_BLOB_MAX_BYTES + 1u], root[32];
    memset(big, 0x33, sizeof(big));
    SW_CHECK("blob: the cap constant is still 8192",
             VCS_BLOB_MAX_BYTES == 8192u);
    SW_CHECK("blob: 8192 bytes still fit",
             vcs_blob_root_of(big, VCS_BLOB_MAX_BYTES, root) ==
                 VCS_BLOB_OK);
    SW_CHECK("blob: 8193 bytes are still refused",
             vcs_blob_root_of(big, sizeof(big), root) ==
                 VCS_BLOB_ERR_TOO_LARGE);
    return failures;
}

/* Offer refuses a missing file, an empty one and one over the cap. */
static int bundle_case_offer_refusals(void)
{
    int failures = 0;
    struct bundle_pair p;
    if (!bundle_pair_open(&p, "bof")) {
        printf("  zcode_swarm: bundle offer fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    char path[1200];
    struct zcl_fleet_bundle_outcome o;
    bundle_make_path(path, sizeof(path), &p.seed, "absent.bundle");
    SW_CHECK("bundle: offering a missing file is refused",
             zcl_fleet_bundle_offer(p.seed.store, p.seed.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "FILE_UNREADABLE") == 0);
    uint8_t *big = malloc((size_t)VCS_BUNDLE_MAX_BYTES + 1u);
    if (!big) {
        bundle_pair_close(&p);
        return failures + 1;
    }
    bundle_fill(big, (size_t)VCS_BUNDLE_MAX_BYTES + 1u);
    bundle_make_path(path, sizeof(path), &p.seed, "big.bundle");
    SW_CHECK("bundle: a file of 5 MiB + 1 B is written",
             bundle_write_file(path, big, (size_t)VCS_BUNDLE_MAX_BYTES + 1u));
    free(big);
    SW_CHECK("bundle: offering a file over 5 MiB is refused",
             zcl_fleet_bundle_offer(p.seed.store, p.seed.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "FILE_TOO_LARGE") == 0);
    bundle_make_path(path, sizeof(path), &p.seed, "empty.bundle");
    SW_CHECK("bundle: an empty file is written", bundle_write_file(path, (const uint8_t *)"", 0));
    SW_CHECK("bundle: offering an empty file is refused",
             zcl_fleet_bundle_offer(p.seed.store, p.seed.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "FILE_EMPTY") == 0);
    SW_CHECK("bundle: a relative file path is refused",
             zcl_fleet_bundle_offer(p.seed.store, p.seed.engine, "rel.bundle",
                                    &o) == ZCL_FLEET_BUNDLE_REFUSED);
    bundle_pair_close(&p);
    return failures;
}

/* The fetch handler validates before it contacts anything: an IP-literal
 * peer, a clearnet peer and a bad root are refused by name. */
static bool bundle_handler_refuses(const char *peer, const char *root_hex,
                                   const char *want_code)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    json_push_kv_str(&input, "root", root_hex);
    json_push_kv_str(&input, "sha256", root_hex);
    json_push_kv_int(&input, "size", 10);
    json_push_kv_str(&input, "out", "/nonexistent-zbundle-dir/never.bundle");
    if (peer)
        json_push_kv_str(&input, "peer", peer);
    struct zcl_command_request request = { .input = &input };
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    bool ok = reply.status != ZCL_COMMAND_STATUS_PASSED &&
              strcmp(reply.error.code, want_code) == 0;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int bundle_case_noise_peer_rules(const char *good_root)
{
    int failures = 0;
    uint8_t fp[32] = {0};
    SW_CHECK("bundle: noise:<64hex> parses exact fingerprint",
             zcl_fleet_bundle_peer_is_noise(BUNDLE_NOISE_PEER, fp) &&
             fp[0] == 0x01u && fp[1] == 0x23u && fp[31] == 0xefu);
    static const char *const bad[] = {
        NULL, "noise:", "noise:0123", BUNDLE_NOISE_PEER ":8033",
        "noise:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
        "127.0.0.1", "example.com", BUNDLE_ONION
    };
    bool rejected = true;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        rejected = rejected && !zcl_fleet_bundle_peer_is_noise(bad[i], NULL);
    SW_CHECK("bundle: invalid noise peers are rejected", rejected);
    SW_CHECK("bundle: a malformed noise peer is refused by the handler",
             bundle_handler_refuses("noise:short", good_root, "BAD_PEER") &&
             bundle_handler_refuses(BUNDLE_NOISE_PEER ":8033", good_root,
                                    "BAD_PEER"));
    return failures;
}

static int bundle_case_peer_rules(void)
{
    int failures = 0;
    const char *good_root =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    SW_CHECK("bundle: a v3 onion name is an accepted peer",
             zcl_fleet_bundle_peer_is_onion(BUNDLE_ONION) &&
             !zcl_fleet_bundle_peer_is_onion("127.0.0.1") &&
             !zcl_fleet_bundle_peer_is_onion("10.0.0.5:8033") &&
             !zcl_fleet_bundle_peer_is_onion("[::1]:8033") &&
             !zcl_fleet_bundle_peer_is_onion("example.com") &&
             !zcl_fleet_bundle_peer_is_onion("short.onion"));
    SW_CHECK("bundle: an IP-literal peer is refused by the handler",
             bundle_handler_refuses("203.0.113.9:8033", good_root,
                                    "BAD_PEER"));
    SW_CHECK("bundle: a clearnet host peer is refused by the handler",
             bundle_handler_refuses("example.com", good_root, "BAD_PEER"));
    SW_CHECK("bundle: a bad root is refused by the handler",
             bundle_handler_refuses(NULL, "zz", "BAD_ROOT"));
    failures += bundle_case_noise_peer_rules(good_root);
    return failures;
}

enum { BUNDLE_PRIORITY_COUNT = 70 };

static bool bundle_priority_seed(struct sw_node *n, uint8_t roots[][32])
{
    for (size_t i = 0; i < BUNDLE_PRIORITY_COUNT; i++) {
        uint8_t bytes[] = { 0xb7, (uint8_t)i };
        if (vcs_bundle_put_to_no_evict(n->store, bytes, sizeof bytes, roots[i]) !=
            VCS_BUNDLE_OK)
            return false;
    }
    return vcs_package_store_pin(n->store, roots[1], true) == VCS_PACKAGE_STORE_OK &&
           vcs_package_store_pin(n->store, roots[65], true) == VCS_PACKAGE_STORE_OK;
}

/* Expected wire order is newest pin, older pin, then newest unpinned.
 * For the fresh session after admission 70, that new pin precedes both. */
static bool bundle_priority_frames(struct sw_node *n, uint64_t peer,
                                   const uint8_t roots[][32], bool late)
{
    int newest = BUNDLE_PRIORITY_COUNT - 1;
    size_t pins = late ? 3 : 2;
    for (size_t i = 0; i < VCS_SWARM_MAX_LOCAL_ANNOUNCES; i++) {
        size_t expected;
        if (late && i == 0)
            expected = BUNDLE_PRIORITY_COUNT;
        else if (i < pins)
            expected = i == pins - 2 ? 65 : 1;
        else {
            while (newest == 65 || newest == 1)
                newest--;
            expected = (size_t)newest--;
        }
        uint8_t wire[VCS_SWARM_OUTBOUND_FRAME_MAX];
        uint64_t target = 0;
        size_t len = 0;
        struct vcs_package_swarm_message msg;
        if (!vcs_swarm_engine_next_outbound(n->engine, peer, &target, wire, &len) ||
            target != peer || !vcs_package_swarm_parse(wire, len, &msg) ||
            msg.type != VCS_PACKAGE_SWARM_ANNOUNCE ||
            memcmp(msg.body.announce.package_root, roots[expected], 32) != 0)
            return false;
    }
    uint8_t wire[VCS_SWARM_OUTBOUND_FRAME_MAX];
    uint64_t target = 0;
    size_t len = 0;
    return !vcs_swarm_engine_next_outbound(n->engine, peer, &target, wire, &len);
}

static bool bundle_priority_evict(struct vcs_package_store *store, uint8_t root[32])
{
    uint8_t bytes[10] = { 0xee }, hash[32], *wire = NULL;
    size_t len = 0;
    struct vcs_package_manifest m;
    vcs_package_manifest_init(&m);
    bool ok = vcs_package_chunk_hash(bytes, sizeof bytes, hash) &&
        vcs_package_manifest_add(&m, VCS_BUNDLE_PATH, VCS_PACKAGE_MODE_FILE,
                                  sizeof bytes, hash, 1) &&
        vcs_package_manifest_serialize(&m, &wire, &len) &&
        vcs_package_manifest_root(&m, root);
    if (ok)
        ok = vcs_package_store_put_manifest(store, wire, len, NULL) == VCS_PACKAGE_STORE_OK &&
             vcs_package_store_put_chunk(store, root, VCS_BUNDLE_PATH, 0,
                                          bytes, sizeof bytes) == VCS_PACKAGE_STORE_OK;
    free(wire);
    vcs_package_manifest_free(&m);
    return ok;
}

/* Live stall: the seeder's session already announced a full 64-root
 * inventory, so a newly offered bundle is never announced to that peer
 * ("announced":0). An ANNOUNCE-discovered fetch then waits forever, while a
 * fetch bound to the named peer asks for the root directly and completes. */
static int bundle_case_full_session_bound_fetch(void)
{
    int failures = 0;
    struct bundle_pair p;
    struct zcl_fleet_bundle_outcome offered, o;
    uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "bfs")) {
        printf("  zcode_swarm: bundle full-session fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    bool shelf = true;
    for (size_t i = 0; i < VCS_SWARM_MAX_LOCAL_ANNOUNCES && shelf; i++) {
        uint8_t bytes[] = { 0xc3, (uint8_t)i }, root[32];
        shelf = vcs_bundle_put_to_no_evict(p.seed.store, bytes, sizeof bytes,
                                           root) == VCS_BUNDLE_OK;
    }
    SW_CHECK("full session: 64 complete bundles seeded", shelf);
    SW_CHECK("full session: the seeder announces its full inventory",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) ==
             VCS_SWARM_MAX_LOCAL_ANNOUNCES);
    bundle_deliver(&p.seed, BUNDLE_SEEDER_HANDLE, &p.leech,
                   BUNDLE_LEECH_HANDLE, 1);
    SW_CHECK("full session: a new offer reaches nobody",
             bundle_offer(&p, 3000, &offered, &orig) &&
             offered.announced == 0);
    char out_path[1200];
    bundle_make_path(out_path, sizeof(out_path), &p.leech, "unbound.bundle");
    struct zcl_fleet_bundle_fetch_args a;
    bundle_args(&a, &offered, out_path);
    SW_CHECK("full session: an ANNOUNCE-discovered fetch never completes",
             bundle_fetch_loop(&p, &a, &o) == ZCL_FLEET_BUNDLE_PENDING &&
             access(out_path, F_OK) != 0);
    const uint64_t named[1] = { BUNDLE_LEECH_HANDLE };
    bundle_make_path(out_path, sizeof(out_path), &p.leech, "bound.bundle");
    bundle_args(&a, &offered, out_path);
    a.providers = named;
    a.provider_count = 1;
    bool unused = false;
    SW_CHECK("full session: a fetch bound to the named peer completes",
             bundle_fetch_loop(&p, &a, &o) == ZCL_FLEET_BUNDLE_DONE &&
             bundle_file_equals(out_path, orig, 3000, &unused));
    free(orig);
    bundle_pair_close(&p);
    return failures;
}

/* Deliver every queued frame of `from` to `to` at `now`. Returns the number
 * of frames; *penalised counts those the receiver would score as offences. */
static size_t bundle_drain_scored(struct sw_node *from, uint64_t from_handle,
                                  struct sw_node *to, uint64_t to_handle,
                                  uint64_t now, size_t *penalised,
                                  uint8_t last_root[32])
{
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0, frames = 0;
    uint64_t target = 0;
    while (vcs_swarm_engine_next_outbound(from->engine, from_handle, &target,
                                          frame, &frame_len)) {
        struct vcs_swarm_frame_result r = vcs_swarm_engine_handle_frame(
            to->engine, to_handle, frame, frame_len, SW_DAY, now);
        frames++;
        if (r.penalty != VCS_SWARM_PENALTY_NONE)
            (*penalised)++;
        struct vcs_package_swarm_message msg;
        if (last_root && vcs_package_swarm_parse(frame, frame_len, &msg) &&
            msg.type == VCS_PACKAGE_SWARM_ANNOUNCE)
            memcpy(last_root, msg.body.announce.package_root, 32);
        if (r.reply && r.reply_len > 0) {
            struct vcs_swarm_frame_result back = vcs_swarm_engine_handle_frame(
                from->engine, from_handle, r.reply, r.reply_len, SW_DAY, now);
            free(back.reply);
        }
        free(r.reply);
    }
    return frames;
}

static bool bundle_put_shelf(struct sw_node *n, uint8_t tag, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uint8_t bytes[] = { tag, (uint8_t)i }, root[32];
        if (vcs_bundle_put_to_no_evict(n->store, bytes, sizeof bytes, root) !=
            VCS_BUNDLE_OK)
            return false;
    }
    return true;
}

/* A node whose session already announced 64 roots completes a 65th: the
 * ANNOUNCE for it must not go out (the receiver would ban for it). */
static int bundle_case_complete_on_full_session(void)
{
    int failures = 0;
    struct bundle_pair p;
    struct zcl_fleet_bundle_outcome offered, o;
    uint8_t *orig = NULL;
    if (!bundle_pair_open(&p, "bcf")) {
        printf("  zcode_swarm: bundle complete-on-full fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    size_t penalised = 0;
    SW_CHECK("complete on full: the downloader shelf of 64 is announced",
             bundle_put_shelf(&p.leech, 0xd4, VCS_SWARM_MAX_LOCAL_ANNOUNCES) &&
             vcs_swarm_engine_announce_to(p.leech.engine,
                                          BUNDLE_LEECH_HANDLE) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
             bundle_drain_scored(&p.leech, BUNDLE_LEECH_HANDLE, &p.seed,
                                 BUNDLE_SEEDER_HANDLE, 1, &penalised,
                                 NULL) == VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
             penalised == 0);
    char out_path[1200];
    bundle_make_path(out_path, sizeof(out_path), &p.leech, "got.bundle");
    struct zcl_fleet_bundle_fetch_args a;
    bool fetched = false;
    uint8_t announced_root[32] = { 0 };
    static const uint8_t zero32[32] = { 0 };
    if (bundle_offer(&p, 3000, &offered, &orig)) {
        bundle_args(&a, &offered, out_path);
        for (int round = 0; round < BUNDLE_ROUNDS && !fetched; round++) {
            a.day = SW_DAY;
            a.now = (uint64_t)(round + 2);
            fetched = zcl_fleet_bundle_fetch_step(p.leech.store, p.leech.engine,
                                                  &a, &o) ==
                      ZCL_FLEET_BUNDLE_DONE;
            vcs_swarm_engine_tick(p.leech.engine, SW_DAY, a.now);
            (void)bundle_drain_scored(&p.leech, BUNDLE_LEECH_HANDLE, &p.seed,
                                      BUNDLE_SEEDER_HANDLE, a.now, &penalised,
                                      announced_root);
        }
    }
    SW_CHECK("complete on full: the 65th root is fetched", fetched);
    SW_CHECK("complete on full: no over-cap ANNOUNCE leaves the downloader",
             memcmp(announced_root, zero32, 32) == 0);
    SW_CHECK("complete on full: the receiver scores no offence",
             penalised == 0);
    free(orig);
    bundle_pair_close(&p);
    return failures;
}
/* Controllable monotonic clock for the sender's sliding announce window. */
static int64_t g_bundle_mono_us;
static int64_t bundle_mono_us(void *user)
{
    (void)user;
    return g_bundle_mono_us;
}
static int64_t bundle_wall_unix(void *user)
{
    (void)user;
    return 1700000000;
}
static struct platform_clock_source g_bundle_clock = {
    bundle_mono_us, bundle_wall_unix, NULL
};
static void bundle_mono_set(uint64_t secs)
{
    g_bundle_mono_us = (int64_t)(secs * 1000000u) + 1000000;
}

enum { BUNDLE_WINDOW = 3600 + 300 }; /* receiver window + sender margin */

/* A newer root reaches a peer whose session is full only once the sliding
 * window has room, a forward WALL-clock step releases nothing early, and the
 * receiver never sees an over-cap root. */
static int bundle_case_rotation_on_full_session(void)
{
    int failures = 0;
    struct bundle_pair p;
    if (!bundle_pair_open(&p, "brt")) {
        printf("  zcode_swarm: bundle rotation fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    enum { T0 = 1000000 };
    size_t penalised = 0;
    uint8_t pin[32], got[32];
    bundle_mono_set(0);
    platform_clock_set_source(&g_bundle_clock);
    SW_CHECK("rotation: 64 roots announced in the first window",
             bundle_put_shelf(&p.seed, 0xe5, VCS_SWARM_MAX_LOCAL_ANNOUNCES) &&
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
             bundle_drain_scored(&p.seed, BUNDLE_SEEDER_HANDLE, &p.leech,
                                 BUNDLE_LEECH_HANDLE, T0, &penalised,
                                 NULL) == VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
             penalised == 0);
    uint8_t bytes[] = { 0xe5, 200 };
    SW_CHECK("rotation: a newly pinned root is admitted",
             vcs_bundle_put_to_no_evict(p.seed.store, bytes, sizeof bytes,
                                        pin) == VCS_BUNDLE_OK &&
             vcs_package_store_pin(p.seed.store, pin, true) ==
                 VCS_PACKAGE_STORE_OK);
    SW_CHECK("rotation: inside the window nothing over the cap is sent",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 0);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, (uint64_t)T0 + 36000u);
    SW_CHECK("rotation: a forward wall-clock step releases nothing",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 0);
    bundle_mono_set(BUNDLE_WINDOW - 1);
    SW_CHECK("rotation: one second before the window nothing is sent",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 0);
    bundle_mono_set(BUNDLE_WINDOW);
    size_t frames = 0;
    memset(got, 0, sizeof got);
    SW_CHECK("rotation: once the window has room the newer root is announced",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) >= 1 &&
             (frames = bundle_drain_scored(&p.seed, BUNDLE_SEEDER_HANDLE,
                                           &p.leech, BUNDLE_LEECH_HANDLE,
                                           T0 + BUNDLE_WINDOW, &penalised,
                                           got)) >= 1 &&
             memcmp(got, pin, 32) == 0 && frames <= 64);
    SW_CHECK("rotation: the receiver scores no offence", penalised == 0);
    platform_clock_clear_source();
    bundle_pair_close(&p);
    return failures;
}

static size_t bundle_drop_outbound(struct sw_node *from, uint64_t from_handle)
{
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0, frames = 0;
    uint64_t target = 0;
    while (vcs_swarm_engine_next_outbound(from->engine, from_handle, &target,
                                          frame, &frame_len))
        frames++;
    return frames;
}

/* A full receiver still accounts for unseen roots. Retries therefore consume
 * the sender's conservative window too, even though they add no advertisement. */
static int bundle_case_retry_on_full_receiver(void)
{
    int failures = 0;
    struct bundle_pair p;
    if (!bundle_pair_open(&p, "brf")) {
        printf("  zcode_swarm: full-receiver retry fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    enum { T0 = 2500000 };
    size_t penalised = 0;
    bundle_mono_set(0);
    platform_clock_set_source(&g_bundle_clock);
    bool filled = true;
    for (size_t i = 0; i < VCS_SWARM_MAX_PEER_ADS; i++) {
        uint8_t root[32] = { 0xf6, (uint8_t)i };
        filled &= vcs_swarm_engine_peer_offer(
            p.leech.engine, BUNDLE_LEECH_HANDLE, root, T0 + 100000, T0);
    }
    SW_CHECK("full receiver: the advertisement table starts full", filled);
    SW_CHECK("full receiver: the first 64 announcements are queued and lost",
             bundle_put_shelf(&p.seed, 0xf7, VCS_SWARM_MAX_LOCAL_ANNOUNCES) &&
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
             bundle_drop_outbound(&p.seed, BUNDLE_SEEDER_HANDLE) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0);
    SW_CHECK("full receiver: a due retry cannot bypass the closed send window",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 0);
    bundle_mono_set(BUNDLE_WINDOW);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0 + BUNDLE_WINDOW);
    SW_CHECK("full receiver: 64 retries share the reopened send window",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
             bundle_drain_scored(&p.seed, BUNDLE_SEEDER_HANDLE, &p.leech,
                                 BUNDLE_LEECH_HANDLE, T0 + BUNDLE_WINDOW,
                                 &penalised, NULL) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES);
    struct vcs_swarm_advertised advertised[VCS_SWARM_MAX_PEER_ADS];
    SW_CHECK("full receiver: retries add no advertisements and no offence",
             vcs_swarm_engine_advertised(
                 p.leech.engine, advertised, VCS_SWARM_MAX_PEER_ADS) ==
                 VCS_SWARM_MAX_PEER_ADS && penalised == 0);
    uint8_t bytes[] = { 0xf7, 200 }, root[32];
    SW_CHECK("full receiver: retries consumed the sender's unique-root budget",
             vcs_bundle_put_to_no_evict(p.seed.store, bytes, sizeof bytes,
                                        root) == VCS_BUNDLE_OK &&
             vcs_package_store_pin(p.seed.store, root, true) ==
                 VCS_PACKAGE_STORE_OK &&
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 0);
    platform_clock_clear_source();
    bundle_pair_close(&p);
    return failures;
}

/* The receiver re-anchors its window at the first frame after expiry. One
 * root at S, then 63 just past the receiver's expiry (its window 2 starts
 * there holding 63): a fixed sender window would roll at S+3660 and send 64
 * more, 127 in the receiver's window. The sliding window sends none. */
static int bundle_case_back_loaded_window(void)
{
    int failures = 0;
    struct bundle_pair p;
    if (!bundle_pair_open(&p, "bbl2")) {
        printf("  zcode_swarm: bundle back-loaded fixture... FAIL\n");
        bundle_pair_close(&p);
        return 1;
    }
    enum { R0 = 2000000 };
    size_t penalised = 0, frames = 0;
    bundle_mono_set(0);
    platform_clock_set_source(&g_bundle_clock);
    SW_CHECK("back-loaded: one root at the start of the window",
             bundle_put_shelf(&p.seed, 0xa1, 1) &&
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 1 &&
             bundle_drain_scored(&p.seed, BUNDLE_SEEDER_HANDLE, &p.leech,
                                 BUNDLE_LEECH_HANDLE, R0, &penalised, NULL) ==
                 1);
    bundle_mono_set(3650);
    SW_CHECK("back-loaded: 63 more just before the sender's old window ends",
             bundle_put_shelf(&p.seed, 0xa2, 63) &&
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 63 &&
             bundle_drain_scored(&p.seed, BUNDLE_SEEDER_HANDLE, &p.leech,
                                 BUNDLE_LEECH_HANDLE, R0 + 3650, &penalised,
                                 NULL) == 63);
    bundle_mono_set(3665);
    SW_CHECK("back-loaded: the roll of a fixed window releases nothing",
             bundle_put_shelf(&p.seed, 0xa3, 64) &&
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 0);
    bundle_mono_set(BUNDLE_WINDOW);
    SW_CHECK("back-loaded: only the one slot that left the window opens",
             vcs_swarm_engine_announce_to(p.seed.engine,
                                          BUNDLE_SEEDER_HANDLE) == 1 &&
             (frames = bundle_drain_scored(&p.seed, BUNDLE_SEEDER_HANDLE,
                                           &p.leech, BUNDLE_LEECH_HANDLE,
                                           R0 + BUNDLE_WINDOW, &penalised,
                                           NULL)) == 1);
    SW_CHECK("back-loaded: the receiver scores no ANNOUNCE_FLOOD",
             penalised == 0);
    platform_clock_clear_source();
    bundle_pair_close(&p);
    return failures;
}

static int bundle_case_priority_after_eviction(void)
{
    int failures = 0;
    char datadir[1024];
    sw_make_tmpdir(datadir, sizeof datadir, "bundlepriorityevict");
    struct vcs_package_store *store = vcs_package_store_open(datadir, 100);
    if (!store) return 1;
    uint8_t roots[5][32];
    bool ready = true;
    for (size_t i = 0; i < 4; i++) {
        uint8_t bytes[7] = { (uint8_t)i };
        ready &= vcs_bundle_put_to_no_evict(store, bytes, sizeof bytes, roots[i]) ==
                 VCS_BUNDLE_OK;
    }
    ready = ready && vcs_package_store_pin(store, roots[3], true) == VCS_PACKAGE_STORE_OK &&
        vcs_package_store_set_class(store, roots[0], VCS_PACKAGE_STORE_CLASS_RARE, 999) ==
            VCS_PACKAGE_STORE_OK && bundle_priority_evict(store, roots[4]);
    SW_CHECK("announce priority: public quota admission evicts the old rare victim", ready);
    if (ready) {
        struct vcs_package_store_summary rows[5];
        size_t n = vcs_package_store_list_summaries(store, true, rows, 5);
        bool absent = n == 4;
        for (size_t i = 0; i < n; i++)
            absent &= memcmp(rows[i].root, roots[0], 32) != 0;
        SW_CHECK("announce priority: evicted root is absent and newest moved to slot zero",
                 absent && memcmp(rows[0].root, roots[4], 32) == 0);
        SW_CHECK("announce priority: touching an older survivor preserves its admission age",
                 vcs_package_store_set_class(store, roots[1], VCS_PACKAGE_STORE_CLASS_RARE, 1) ==
                     VCS_PACKAGE_STORE_OK);
        n = vcs_package_store_list_announce_summaries(store, rows, 5);
        SW_CHECK("announce priority: pin then newest survives eviction array compaction",
                 n == 4 && memcmp(rows[0].root, roots[3], 32) == 0 &&
                 memcmp(rows[1].root, roots[4], 32) == 0 &&
                 memcmp(rows[2].root, roots[2], 32) == 0 &&
                 memcmp(rows[3].root, roots[1], 32) == 0);
    }
    vcs_package_store_close(store);
    test_rm_rf_recursive(datadir);
    return failures;
}

static int bundle_case_announce_priority(void)
{
    int failures = 0;
    struct sw_node n;
    if (!sw_node_open(&n, "bundlepriority", sw_score_contributor))
        return 1;
    uint8_t roots[BUNDLE_PRIORITY_COUNT + 1][32], key[33];
    bool seeded = bundle_priority_seed(&n, roots);
    SW_CHECK("announce priority: 70 distinct complete bundles, old and new pins", seeded);
    if (seeded) {
        struct vcs_package_store_summary generic[VCS_SWARM_MAX_LOCAL_ANNOUNCES];
        size_t count = vcs_package_store_list_summaries(n.store, true, generic,
                                                       VCS_SWARM_MAX_LOCAL_ANNOUNCES);
        bool original_order = count == VCS_SWARM_MAX_LOCAL_ANNOUNCES;
        for (size_t i = 0; i < count; i++)
            original_order &= memcmp(generic[i].root, roots[i], 32) == 0;
        SW_CHECK("announce priority: generic catalog remains oldest insertion first", original_order);
        sw_key(91, key);
        SW_CHECK("announce priority: first peer added",
                 vcs_swarm_engine_peer_add(n.engine, 91, key));
        SW_CHECK("announce priority: exactly 64 frames prioritize pins and newest before truncation",
                 vcs_swarm_engine_announce_to(n.engine, 91) == VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
                 bundle_priority_frames(&n, 91, roots, false));
        SW_CHECK("announce priority: repeated shelf is deduplicated",
                 vcs_swarm_engine_announce_to(n.engine, 91) == 0);
        uint8_t bytes[] = { 0xb7, BUNDLE_PRIORITY_COUNT };
        SW_CHECK("announce priority: a later pinned bundle is admitted",
                 vcs_bundle_put_to_no_evict(n.store, bytes, sizeof bytes,
                                             roots[BUNDLE_PRIORITY_COUNT]) == VCS_BUNDLE_OK &&
                 vcs_package_store_pin(n.store, roots[BUNDLE_PRIORITY_COUNT], true) ==
                     VCS_PACKAGE_STORE_OK);
        SW_CHECK("announce priority: a full session never emits an unremembered 65th root",
                 vcs_swarm_engine_announce_to(n.engine, 91) == 0 &&
                 vcs_swarm_engine_announce_to(n.engine, 91) == 0);
        sw_key(92, key);
        SW_CHECK("announce priority: fresh peer receives the later pin first",
                 vcs_swarm_engine_peer_add(n.engine, 92, key) &&
                 vcs_swarm_engine_announce_to(n.engine, 92) == VCS_SWARM_MAX_LOCAL_ANNOUNCES &&
                 bundle_priority_frames(&n, 92, roots, true));
    }
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

static int bundle_timeout_messages_noise(const char *root)
{
    int failures = 0;
    char msg[512];
    SW_CHECK("bundle: noise fingerprint matches getpeerinfo field",
             zcl_fleet_bundle_noise_fp_is_peer(BUNDLE_NOISE_PEER,
                                               BUNDLE_NOISE_FP) &&
             !zcl_fleet_bundle_noise_fp_is_peer(BUNDLE_NOISE_PEER, root) &&
             !zcl_fleet_bundle_noise_fp_is_peer(BUNDLE_NOISE_PEER, NULL) &&
             !zcl_fleet_bundle_noise_fp_is_peer(BUNDLE_ONION, BUNDLE_NOISE_FP));
    SW_CHECK("bundle: absent noise peer names direct Noise, not Tor",
             zcl_fleet_bundle_timeout_message(msg, sizeof(msg),
                                              BUNDLE_NOISE_PEER,
                                              ZCL_FLEET_PEER_ABSENT, root) &&
             strstr(msg, "not directly connected over Noise") != NULL &&
             strstr(msg, "dialing over Tor") == NULL);
    SW_CHECK("bundle: connected noise peer keeps address observation separate",
             zcl_fleet_bundle_timeout_message(msg, sizeof(msg),
                                              BUNDLE_NOISE_PEER,
                                              ZCL_FLEET_PEER_CONNECTED,
                                              root) &&
             strstr(msg, "network address was observed") != NULL &&
             strstr(msg, "did not serve") == NULL &&
             strstr(msg, BUNDLE_NOISE_PEER) != NULL);
    return failures;
}

static int bundle_case_timeout_messages(void)
{
    int failures = 0;
    const char *root =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const char *no_peer =
        "the bundle did not arrive within timeout_s; no peer may be "
        "advertising the root yet (retry, or pass --peer=<name>.onion)";
    char msg[512];
    SW_CHECK("bundle: addr matches the named onion, port ignored",
             zcl_fleet_bundle_addr_is_peer(BUNDLE_ONION,
                                           BUNDLE_ONION ":8233") &&
             !zcl_fleet_bundle_addr_is_peer(BUNDLE_ONION, "10.0.0.5:8033") &&
             !zcl_fleet_bundle_addr_is_peer(BUNDLE_ONION, NULL) &&
             !zcl_fleet_bundle_addr_is_peer("127.0.0.1", "127.0.0.1:8033"));
    failures += bundle_timeout_messages_noise(root);
    SW_CHECK("bundle: no --peer keeps the timeout message unchanged",
             zcl_fleet_bundle_timeout_message(msg, sizeof(msg), NULL,
                                              ZCL_FLEET_PEER_UNKNOWN, root) &&
             strcmp(msg, no_peer) == 0);
    SW_CHECK("bundle: a named peer not connected after the timeout expired is "
             "said so",
             zcl_fleet_bundle_timeout_message(msg, sizeof(msg), BUNDLE_ONION,
                                              ZCL_FLEET_PEER_ABSENT, root) &&
             strstr(msg, "was not connected after timeout_s expired") != NULL &&
             strstr(msg, BUNDLE_ONION) != NULL);
    SW_CHECK("bundle: a visible network address does not prove a serving request",
             zcl_fleet_bundle_timeout_message(msg, sizeof(msg), BUNDLE_ONION,
                                              ZCL_FLEET_PEER_CONNECTED,
                                              root) &&
             strstr(msg, "network address was observed") != NULL &&
             strstr(msg, "did not serve") == NULL &&
             strstr(msg, root) != NULL);
    SW_CHECK("bundle: an unreadable peer list is unknown, never a claim",
             zcl_fleet_bundle_timeout_message(msg, sizeof(msg), BUNDLE_ONION,
                                              ZCL_FLEET_PEER_UNKNOWN, root) &&
             strstr(msg, "state is unknown") != NULL &&
             strstr(msg, "never connected") == NULL &&
             strstr(msg, "is connected") == NULL);
    SW_CHECK("bundle: a message that does not fit is refused",
             !zcl_fleet_bundle_timeout_message(msg, 20, BUNDLE_ONION,
                                               ZCL_FLEET_PEER_ABSENT, root));
    return failures;
}

static bool bundle_fair_put(struct sw_node *node, uint8_t tag, uint8_t index,
                             uint8_t root[32])
{
    uint8_t bytes[] = {tag, index};
    return vcs_bundle_put_to_no_evict(node->store, bytes, sizeof(bytes), root) ==
               VCS_BUNDLE_OK &&
        vcs_package_store_pin(node->store, root, true) == VCS_PACKAGE_STORE_OK;
}

struct bundle_fair_seen {
    uint8_t roots[70][32], general[32];
    size_t seen[70], count, general_seen, penalties;
};

static size_t bundle_fair_drain(struct bundle_pair *p, uint64_t now,
                                 struct bundle_fair_seen *seen)
{
    uint8_t wire[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t len = 0, frames = 0; uint64_t target = 0;
    while (vcs_swarm_engine_next_outbound(p->seed.engine, BUNDLE_SEEDER_HANDLE,
                                          &target, wire, &len)) {
        struct vcs_package_swarm_message msg;
        if (vcs_package_swarm_parse(wire, len, &msg) &&
            msg.type == VCS_PACKAGE_SWARM_ANNOUNCE) {
            for (size_t i = 0; i < seen->count; ++i)
                seen->seen[i] += !memcmp(msg.body.announce.package_root, seen->roots[i], 32);
            seen->general_seen += !memcmp(msg.body.announce.package_root, seen->general, 32);
        }
        struct vcs_swarm_frame_result r = vcs_swarm_engine_handle_frame(
            p->leech.engine, BUNDLE_LEECH_HANDLE, wire, len, SW_DAY, now);
        seen->penalties += r.penalty != VCS_SWARM_PENALTY_NONE;
        free(r.reply); ++frames;
    }
    return frames;
}

static int bundle_case_deferred_exact_offer(void)
{
    int failures = 0; struct bundle_pair p; struct bundle_fair_seen seen = {.count = 2};
    if (!bundle_pair_open(&p, "deferred_exact")) return 1;
    enum { T0 = 3000000 };
    bundle_mono_set(0); platform_clock_set_source(&g_bundle_clock);
    bool ready = bundle_fair_put(&p.seed, 0xd1, 0, seen.general);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0);
    ready = ready && vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE) == 1;
    (void)bundle_fair_drain(&p, T0, &seen);
    bundle_mono_set(3650);
    ready = ready && bundle_fair_put(&p.seed, 0xd2, 0, seen.roots[0]) &&
        bundle_fair_put(&p.seed, 0xd2, 1, seen.roots[1]);
    for (size_t i = 0; ready && i < 64; ++i) {
        uint8_t root[32]; ready = bundle_fair_put(&p.seed, 0xd3, (uint8_t)i, root);
    }
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0 + 3650);
    ready = ready && vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE) == 63;
    (void)bundle_fair_drain(&p, T0 + 3650, &seen);
    SW_CHECK("offer fairness: exact X twice and Y defer at the full window", ready &&
        vcs_swarm_engine_announce_root(p.seed.engine, seen.roots[0]) == 0 &&
        vcs_swarm_engine_announce_root(p.seed.engine, seen.roots[0]) == 0 &&
        vcs_swarm_engine_announce_root(p.seed.engine, seen.roots[1]) == 0);
    bundle_mono_set(BUNDLE_WINDOW);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0 + BUNDLE_WINDOW);
    (void)vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE);
    SW_CHECK("offer fairness: one replenished slot queues X exactly once, Y stays pending",
        bundle_fair_drain(&p, T0 + BUNDLE_WINDOW, &seen) == 1 &&
        seen.seen[0] == 1 && seen.seen[1] == 0);
    bundle_mono_set(3650 + BUNDLE_WINDOW);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0 + 3650 + BUNDLE_WINDOW);
    (void)vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE);
    (void)bundle_fair_drain(&p, T0 + 3650 + BUNDLE_WINDOW, &seen);
    SW_CHECK("offer fairness: next opportunity queues Y without replaying fulfilled X",
        seen.seen[0] == 1 && seen.seen[1] == 1 && seen.penalties == 0);
    platform_clock_clear_source(); bundle_pair_close(&p);
    return failures;
}

static int bundle_case_offer_disconnect(void)
{
    int failures = 0; struct bundle_pair p;
    struct bundle_fair_seen seen = {.count = 1};
    if (!bundle_pair_open(&p, "offer_disconnect")) return 1;
    bundle_mono_set(0); platform_clock_set_source(&g_bundle_clock);
    bool ready = bundle_put_shelf(&p.seed, 0xd7, 64);
    ready = ready && vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE) == 64;
    (void)bundle_fair_drain(&p, 5000000, &seen);
    ready = ready && bundle_fair_put(&p.seed, 0xd8, 0, seen.roots[0]) &&
        vcs_swarm_engine_announce_root(p.seed.engine, seen.roots[0]) == 0;
    vcs_swarm_engine_peer_drop(p.seed.engine, BUNDLE_SEEDER_HANDLE);
    struct vcs_package_store_summary pending[2];
    SW_CHECK("offer fairness: disconnect before queue acceptance retains the intent",
        ready && vcs_swarm_engine_announce_root(p.seed.engine, seen.roots[0]) == 0 &&
        vcs_package_store_pending_announces(p.seed.store, pending, 2) == 1);
    uint8_t key[33]; sw_key(81, key);
    bundle_mono_set(BUNDLE_WINDOW);
    ready = vcs_swarm_engine_peer_add(p.seed.engine, BUNDLE_SEEDER_HANDLE, key);
    (void)vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE);
    (void)bundle_fair_drain(&p, 5000000 + BUNDLE_WINDOW, &seen);
    SW_CHECK("offer fairness: restored session accepts and fulfills the retained intent",
        ready && seen.seen[0] == 1 && seen.penalties == 0 &&
        vcs_package_store_pending_announces(p.seed.store, pending, 2) == 0);
    platform_clock_clear_source(); bundle_pair_close(&p);
    return failures;
}

static bool bundle_fair_fresh_calls(struct bundle_pair *p, size_t window)
{
    bool deferred = true;
    for (size_t i = 0; i < 32; ++i) {
        uint8_t root[32];
        if (!bundle_fair_put(&p->seed, (uint8_t)(0xe0 + window), (uint8_t)i, root))
            return false;
        deferred &= vcs_swarm_engine_announce_root(p->seed.engine, root) == 0;
    }
    return deferred;
}

static int bundle_case_offer_burst_fairness(void)
{
    int failures = 0; struct bundle_pair p; struct bundle_fair_seen seen = {.count = 70};
    if (!bundle_pair_open(&p, "offer_burst")) return 1;
    enum { T0 = 4000000 };
    bundle_mono_set(0); platform_clock_set_source(&g_bundle_clock);
    bool ready = bundle_put_shelf(&p.seed, 0xd4, 64);
    vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0);
    ready = ready && vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE) == 64;
    (void)bundle_fair_drain(&p, T0, &seen);
    for (size_t i = 0; ready && i < seen.count; ++i)
        ready = bundle_fair_put(&p.seed, 0xd5, (uint8_t)i, seen.roots[i]) &&
            vcs_swarm_engine_announce_root(p.seed.engine, seen.roots[i]) == 0;
    ready = ready && bundle_fair_put(&p.seed, 0xd6, 0, seen.general);
    SW_CHECK("offer fairness: more than 64 distinct intents remain bounded by the store", ready);
    for (size_t window = 1; window <= 4; ++window) {
        bundle_mono_set(window * BUNDLE_WINDOW);
        vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0 + window * BUNDLE_WINDOW);
        SW_CHECK("offer fairness: fresh exact calls cannot jump the deferred FIFO",
            bundle_fair_fresh_calls(&p, window));
        size_t previous = seen.general_seen;
        (void)vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE);
        size_t frames = bundle_fair_drain(&p, T0 + window * BUNDLE_WINDOW, &seen);
        SW_CHECK("offer fairness: catalog progresses in every window within unchanged send budget",
            frames <= VCS_SWARM_MAX_LOCAL_ANNOUNCES && seen.general_seen > previous &&
            seen.penalties == 0);
    }
    bool all = true;
    for (size_t i = 0; i < seen.count; ++i) all &= seen.seen[i] > 0;
    SW_CHECK("offer fairness: all 70 explicit intents eventually queue", all);
    platform_clock_clear_source(); bundle_pair_close(&p);
    return failures;
}

#define BUNDLE_PEER_MAX_PORT BUNDLE_ONION ":65535"
#define BUNDLE_TIMEOUT_ROOT \
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
#define BUNDLE_OFFER_SHA \
    "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"

static int bundle_hint_mode;
static unsigned bundle_hint_fetches;

static char *bundle_hint_pending(const char *params)
{
    struct json_value request = {0}, body = {0}, data = {0}, hint = {0};
    bool ok = json_read(&request, params, strlen(params));
    const struct json_value *input = json_at(&request, 0);
    json_set_object(&body); json_set_object(&data); json_set_object(&hint);
    ok = ok && json_push_kv_bool(&body, "ok", true) &&
        json_push_kv_str(&data, "state", "pending");
    if (bundle_hint_mode == 3)
        ok = ok && json_push_kv_str(&data, "root",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    else
        ok = ok && json_push_kv(&data, "root", json_get(input, "root"));
    if (bundle_hint_mode != 2) {
        ok = ok && json_push_kv(&hint, "peer", json_get(input, "peer")) &&
            json_push_kv_int(&hint, "count", bundle_hint_mode == 0 ? 0 : 1) &&
            json_push_kv(&data, "provider_hint", &hint);
    }
    ok = ok && json_push_kv(&body, "data", &data);
    char *wire = ok ? bundle_rpc_wire(&body) : NULL;
    json_free(&hint); json_free(&data); json_free(&body); json_free(&request);
    return wire;
}

static char *bundle_hint_rpc(const char *method, const char *params)
{
    if (!strcmp(method, "fleet_bundle_fetch_local"))
        return strdup("{\"ok\":false,\"code\":\"LOCAL_MISS\",\"message\":\"missing\",\"retryable\":false,\"mutated\":false}");
    if (!strcmp(method, "addnode")) return strdup("null");
    if (!strcmp(method, "getpeerinfo"))
        return strdup("[{\"addr\":\"" BUNDLE_ONION ":8033\"}]");
    if (strcmp(method, "fleet_bundle_fetch")) return NULL;
    ++bundle_hint_fetches;
    return bundle_hint_pending(params);
}

static bool bundle_hint_network(const struct json_value *facts)
{
    const char *network = json_get_str(json_get(facts, "network_address_observation"));
    const char *delivery = json_get_str(json_get(facts, "request_delivery"));
    return network && !strcmp(network, "present") && delivery &&
        !strcmp(delivery, "unobserved") && json_get_bool(json_get(facts, "peer_connected"));
}

static bool bundle_hint_facts(const struct zcl_command_reply *reply, int mode)
{
    const struct json_value *facts = json_get(&reply->data, "failure_facts");
    const char *hint = json_get_str(json_get(facts, "swarm_peer_hint"));
    bool observed = mode < 2;
    const char *expected = observed ? mode ? "selected" : "none-eligible" : "unknown";
    if (!bundle_hint_network(facts) || !hint || strcmp(hint, expected)) return false;
    if (!observed) return json_get(facts, "provider_hint_count") == NULL &&
                           json_get(facts, "ordinary_fetch_fallback") == NULL;
    const struct json_value *count = json_get(facts, "provider_hint_count");
    return count && count->type == JSON_INT && json_get_int(count) == mode &&
        json_get_bool(json_get(facts, "ordinary_fetch_fallback")) == (mode == 0);
}

static int bundle_case_hint_timeout(void)
{
    int failures = 0;
    struct bundle_pair p;
    if (!bundle_pair_open(&p, "hint_timeout")) return 1;
    char path[1200];
    bundle_make_path(path, sizeof(path), &p.leech, "absent.bundle");
    struct json_value input = {0}; json_set_object(&input);
    json_push_kv_str(&input, "root", BUNDLE_TIMEOUT_ROOT);
    json_push_kv_str(&input, "sha256", BUNDLE_TIMEOUT_ROOT);
    json_push_kv_int(&input, "size", 1); json_push_kv_str(&input, "out", path);
    json_push_kv_str(&input, "peer", BUNDLE_ONION); json_push_kv_int(&input, "timeout_s", 1);
    struct zcl_command_request request = {.input = &input};
    for (int mode = 0; mode < 4; ++mode) {
        bundle_hint_mode = mode; bundle_hint_fetches = 0;
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
        node_rpc_client_set_test_hook(bundle_hint_rpc);
        zcl_native_handle_fleet_bundle_fetch(&request, &reply);
        node_rpc_client_set_test_hook(NULL);
        SW_CHECK("bundle timeout: network visibility stays separate from exact resident hints",
            bundle_hint_fetches > 0 && !strcmp(reply.error.code, "FETCH_TIMEOUT") &&
            !strstr(reply.error.message, "did not serve") &&
            bundle_hint_facts(&reply, mode) && access(path, F_OK) != 0);
        zcl_command_reply_free(&reply);
    }
    json_free(&input); bundle_pair_close(&p);
    return failures;
}

static bool bundle_summary_fits(enum zcl_fleet_bundle_peer_state state,
                                const char *peer, const char *ends_with)
{
    char msg[192];
    if (!zcl_fleet_bundle_timeout_summary(msg, sizeof(msg), peer, state))
        return false;
    size_t len = strlen(msg);
    size_t tail = strlen(ends_with);
    return len < sizeof(msg) && len >= tail &&
           strcmp(msg + len - tail, ends_with) == 0;
}

static int bundle_case_summary_fits(void)
{
    int failures = 0;
    SW_CHECK("bundle: every timeout error.message fits 192 bytes, untruncated",
             bundle_summary_fits(ZCL_FLEET_PEER_CONNECTED, BUNDLE_PEER_MAX_PORT,
                                 "inspect swarm selection facts") &&
             bundle_summary_fits(ZCL_FLEET_PEER_ABSENT, BUNDLE_PEER_MAX_PORT,
                                 "then retry") &&
             bundle_summary_fits(ZCL_FLEET_PEER_UNKNOWN, BUNDLE_PEER_MAX_PORT,
                                 "; retry") &&
             bundle_summary_fits(ZCL_FLEET_PEER_CONNECTED, BUNDLE_NOISE_PEER,
                                 "inspect swarm selection facts") &&
             bundle_summary_fits(ZCL_FLEET_PEER_ABSENT, BUNDLE_NOISE_PEER,
                                 "then retry") &&
             bundle_summary_fits(ZCL_FLEET_PEER_UNKNOWN, BUNDLE_NOISE_PEER,
                                 "; retry") &&
             bundle_summary_fits(ZCL_FLEET_PEER_UNKNOWN, NULL,
                                 "--peer=<name>.onion)"));
    return failures;
}

static void bundle_timeout_handler(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    (void)request;
    zcl_native_fleet_bundle_timeout_reply(reply, BUNDLE_PEER_MAX_PORT,
                                          ZCL_FLEET_PEER_ABSENT, 3,
                                          BUNDLE_TIMEOUT_ROOT);
}

static void bundle_ordinary_timeout_handler(const struct zcl_command_request *request,
                                            struct zcl_command_reply *reply)
{
    (void)request;
    zcl_native_fleet_bundle_timeout_reply(reply, NULL, ZCL_FLEET_PEER_UNKNOWN, 0,
                                          BUNDLE_TIMEOUT_ROOT);
}

static bool bundle_timeout_next_step(const struct json_value *step, const char *command,
                                     const char *key, const char *value)
{
    const char *actual_command = json_get_str(json_get(step, "command"));
    const char *actual_value = json_get_str(json_get(json_get(step, "input"), key));
    return actual_command && !strcmp(actual_command, command) &&
        actual_value && !strcmp(actual_value, value);
}

static bool bundle_timeout_next_matches(const char *wire, size_t used, bool directed)
{
    struct json_value body = {0};
    bool ok = json_read(&body, wire, used);
    const struct json_value *next = json_get(&body, "next");
    const struct json_value *error = json_get(&body, "error");
    ok = ok && json_size(next) == 2 &&
        bundle_timeout_next_step(json_at(next, 0), "zcode.package.peers", "root", BUNDLE_TIMEOUT_ROOT) &&
        bundle_timeout_next_step(json_at(next, 1), "discover.describe", "path", "fleet.bundle.fetch") &&
        !json_get_bool(json_get(error, "mutated")) &&
        (json_get(error, "facts") != NULL) == directed;
    json_free(&body);
    return ok;
}

static int bundle_case_timeout_facts(void)
{
    int failures = 0;
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *original =
        zcl_command_registry_find(catalog, "discover.help", NULL);
    struct zcl_command_spec spec = original ? *original
                                            : (struct zcl_command_spec){ 0 };
    spec.handler = bundle_timeout_handler;
    const struct zcl_command_spec *peers = zcl_command_registry_find(catalog, "zcode.package.peers", NULL);
    const struct zcl_command_spec *describe = zcl_command_registry_find(catalog, "discover.describe", NULL);
    if (!original || !peers || !describe) return 1;
    struct zcl_command_spec specs[] = {spec, *peers, *describe};
    struct zcl_command_registry registry = { .commands = specs, .count = 3 };
    struct zcl_command_context context = {
        .registry = catalog, .granted_capabilities = UINT64_MAX,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    static char out[8192];
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
    size_t used = zcl_command_registry_execute_json(
        &registry, &specs[0], &context, &input, false, spec.path, "normal", 0, 0,
        NULL, out, sizeof(out), &code);
    SW_CHECK("bundle: the failure facts reach the serialized failure reply",
             original && used > 0 && strstr(out, "\"ok\":false") != NULL &&
             strstr(out, "\"facts\":{") != NULL &&
             strstr(out, "\"peer_connected\":false") != NULL &&
             strstr(out, "\"peers_connected\":3") != NULL &&
             strstr(out, "was not connected after timeout_s expired") != NULL &&
             strstr(out, "it may be offline or still dialing over Tor") !=
                 NULL);
    SW_CHECK("bundle: directed timeout first suggests read-only exact-root observation",
             bundle_timeout_next_matches(out, used, true));
    specs[0].handler = bundle_ordinary_timeout_handler;
    used = zcl_command_registry_execute_json(
        &registry, &specs[0], &context, &input, false, spec.path, "normal", 0, 0,
        NULL, out, sizeof(out), &code);
    SW_CHECK("bundle: ordinary timeout first suggests the same read-only exact-root observation",
             used > 0 && code != ZCL_COMMAND_EXIT_OK &&
             strstr(out, "\"code\":\"FETCH_TIMEOUT\"") && bundle_timeout_next_matches(out, used, false));
    json_free(&input);
    return failures;
}

static int bundle_selector_mode;
static unsigned bundle_selector_fetches, bundle_selector_adds, bundle_selector_locals;
static const char *bundle_selector_peer;
static bool bundle_selector_bound;

static char *bundle_selector_rpc(const char *method, const char *params)
{
    if (!strcmp(method, "fleet_bundle_fetch_local")) {
        ++bundle_selector_locals;
        if (bundle_selector_mode == 7)
            return strdup("{\"ok\":false,\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false,\"mutated\":false}");
        return strdup("{\"ok\":false,\"code\":\"LOCAL_MISS\",\"message\":\"missing\",\"retryable\":false,\"mutated\":false}");
    }
    if (!strcmp(method, "addnode")) { ++bundle_selector_adds; return strdup("null"); }
    if (strcmp(method, "fleet_bundle_fetch")) return NULL;
    ++bundle_selector_fetches;
    bundle_selector_bound &= strstr(params, bundle_selector_peer) != NULL;
    static const char *const responses[] = {
        "{\"ok\":false,\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false,\"mutated\":false}",
        "{\"ok\":false,\"code\":\"OTHER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false,\"mutated\":false}",
        "{\"ok\":\"false\",\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false,\"mutated\":false}",
        "{\"ok\":false,\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false,\"mutated\":true}",
        "{\"ok\":false,\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":true,\"mutated\":false}",
        "{\"ok\":false,\"ok\":true,\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false,\"mutated\":false}",
        "{\"ok\":false,\"code\":\"BAD_PEER\",\"message\":\"legacy resident selector refusal\",\"retryable\":false}"
    };
    return strdup(responses[bundle_selector_mode < 7 ? bundle_selector_mode : 0]);
}

static bool bundle_selector_observation(const struct json_value *body, bool expected)
{
    const struct json_value *facts = json_get(json_get(body, "error"), "facts");
    if (!expected) return !facts && bundle_timeout_next_step(json_at(json_get(body, "next"), 0),
        "discover.describe", "path", "fleet.bundle.fetch");
    const char *source = json_get_str(json_get(facts, "refusal_source"));
    const char *support = json_get_str(json_get(facts, "resident_selector_support"));
    const char *method = json_get_str(json_get(facts, "rpc_method"));
    return source && !strcmp(source, "resident-rpc") && support && !strcmp(support, "unobserved") &&
        method && !strcmp(method, "fleet_bundle_fetch") &&
        json_get_bool(json_get(facts, "local_selector_valid")) &&
        bundle_timeout_next_step(json_at(json_get(body, "next"), 0),
            "zcode.package.peers", "root", BUNDLE_TIMEOUT_ROOT);
}

static bool bundle_selector_result(const char *wire, size_t used, bool expected, bool local)
{
    struct json_value body = {0};
    bool ok = json_read(&body, wire, used) && bundle_selector_observation(&body, expected);
    const struct json_value *error = json_get(&body, "error");
    const char *code = json_get_str(json_get(error, "code"));
    const char *message = json_get_str(json_get(error, "message"));
    ok = ok && code && !strcmp(code, bundle_selector_mode == 1 ? "OTHER" : "BAD_PEER");
    if (!local) ok = ok && message && !strcmp(message, "legacy resident selector refusal") &&
        json_get_bool(json_get(error, "mutated")) == (bundle_selector_mode == 3) &&
        json_get_bool(json_get(error, "retryable")) == (bundle_selector_mode == 4);
    json_free(&body);
    return ok;
}

static bool bundle_selector_input(struct json_value *input, const char *peer)
{
    json_set_object(input);
    return json_push_kv_str(input, "root", BUNDLE_TIMEOUT_ROOT) &&
        json_push_kv_str(input, "sha256", BUNDLE_TIMEOUT_ROOT) &&
        json_push_kv_int(input, "size", 1) && json_push_kv_str(input, "peer", peer) &&
        json_push_kv_str(input, "out", "/nonexistent-zbundle-dir/resident-selector.bundle");
}

static bool bundle_selector_case(const char *peer, int mode, bool expected, bool local)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, "fleet.bundle.fetch", NULL);
    struct zcl_command_context context = {.registry = catalog, .granted_capabilities = UINT64_MAX,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input = {0};
    bool ok = spec && bundle_selector_input(&input, peer);
    bundle_selector_mode = mode; bundle_selector_peer = peer;
    bundle_selector_fetches = bundle_selector_adds = bundle_selector_locals = 0;
    bundle_selector_bound = true;
    static char wire[8192]; enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
    node_rpc_client_set_test_hook(bundle_selector_rpc);
    size_t used = ok ? zcl_command_registry_execute_json(catalog, spec, &context, &input,
        false, spec->path, "normal", 0, 0, NULL, wire, sizeof(wire), &code) : 0;
    node_rpc_client_set_test_hook(NULL);
    ok = ok && used > 0 && code != ZCL_COMMAND_EXIT_OK &&
        bundle_selector_fetches == (local || mode == 7 ? 0u : 1u) && bundle_selector_bound &&
        bundle_selector_locals == (local ? 0u : 1u) &&
        bundle_selector_adds == (!strcmp(peer, BUNDLE_ONION) ? 1u : 0u) &&
        bundle_selector_result(wire, used, expected, local);
    json_free(&input);
    return ok;
}

static int bundle_case_resident_selector(void)
{
    int failures = 0;
    SW_CHECK("bundle: typed resident refusal preserves failure and observes exact root without fallback",
        bundle_selector_case(BUNDLE_NOISE_PEER, 0, true, false));
    SW_CHECK("bundle: local store refusal is independent of the network selector",
        bundle_selector_case(BUNDLE_NOISE_PEER, 7, false, false));
    SW_CHECK("bundle: local malformed selector and onion refusal are not Noise capability observations",
        bundle_selector_case("noise:short", 0, false, true) &&
        bundle_selector_case(BUNDLE_ONION, 0, false, false));
    bool ordinary = true;
    for (int mode = 1; mode <= 6; ++mode)
        ordinary &= bundle_selector_case(BUNDLE_NOISE_PEER, mode, false, false);
    SW_CHECK("bundle: other, malformed, mutated, retryable and duplicate remote failures remain unclassified", ordinary);
    return failures;
}

static int bundle_case_inbound_tor_peers(void);
static int bundle_case_direct_noise_peers(void);
static int bundle_case_multi_peer_swarm(void);

static bool bundle_exact_frame(struct sw_node *n, uint64_t peer,
                                const uint8_t root[32])
{
    uint8_t wire[VCS_SWARM_OUTBOUND_FRAME_MAX];
    uint64_t target = 0;
    size_t len = 0;
    struct vcs_package_swarm_message msg;
    return vcs_swarm_engine_next_outbound(n->engine, peer, &target, wire, &len) &&
           target == peer && vcs_package_swarm_parse(wire, len, &msg) &&
           msg.type == VCS_PACKAGE_SWARM_ANNOUNCE &&
           memcmp(msg.body.announce.package_root, root, 32) == 0 &&
           !vcs_swarm_engine_next_outbound(n->engine, peer, &target, wire, &len);
}

static int bundle_case_shelf_retry_budget(void)
{
    int failures = 0;
    struct bundle_pair p;
    if (!bundle_pair_open(&p, "shelf_retry_budget")) {
        bundle_pair_close(&p);
        return 1;
    }
    enum { T0 = 2600000, ROOTS = 6, STEP = 15 };
    bundle_mono_set(0);
    platform_clock_set_source(&g_bundle_clock);
    bool seeded = true;
    for (uint8_t i = 0; i < ROOTS; ++i) {
        uint8_t root[32];
        seeded &= bundle_fair_put(&p.seed, 0xf8, i, root);
    }
    size_t frames = vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE);
    SW_CHECK("shelf retry budget: six pinned roots queue initially",
             seeded && frames == ROOTS &&
             bundle_drop_outbound(&p.seed, BUNDLE_SEEDER_HANDLE) == ROOTS);
    size_t retries = 0;
    for (uint64_t elapsed = STEP; elapsed <= VCS_SWARM_ANNOUNCE_WINDOW_TICKS;
         elapsed += STEP) {
        bundle_mono_set(elapsed);
        vcs_swarm_engine_tick(p.seed.engine, SW_DAY, T0 + elapsed);
        (void)vcs_swarm_engine_announce_to(p.seed.engine, BUNDLE_SEEDER_HANDLE);
        retries += bundle_drop_outbound(&p.seed, BUNDLE_SEEDER_HANDLE);
    }
    SW_CHECK("shelf retry budget: an hour of ticks queues one retry per root",
             retries == ROOTS && frames + retries < VCS_POLICY_FREE_ANNOUNCE_PER_HOUR);
    char path[1200];
    bundle_make_path(path, sizeof(path), &p.seed, "fresh.bundle");
    const uint8_t bytes[] = {0xf8, 100};
    struct zcl_fleet_bundle_outcome offered;
    SW_CHECK("shelf retry budget: fresh bundle offer queues its exact root",
             bundle_write_file(path, bytes, sizeof(bytes)) &&
             zcl_fleet_bundle_offer(p.seed.store, p.seed.engine, path, &offered) ==
                 ZCL_FLEET_BUNDLE_DONE && offered.announced == 1 &&
             bundle_exact_frame(&p.seed, BUNDLE_SEEDER_HANDLE, offered.root));
    platform_clock_clear_source();
    bundle_pair_close(&p);
    return failures;
}

static int bundle_exact_retry(struct sw_node n, const char *path,
                               const uint8_t root[32]);

static int bundle_case_exact_offer_count(void)
{
    int failures = 0;
    struct sw_node n;
    if (!sw_node_open(&n, "bundleexactoffer", sw_score_contributor)) return 1;
    char path[1200];
    bundle_make_path(path, sizeof(path), &n, "exact.bundle");
    const uint8_t bytes[] = {0x17, 0x92, 0x51};
    struct zcl_fleet_bundle_outcome o = {0};
    bool ready = bundle_write_file(path, bytes, sizeof(bytes)) &&
        zcl_fleet_bundle_offer(n.store, n.engine, path, &o) == ZCL_FLEET_BUNDLE_DONE;
    SW_CHECK("exact offer: no peers still stores and pins with zero queued", ready &&
             o.announced == 0);
    uint8_t root[32];
    memcpy(root, o.root, sizeof(root));
    for (size_t i = 0; ready && i < 70; i++) {
        uint8_t other[] = {0x83, (uint8_t)i}, other_root[32];
        ready = vcs_bundle_put_to_no_evict(n.store, other, sizeof(other), other_root) ==
                    VCS_BUNDLE_OK &&
                vcs_package_store_pin(n.store, other_root, true) == VCS_PACKAGE_STORE_OK;
    }
    uint8_t key[33];
    sw_key(101, key);
    ready = ready && vcs_swarm_engine_peer_add(n.engine, 101, key);
    sw_key(102, key);
    ready = ready && vcs_swarm_engine_peer_add(n.engine, 102, key);
    SW_CHECK("exact offer: old pin below 70 unrelated pins queues only its root per peer",
             ready && zcl_fleet_bundle_offer(n.store, n.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_DONE && o.announced == 2 &&
             bundle_exact_frame(&n, 101, root) && bundle_exact_frame(&n, 102, root));
    SW_CHECK("exact offer: immediate repeat does not count deduplicated frames",
             zcl_fleet_bundle_offer(n.store, n.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_DONE && o.announced == 0);
    failures += bundle_exact_retry(n, path, root);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

static int bundle_exact_retry(struct sw_node n, const char *path,
                               const uint8_t root[32])
{
    int failures = 0;
    struct zcl_fleet_bundle_outcome o;
    uint8_t key[33];
    sw_key(103, key);
    SW_CHECK("exact offer: a fresh peer alone contributes one queued frame",
             vcs_swarm_engine_peer_add(n.engine, 103, key) &&
             zcl_fleet_bundle_offer(n.store, n.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_DONE && o.announced == 1 &&
             bundle_exact_frame(&n, 103, root));
    vcs_swarm_engine_peer_drop(n.engine, 101);
    vcs_swarm_engine_peer_drop(n.engine, 102);
    vcs_swarm_engine_tick(n.engine, SW_DAY, VCS_SWARM_ANNOUNCE_RETRY_TICKS - 1u);
    SW_CHECK("exact offer: a lost frame is not retried before its interval",
             zcl_fleet_bundle_offer(n.store, n.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_DONE && o.announced == 0);
    vcs_swarm_engine_tick(n.engine, SW_DAY, VCS_SWARM_ANNOUNCE_RETRY_TICKS);
    SW_CHECK("exact offer: due re-offer retries the out-of-shelf root once",
             zcl_fleet_bundle_offer(n.store, n.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_DONE && o.announced == 1 &&
             bundle_exact_frame(&n, 103, root));
    SW_CHECK("exact offer: original and retry consume the shared send budget",
             vcs_swarm_engine_announce_to(n.engine, 103) ==
                 VCS_SWARM_MAX_LOCAL_ANNOUNCES - 2u);
    vcs_swarm_engine_tick(n.engine, SW_DAY, 2u * VCS_SWARM_ANNOUNCE_RETRY_TICKS);
    SW_CHECK("exact offer: a due retry cannot bypass the full send budget",
             zcl_fleet_bundle_offer(n.store, n.engine, path, &o) ==
                 ZCL_FLEET_BUNDLE_DONE && o.announced == 0);
    return failures;
}

static bool bundle_offer_exact_fields(const struct zcl_fleet_offer *offer, const char *peer)
{
    return !strcmp(offer->root, BUNDLE_TIMEOUT_ROOT) && offer->size == 23 &&
        !strcmp(offer->sha, BUNDLE_OFFER_SHA) && !strcmp(offer->peer, peer);
}

static bool bundle_offer_signed_text(const char *text, const char *peer)
{
    struct fleet_board_post post; uint8_t seed[32], pk[32];
    fb_test_identity(1, seed, pk);
    fb_test_compose(&post, FLEET_BOARD_KIND_OFFER, "fixture", text,
                    (uint64_t)platform_time_wall_unix(), 3600);
    fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
    if (fleet_board_post_sign(&post, seed, pk) != FLEET_BOARD_OK) return false;
    struct json_value row = {0}; json_set_object(&row);
    char id[65], host[65], ref[65], signature[129];
    zcl_hex_encode(post.id, 32, id); zcl_hex_encode(post.host_pubkey, 32, host);
    zcl_hex_encode(post.ref, 32, ref); zcl_hex_encode(post.signature, 64, signature);
    bool ok = json_push_kv_str(&row, "id", id) && json_push_kv_str(&row, "host", host) &&
        json_push_kv_str(&row, "ref", ref) && json_push_kv_str(&row, "signature", signature) &&
        json_push_kv_str(&row, "kind", "offer") && json_push_kv_str(&row, "scope", "fleet") &&
        json_push_kv_str(&row, "agent", post.agent) && json_push_kv_str(&row, "text", text) &&
        json_push_kv_int(&row, "created_at", (int64_t)post.created_at) &&
        json_push_kv_int(&row, "ttl", post.ttl);
    struct zcl_fleet_offer offer;
    ok = ok && zcl_fleet_offer_verify(&row, id, NULL, NULL, &offer, NULL) && bundle_offer_exact_fields(&offer, peer);
    json_free(&row); return ok;
}

#define BUNDLE_DIRECT_ENDPOINT "[2001:db8::5]:65535"

static const char *bundle_offer_onion, *bundle_offer_noise;
static bool bundle_offer_pinned;
static bool bundle_offer_has_aliases;

/* S59 residents reported the requested endpoint even without a Noise identity. */
static bool bundle_offer_add_resident_aliases(struct json_value *data)
{
    const struct json_value none = {0};
    return json_push_kv_str(data, "package_root", BUNDLE_TIMEOUT_ROOT) &&
        json_push_kv_str(data, "file_sha256", BUNDLE_OFFER_SHA) &&
        json_push_kv_int(data, "file_size_bytes", 23) &&
        json_push_kv_int(data, "announce_frames_queued", 0) &&
        (bundle_offer_noise ? json_push_kv_str(data, "peer_identity", bundle_offer_noise)
                            : json_push_kv(data, "peer_identity", &none)) &&
        json_push_kv_str(data, "endpoint", BUNDLE_DIRECT_ENDPOINT) &&
        json_push_kv_str(data, "transport", "direct_tcp");
}

static char *bundle_offer_rpc(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "fleet_bundle_offer")) return NULL;
    struct json_value body = {0}, data = {0};
    json_set_object(&body); json_set_object(&data);
    bool ok = json_push_kv_bool(&body, "ok", true) &&
        json_push_kv_str(&data, "root", BUNDLE_TIMEOUT_ROOT) &&
        json_push_kv_str(&data, "sha256", BUNDLE_OFFER_SHA) &&
        json_push_kv_int(&data, "size", 23) && json_push_kv_int(&data, "announced", 0) &&
        json_push_kv_bool(&data, "pinned", bundle_offer_pinned);
    if (bundle_offer_onion) ok = ok && json_push_kv_str(&data, "onion", bundle_offer_onion);
    if (bundle_offer_noise) ok = ok && json_push_kv_str(&data, "noise_peer", bundle_offer_noise);
    if (bundle_offer_has_aliases) ok = ok && bundle_offer_add_resident_aliases(&data);
    ok = ok && json_push_kv(&body, "data", &data);
    char *wire = ok ? bundle_rpc_wire(&body) : NULL;
    json_free(&data); json_free(&body); return wire;
}

static bool bundle_offer_next_check(const char *wire, size_t used, const char *peer, bool pinned)
{
    struct json_value body = {0}; bool ok = json_read(&body, wire, used);
    const struct json_value *next = json_get(&body, "next");
    if (!pinned) { ok = ok && json_size(next) == 0; json_free(&body); return ok; }
    const struct json_value *step = json_at(next, 0), *input = json_get(step, "input");
    const char *text = json_get_str(json_get(input, "text"));
    if (!strcmp(peer, BUNDLE_ONION)) {
        const struct json_value *data = json_get(&body, "data");
        ok = ok && !strcmp(json_get_str(json_get(data, "transport")), "onion");
        if (bundle_offer_noise)
            ok = ok && !strcmp(json_get_str(json_get(data, "peer_identity")), bundle_offer_noise);
    }
    ok = ok && json_get_bool(json_get(&body, "ok")) && json_size(next) == 1 &&
        bundle_timeout_next_step(step, "fleet.board.post", "scope", "fleet") &&
        !strcmp(json_get_str(json_get(input, "kind")), "offer") &&
        !json_get(input, "agent") && text && !strstr(text, "private-file") &&
        bundle_offer_signed_text(text, peer);
    json_free(&body); return ok;
}

static int bundle_case_offer_board_next(void)
{
    int failures = 0;
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, "fleet.bundle.offer", NULL);
    struct zcl_command_context context = {.registry = catalog, .granted_capabilities = UINT64_MAX,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct json_value input = {0}; json_set_object(&input);
    if (!spec || !json_push_kv_str(&input, "file", "/private-file")) return 1;
    const struct { const char *onion, *noise, *peer; bool pinned; } cases[] = {
        {BUNDLE_ONION, BUNDLE_NOISE_PEER, BUNDLE_ONION, true},
        {NULL, BUNDLE_NOISE_PEER, BUNDLE_NOISE_PEER, true},
        {BUNDLE_ONION, NULL, BUNDLE_ONION, true},
        {"127.0.0.1", NULL, "", true},
        {"bad\" peer=oops", NULL, "", true},
        {NULL, "noise:bad", "", true},
        {BUNDLE_ONION, NULL, "", false}
    };
    node_rpc_client_set_test_hook(bundle_offer_rpc);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        bundle_offer_onion = cases[i].onion;
        bundle_offer_noise = cases[i].noise;
        bundle_offer_pinned = cases[i].pinned;
        char wire[8192]; enum zcl_command_exit code;
        size_t used = zcl_command_registry_execute_json(catalog, spec, &context, &input,
            false, spec->path, "normal", 0, 0, NULL, wire, sizeof(wire), &code);
        SW_CHECK("offer next: schema-valid private suggestion preserves only verified coordinates and safe peer",
            code == ZCL_COMMAND_EXIT_OK && bundle_offer_next_check(wire, used, cases[i].peer, bundle_offer_pinned));
    }
    node_rpc_client_set_test_hook(NULL); json_free(&input); return failures;
}

static unsigned bundle_endpoint_calls, bundle_endpoint_dials, bundle_endpoint_steps;
static bool bundle_endpoint_bad_request;
static const char *bundle_endpoint_peer;

static char *bundle_endpoint_rpc(const char *method, const char *params)
{
    ++bundle_endpoint_calls;
    if (!strcmp(method, "fleet_bundle_fetch_local"))
        return bundle_local_rpc(method, params);
    if (!strcmp(method, "getpeerinfo"))
        return strdup("[{\"addr\":\"" BUNDLE_DIRECT_ENDPOINT "\",\"noise_peer_fingerprint_sha3\":\"" BUNDLE_NOISE_FP "\"}]");
    struct json_value args = {0};
    if (!json_read(&args, params, strlen(params))) return NULL;
    const struct json_value *first = json_at(&args, 0);
    char *result = NULL;
    if (!strcmp(method, "addnode")) {
        ++bundle_endpoint_dials;
        bundle_endpoint_bad_request |= strcmp(json_get_str(first), BUNDLE_DIRECT_ENDPOINT) != 0 ||
            strcmp(json_get_str(json_at(&args, 1)), "add") != 0 || bundle_endpoint_calls != 2;
        result = strdup("null");
    } else if (!strcmp(method, "fleet_bundle_fetch")) {
        ++bundle_endpoint_steps;
        const char *peer = json_get_str(json_get(first, "peer"));
        bundle_endpoint_bad_request |= strcmp(peer, bundle_endpoint_peer) != 0 ||
            json_get(first, "continuation") || json_get(first, "endpoint") || bundle_endpoint_dials != 1;
        if (bundle_endpoint_steps > 1 && !strcmp(peer, BUNDLE_NOISE_PEER))
            result = strdup("{\"ok\":true,\"data\":{\"state\":\"complete\"}}");
        else
            result = strdup("{\"ok\":false,\"code\":\"NO_NOISE_PEER\",\"message\":\"not connected\",\"retryable\":true,\"mutated\":false}");
    }
    json_free(&args);
    return result;
}

static void bundle_endpoint_input(struct json_value *input, const char *peer, const char *endpoint)
{
    json_set_object(input);
    json_push_kv_str(input, "root", BUNDLE_TIMEOUT_ROOT);
    json_push_kv_str(input, "sha256", BUNDLE_OFFER_SHA);
    json_push_kv_int(input, "size", 1);
    json_push_kv_str(input, "out", "/nonexistent-zbundle-dir/endpoint.bundle");
    if (peer) json_push_kv_str(input, "peer", peer);
    if (endpoint) json_push_kv_str(input, "endpoint", endpoint);
    else json_push_kv_bool(input, "endpoint", true);
}

static bool bundle_endpoint_refused(const char *endpoint, const char *peer, bool offer)
{
    struct json_value input = {0};
    bundle_endpoint_input(&input, peer, endpoint);
    json_push_kv_str(&input, "file", "/private-file");
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, offer ? "zcl.fleet_bundle_offer.v1" : "zcl.fleet_bundle_fetch.v1");
    bundle_endpoint_calls = 0;
    if (offer) zcl_native_handle_fleet_bundle_offer(&request, &reply);
    else zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    bool ok = reply.status == ZCL_COMMAND_STATUS_FAILED &&
        !strcmp(reply.error.code, "BAD_ENDPOINT") && bundle_endpoint_calls == 0;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int bundle_case_endpoint_validation(void)
{
    int failures = 0;
    const char *const invalid[] = {
        NULL, "", "0.0.0.0:1", "[::]:1", "[0:0:0:0:0:0:0:0]:1",
        "1.2.3.4:0", "1.2.3.4:080", "1.2.3.4:000001", "1.2.3.4:65536",
        "1.2.3.4:-1", "1.2.3.4:+1", "1.2.3.4:", "host:443", "tcp://1.2.3.4:443",
        "1.2.3.4:443/path", " 1.2.3.4:443", "1.2.3.4:443\n", "1.2.3.4:\t1",
        "[fe80::1%eth0]:2", "1.2.3:1", "256.1.2.3:4", "1.2.3.4.5:1", "::1:2",
        "[::1]2", "[gg::1]:1", "001.2.3.4:1", "1.+2.3.4:1", "1. 2.3.4:1",
        "[::ffff:127.00.0.1]:2", "[0x1::]:2", "[1:2:3:4:5:6:7:8:]:2",
        "[1:2:3:4:5:6:7:8::]:2"
    };
    node_rpc_client_set_test_hook(bundle_endpoint_rpc);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        SW_CHECK("invalid fetch endpoint refused before RPC",
                 bundle_endpoint_refused(invalid[i], BUNDLE_NOISE_PEER, false));
        SW_CHECK("invalid offer endpoint refused before RPC",
                 bundle_endpoint_refused(invalid[i], NULL, true));
    }
    SW_CHECK("endpoint requires a valid Noise selector before RPC",
        bundle_endpoint_refused(BUNDLE_DIRECT_ENDPOINT, NULL, false) &&
        bundle_endpoint_refused(BUNDLE_DIRECT_ENDPOINT, BUNDLE_ONION, false) &&
        bundle_endpoint_refused(BUNDLE_DIRECT_ENDPOINT, "noise:short", false));
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static bool bundle_endpoint_fetch(const char *peer, bool cached, bool matches)
{
    struct json_value input = {0};
    bundle_endpoint_input(&input, peer, cached ? "127.0.0.1:1" : BUNDLE_DIRECT_ENDPOINT);
    json_push_kv_int(&input, "timeout_s", matches ? 10 : 1);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_fetch.v1");
    bundle_local_mode = cached ? 0 : 1;
    bundle_endpoint_peer = peer;
    bundle_endpoint_calls = bundle_endpoint_dials = bundle_endpoint_steps = 0;
    bundle_endpoint_bad_request = false;
    node_rpc_client_set_test_hook(bundle_endpoint_rpc);
    zcl_native_handle_fleet_bundle_fetch(&request, &reply);
    node_rpc_client_set_test_hook(NULL);
    bool ok = matches ? reply.status == ZCL_COMMAND_STATUS_PASSED &&
        !strcmp(json_get_str(json_get(&reply.data, "state")), "complete") :
        reply.status == ZCL_COMMAND_STATUS_FAILED && !strcmp(reply.error.code, "FETCH_TIMEOUT");
    if (cached) ok = ok && bundle_endpoint_calls == 1 && bundle_endpoint_dials == 0;
    else ok = ok && bundle_endpoint_dials == 1 && bundle_endpoint_steps >= (matches ? 2u : 1u);
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok && !bundle_endpoint_bad_request;
}

static int bundle_case_endpoint_fetch(void)
{
    int failures = 0;
    SW_CHECK("cached direct fetch skips dial", bundle_endpoint_fetch(BUNDLE_NOISE_PEER, true, true));
    SW_CHECK("direct fetch waits for paired handshake", bundle_endpoint_fetch(BUNDLE_NOISE_PEER, false, true));
    SW_CHECK("other identity at dial address times out",
             bundle_endpoint_fetch("noise:" BUNDLE_OFFER_SHA, false, false));
    return failures;
}

static char *bundle_endpoint_offer_rpc(const char *method, const char *params)
{
    struct json_value args = {0};
    if (!json_read(&args, params, strlen(params))) return NULL;
    const char *endpoint = json_get_str(json_get(json_at(&args, 0), "endpoint"));
    bool ok = !strcmp(endpoint, BUNDLE_DIRECT_ENDPOINT);
    json_free(&args);
    return ok ? bundle_offer_rpc(method, params) : NULL;
}

static bool bundle_endpoint_aliases(const struct json_value *data)
{
    const struct json_value *queued = json_get(data, "announce_frames_queued");
    return !strcmp(json_get_str(json_get(data, "package_root")), BUNDLE_TIMEOUT_ROOT) &&
        !strcmp(json_get_str(json_get(data, "file_sha256")), BUNDLE_OFFER_SHA) &&
        json_get_int(json_get(data, "file_size_bytes")) == 23 &&
        !strcmp(json_get_str(json_get(data, "peer_identity")), BUNDLE_NOISE_PEER) &&
        !strcmp(json_get_str(json_get(data, "endpoint")), BUNDLE_DIRECT_ENDPOINT) &&
        !strcmp(json_get_str(json_get(data, "transport")), "direct_tcp") &&
        queued && queued->type == JSON_INT && json_get_int(queued) == 0;
}

static int bundle_case_endpoint_offer(void)
{
    int failures = 0;
    struct json_value input = {0}, next = {0};
    json_set_object(&input);
    json_push_kv_str(&input, "file", "/private-file");
    json_push_kv_str(&input, "endpoint", BUNDLE_DIRECT_ENDPOINT);
    bundle_offer_onion = BUNDLE_ONION;
    bundle_offer_noise = BUNDLE_NOISE_PEER;
    bundle_offer_pinned = true;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_offer.v1");
    struct zcl_command_request request = {.input = &input};
    node_rpc_client_set_test_hook(bundle_endpoint_offer_rpc);
    zcl_native_handle_fleet_bundle_offer(&request, &reply);
    node_rpc_client_set_test_hook(NULL);
    SW_CHECK("offer forwards endpoint and reports plain-English aliases",
        reply.status == ZCL_COMMAND_STATUS_PASSED && bundle_endpoint_aliases(&reply.data));
    bool parsed = reply.next_count == 1 &&
        json_read(&next, reply.next[0].input_json, strlen(reply.next[0].input_json));
    const char *text = json_get_str(json_get(&next, "text"));
    SW_CHECK("board hint gives paired identity and direct route without onion",
        parsed && strstr(text, " peer=" BUNDLE_NOISE_PEER " endpoint=" BUNDLE_DIRECT_ENDPOINT) &&
        !strstr(text, ".onion"));
    json_free(&next);
    zcl_command_reply_free(&reply);
    bundle_offer_has_aliases = true;
    bundle_offer_noise = NULL;
    zcl_command_reply_init(&reply, "zcl.fleet_bundle_offer.v1");
    node_rpc_client_set_test_hook(bundle_endpoint_offer_rpc);
    zcl_native_handle_fleet_bundle_offer(&request, &reply);
    node_rpc_client_set_test_hook(NULL);
    bundle_offer_has_aliases = false;
    parsed = reply.next_count == 1 &&
        json_read(&next, reply.next[0].input_json, strlen(reply.next[0].input_json));
    text = json_get_str(json_get(&next, "text"));
    const struct json_value *endpoint = json_get(&reply.data, "endpoint");
    SW_CHECK("endpoint without Noise uses the onion in both forwarded aliases and signed board hint",
        reply.status == ZCL_COMMAND_STATUS_PASSED && endpoint && endpoint->type == JSON_NULL &&
        !strcmp(json_get_str(json_get(&reply.data, "transport")), "onion") &&
        parsed && bundle_offer_signed_text(text, BUNDLE_ONION) && !strstr(text, " endpoint="));
    json_free(&next);
    zcl_command_reply_free(&reply);
    json_free(&input);
    return failures;
}

static int bundle_case_offer_direct_next(void)
{
    int failures = 0; struct sw_node n;
    if (!sw_node_open(&n, "offernext", sw_score_contributor)) return 1;
    const char *argv[] = {"z23-test", "-packagehost=1"}; ParseParameters(2, argv);
    SetDataDir(n.datadir);
    bool ready = vcs_package_store_open_global();
    char path[512]; (void)snprintf(path, sizeof(path), "%s/private-file", n.datadir);
    ready = ready && bundle_write_file(path, (const uint8_t *)"offer", 5);
    struct json_value input = {0}; json_set_object(&input);
    ready = ready && json_push_kv_str(&input, "file", path);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.fleet_bundle_offer.v1");
    if (ready) zcl_native_handle_fleet_bundle_offer(&request, &reply);
    struct json_value next = {0};
    bool parsed = ready && reply.next_count == 1 &&
        json_read(&next, reply.next[0].input_json, strlen(reply.next[0].input_json));
    const char *text = json_get_str(json_get(&next, "text"));
    const char *root = json_get_str(json_get(&reply.data, "root"));
    SW_CHECK("offer next: resident path retains successful pinned result and adds path-free suggestion",
        parsed && reply.status == ZCL_COMMAND_STATUS_PASSED && text && root &&
        strstr(text, root) && strstr(text, "size=5") && !strstr(text, "private-file"));
    json_free(&next); json_free(&input); zcl_command_reply_free(&reply);
    vcs_package_store_close_global(); const char *reset[] = {"z23-test"};
    ParseParameters(1, reset); SetDataDir(""); sw_node_close(&n); test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_bundle_transfer(void)
{
    int failures = 0;
    failures += bundle_case_endpoint_validation();
    failures += bundle_case_endpoint_fetch();
    failures += bundle_case_endpoint_offer();
    failures += bundle_case_offer_board_next();
    failures += bundle_case_offer_direct_next();
    failures += bundle_case_deferred_exact_offer();
    failures += bundle_case_offer_disconnect();
    failures += bundle_case_offer_burst_fairness();
    failures += bundle_case_hint_timeout();
    failures += bundle_case_exact_offer_count();
    failures += bundle_case_terminal_continuation();
    failures += bundle_case_delayed_provider();
    failures += bundle_case_command_poll();
    failures += bundle_case_local_bridge();
    failures += bundle_case_local_only();
    failures += bundle_case_local_rpc();
    failures += bundle_case_inbound_tor_peers();
    failures += bundle_case_direct_noise_peers();
    failures += bundle_case_multi_peer_swarm();
    failures += bundle_case_served_receipt();
    failures += bundle_case_chunk_hashes();
    failures += bundle_case_roundtrip("1 B", "b1", 1u);
    failures += bundle_case_roundtrip("1 MiB + 1 B", "b2",
                                      (size_t)VCS_PACKAGE_CHUNK_BYTES + 1u);
    failures += bundle_case_roundtrip("5 MiB", "b5",
                                      (size_t)VCS_BUNDLE_MAX_BYTES);
    failures += bundle_case_refusals();
    failures += bundle_case_foreign_writer();
    failures += bundle_case_blob_is_not_bundle();
    failures += bundle_case_blob_cap_unchanged();
    failures += bundle_case_offer_refusals();
    failures += bundle_case_peer_rules();
    failures += bundle_case_announce_priority();
    failures += bundle_case_priority_after_eviction();
    failures += bundle_case_full_session_bound_fetch();
    failures += bundle_case_complete_on_full_session();
    failures += bundle_case_rotation_on_full_session();
    failures += bundle_case_retry_on_full_receiver();
    failures += bundle_case_shelf_retry_budget();
    failures += bundle_case_back_loaded_window();
    failures += bundle_case_timeout_messages();
    failures += bundle_case_summary_fits();
    failures += bundle_case_timeout_facts();
    failures += bundle_case_resident_selector();
    return failures;
}

/* ── inbound Tor peers: one session key per connection ─────────────── */

#include "config/boot_zcode_swarm_membership.h"
#include "net/fast_sync.h"
#include "net/net.h"
#include "net/netaddr.h"
#include "net/noise_transport.h"
#include "net/v2_identity.h"
#include "vcs/package_service.h"
#include "vcs/zcode_work_node.h"

static struct p2p_node *tor_peer_new(int64_t id, uint16_t port)
{
    struct p2p_node *n = calloc(1, sizeof(*n));
    if (!n)
        return NULL;
    n->id = id;
    n->inbound = true;
    static const unsigned char lo[4] = { 127, 0, 0, 1 };
    net_addr_set_ipv4(&n->addr.svc.addr, lo);
    n->addr.svc.port = port;
    (void)snprintf(n->addr_name, sizeof(n->addr_name), "127.0.0.1:%u",
                   (unsigned)port);
    return n;
}

static bool tor_peer_noise(struct p2p_node *n, uint8_t seed)
{
    uint8_t priv[32];
    memset(priv, seed, sizeof(priv));
    static const unsigned char magic[4] = { 1, 2, 3, 4 };
    n->transport = noise_transport_begin(false, priv, magic, NULL, NULL);
    if (!n->transport)
        return false;
    n->transport->state = NOISE_ESTABLISHED;
    n->transport->have_peer_static = true;
    n->transport->have_transcript_hash = true;
    memset(n->transport->peer_static, seed, 32);
    return true;
}

/* One unrequested DATA frame: an offence, never credit. Returns true when
 * the engine asks for the peer to be dropped. */
static bool tor_peer_misbehave(struct sw_node *n, uint64_t peer,
                               const struct sw_pkg *p, uint32_t i)
{
    size_t len = 0;
    const uint8_t *bytes = sw_chunk_bytes(p, 0, &len);
    struct vcs_package_swarm_message data;
    memset(&data, 0, sizeof(data));
    data.type = VCS_PACKAGE_SWARM_DATA;
    data.body.data.object.request_id = 70000 + i;
    memcpy(data.body.data.object.package_root, p->root, 32);
    data.body.data.object.object_kind = VCS_PACKAGE_SWARM_OBJECT_CHUNK;
    memcpy(data.body.data.object.expected_hash,
           p->manifest.files[0].chunk_hashes, 32);
    data.body.data.bytes = bytes;
    data.body.data.bytes_len = (uint32_t)len;
    uint8_t frame[8 + 96 + SW_MAX_FILE];
    size_t frame_len = 0;
    vcs_package_swarm_serialize(&data, frame, sizeof(frame), &frame_len);
    return vcs_swarm_engine_handle_frame(n->engine, peer, frame, frame_len,
                                         SW_DAY, 1).disconnect_peer;
}

static uint32_t tor_peer_offences(struct sw_node *n, const uint8_t key[33])
{
    struct vcs_service_key_totals t;
    return vcs_service_key_totals(n->book, key, SW_DAY, &t)
        ? t.offence_total : 0;
}

struct tor_fixture {
    struct p2p_node *a;   /* authenticated (Noise static 0x21) */
    struct p2p_node *a2;  /* a, reconnected: same static, new connection */
    struct p2p_node *b;   /* plain loopback inbound, no Noise */
    struct p2p_node *b2;  /* another plain connection */
    struct p2p_node *c;   /* authenticated, other static (0x22) */
    uint8_t ka[33], ka2[33], kb[33], kb2[33], kc[33];
};

static bool tor_fixture_open(struct tor_fixture *f)
{
    memset(f, 0, sizeof(*f));
    f->a = tor_peer_new(11, 40001);
    f->a2 = tor_peer_new(13, 40003);
    f->b = tor_peer_new(12, 40002);
    f->b2 = tor_peer_new(99, 40002);
    f->c = tor_peer_new(15, 40005);
    if (!f->a || !f->a2 || !f->b || !f->b2 || !f->c)
        return false;
    return tor_peer_noise(f->a, 0x21) && tor_peer_noise(f->a2, 0x21) &&
           tor_peer_noise(f->c, 0x22) &&
           boot_zcode_swarm_peer_key(f->a, f->ka) &&
           boot_zcode_swarm_peer_key(f->a2, f->ka2) &&
           boot_zcode_swarm_peer_key(f->b, f->kb) &&
           boot_zcode_swarm_peer_key(f->b2, f->kb2) &&
           boot_zcode_swarm_peer_key(f->c, f->kc);
}

static void tor_fixture_close(struct tor_fixture *f)
{
    struct p2p_node *all[] = { f->a, f->a2, f->b, f->b2, f->c };
    for (size_t i = 0; i < sizeof(all) / sizeof(all[0]); i++) {
        if (all[i])
            noise_transport_free(all[i]->transport);
        free(all[i]);
    }
}

static int bundle_tor_keys(const struct tor_fixture *f)
{
    int failures = 0;
    SW_CHECK("tor inbound: loopback peers do not share one key",
             memcmp(f->ka, f->kb, 33) != 0 && memcmp(f->kb, f->kc, 33) != 0 &&
             memcmp(f->ka, f->kc, 33) != 0);
    SW_CHECK("tor inbound: an authenticated identity survives a reconnect",
             memcmp(f->ka, f->ka2, 33) == 0);
    uint8_t again[33];
    SW_CHECK("tor inbound: an unauthenticated key is stable for the session",
             boot_zcode_swarm_peer_key(f->b, again) &&
             memcmp(f->kb, again, 33) == 0);
    SW_CHECK("tor inbound: another connection id is another key",
             memcmp(f->kb, f->kb2, 33) != 0);
    return failures;
}

static int bundle_tor_ban(struct sw_node *n, const struct sw_pkg *p,
                          const struct tor_fixture *f)
{
    int failures = 0;
    const uint64_t ha = boot_zcode_swarm_peer_id(f->a);
    const uint64_t hb = boot_zcode_swarm_peer_id(f->b);
    SW_CHECK("tor inbound: both peers join the engine",
             vcs_swarm_engine_peer_add(n->engine, ha, f->ka) &&
             vcs_swarm_engine_peer_add(n->engine, hb, f->kb));
    bool banned = false;
    for (uint32_t i = 0; i < VCS_POLICY_OFFENCE_DISCONNECT_THRESHOLD + 2 &&
                         !banned; i++)
        banned = tor_peer_misbehave(n, ha, p, i);
    SW_CHECK("tor inbound: the flooding peer reaches the drop threshold",
             banned && tor_peer_offences(n, f->ka) >=
                 VCS_POLICY_OFFENCE_DISCONNECT_THRESHOLD);
    SW_CHECK("tor inbound: the other peer carries no offence",
             tor_peer_offences(n, f->kb) == 0);
    SW_CHECK("tor inbound: the other peer is still served",
             !tor_peer_misbehave(n, hb, p, 5000) &&
             tor_peer_offences(n, f->kb) == 1);
    const uint64_t ha2 = boot_zcode_swarm_peer_id(f->a2);
    SW_CHECK("tor inbound: a reconnect with the same identity stays banned",
             vcs_swarm_engine_peer_add(n->engine, ha2, f->ka2) &&
             tor_peer_offences(n, f->ka2) >=
                 VCS_POLICY_OFFENCE_DISCONNECT_THRESHOLD &&
             tor_peer_misbehave(n, ha2, p, 6000));
    SW_CHECK("tor inbound: a different identity starts clean",
             tor_peer_offences(n, f->kc) == 0);
    return failures;
}

static int bundle_case_inbound_tor_peers(void)
{
    int failures = 0;
    struct sw_node n;
    struct sw_pkg p;
    struct tor_fixture f;
    if (!sw_node_open(&n, "torinbound", sw_score_contributor) ||
        !sw_make_package(&p, 1, 3))
        return 1;
    bool ok = tor_fixture_open(&f);
    SW_CHECK("tor inbound: fixtures built and keyed", ok);
    if (ok) {
        failures += bundle_tor_keys(&f);
        failures += bundle_tor_ban(&n, &p, &f);
    }
    tor_fixture_close(&f);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

static struct p2p_node *direct_noise_peer_new(int64_t id, uint8_t ip_last,
                                              uint8_t seed, bool with_noise,
                                              bool established)
{
    struct p2p_node *n = calloc(1, sizeof(*n));
    if (!n)
        return NULL;
    zcl_mutex_init(&n->cs_recv);
    n->id = id;
    n->inbound = false;
    atomic_store(&n->state, PEER_HANDSHAKE_COMPLETE);
    n->services = NODE_ZCL23;
    unsigned char lan[4] = { 10, 0, 0, ip_last };
    net_addr_set_ipv4(&n->addr.svc.addr, lan);
    n->addr.svc.port = 8033;
    (void)snprintf(n->addr_name, sizeof(n->addr_name), "10.0.0.%u:8033",
                   (unsigned)ip_last);
    if (!with_noise)
        return n;
    if (!tor_peer_noise(n, seed)) {
        zcl_mutex_destroy(&n->cs_recv);
        free(n);
        return NULL;
    }
    if (!established)
        n->transport->state = NOISE_KEY_RECV;
    return n;
}

static void direct_noise_peer_free(struct p2p_node *n)
{
    if (!n)
        return;
    noise_transport_free(n->transport);
    zcl_mutex_destroy(&n->cs_recv);
    free(n);
}

static int bundle_direct_noise_missing_refuses(struct sw_node *n)
{
    int failures = 0;
    char out_path[512];
    (void)snprintf(out_path, sizeof(out_path), "%s/noise-missing.bundle",
                   n->datadir);
    uint64_t empty_providers[1] = { 0 };
    struct zcl_fleet_bundle_fetch_args args;
    memset(&args, 0, sizeof(args));
    memset(args.root, 0x7a, sizeof(args.root));
    memset(args.sha256, 0x5c, sizeof(args.sha256));
    args.size = 128u;
    args.out_path = out_path;
    args.day = 20000;
    args.now = 1796202500u;
    args.providers = empty_providers;
    args.provider_count = 0u;
    args.providers_required = true;
    struct zcl_fleet_bundle_outcome o;
    enum zcl_fleet_bundle_status st =
        zcl_fleet_bundle_fetch_step(n->store, n->engine, &args, &o);
    struct vcs_swarm_download_status ds;
    memset(&ds, 0, sizeof(ds));
    (void)vcs_swarm_engine_download_status(n->engine, args.root, &ds);
    SW_CHECK("direct noise: absent Noise peer fails closed without unrestricted fetch",
             st == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "NO_NOISE_PEER") == 0 &&
             o.retryable && !o.mutated &&
             ds.state == VCS_SWARM_DL_INACTIVE);
    args.continuation = true;
    st = zcl_fleet_bundle_fetch_step(n->store, n->engine, &args, &o);
    SW_CHECK("direct noise: continuation with absent Noise peer stays fail-closed",
             st == ZCL_FLEET_BUNDLE_REFUSED &&
             strcmp(o.code, "NO_NOISE_PEER") == 0 && o.retryable);
    return failures;
}

static int bundle_case_direct_noise_peers(void)
{
    int failures = 0;
    struct sw_node n;
    if (!sw_node_open(&n, "directnoise", sw_score_contributor))
        return 1;
    struct vcs_zcode_work_node *work = vcs_zcode_work_node_create();
    struct p2p_node *pa = direct_noise_peer_new(21, 11, 0x31, true, true);
    struct p2p_node *pb = direct_noise_peer_new(22, 12, 0x32, true, true);
    struct p2p_node *pc = direct_noise_peer_new(23, 13, 0x00, false, false);
    struct p2p_node *pd = direct_noise_peer_new(24, 14, 0x31, true, false);
    uint8_t static_a[32], static_b[32], fp_a[32], fp_b[32], fp_miss[32];
    memset(static_a, 0x31, sizeof(static_a));
    memset(static_b, 0x32, sizeof(static_b));
    memset(fp_miss, 0x99, sizeof(fp_miss));
    bool ok = work && pa && pb && pc && pd &&
              v2_identity_public_fingerprint(static_a, fp_a) &&
              v2_identity_public_fingerprint(static_b, fp_b);
    SW_CHECK("direct noise: fixture peers and fingerprints built", ok);
    if (ok) {
        struct p2p_node *nodes[4] = { pa, pb, pc, pd };
        struct net_manager nm;
        memset(&nm, 0, sizeof(nm));
        nm.nodes = nodes;
        nm.num_nodes = 4;
        uint64_t ids[4] = { 0 };
        size_t got_a = boot_zcode_swarm_noise_peers(
            &nm, n.engine, work, fp_a, ids, 4);
        SW_CHECK("direct noise: binds only established matching Noise peer",
                 got_a == 1 && ids[0] == boot_zcode_swarm_peer_id(pa) &&
                 vcs_swarm_engine_peer_known(n.engine, ids[0]) &&
                 !vcs_swarm_engine_peer_known(n.engine,
                                              boot_zcode_swarm_peer_id(pb)) &&
                 !vcs_swarm_engine_peer_known(n.engine,
                                              boot_zcode_swarm_peer_id(pc)) &&
                 !vcs_swarm_engine_peer_known(n.engine,
                                              boot_zcode_swarm_peer_id(pd)));
        size_t got_b = boot_zcode_swarm_noise_peers(
            &nm, n.engine, work, fp_b, ids, 4);
        SW_CHECK("direct noise: binds second peer by its own fingerprint",
                 got_b == 1 && ids[0] == boot_zcode_swarm_peer_id(pb));
        SW_CHECK("direct noise: unknown fingerprint binds no peer",
                 boot_zcode_swarm_noise_peers(&nm, n.engine, work, fp_miss,
                                              ids, 4) == 0);
        failures += bundle_direct_noise_missing_refuses(&n);
    }
    direct_noise_peer_free(pa);
    direct_noise_peer_free(pb);
    direct_noise_peer_free(pc);
    direct_noise_peer_free(pd);
    vcs_zcode_work_node_free(work);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

static int bundle_case_multi_peer_parse(void)
{
    int failures = 0;
    const char *noise_a =
        "noise:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *onion_b =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:8033";
    struct zcl_fleet_bundle_peer_list list;
    struct json_value in;

    json_init(&in); json_set_object(&in);
    SW_CHECK("multi-peer: absent peers parses empty",
             zcl_fleet_bundle_parse_peers(&in, &list) && list.count == 0);
    json_free(&in);

    json_init(&in); json_set_object(&in);
    struct json_value arr;
    json_init(&arr); json_set_array(&arr);
    struct json_value s;
    json_init(&s); json_set_str(&s, noise_a); json_push_back(&arr, &s); json_free(&s);
    json_init(&s); json_set_str(&s, onion_b); json_push_back(&arr, &s); json_free(&s);
    json_init(&s); json_set_str(&s, noise_a); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "peers", &arr);
    json_free(&arr);
    SW_CHECK("multi-peer: valid mixed peers deduplicates noise+onion",
             zcl_fleet_bundle_parse_peers(&in, &list) && list.count == 2 &&
             list.is_noise[0] && !list.is_noise[1]);
    struct json_value fwd;
    json_init(&fwd); json_set_object(&fwd);
    SW_CHECK("multi-peer: push_peers_json serializes peers array",
             zcl_fleet_bundle_push_peers_json(&fwd, &list) &&
             json_size(json_get(&fwd, "peers")) == 2);
    json_free(&fwd);
    json_free(&in);

    json_init(&in); json_set_object(&in);
    json_push_kv_str(&in, "peers", noise_a);
    SW_CHECK("multi-peer: non-array peers refused fail-closed",
             !zcl_fleet_bundle_parse_peers(&in, &list));
    json_free(&in);

    json_init(&in); json_set_object(&in);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_str(&s, "1.2.3.4:8033"); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "peers", &arr);
    json_free(&arr);
    SW_CHECK("multi-peer: clearnet IP in peers refused fail-closed",
             !zcl_fleet_bundle_parse_peers(&in, &list));
    json_free(&in);

    json_init(&in); json_set_object(&in);
    json_init(&arr); json_set_array(&arr);
    json_push_kv(&in, "peers", &arr);
    json_free(&arr);
    SW_CHECK("multi-peer: empty peers array refused fail-closed",
             !zcl_fleet_bundle_parse_peers(&in, &list));
    json_free(&in);

    json_init(&in); json_set_object(&in);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_str(&s, "noise:xyz"); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "peers", &arr);
    json_free(&arr);
    SW_CHECK("multi-peer: malformed noise selector refused fail-closed",
             !zcl_fleet_bundle_parse_peers(&in, &list));
    json_free(&in);

    json_init(&in); json_set_object(&in);
    json_init(&arr); json_set_array(&arr);
    for (size_t i = 0; i <= ZCL_FLEET_BUNDLE_PEERS_MAX; i++) {
        json_init(&s); json_set_str(&s, noise_a); json_push_back(&arr, &s); json_free(&s);
    }
    json_push_kv(&in, "peers", &arr);
    json_free(&arr);
    SW_CHECK("multi-peer: >8 peers refused fail-closed",
             !zcl_fleet_bundle_parse_peers(&in, &list));
    json_free(&in);

    uint64_t bound[4] = {0};
    const uint64_t a1[2] = {10, 20};
    const uint64_t a2[3] = {20, 30, 40};
    size_t n = zcl_fleet_bundle_append_providers(bound, 0, 4, a1, 2);
    n = zcl_fleet_bundle_append_providers(bound, n, 4, a2, 3);
    SW_CHECK("multi-peer: append_providers deduplicates handles",
             n == 4 && bound[0] == 10 && bound[1] == 20 &&
             bound[2] == 30 && bound[3] == 40);
    return failures;
}

static size_t bundle_deliver_counted(struct sw_node *from, uint64_t from_h,
                                     struct sw_node *to, uint64_t to_h,
                                     uint64_t now)
{
    size_t replies = 0;
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0;
    uint64_t target = 0;
    while (vcs_swarm_engine_next_outbound(from->engine, from_h, &target, frame,
                                          &frame_len)) {
        struct vcs_swarm_frame_result served = vcs_swarm_engine_handle_frame(
            to->engine, to_h, frame, frame_len, SW_DAY, now);
        if (served.reply && served.reply_len > 0) {
            replies++;
            struct vcs_swarm_frame_result got = vcs_swarm_engine_handle_frame(
                from->engine, from_h, served.reply, served.reply_len, SW_DAY,
                now);
            free(got.reply);
        }
        free(served.reply);
    }
    return replies;
}

static enum zcl_fleet_bundle_status mp_pump_two_seeders(
    struct sw_node *leech, struct sw_node *seed_a, struct sw_node *seed_b,
    struct zcl_fleet_bundle_fetch_args *args,
    struct zcl_fleet_bundle_outcome *got, size_t *from_a, size_t *from_b)
{
    enum zcl_fleet_bundle_status st = ZCL_FLEET_BUNDLE_PENDING;
    *from_a = 0;
    *from_b = 0;
    for (int r = 0; r < BUNDLE_ROUNDS && st == ZCL_FLEET_BUNDLE_PENDING; r++) {
        args->day = SW_DAY;
        args->now = (uint64_t)(r + 2);
        st = zcl_fleet_bundle_fetch_step(leech->store, leech->engine, args, got);
        if (st != ZCL_FLEET_BUNDLE_PENDING)
            break;
        args->continuation = true;
        vcs_swarm_engine_tick(leech->engine, SW_DAY, args->now);
        *from_a += bundle_deliver_counted(leech, 301, seed_a, 401, args->now);
        *from_b += bundle_deliver_counted(leech, 302, seed_b, 402, args->now);
    }
    return st;
}

static bool mp_setup_seeders(struct sw_node *seed_a, struct sw_node *seed_b,
                             struct sw_node *leech, uint8_t *orig,
                             struct zcl_fleet_bundle_outcome *oa)
{
    uint8_t ka[33], kb[33], kl[33];
    sw_key(91, ka); sw_key(92, kb); sw_key(93, kl);
    if (!vcs_swarm_engine_peer_add(seed_a->engine, 401, kl) ||
        !vcs_swarm_engine_peer_add(seed_b->engine, 402, kl) ||
        !vcs_swarm_engine_peer_add(leech->engine, 301, ka) ||
        !vcs_swarm_engine_peer_add(leech->engine, 302, kb))
        return false;
    bundle_fill(orig, 4u * VCS_PACKAGE_CHUNK_BYTES);
    char pa[1200], pb[1200];
    bundle_make_path(pa, sizeof(pa), seed_a, "shared.bundle");
    bundle_make_path(pb, sizeof(pb), seed_b, "shared.bundle");
    struct zcl_fleet_bundle_outcome ob;
    return bundle_write_file(pa, orig, 4u * VCS_PACKAGE_CHUNK_BYTES) &&
           bundle_write_file(pb, orig, 4u * VCS_PACKAGE_CHUNK_BYTES) &&
           zcl_fleet_bundle_offer(seed_a->store, seed_a->engine, pa, oa) == ZCL_FLEET_BUNDLE_DONE &&
           zcl_fleet_bundle_offer(seed_b->store, seed_b->engine, pb, &ob) == ZCL_FLEET_BUNDLE_DONE &&
           memcmp(oa->root, ob.root, 32) == 0;
}

static bool mp_endpoints_code_is(const struct json_value *in, const char *code)
{
    struct zcl_command_request req;
    memset(&req, 0, sizeof(req));
    req.input = in;
    struct zcl_command_reply rep;
    zcl_command_reply_init(&rep, "zcl.fleet_bundle_fetch.v1");
    zcl_native_handle_fleet_bundle_fetch(&req, &rep);
    bool match = rep.status != ZCL_COMMAND_STATUS_PASSED &&
                 strcmp(rep.error.code, code) == 0;
    zcl_command_reply_free(&rep);
    return match;
}

static void mp_ep_base(struct json_value *in, const char *out_path,
                       const char *peer_or_null)
{
    const char *hex64 =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    json_init(in); json_set_object(in);
    json_push_kv_str(in, "root", hex64);
    json_push_kv_str(in, "sha256", hex64);
    json_push_kv_int(in, "size", 64);
    json_push_kv_str(in, "out", out_path);
    if (peer_or_null)
        json_push_kv_str(in, "peer", peer_or_null);
}

static int bundle_case_multi_peer_endpoints(void)
{
    int failures = 0;
    const char *noise_a =
        "noise:1111111111111111111111111111111111111111111111111111111111111111";
    char dir[256], p_miss[320];
    test_make_tmpdir(dir, sizeof(dir), "zcode_swarm_ep", "ep");
    (void)snprintf(p_miss, sizeof(p_miss), "%s/missing.bundle", dir);
    struct json_value in, arr, s;

    /* 1) endpoints without any noise peer must fail closed with BAD_ENDPOINT */
    mp_ep_base(&in, p_miss, NULL);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_str(&s, "198.51.100.20:8033"); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "endpoints", &arr); json_free(&arr);
    SW_CHECK("multi-peer: endpoints without noise peer refused BAD_ENDPOINT",
             mp_endpoints_code_is(&in, "BAD_ENDPOINT"));
    json_free(&in);

    /* 2) non-numeric hostname in endpoints refused BAD_ENDPOINT */
    mp_ep_base(&in, p_miss, noise_a);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_str(&s, "evil.example.com:8033"); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "endpoints", &arr); json_free(&arr);
    SW_CHECK("multi-peer: hostname in endpoints refused BAD_ENDPOINT",
             mp_endpoints_code_is(&in, "BAD_ENDPOINT"));
    json_free(&in);

    /* 3) empty endpoints array refused BAD_ENDPOINT */
    mp_ep_base(&in, p_miss, noise_a);
    json_init(&arr); json_set_array(&arr);
    json_push_kv(&in, "endpoints", &arr); json_free(&arr);
    SW_CHECK("multi-peer: empty endpoints array refused BAD_ENDPOINT",
             mp_endpoints_code_is(&in, "BAD_ENDPOINT"));
    json_free(&in);

    /* 4) non-array endpoints refused BAD_ENDPOINT */
    mp_ep_base(&in, p_miss, noise_a);
    json_push_kv_str(&in, "endpoints", "198.51.100.20:8033");
    SW_CHECK("multi-peer: non-array endpoints refused BAD_ENDPOINT",
             mp_endpoints_code_is(&in, "BAD_ENDPOINT"));
    json_free(&in);

    /* 5) non-string element in endpoints refused BAD_ENDPOINT */
    mp_ep_base(&in, p_miss, noise_a);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_int(&s, 123); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "endpoints", &arr); json_free(&arr);
    SW_CHECK("multi-peer: non-string element in endpoints refused BAD_ENDPOINT",
             mp_endpoints_code_is(&in, "BAD_ENDPOINT"));
    json_free(&in);

    /* 6) >8 endpoints refused BAD_ENDPOINT */
    mp_ep_base(&in, p_miss, noise_a);
    json_init(&arr); json_set_array(&arr);
    for (size_t i = 0; i <= ZCL_FLEET_BUNDLE_PEERS_MAX; i++) {
        json_init(&s); json_set_str(&s, "198.51.100.20:8033"); json_push_back(&arr, &s); json_free(&s);
    }
    json_push_kv(&in, "endpoints", &arr); json_free(&arr);
    SW_CHECK("multi-peer: >8 endpoints refused BAD_ENDPOINT",
             mp_endpoints_code_is(&in, "BAD_ENDPOINT"));
    json_free(&in);

    /* 7) valid endpoints paired with peers:["noise:..."] passes parse validation
     *    (reaches OUT_EXISTS on existing temp dir rather than BAD_ENDPOINT) */
    mp_ep_base(&in, dir, NULL);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_str(&s, noise_a); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "peers", &arr); json_free(&arr);
    json_init(&arr); json_set_array(&arr);
    json_init(&s); json_set_str(&s, "198.51.100.20:8033"); json_push_back(&arr, &s); json_free(&s);
    json_init(&s); json_set_str(&s, "198.51.100.20:8033"); json_push_back(&arr, &s); json_free(&s);
    json_push_kv(&in, "endpoints", &arr); json_free(&arr);
    SW_CHECK("multi-peer: valid endpoints with peers:[noise] accepted past parse",
             mp_endpoints_code_is(&in, "OUT_EXISTS"));
    json_free(&in);
    test_rm_rf_recursive(dir);
    return failures;
}

static int bundle_case_multi_peer_swarm(void)
{
    int failures = bundle_case_multi_peer_parse() +
                   bundle_case_multi_peer_endpoints();
    struct sw_node seed_a, seed_b, leech;
    memset(&seed_a, 0, sizeof(seed_a));
    memset(&seed_b, 0, sizeof(seed_b));
    memset(&leech, 0, sizeof(leech));
    uint8_t *orig = malloc(4u * VCS_PACKAGE_CHUNK_BYTES);
    bool open = orig &&
        sw_node_open(&seed_a, "mpseeda", sw_score_contributor) &&
        sw_node_open(&seed_b, "mpseedb", sw_score_contributor) &&
        sw_node_open(&leech, "mpleech", sw_score_contributor);
    SW_CHECK("multi-peer swarm: 3-node fixture opened", open);
    struct zcl_fleet_bundle_outcome oa, got;
    bool offered = open && mp_setup_seeders(&seed_a, &seed_b, &leech, orig, &oa);
    SW_CHECK("multi-peer swarm: both seeders hold identical CAS root", offered);
    if (offered) {
        bundle_deliver(&seed_a, 401, &leech, 301, 1);
        bundle_deliver(&seed_b, 402, &leech, 302, 1);
        char out_path[1200];
        bundle_make_path(out_path, sizeof(out_path), &leech, "swarmed.bundle");
        const uint64_t providers[2] = {301, 302};
        struct zcl_fleet_bundle_fetch_args args;
        bundle_args(&args, &oa, out_path);
        args.providers = providers;
        args.provider_count = 2;
        args.providers_required = true;
        size_t from_a = 0, from_b = 0;
        enum zcl_fleet_bundle_status st = mp_pump_two_seeders(
            &leech, &seed_a, &seed_b, &args, &got, &from_a, &from_b);
        bool m0600 = false;
        SW_CHECK("multi-peer swarm: 256 KiB bundle completes from 2 simultaneous seeders",
                 st == ZCL_FLEET_BUNDLE_DONE &&
                 bundle_file_equals(out_path, orig, 4u * VCS_PACKAGE_CHUNK_BYTES, &m0600) &&
                 m0600 && from_a > 0 && from_b > 0);
    }
    free(orig);
    sw_node_close(&seed_a);
    sw_node_close(&seed_b);
    sw_node_close(&leech);
    test_rm_rf_recursive(seed_a.datadir);
    test_rm_rf_recursive(seed_b.datadir);
    test_rm_rf_recursive(leech.datadir);
    return failures;
}

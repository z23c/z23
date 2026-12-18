/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: pairing renewal plan/confirm plus authenticated in-band rollover,
 * overlap preservation, typed fail-closed refusal and secret hygiene. */
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_fleet_objectives.h"
#include "command/native_pair_renew.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "base/hex.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "platform/clock.h"
#include "platform/socket_compat.h"
#include "services/device_identity.h"
#include "models/device_pairing.h"
#include "util/authority_receipt.h"
#include "crypto/sha256.h"
#include <fcntl.h>
#if !defined(_WIN32)
#include <poll.h>
#endif
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__) || defined(__APPLE__)
static bool pr_call(const char *path, const struct json_value *input, struct zcl_command_reply *reply)
{
    zcl_command_reply_init(reply, NULL);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    if (!spec || !spec->handler) return false;
    reply->data_schema = spec->output_schema ? spec->output_schema : reply->data_schema;
    struct zcl_command_request request = {.spec = spec, .input = input};
    spec->handler(&request, reply);
    return true;
}
static bool pr_passed(const struct zcl_command_reply *r) { return r->status == ZCL_COMMAND_STATUS_PASSED; }
static bool pr_code(const struct zcl_command_reply *r, const char *code)
{
    return r->status == ZCL_COMMAND_STATUS_FAILED && !strcmp(r->error.code, code);
}
static const char *pr_str(const struct zcl_command_reply *r, const char *key) { return json_get_str(json_get(&r->data, key)); }

#endif

#if defined(__linux__)
struct pr_fx {
    char root[1024], cs[1100], hs[1100], hc[1100], ev[1100], slot[1100], env[1200];
    char c_profile[1200], h_profile[1200], c_dir[1200], h_dir[1200];
    uint16_t target_port;
    int listener;
    pthread_t thread;
    atomic_bool stop;
    bool thread_on;
};

static void *pr_banner(void *opaque)
{
    struct pr_fx *fx = opaque;
    int conns[8];
    size_t used = 0;
    while (!atomic_load(&fx->stop)) {
        struct pollfd ready = {.fd = fx->listener, .events = POLLIN};
        if (poll(&ready, 1, 20) <= 0 || used >= 8) continue;
        struct sockaddr_in peer;
        size_t size = sizeof(peer);
        int fd = platform_socket_accept(fx->listener, (struct sockaddr *)&peer, &size);
        if (fd < 0) continue;
        (void)!send(fd, "SSH-2.0-z23-test\r\n", 18, MSG_NOSIGNAL);
        conns[used++] = fd;
    }
    for (size_t i = 0; i < used; ++i) close(conns[i]);
    return NULL;
}

static bool pr_write(const char *path, const char *text, mode_t mode)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    bool ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text);
    return close(fd) == 0 && ok && chmod(path, mode) == 0;
}
static bool pr_read(const char *path, char *out, size_t cap)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t got = fread(out, 1, cap - 1, file);
    fclose(file);
    out[got] = 0;
    return true;
}
static bool pr_exists(const char *path) { return access(path, F_OK) == 0; }

static bool pr_route_files(struct pr_fx *fx, unsigned epoch, const uint8_t ckey[32], const uint8_t hkey[32],
    const uint8_t croot[32], const uint8_t hroot[32])
{
    char ck[65], hk[65], cr[65], hr[65], route[48], text[2048];
    zcl_hex_encode(ckey, 32, ck); zcl_hex_encode(hkey, 32, hk);
    zcl_hex_encode(croot, 32, cr); zcl_hex_encode(hroot, 32, hr);
    snprintf(route, sizeof(route), "r1-r2-e%u", epoch);
    snprintf(text, sizeof(text),
        "{\"directory\":\"%s\",\"peer_key\":\"%s\",\"expected_root\":\"%s\",\"target_port\":%u,\"route_id\":\"%s\","
        "\"route_address\":\"127.0.0.1\",\"route_port\":28022,\"connect_ms\":5000,\"handshake_ms\":10000,"
        "\"session_ms\":28800000,\"idle_ms\":1800000,\"confirm\":true}",
        fx->c_profile, hk, cr, (unsigned)fx->target_port, route);
    if (!authority_receipt_write_atomic(fx->c_dir, "client.json", (const uint8_t *)text, strlen(text), NULL, 0)) return false;
    snprintf(text, sizeof(text),
        "{\"directory\":\"%s\",\"peer_key\":\"%s\",\"expected_root\":\"%s\",\"target_port\":%u,\"route_id\":\"%s\","
        "\"listen_address\":\"127.0.0.1\",\"listen_port\":28022,\"allow_external\":false,\"lifetime_ms\":86400000,"
        "\"handshake_ms\":10000,\"session_ms\":28800000,\"idle_ms\":1800000,\"max_active\":4,\"max_sessions\":64,"
        "\"confirm\":true}",
        fx->h_profile, ck, hr, (unsigned)fx->target_port, route);
    return authority_receipt_write_atomic(fx->h_dir, "receiver.json", (const uint8_t *)text, strlen(text), NULL, 0);
}

static bool pr_grant(struct device_identity *own, struct device_identity *peer, uint16_t inbound, uint16_t outbound,
    uint64_t now, uint64_t expires, struct device_pairing_store *store, uint8_t root[32])
{
    struct db_device_pairing row = {.capabilities = DEVICE_PAIRING_CAP_HOST_FORWARD, .paired_at = now - 1, .expires_at = expires};
    if (!device_identity_pair_store(own, peer->public_key, store).ok) return false;
    memcpy(row.local_key, own->public_key, 32); memcpy(row.peer_key, peer->public_key, 32);
    memcpy(row.profile, store->profile, 32);
    row.host_scope.inbound_port = inbound; row.host_scope.outbound_port = outbound;
    row.host_scope.binding.backend_profile = DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK;
    struct device_pairing_psk_binding *binding = &row.host_scope.binding.psk;
    binding->credential_id[0] = 91; binding->key_epoch = 1;
    bool first = memcmp(row.local_key, row.peer_key, 32) < 0;
    memcpy(binding->endpoint_a, first ? row.local_key : row.peer_key, 32);
    memcpy(binding->endpoint_b, first ? row.peer_key : row.local_key, 32);
    uint8_t secret[32] = {17}, proposal[32];
    struct device_pairing_psk_publication report;
    struct db_device_pairing found;
    bool ok = device_pairing_host_proposal_root(&row, proposal) &&
        db_device_pairing_insert_host_psk(store, &row, secret, proposal, &report) &&
        db_device_pairing_inspect(store, row.peer_key, &found, root);
    memory_cleanse(secret, sizeof(secret));
    return ok;
}

static bool pr_target(struct pr_fx *fx)
{
    fx->listener = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, true);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof(address);
    if (fx->listener < 0 || bind(fx->listener, (struct sockaddr *)&address, size) != 0 ||
        listen(fx->listener, 8) != 0 || getsockname(fx->listener, (struct sockaddr *)&address, &size) != 0) return false;
    fx->target_port = ntohs(address.sin_port);
    atomic_store(&fx->stop, false);
    /* raw-pthread-ok: test banner target joined by pr_close */
    fx->thread_on = pthread_create(&fx->thread, NULL, pr_banner, fx) == 0;
    return fx->thread_on;
}

/* Epoch 1 as 20-pair.sh leaves it: client r1 holds r2-e1, the hub holds r1-e1. */
static bool pr_fixture(struct pr_fx *fx, int64_t expires_in_s)
{
    memset(fx, 0, sizeof(*fx));
    fx->listener = -1;
    if (!test_mkdtemp(fx->root, sizeof(fx->root), "pair-renew")) return false;
    snprintf(fx->cs, sizeof(fx->cs), "%s/cs", fx->root); snprintf(fx->hs, sizeof(fx->hs), "%s/hs", fx->root);
    snprintf(fx->hc, sizeof(fx->hc), "%s/hc", fx->root); snprintf(fx->ev, sizeof(fx->ev), "%s/ev", fx->root);
    snprintf(fx->slot, sizeof(fx->slot), "%s/slot-z23", fx->root);
    snprintf(fx->c_dir, sizeof(fx->c_dir), "%s/r2-e1", fx->cs); snprintf(fx->h_dir, sizeof(fx->h_dir), "%s/r1-e1", fx->hs);
    snprintf(fx->c_profile, sizeof(fx->c_profile), "%s/profile", fx->c_dir);
    snprintf(fx->h_profile, sizeof(fx->h_profile), "%s/profile", fx->h_dir);
    snprintf(fx->env, sizeof(fx->env), "%s/tunnel-receiver-r1.env", fx->hc);
    if (mkdir(fx->cs, 0700) || mkdir(fx->hs, 0700) || mkdir(fx->hc, 0700) || mkdir(fx->ev, 0700) ||
        mkdir(fx->c_dir, 0700) || mkdir(fx->h_dir, 0700) || !pr_target(fx)) return false;
    struct device_identity ci = {0}, hi = {0};
    struct device_identity_publication_report report;
    uint64_t now = (uint64_t)(clock_now_wall_ms() / 1000);
    struct device_pairing_store cstore, hstore;
    uint8_t croot[32], hroot[32];
    bool ok = fx->thread_on && device_identity_open(&ci, fx->c_profile, true, &report).ok &&
        device_identity_open(&hi, fx->h_profile, true, &report).ok &&
        pr_grant(&ci, &hi, 0, fx->target_port, now, now + (uint64_t)expires_in_s, &cstore, croot) &&
        pr_grant(&hi, &ci, fx->target_port, 0, now, now + (uint64_t)expires_in_s, &hstore, hroot) &&
        pr_route_files(fx, 1, ci.public_key, hi.public_key, croot, hroot);
    device_identity_close(&ci); device_identity_close(&hi);
    char text[1400];
    snprintf(text, sizeof(text), "# z23 tunnel receiver for client r1, epoch 1\nZ23_TUNNEL_RECEIVER_INPUT=%s/receiver.json\n", fx->h_dir);
    return ok && pr_write(fx->env, text, 0600);
}
static void pr_close(struct pr_fx *fx)
{
    atomic_store(&fx->stop, true);
    if (fx->thread_on) pthread_join(fx->thread, NULL);
    if (fx->listener >= 0) close(fx->listener);
    if (fx->root[0]) test_rm_rf(fx->root);
}

static bool pr_input(const struct pr_fx *fx, struct json_value *in, const char *plan_id, bool confirm, bool fault)
{
    json_set_object(in);
    bool ok = json_push_kv_str(in, "state_dir", fx->cs) && json_push_kv_str(in, "hub_state_dir", fx->hs) &&
        json_push_kv_str(in, "hub_config_dir", fx->hc) && json_push_kv_str(in, "peer", "r2");
    if (plan_id) ok = ok && json_push_kv_str(in, "plan_id", plan_id);
    if (confirm) ok = ok && json_push_kv_bool(in, "confirm", true);
    if (fault) ok = ok && json_push_kv_bool(in, "test_smoke_fault", true);
    return ok;
}
static bool pr_plan(const struct pr_fx *fx, const char *extra_key, int64_t extra, struct zcl_command_reply *reply)
{
    struct json_value in = {0};
    bool ok = pr_input(fx, &in, NULL, false, false) && (!extra_key || json_push_kv_int(&in, extra_key, extra)) &&
        pr_call("ops.mesh.device.pair.renew", &in, reply);
    json_free(&in);
    return ok;
}
static bool pr_confirm(const struct pr_fx *fx, const char *plan_id, bool fault, struct zcl_command_reply *reply)
{
    struct json_value in = {0};
    bool ok = pr_input(fx, &in, plan_id, true, fault) && pr_call("ops.mesh.device.pair.renew", &in, reply);
    json_free(&in);
    return ok;
}
static bool pr_bool(const struct zcl_command_reply *r, const char *key, bool want)
{
    const struct json_value *v = json_get(&r->data, key);
    return v && v->type == JSON_BOOL && json_get_bool(v) == want;
}

/* The grant a profile holds for its peer: revoked_at, or UINT64_MAX when unreadable. */
static uint64_t pr_revoked(const char *profile, const char *peer_hex)
{
    struct device_identity id = {0};
    struct device_identity_publication_report report;
    struct device_pairing_store store;
    struct db_device_pairing row;
    uint8_t peer[32], root[32];
    if (!zcl_hex_decode(peer_hex, peer, 32) || !device_identity_open(&id, profile, false, &report).ok) return UINT64_MAX;
    uint64_t value = UINT64_MAX;
    if (device_identity_pair_store(&id, peer, &store).ok && db_device_pairing_inspect(&store, peer, &row, root))
        value = row.revoked_at;
    device_identity_close(&id);
    return value;
}
static bool pr_json_file(const char *path, struct json_value *out)
{
    char text[4096];
    return pr_read(path, text, sizeof(text)) && json_read(out, text, strlen(text));
}
/* Both sides of an epoch: revoked_at of client grant and hub grant, UINT64_MAX when unreadable. */
static bool pr_epoch_revoked(const struct pr_fx *fx, unsigned epoch, uint64_t *client, uint64_t *hub)
{
    char path[1400];
    struct json_value cj = {0}, hj = {0};
    snprintf(path, sizeof(path), "%s/r2-e%u/client.json", fx->cs, epoch);
    bool have_client = pr_json_file(path, &cj);
    snprintf(path, sizeof(path), "%s/r1-e%u/receiver.json", fx->hs, epoch);
    bool have_hub = pr_json_file(path, &hj);
    *client = *hub = UINT64_MAX;
    if (have_client) {
        snprintf(path, sizeof(path), "%s/r2-e%u/profile", fx->cs, epoch);
        *client = pr_revoked(path, json_get_str(json_get(&cj, "peer_key")));
    }
    if (have_hub) {
        snprintf(path, sizeof(path), "%s/r1-e%u/profile", fx->hs, epoch);
        *hub = pr_revoked(path, json_get_str(json_get(&hj, "peer_key")));
    }
    json_free(&cj); json_free(&hj);
    return have_client && have_hub;
}

static int pr_plan_threshold(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: plan reports renew_due on both sides of the threshold and mutates nothing") {
        struct pr_fx due, later;
        ASSERT(pr_fixture(&due, 86400));
        ASSERT(pr_fixture(&later, 10 * 86400));
        struct zcl_command_reply r = {0};
        struct json_value defaults = {0}; json_set_object(&defaults);
        ASSERT(json_push_kv_str(&defaults, "state_dir", due.cs));
        ASSERT(json_push_kv_str(&defaults, "hub_state_dir", due.hs));
        ASSERT(json_push_kv_str(&defaults, "hub_config_dir", due.hc));
        ASSERT(pr_call("ops.mesh.device.pair.renew", &defaults, &r));
        ASSERT(pr_passed(&r)); ASSERT_STR_EQ(pr_str(&r, "peer"), "r2");
        zcl_command_reply_free(&r); json_free(&defaults);
        json_set_object(&defaults); ASSERT(json_push_kv_str(&defaults, "peer", ""));
        ASSERT(pr_call("ops.mesh.device.pair.renew", &defaults, &r));
        ASSERT(pr_code(&r, "RENEW_INPUT_REFUSED"));
        zcl_command_reply_free(&r); json_free(&defaults);
        ASSERT(pr_plan(&due, NULL, 0, &r)); ASSERT(pr_passed(&r));
        ASSERT(pr_bool(&r, "renew_due", true)); ASSERT(pr_bool(&r, "committed", false));
        ASSERT_EQ(strlen(pr_str(&r, "plan_id")), 64u);
        ASSERT_EQ(json_get_int(json_get(&r.data, "current_epoch")), 1);
        ASSERT_EQ(json_get_int(json_get(&r.data, "next_epoch")), 2);
        ASSERT(!r.error.mutated);
        char path[1400];
        snprintf(path, sizeof(path), "%s/r2-e2", due.cs); ASSERT(!pr_exists(path));
        snprintf(path, sizeof(path), "%s/r1-e2", due.hs); ASSERT(!pr_exists(path));
        zcl_command_reply_free(&r);
        ASSERT(pr_plan(&later, NULL, 0, &r)); ASSERT(pr_passed(&r)); ASSERT(pr_bool(&r, "renew_due", false));
        zcl_command_reply_free(&r);
        ASSERT(pr_plan(&later, "renew_before_s", 11 * 86400, &r)); ASSERT(pr_passed(&r)); ASSERT(pr_bool(&r, "renew_due", true));
        zcl_command_reply_free(&r);
        /* A confirm on a pairing that is not due refuses with a typed code, even with its own plan_id. */
        ASSERT(pr_plan(&later, NULL, 0, &r));
        char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        ASSERT(pr_confirm(&later, id, false, &r)); ASSERT(pr_code(&r, "RENEW_NOT_DUE"));
        zcl_command_reply_free(&r);
        pr_close(&due); pr_close(&later);
    } TEST_END
    return failures;
}

static int pr_confirm_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: confirm creates epoch N+1, smoke passes and only then N is retired") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        struct zcl_command_reply r = {0};
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_passed(&r));
        char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        ASSERT(pr_confirm(&fx, id, false, &r));
        ASSERT(pr_passed(&r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "epoch")), 2);
        ASSERT(pr_bool(&r, "smoke_passed", true)); ASSERT(pr_bool(&r, "previous_retired", true));
        ASSERT_EQ(strlen(pr_str(&r, "psk_fingerprint")), 16u);
        const struct json_value *ops = json_get(&r.data, "operator_steps");
        ASSERT(ops && json_size(ops) == 2);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(ops, 0), "kind")), "operator_step");
        ASSERT_STR_EQ(json_get_str(json_get(json_at(ops, 0), "action")), "restart_hub_receiver_unit");
        zcl_command_reply_free(&r);
        uint64_t c1, h1, c2, h2;
        ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT(pr_epoch_revoked(&fx, 2, &c2, &h2));
        ASSERT(c1 != 0 && c1 != UINT64_MAX); ASSERT(h1 != 0 && h1 != UINT64_MAX);
        ASSERT_EQ(c2, 0u); ASSERT_EQ(h2, 0u);
        char path[1400];
        snprintf(path, sizeof(path), "%s/secret/psk", fx.c_dir); ASSERT(!pr_exists(path));
        snprintf(path, sizeof(path), "%s/r2-e2/secret/psk", fx.cs); ASSERT(!pr_exists(path));
        struct stat st;
        snprintf(path, sizeof(path), "%s/r2-e2/client.json", fx.cs); ASSERT(stat(path, &st) == 0); ASSERT_EQ(st.st_mode & 0777, 0600u);
        snprintf(path, sizeof(path), "%s/r1-e2/receiver.json", fx.hs); ASSERT(stat(path, &st) == 0); ASSERT_EQ(st.st_mode & 0777, 0600u);
        char env[1400]; ASSERT(pr_read(fx.env, env, sizeof(env)));
        snprintf(path, sizeof(path), "%s/r1-e2/receiver.json", fx.hs); ASSERT(strstr(env, path));
        /* The new pairing is now the current one and is no longer due. */
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_passed(&r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "current_epoch")), 2); ASSERT(pr_bool(&r, "renew_due", false));
        zcl_command_reply_free(&r);
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_smoke_failure(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: an injected smoke failure leaves epoch N in force with a typed code") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        char before[1400], after[1400];
        ASSERT(pr_read(fx.env, before, sizeof(before)));
        struct zcl_command_reply r = {0};
        ASSERT(pr_plan(&fx, NULL, 0, &r)); char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        ASSERT(pr_confirm(&fx, id, true, &r));
        ASSERT(pr_code(&r, "RENEW_SMOKE_FAILED")); ASSERT(r.error.mutated);
        zcl_command_reply_free(&r);
        uint64_t c1, h1;
        ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT_EQ(c1, 0u); ASSERT_EQ(h1, 0u);
        char path[1400];
        snprintf(path, sizeof(path), "%s/r2-e2/client.json", fx.cs); ASSERT(!pr_exists(path));
        snprintf(path, sizeof(path), "%s/r2-e2/burned", fx.cs); ASSERT(pr_exists(path));
        snprintf(path, sizeof(path), "%s/r2-e2/secret/psk", fx.cs); ASSERT(!pr_exists(path));
        ASSERT(pr_read(fx.env, after, sizeof(after))); ASSERT_STR_EQ(before, after);
        /* The burned epoch is never reused: the next plan counts past it and N is still current. */
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_passed(&r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "current_epoch")), 1); ASSERT_EQ(json_get_int(json_get(&r.data, "next_epoch")), 3);
        zcl_command_reply_free(&r);
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int g_saved_stderr = -1;
static bool pr_capture_begin(const char *path)
{
    fflush(stderr);
    g_saved_stderr = dup(2);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    bool ok = g_saved_stderr >= 0 && fd >= 0 && dup2(fd, 2) == 2;
    if (fd >= 0) close(fd);
    return ok;
}
static void pr_capture_end(void)
{
    fflush(stderr);
    if (g_saved_stderr >= 0) { (void)dup2(g_saved_stderr, 2); close(g_saved_stderr); g_saved_stderr = -1; }
}
static bool pr_find(const char *hay, size_t length, const void *needle, size_t n)
{
    for (size_t i = 0; i + n <= length; ++i) if (!memcmp(hay + i, needle, n)) return true;
    return false;
}
static bool pr_contains(const char *haystack, size_t length, const uint8_t secret[32])
{
    char hex[65];
    zcl_hex_encode(secret, 32, hex);
    bool found = pr_find(haystack, length, hex, 64) || pr_find(haystack, length, secret, 32);
    memory_cleanse(hex, sizeof(hex));
    return found;
}
static bool pr_file_clean(const char *path, const uint8_t secret[32])
{
    char text[8192];
    FILE *file = fopen(path, "rb");
    if (!file) return true;
    size_t got = fread(text, 1, sizeof(text), file);
    fclose(file);
    return !pr_contains(text, got, secret);
}

static int pr_no_secret_bytes(void)
{
    int failures = 0;
    uint8_t secret[32];
    TEST_CASE("pair_renew: no PSK bytes appear in the reply, the logs or the files it writes") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        struct zcl_command_reply r = {0};
        ASSERT(pr_plan(&fx, NULL, 0, &r)); char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        char log[1400]; snprintf(log, sizeof(log), "%s/stderr.log", fx.root);
        ASSERT(pr_capture_begin(log));
        bool called = pr_confirm(&fx, id, false, &r);
        pr_capture_end();
        ASSERT(called); ASSERT(pr_passed(&r));
        char wire[8192];
        size_t wrote = json_write(&r.data, wire, sizeof(wire));
        ASSERT(wrote > 0);
        char client_json[1400]; snprintf(client_json, sizeof(client_json), "%s/r2-e2/client.json", fx.cs);
        struct json_value cj = {0}; ASSERT(pr_json_file(client_json, &cj));
        char profile[1400]; snprintf(profile, sizeof(profile), "%s/r2-e2/profile", fx.cs);
        struct device_identity id_open = {0}; struct device_identity_publication_report report;
        struct device_pairing_store store; struct db_device_pairing row; uint8_t peer[32], root[32];
        ASSERT(zcl_hex_decode(json_get_str(json_get(&cj, "peer_key")), peer, 32));
        ASSERT(device_identity_open(&id_open, profile, false, &report).ok);
        ASSERT(device_identity_pair_store(&id_open, peer, &store).ok);
        ASSERT(db_device_pairing_inspect(&store, peer, &row, root));
        struct device_pairing_guard guard = {0}; struct device_pairing_psk_snapshot snap = {0};
        uint64_t now = (uint64_t)(clock_now_wall_ms() / 1000);
        ASSERT(device_pairing_psk_snapshot_acquire(&store, peer, root, now, DEVICE_PAIRING_HOST_OUTBOUND, fx.target_port, &guard, &snap));
        device_pairing_guard_release(&guard);
        memcpy(secret, snap.secret, 32);
        device_pairing_psk_snapshot_destroy(&snap); device_identity_close(&id_open);
        char err[8192]; ASSERT(pr_read(log, err, sizeof(err)));
        ASSERT(!pr_contains(wire, wrote, secret));
        ASSERT(!pr_contains(err, strlen(err), secret));
        ASSERT(!pr_contains(r.error.message, strlen(r.error.message), secret));
        char path[1400];
        snprintf(path, sizeof(path), "%s/r2-e2/client.json", fx.cs); ASSERT(pr_file_clean(path, secret));
        snprintf(path, sizeof(path), "%s/r1-e2/receiver.json", fx.hs); ASSERT(pr_file_clean(path, secret));
        ASSERT(pr_file_clean(fx.env, secret));
        snprintf(path, sizeof(path), "%s/renew-r1-r2-e2.receipt", fx.cs); ASSERT(pr_exists(path)); ASSERT(pr_file_clean(path, secret));
        json_free(&cj); zcl_command_reply_free(&r);
        pr_close(&fx);
    } TEST_END
    memory_cleanse(secret, sizeof(secret));
    return failures;
}

static int pr_plan_binding(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: a plan_id mismatch or stale evidence is refused and creates nothing") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        struct zcl_command_reply r = {0};
        ASSERT(pr_plan(&fx, NULL, 0, &r)); char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        char wrong[65]; snprintf(wrong, sizeof(wrong), "%s", id); wrong[0] = wrong[0] == '0' ? '1' : '0';
        ASSERT(pr_confirm(&fx, wrong, false, &r)); ASSERT(pr_code(&r, "RENEW_PLAN_MISMATCH")); ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        ASSERT(pr_confirm(&fx, NULL, false, &r)); ASSERT(pr_code(&r, "RENEW_PLAN_REQUIRED"));
        zcl_command_reply_free(&r);
        char path[1400];
        snprintf(path, sizeof(path), "%s/r2-e2", fx.cs); ASSERT(!pr_exists(path));
        snprintf(path, sizeof(path), "%s/r1-e2", fx.hs); ASSERT(!pr_exists(path));
        uint64_t c1, h1; ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT_EQ(c1, 0u); ASSERT_EQ(h1, 0u);
        /* Evidence whose slot digest is not the running slot binary is stale: plan says so, confirm refuses. */
        ASSERT(pr_write(fx.slot, "slot-bytes", 0755));
        char env_text[400];
        snprintf(env_text, sizeof(env_text), "SLOT_NAME=tunnel-0123456789ab\nSLOT_SHA256=%064d\nSLOT_COMMIT=0\n", 7);
        snprintf(path, sizeof(path), "%s/slot.env", fx.ev); ASSERT(pr_write(path, env_text, 0600));
        struct json_value in = {0};
        ASSERT(pr_input(&fx, &in, NULL, false, false)); ASSERT(json_push_kv_str(&in, "evidence_dir", fx.ev));
        ASSERT(json_push_kv_str(&in, "slot_bin", fx.slot));
        ASSERT(pr_call("ops.mesh.device.pair.renew", &in, &r)); ASSERT(pr_passed(&r)); ASSERT(pr_bool(&r, "evidence_current", false));
        snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r); json_free(&in);
        ASSERT(pr_input(&fx, &in, id, true, false)); ASSERT(json_push_kv_str(&in, "evidence_dir", fx.ev));
        ASSERT(json_push_kv_str(&in, "slot_bin", fx.slot));
        ASSERT(pr_call("ops.mesh.device.pair.renew", &in, &r)); ASSERT(pr_code(&r, "RENEW_EVIDENCE_STALE")); ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r); json_free(&in);
        snprintf(path, sizeof(path), "%s/r2-e2", fx.cs); ASSERT(!pr_exists(path));
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_refusals(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: a missing grant and a wrong epoch are refused and create nothing") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        struct zcl_command_reply r = {0};
        char path[1400];
        /* Wrong epoch: epoch 2 already exists on a side after the plan, so the plan no longer binds. */
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_passed(&r));
        char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        snprintf(path, sizeof(path), "%s/r2-e2", fx.cs); ASSERT(mkdir(path, 0700) == 0);
        ASSERT(pr_confirm(&fx, id, false, &r)); ASSERT(!pr_passed(&r)); ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_passed(&r));
        ASSERT_EQ(json_get_int(json_get(&r.data, "current_epoch")), 1); ASSERT_EQ(json_get_int(json_get(&r.data, "next_epoch")), 3);
        zcl_command_reply_free(&r);
        snprintf(path, sizeof(path), "%s/r1-e2", fx.hs); ASSERT(!pr_exists(path));
        uint64_t c1, h1; ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT_EQ(c1, 0u); ASSERT_EQ(h1, 0u);
        /* Missing grant: no readable client route for the peer. */
        snprintf(path, sizeof(path), "%s/client.json", fx.c_dir); ASSERT(unlink(path) == 0);
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_code(&r, "RENEW_NO_CURRENT_EPOCH")); ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        ASSERT(pr_confirm(&fx, id, false, &r)); ASSERT(pr_code(&r, "RENEW_NO_CURRENT_EPOCH")); ASSERT(!r.error.mutated);
        zcl_command_reply_free(&r);
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_status(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: status lists every pairing with expiry, state and PSK fingerprint only") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        struct json_value in = {0}; struct zcl_command_reply r = {0};
        ASSERT(pr_input(&fx, &in, NULL, false, false));
        ASSERT(pr_call("ops.mesh.device.pair.status", &in, &r)); ASSERT(pr_passed(&r));
        const struct json_value *list = json_get(&r.data, "pairings");
        ASSERT(list && list->type == JSON_ARR); ASSERT_EQ(list->num_children, 1u);
        const struct json_value *first = &list->children[0];
        ASSERT_EQ(json_get_int(json_get(first, "epoch")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(first, "state")), "active");
        ASSERT_EQ(strlen(json_get_str(json_get(first, "psk_fingerprint"))), 16u);
        ASSERT(json_get_int(json_get(first, "expires_at")) > 0);
        ASSERT(pr_bool(&r, "renew_due", true));
        zcl_command_reply_free(&r); json_free(&in);
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_bounds(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: an over-long peer is refused, and an oversized unit environment aborts with epoch N in force") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 86400));
        struct zcl_command_reply r = {0};
        struct json_value in = {0};
        char longpeer[201];
        memset(longpeer, 'a', sizeof(longpeer) - 1); longpeer[sizeof(longpeer) - 1] = 0;
        json_set_object(&in);
        ASSERT(json_push_kv_str(&in, "state_dir", fx.cs)); ASSERT(json_push_kv_str(&in, "hub_state_dir", fx.hs));
        ASSERT(json_push_kv_str(&in, "peer", longpeer));
        ASSERT(pr_call("ops.mesh.device.pair.renew", &in, &r));
        ASSERT(pr_code(&r, "RENEW_INPUT_REFUSED"));
        json_free(&in); zcl_command_reply_free(&r);
        /* A unit environment larger than the bounded copy cannot be restored faithfully: refuse before changing it. */
        char path[1400], big[5000];
        memset(big, '#', sizeof(big) - 1); big[sizeof(big) - 1] = 0;
        snprintf(path, sizeof(path), "%s/tunnel-receiver-r1.env", fx.hc);
        ASSERT(pr_write(path, big, 0600));
        ASSERT(pr_plan(&fx, NULL, 0, &r)); ASSERT(pr_passed(&r));
        char id[65]; snprintf(id, sizeof(id), "%s", pr_str(&r, "plan_id")); zcl_command_reply_free(&r);
        ASSERT(pr_confirm(&fx, id, false, &r));
        ASSERT(pr_code(&r, "RENEW_ACTIVATE_FAILED"));
        char back[5200];
        ASSERT(pr_read(path, back, sizeof(back))); ASSERT_EQ(strlen(back), sizeof(big) - 1);
        zcl_command_reply_free(&r);
        pr_close(&fx);
    } TEST_END
    return failures;
}

static void pr_rollover_sides(const struct pr_fx *fx, struct pair_epoch_rollover_side *client,
                              struct pair_epoch_rollover_side *receiver)
{
    *client = (struct pair_epoch_rollover_side){.state_dir = fx->cs, .peer = "r2", .role = PAIR_EPOCH_ROLLOVER_CLIENT};
    *receiver = (struct pair_epoch_rollover_side){.state_dir = fx->hs, .peer = "r1", .role = PAIR_EPOCH_ROLLOVER_RECEIVER};
}

static bool pr_rollover_absent(const struct pr_fx *fx)
{
    char path[1400];
    snprintf(path, sizeof(path), "%s/r2-e2", fx->cs);
    if (access(path, F_OK) == 0) return false;
    snprintf(path, sizeof(path), "%s/r1-e2", fx->hs);
    return access(path, F_OK) != 0;
}

static uint64_t pr_profile_expiry(const char *profile, const char *peer_hex)
{
    struct device_identity id = {0};
    struct device_identity_publication_report report;
    struct device_pairing_store store;
    struct db_device_pairing row;
    uint8_t peer[32], root[32];
    if (!zcl_hex_decode(peer_hex, peer, 32) || !device_identity_open(&id, profile, false, &report).ok) return 0;
    uint64_t value = 0;
    if (device_identity_pair_store(&id, peer, &store).ok && db_device_pairing_inspect(&store, peer, &row, root))
        value = row.expires_at;
    device_identity_close(&id);
    return value;
}

static uint64_t pr_receiver_expiry(const struct pr_fx *fx, unsigned epoch)
{
    char path[1400], profile[1400];
    struct json_value route = {0};
    snprintf(path, sizeof(path), "%s/r1-e%u/receiver.json", fx->hs, epoch);
    snprintf(profile, sizeof(profile), "%s/r1-e%u/profile", fx->hs, epoch);
    bool ok = pr_json_file(path, &route);
    uint64_t expiry = ok ? pr_profile_expiry(profile, json_get_str(json_get(&route, "peer_key"))) : 0;
    json_free(&route);
    return expiry;
}

static bool pr_smoke_epoch(const struct pr_fx *fx, unsigned epoch)
{
    char cp[1400], hp[1400], path[1400];
    struct json_value cj = {0}, hj = {0};
    struct pair_smoke_in in = {.target_port = fx->target_port, .budget_ms = 15000};
    struct pair_smoke_out out;
    snprintf(cp, sizeof(cp), "%s/r2-e%u/profile", fx->cs, epoch);
    snprintf(hp, sizeof(hp), "%s/r1-e%u/profile", fx->hs, epoch);
    snprintf(path, sizeof(path), "%s/r2-e%u/client.json", fx->cs, epoch);
    bool ok = pr_json_file(path, &cj);
    snprintf(path, sizeof(path), "%s/r1-e%u/receiver.json", fx->hs, epoch);
    ok = ok && pr_json_file(path, &hj) &&
        zcl_hex_decode(json_get_str(json_get(&cj, "peer_key")), in.hub_key, 32) &&
        zcl_hex_decode(json_get_str(json_get(&cj, "expected_root")), in.client_root, 32) &&
        zcl_hex_decode(json_get_str(json_get(&hj, "peer_key")), in.client_key, 32) &&
        zcl_hex_decode(json_get_str(json_get(&hj, "expected_root")), in.hub_root, 32);
    in.client_profile = cp;
    in.hub_profile = hp;
    if (ok) pair_smoke_run(&in, &out);
    json_free(&cj);
    json_free(&hj);
    return ok && out.passed;
}

static int pr_rollover_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: authenticated in-band rollover advances both peers and preserves the overlap") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 72 * 3600));
        struct pair_epoch_rollover_side a, b;
        pr_rollover_sides(&fx, &a, &b);
        uint64_t now = pair_now();
        uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES], wrong_ack[32];
        size_t length = 0;
        ASSERT(pair_epoch_rollover_issue(&a, now, 0, false, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_OK);
        ASSERT_EQ(length, sizeof(envelope));
        struct pair_epoch_rollover_result rb = {0}, ra = {0};
        ASSERT(pair_epoch_rollover_verify_apply(&b, now, envelope, length, &rb) == PAIR_ROLLOVER_OK);
        ASSERT(rb.applied && rb.receipt_written && rb.mutation_attempted);
        ASSERT_EQ(rb.epoch, 2u); ASSERT_EQ(rb.previous_epoch, 1u);
        ASSERT(rb.expires_at - now >= 120 * 3600);
        ASSERT(rb.overlap_until > now && rb.overlap_until <= now + PAIR_EPOCH_ROLLOVER_OVERLAP_S);
        ASSERT(pair_epoch_rollover_ack_verify(&a, now, envelope, length, rb.acknowledgement) == PAIR_ROLLOVER_OK);
        memcpy(wrong_ack, rb.acknowledgement, 32); wrong_ack[0] ^= 1;
        ASSERT(pair_epoch_rollover_ack_verify(&a, now, envelope, length, wrong_ack) == PAIR_ROLLOVER_AUTH);
        ASSERT(pair_epoch_rollover_verify_apply(&a, now, envelope, length, &ra) == PAIR_ROLLOVER_OK);
        ASSERT(ra.applied && ra.receipt_written && ra.expires_at == rb.expires_at);
        ASSERT(!strcmp(ra.psk_fingerprint, rb.psk_fingerprint));
        struct pair_epoch old, fresh;
        ASSERT(pair_epoch_load(fx.cs, "r2", 1, &old));
        ASSERT(pair_epoch_load(fx.cs, "r2", 2, &fresh));
        ASSERT(pair_epoch_state(&old, now) == PAIR_ACTIVE);
        ASSERT(pair_epoch_state(&fresh, now) == PAIR_ACTIVE);
        ASSERT(!pair_renew_due(&fresh, now, PAIR_EPOCH_ROLLOVER_OVERLAP_S));
        struct zcl_command_reply planned = {0};
        ASSERT(pr_plan(&fx, NULL, 0, &planned)); ASSERT(pr_passed(&planned));
        ASSERT_EQ(json_get_int(json_get(&planned.data, "current_epoch")), 2);
        ASSERT(pr_bool(&planned, "renew_due", false));
        zcl_command_reply_free(&planned);
        ASSERT(fresh.row.expires_at >= old.row.expires_at);
        ASSERT(pr_receiver_expiry(&fx, 1) == old.row.expires_at);
        ASSERT(pr_receiver_expiry(&fx, 2) == fresh.row.expires_at);
        uint64_t c1, h1, c2, h2;
        ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT(pr_epoch_revoked(&fx, 2, &c2, &h2));
        ASSERT(c1 == 0 && h1 == 0 && c2 == 0 && h2 == 0);
        struct zcl_objectives_options options = {.pair_state_dir = fx.cs, .now = (int64_t)now};
        struct zcl_objective_value ttl = zcl_objectives_measure(&options, "device_pair_ttl_h");
        ASSERT(ttl.measured); ASSERT(ttl.value >= 120);
        char path[1400];
        snprintf(path, sizeof(path), "%s/rollover-r1-r2-e2.receipt", fx.cs); ASSERT(pr_exists(path));
        snprintf(path, sizeof(path), "%s/rollover-r1-r1-e2.receipt", fx.hs); ASSERT(pr_exists(path));
        ASSERT(pr_smoke_epoch(&fx, 1));
        ASSERT(pr_smoke_epoch(&fx, 2));
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_rollover_burned_retry(void)
{
    int failures = 0;
    struct pr_fx fx = {0};
    TEST_CASE("pair_renew: only an installed successor suppresses the previous rollover ACK") {
        ASSERT(pr_fixture(&fx, 72 * 3600));
        struct pair_epoch_rollover_side a, b;
        pr_rollover_sides(&fx, &a, &b);
        uint64_t now = pair_now();
        uint8_t first[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES], next[sizeof(first)];
        size_t length = 0, next_length = 0;
        struct pair_epoch_rollover_result original, retry;
        ASSERT_EQ(pair_epoch_rollover_issue(&a, now, 0, false, first, sizeof(first), &length), PAIR_ROLLOVER_OK);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&a, now, first, length, &original), PAIR_ROLLOVER_OK);
        ASSERT_EQ(original.epoch, 2u);
        ASSERT_EQ(pair_epoch_rollover_issue(&a, now, 0, true, next, sizeof(next), &next_length), PAIR_ROLLOVER_OK);

        /* Both sides have an e3 directory, but only the receiver installs a route. */
        char path[1400];
        snprintf(path, sizeof(path), "%s/r2-e3", fx.cs);
        ASSERT(mkdir(path, 0700) == 0);
        snprintf(path, sizeof(path), "%s/r2-e3/burned", fx.cs);
        ASSERT(pr_write(path, "burned", 0600));
        ASSERT_EQ(pair_dir_max(fx.cs, "r2"), 3u);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&a, now, first, length, &retry), PAIR_ROLLOVER_REPLAY);
        ASSERT_EQ(retry.epoch, 2u);
        ASSERT(!retry.applied && !retry.mutation_attempted);
        ASSERT(!memcmp(retry.acknowledgement, original.acknowledgement, 32));
        ASSERT_EQ(pair_epoch_rollover_ack_verify(&b, now, first, length, retry.acknowledgement), PAIR_ROLLOVER_OK);

        ASSERT_EQ(pair_epoch_rollover_verify_apply(&b, now, first, length, &original), PAIR_ROLLOVER_OK);
        ASSERT_EQ(pair_epoch_rollover_ack_commit(&b, now, first, length, retry.acknowledgement), PAIR_ROLLOVER_OK);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&b, now, next, next_length, &retry), PAIR_ROLLOVER_OK);
        ASSERT_EQ(retry.epoch, 3u);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&b, now, first, length, &retry), PAIR_ROLLOVER_REPLAY);
        ASSERT(!retry.applied && !retry.mutation_attempted);
        ASSERT(!memcmp(retry.acknowledgement, (uint8_t[32]){0}, 32));
    } TEST_END
    pr_close(&fx);
    return failures;
}

static int pr_rollover_full_history(void)
{
    int failures = 0;
    struct pr_fx fx = {0};
    TEST_CASE("pair_renew: recover the latest ACK past a full route list and a burned successor") {
        ASSERT(pr_fixture(&fx, 72 * 3600));
        struct pair_epoch_rollover_side a, b;
        pr_rollover_sides(&fx, &a, &b);
        uint64_t now = pair_now();
        uint8_t wire[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES];
        size_t length = 0;
        struct pair_epoch_rollover_result original, retry;
        const unsigned latest = PAIR_EPOCH_LIST_MAX + 1u;
        uint8_t older[sizeof(wire)];
        size_t older_length = 0;
        for (unsigned epoch = 2; epoch <= latest; ++epoch) {
            ASSERT_EQ(pair_epoch_rollover_issue(&a, now, 0, true, wire, sizeof(wire), &length), PAIR_ROLLOVER_OK);
            ASSERT_EQ(pair_epoch_rollover_verify_apply(&a, now, wire, length, &original), PAIR_ROLLOVER_OK);
            ASSERT_EQ(original.epoch, epoch);
            if (epoch == latest) break;
            if (epoch == latest - 1) {
                memcpy(older, wire, length);
                older_length = length;
            }
            struct pair_epoch_rollover_result peer;
            ASSERT_EQ(pair_epoch_rollover_verify_apply(&b, now, wire, length, &peer), PAIR_ROLLOVER_OK);
            ASSERT_EQ(pair_epoch_rollover_ack_commit(&a, now, wire, length, peer.acknowledgement), PAIR_ROLLOVER_OK);
            ASSERT_EQ(pair_epoch_rollover_ack_commit(&b, now, wire, length, original.acknowledgement), PAIR_ROLLOVER_OK);
        }
        ASSERT(memcmp(original.acknowledgement, (uint8_t[32]){0}, 32));
        char path[1400];
        snprintf(path, sizeof(path), "%s/r2-e%u", fx.cs, latest + 1);
        ASSERT(mkdir(path, 0700) == 0);
        snprintf(path, sizeof(path), "%s/r2-e%u/burned", fx.cs, latest + 1);
        ASSERT(pr_write(path, "burned", 0600));
        /* Force ENOTDIR even as root while older ACKs remain available. */
        char saved[1400];
        snprintf(path, sizeof(path), "%s/r2-e%u", fx.cs, latest);
        snprintf(saved, sizeof(saved), "%s/.saved-latest", fx.cs);
        ASSERT(rename(path, saved) == 0);
        ASSERT(pr_write(path, "blocked", 0600));
        enum pair_epoch_rollover_status status = pair_epoch_rollover_recover(&a, now, &retry);
        struct pair_epoch_rollover_result blocked;
        enum pair_epoch_rollover_status verify =
            pair_epoch_rollover_verify_apply(&a, now, older, older_length, &blocked);
        ASSERT(unlink(path) == 0);
        ASSERT(rename(saved, path) == 0);
        ASSERT_EQ(verify, PAIR_ROLLOVER_STATE);
        ASSERT_EQ(blocked.epoch, 0u);
        ASSERT(!blocked.applied && !blocked.mutation_attempted);
        ASSERT(!memcmp(blocked.acknowledgement, (uint8_t[32]){0}, 32));
        ASSERT_EQ(status, PAIR_ROLLOVER_STATE);
        ASSERT_EQ(retry.epoch, 0u);
        ASSERT(!retry.mutation_attempted);
        ASSERT_EQ(pair_epoch_rollover_recover(&a, now, &retry), PAIR_ROLLOVER_REPLAY);
        ASSERT_EQ(retry.epoch, latest);
        ASSERT(!retry.applied && !retry.mutation_attempted);
        ASSERT(!memcmp(retry.acknowledgement, original.acknowledgement, 32));
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&a, now, wire, length, &retry), PAIR_ROLLOVER_REPLAY);
        ASSERT_EQ(retry.epoch, latest);
        ASSERT(!memcmp(retry.acknowledgement, original.acknowledgement, 32));
    } TEST_END
    pr_close(&fx);
    return failures;
}

static int pr_rollover_not_due(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: rollover uses the 96 hour threshold and never decreases expiry") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 10 * 86400));
        struct pair_epoch_rollover_side a, b;
        pr_rollover_sides(&fx, &a, &b);
        uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES];
        size_t length = 1;
        uint64_t now = pair_now();
        ASSERT(pair_epoch_rollover_issue(&a, now, 0, false, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_NOT_DUE);
        ASSERT_EQ(length, 0u); ASSERT(pr_rollover_absent(&fx));
        ASSERT(pair_epoch_rollover_issue(&a, now, 119 * 3600, true, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_INPUT);
        ASSERT(pair_epoch_rollover_issue(&a, now, 0, true, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_OK);
        struct pair_epoch current;
        ASSERT(pair_epoch_load(fx.cs, "r2", 1, &current));
        ASSERT(zcl_read_u64_le(envelope + 328) >= current.row.expires_at);
        ASSERT(pr_rollover_absent(&fx));
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_rollover_refusals(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: forged truncated wrong-peer replayed and downgraded envelopes refuse without mutation") {
        struct pr_fx fx, other;
        ASSERT(pr_fixture(&fx, 72 * 3600)); ASSERT(pr_fixture(&other, 72 * 3600));
        struct pair_epoch_rollover_side a, b, wrong_a, wrong_b;
        pr_rollover_sides(&fx, &a, &b); pr_rollover_sides(&other, &wrong_a, &wrong_b);
        uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES], changed[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES];
        size_t length = 0;
        uint64_t now = pair_now();
        ASSERT(pair_epoch_rollover_issue(&a, now, 0, false, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_OK);
        struct pair_epoch_rollover_result result = {0};
        memcpy(changed, envelope, length); changed[length - 1] ^= 1;
        ASSERT(pair_epoch_rollover_verify_apply(&b, now, changed, length, &result) == PAIR_ROLLOVER_AUTH);
        ASSERT(!result.mutation_attempted && !result.applied); ASSERT(pr_rollover_absent(&fx));
        ASSERT(pair_epoch_rollover_verify_apply(&b, now, envelope, length - 1, &result) == PAIR_ROLLOVER_FORMAT);
        ASSERT(!result.mutation_attempted); ASSERT(pr_rollover_absent(&fx));
        ASSERT(pair_epoch_rollover_verify_apply(&wrong_b, now, envelope, length, &result) == PAIR_ROLLOVER_PEER);
        ASSERT(!result.mutation_attempted); ASSERT(pr_rollover_absent(&other));
        ASSERT(pair_epoch_rollover_verify_apply(&b, now, envelope, length, &result) == PAIR_ROLLOVER_OK);
        ASSERT(result.applied);
        ASSERT(pair_epoch_rollover_verify_apply(&b, now, envelope, length, &result) == PAIR_ROLLOVER_REPLAY);
        ASSERT(!result.mutation_attempted && !result.applied);
        memcpy(changed, envelope, length);
        changed[300] = 1; changed[301] = changed[302] = changed[303] = 0;
        ASSERT(pair_epoch_rollover_verify_apply(&b, now, changed, length, &result) == PAIR_ROLLOVER_FORMAT);
        ASSERT(!result.mutation_attempted);
        uint64_t c1, h1;
        ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT(c1 == 0 && h1 == 0);
        ASSERT(pr_receiver_expiry(&fx, 2) > now);
        pr_close(&other); pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_rollover_expired(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: an expired current epoch refuses rollover before any mutation") {
        struct pr_fx fx;
        ASSERT(pr_fixture(&fx, 3600));
        struct pair_epoch_rollover_side a, b;
        pr_rollover_sides(&fx, &a, &b);
        uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES];
        size_t length = 0;
        uint64_t now = pair_now();
        ASSERT(pair_epoch_rollover_issue(&a, now, 0, false, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_OK);
        struct pair_epoch_rollover_result result = {0};
        ASSERT(pair_epoch_rollover_verify_apply(&b, now + 3601, envelope, length, &result) == PAIR_ROLLOVER_EXPIRED);
        ASSERT(!result.mutation_attempted && !result.applied); ASSERT(pr_rollover_absent(&fx));
        uint64_t c1, h1;
        ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT(c1 == 0 && h1 == 0);
        pr_close(&fx);
    } TEST_END
    return failures;
}

static int pr_committed_restart(void)
{
    int failures = 0;
    struct pr_fx fx = {0};
    uint8_t wire[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES];
    char text[sizeof(wire) * 2 + 1];
    TEST_CASE("pair_renew: committed stage binds the transaction and recovers after peer advance") {
        ASSERT(pr_fixture(&fx, 72 * 3600));
        struct pair_epoch_rollover_side a, b;
        pr_rollover_sides(&fx, &a, &b);
        uint64_t now = pair_now();
        size_t length = 0;
        struct pair_epoch_rollover_result peer, local;
        ASSERT_EQ(pair_epoch_rollover_issue(&a, now, 0, false, wire, sizeof(wire), &length), PAIR_ROLLOVER_OK);
        zcl_write_u32_le(wire + 300, UINT32_MAX);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&b, now, wire, length, &peer), PAIR_ROLLOVER_FORMAT);
        ASSERT(!peer.mutation_attempted);
        zcl_write_u32_le(wire + 300, 2);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&b, now, wire, length, &peer), PAIR_ROLLOVER_OK);
        device_pairing_test_interrupt(11);
        ASSERT_EQ(pair_epoch_rollover_verify_apply(&a, now, wire, length, &local), PAIR_ROLLOVER_PUBLICATION);
        device_pairing_test_interrupt(0);
        ASSERT(local.staging_dir[0]);
        char path[PAIR_PATH_MAX + 32];
        snprintf(path, sizeof(path), "%s/rollover.envelope", local.staging_dir);
        wire[264] ^= 1;
        zcl_hex_encode(wire, length, text);
        ASSERT(pr_write(path, text, 0600));
        ASSERT_EQ(pair_epoch_rollover_recover(&a, now, &local), PAIR_ROLLOVER_PUBLICATION);
        ASSERT(!local.applied && !local.receipt_written);
        ASSERT(!memcmp(local.acknowledgement, (uint8_t[32]){0}, 32));
        wire[264] ^= 1;
        zcl_hex_encode(wire, length, text);
        ASSERT(pr_write(path, text, 0600));
        now += PAIR_EPOCH_ROLLOVER_TRANSACTION_S + 1;
        ASSERT_EQ(pair_epoch_rollover_recover(&a, now, &local), PAIR_ROLLOVER_OK);
        ASSERT(local.applied && local.receipt_written);
        ASSERT_EQ(local.epoch, 2u); ASSERT(!strcmp(local.psk_fingerprint, peer.psk_fingerprint));
        ASSERT(!pr_exists(path)); ASSERT(pr_smoke_epoch(&fx, 2));
        ASSERT_EQ(pair_epoch_rollover_recover(&a, now, &local), PAIR_ROLLOVER_REPLAY);
        ASSERT(!local.applied); ASSERT_EQ(local.epoch, 2u);
    } TEST_END
    device_pairing_test_interrupt(0);
    memory_cleanse(wire, sizeof(wire)); memory_cleanse(text, sizeof(text));
    pr_close(&fx);
    return failures;
}

static int pr_rollover_interruptions(void)
{
    int failures = 0;
    TEST_CASE("pair_renew: interrupted rotation stays staged and never displaces epoch N") {
        for (unsigned stage = 1; stage <= 7; ++stage) {
            struct pr_fx fx;
            ASSERT(pr_fixture(&fx, 72 * 3600));
            struct pair_epoch_rollover_side a, b;
            pr_rollover_sides(&fx, &a, &b);
            uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES];
            size_t length = 0;
            uint64_t now = pair_now();
            ASSERT(pair_epoch_rollover_issue(&a, now, 0, false, envelope, sizeof(envelope), &length) == PAIR_ROLLOVER_OK);
            struct pair_epoch_rollover_result result = {0};
            device_pairing_test_interrupt(stage);
            ASSERT(pair_epoch_rollover_verify_apply(&b, now, envelope, length, &result) == PAIR_ROLLOVER_PUBLICATION);
            device_pairing_test_interrupt(0);
            ASSERT(result.mutation_attempted && !result.applied);
            ASSERT(result.staging_dir[0] && pr_exists(result.staging_dir));
            ASSERT(pr_rollover_absent(&fx));
            uint64_t c1, h1;
            ASSERT(pr_epoch_revoked(&fx, 1, &c1, &h1)); ASSERT(c1 == 0 && h1 == 0);
            pr_close(&fx);
        }
    } TEST_END
    device_pairing_test_interrupt(0);
    return failures;
}

#endif

#if defined(__linux__) || defined(__APPLE__)
static bool pr_status_default_home(void)
{
    char root[1024]; const char *home = getenv("HOME");
    char *saved = home ? strdup(home) : NULL;
    if (home && !saved) return false;
    if (!test_mkdtemp(root, sizeof(root), "pair-status-home")) { free(saved); return false; }
    struct json_value in = {0}; struct zcl_command_reply r = {0}; json_set_object(&in);
    bool ok = setenv("HOME", root, 1) == 0 && pr_call("ops.mesh.device.pair.status", &in, &r) &&
              pr_passed(&r) && strcmp(pr_str(&r, "peer"), "r2") == 0 &&
              json_get_int(json_get(&r.data, "renew_before_s")) == 259200;
    bool restored = saved ? setenv("HOME", saved, 1) == 0 : unsetenv("HOME") == 0;
    zcl_command_reply_free(&r); json_free(&in); free(saved); test_rm_rf(root);
    return ok && restored;
}

static bool pr_status_input_check(const char *key, bool integer, const char *value, bool expected)
{
    struct json_value in = {0}; struct zcl_command_reply r = {0}; json_set_object(&in);
    char root[1024];
    if (!test_mkdtemp(root, sizeof(root), "pair-status-input")) { json_free(&in); return false; }
    bool ok = integer ? json_push_kv_int(&in, key, 3600) : json_push_kv_str(&in, key, value);
    if (strcmp(key, "state_dir") != 0) ok = ok && json_push_kv_str(&in, "state_dir", root);
    ok = ok && pr_call("ops.mesh.device.pair.status", &in, &r) &&
         (expected ? pr_passed(&r) : pr_code(&r, "PAIR_STATUS_INPUT_REFUSED"));
    zcl_command_reply_free(&r); json_free(&in); test_rm_rf(root); return ok;
}

static bool pr_bound_registry(const char *path, const char *key, int64_t lo, int64_t hi)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    struct zcl_command_input_descriptor desc = {0};
    if (!spec || !zcl_command_registry_input_descriptor(spec, key, &desc) ||
        desc.type != JSON_INT || desc.minimum != lo || desc.maximum != hi) return false;
    const int64_t values[] = {lo - 1, lo, lo + 1, hi, hi + 1};
    for (size_t j = 0; j < 5; ++j) {
        struct json_value in = {0}; json_set_object(&in);
        bool ok = json_push_kv_int(&in, key, values[j]) &&
                  zcl_command_registry_input_validate(spec, &in, NULL, 0) == (j > 0 && j < 4);
        json_free(&in); if (!ok) return false;
    }
    struct json_value in = {0}; json_set_object(&in);
    bool ok = json_push_kv_str(&in, key, "1") &&
              !zcl_command_registry_input_validate(spec, &in, NULL, 0);
    json_free(&in); return ok;
}

static int pr_status_contract(void)
{
    int failures = 0;
    TEST_CASE("pair status defaults and invalid inputs") {
        ASSERT(pr_status_default_home());
        ASSERT(pr_status_input_check("state_dir", false, "", false));
        ASSERT(pr_status_input_check("state_dir", true, NULL, false));
        ASSERT(pr_status_input_check("peer", false, "BAD/peer", false));
        ASSERT(pr_status_input_check("renew_before_s", true, NULL, true));
    } TEST_END
    return failures;
}

static int pr_registry_contract(void)
{
    int failures = 0;
    TEST_CASE("pair renewal window registry bounds") {
        ASSERT(pr_bound_registry("ops.mesh.device.pair.status", "renew_before_s", 3600, 2592000));
        ASSERT(pr_bound_registry("ops.mesh.device.pair.renew", "renew_before_s", 3600, 2592000));
        ASSERT(pr_bound_registry("ops.mesh.device.pair.renew", "grant_days", 1, 30));
    } TEST_END
    return failures;
}


#endif

int test_pair_renew(void)
{
    int failures = 0;
#if defined(__linux__) || defined(__APPLE__)
    failures += pr_status_contract();
    failures += pr_registry_contract();
#endif
#if defined(__linux__)
    failures += pr_plan_threshold();
    failures += pr_confirm_roundtrip();
    failures += pr_smoke_failure();
    failures += pr_no_secret_bytes();
    failures += pr_plan_binding();
    failures += pr_refusals();
    failures += pr_status();
    failures += pr_bounds();
    failures += pr_rollover_roundtrip();
    failures += pr_rollover_burned_retry();
    failures += pr_rollover_full_history();
    failures += pr_rollover_not_due();
    failures += pr_rollover_refusals();
    failures += pr_rollover_expired();
    failures += pr_rollover_interruptions();
    failures += pr_committed_restart();
#endif
    return failures;
}

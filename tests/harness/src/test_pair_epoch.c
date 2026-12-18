/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: ops.mesh.device.pair.export / .import: deterministic sha256-stable
 * epoch archives, cross-host client.json directory rewrite, owner-only modes,
 * typed refusals (dest exists, sha mismatch, epoch exists), binary round trip. */
#include "test/test_core.h"
#include "command/native_command.h"
#include "command/native_pair_common.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "services/device_identity.h"
#include "models/device_pairing.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
static bool pe_call(const char *path, const struct json_value *input, struct zcl_command_reply *reply)
{
    zcl_command_reply_init(reply, NULL);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    if (!spec || !spec->handler) return false;
    reply->data_schema = spec->output_schema ? spec->output_schema : reply->data_schema;
    struct zcl_command_request request = {.spec = spec, .input = input};
    spec->handler(&request, reply);
    return true;
}
static bool pe_passed(const struct zcl_command_reply *r) { return r->status == ZCL_COMMAND_STATUS_PASSED; }
static bool pe_code(const struct zcl_command_reply *r, const char *code)
{
    return r->status == ZCL_COMMAND_STATUS_FAILED && !strcmp(r->error.code, code);
}
static const char *pe_str(const struct zcl_command_reply *r, const char *key) { return json_get_str(json_get(&r->data, key)); }
static int64_t pe_int(const struct zcl_command_reply *r, const char *key)
{
    const struct json_value *v = json_get(&r->data, key);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}
static bool pe_mode_is(const char *path, mode_t want)
{
    struct stat info;
    return stat(path, &info) == 0 && (info.st_mode & 07777) == want;
}
static bool pe_read_text(const char *path, char *out, size_t cap)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t got = fread(out, 1, cap - 1, file);
    fclose(file);
    out[got] = 0;
    return true;
}
static bool pe_bytes_are(const char *path, const uint8_t *want, size_t len)
{
    uint8_t got[64];
    if (len > sizeof(got)) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t got_len;
    do got_len = read(fd, got, sizeof(got)); while (got_len < 0 && errno == EINTR);
    close(fd);
    return (size_t)got_len == len && !memcmp(got, want, len);
}
static bool pe_file_sha256(const char *path, char hex[65])
{
    struct sha256_ctx ctx;
    uint8_t block[4096], digest[SHA256_OUTPUT_SIZE];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    sha256_init(&ctx);
    for (;;) {
        ssize_t got;
        do got = read(fd, block, sizeof(block)); while (got < 0 && errno == EINTR);
        if (got <= 0) break;
        sha256_write(&ctx, block, (size_t)got);
    }
    close(fd);
    sha256_finalize(&ctx, digest);
    zcl_hex_encode(digest, SHA256_OUTPUT_SIZE, hex);
    return true;
}

/* ── fixture: epoch 3 for peer r2 as 20-pair.sh leaves a client epoch ── */

struct pe_fx {
    char root[1024], state[1100], dest[1100], dir[1300], profile[1400];
};

static const uint8_t pe_blob[] = {0x00, 0xff, 0x01, '\n', 0x7f, 0x80, 0xfe, 'z'};

static bool pe_write(const char *path, const void *bytes, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    bool ok = len == 0 || write(fd, bytes, len) == (ssize_t)len;
    return close(fd) == 0 && ok && chmod(path, 0600) == 0;
}

static bool pe_grant(struct device_identity *own, struct device_identity *peer, uint64_t now, uint64_t expires,
                     struct device_pairing_store *store, uint8_t root[32])
{
    struct db_device_pairing row = {.capabilities = DEVICE_PAIRING_CAP_HOST_FORWARD, .paired_at = now - 1, .expires_at = expires};
    if (!device_identity_pair_store(own, peer->public_key, store).ok) return false;
    memcpy(row.local_key, own->public_key, 32);
    memcpy(row.peer_key, peer->public_key, 32);
    memcpy(row.profile, store->profile, 32);
    row.host_scope.inbound_port = 0;
    row.host_scope.outbound_port = 28022;
    row.host_scope.binding.backend_profile = DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK;
    struct device_pairing_psk_binding *binding = &row.host_scope.binding.psk;
    binding->credential_id[0] = 91;
    binding->key_epoch = 1;
    bool first = memcmp(row.local_key, row.peer_key, 32) < 0;
    memcpy(binding->endpoint_a, first ? row.local_key : row.peer_key, 32);
    memcpy(binding->endpoint_b, first ? row.peer_key : row.local_key, 32);
    uint8_t secret[32] = {17}, proposal[32];
    struct device_pairing_psk_publication report;
    struct db_device_pairing found;
    return device_pairing_host_proposal_root(&row, proposal) &&
        db_device_pairing_insert_host_psk(store, &row, secret, proposal, &report) &&
        db_device_pairing_inspect(store, row.peer_key, &found, root);
}

static bool pe_route_fixture(const struct pe_fx *fx, unsigned epoch, uint64_t now,
                             uint64_t expires, uint8_t peer_key[32])
{
    char dir[1300], profile[1400], route[1500], hub_profile[1400];
    snprintf(dir, sizeof(dir), "%s/r2-e%u", fx->state, epoch);
    snprintf(profile, sizeof(profile), "%s/profile", dir);
    snprintf(route, sizeof(route), "%s/client.json", dir);
    snprintf(hub_profile, sizeof(hub_profile), "%s/hub%u", fx->root, epoch);
    if (mkdir(dir, 0700)) return false;
    struct device_identity ci = {0}, hi = {0};
    struct device_identity_publication_report report;
    struct device_pairing_store store;
    uint8_t croot[32];
    char hk[65], cr[65], text[1200];
    bool ok = device_identity_open(&ci, profile, true, &report).ok &&
        device_identity_open(&hi, hub_profile, true, &report).ok &&
        pe_grant(&ci, &hi, now, expires, &store, croot);
    memcpy(peer_key, hi.public_key, 32);
    device_identity_close(&ci);
    device_identity_close(&hi);
    if (!ok) return false;
    zcl_hex_encode(peer_key, 32, hk);
    zcl_hex_encode(croot, 32, cr);
    int n = snprintf(text, sizeof(text),
        "{\"directory\":\"%s\",\"peer_key\":\"%s\",\"expected_root\":\"%s\",\"target_port\":28022,\"route_id\":\"r1-r2-e%u\","
        "\"route_address\":\"127.0.0.1\",\"route_port\":%u,\"connect_ms\":5000,\"handshake_ms\":10000,"
        "\"session_ms\":28800000,\"idle_ms\":1800000,\"confirm\":true}",
        profile, hk, cr, epoch, epoch == 2 ? 29022u : 28022u);
    if (n < 0 || (size_t)n >= sizeof(text)) return false;
    return pe_write(route, text, (size_t)n);
}

static bool pe_fixture(struct pe_fx *fx)
{
    memset(fx, 0, sizeof(*fx));
    if (!test_mkdtemp(fx->root, sizeof(fx->root), "pair-epoch")) return false;
    snprintf(fx->state, sizeof(fx->state), "%s/state", fx->root);
    snprintf(fx->dest, sizeof(fx->dest), "%s/dest", fx->root);
    snprintf(fx->dir, sizeof(fx->dir), "%s/r2-e3", fx->state);
    snprintf(fx->profile, sizeof(fx->profile), "%s/profile", fx->dir);
    char secret_dir[1400], secret[1500], note[1500];
    snprintf(secret_dir, sizeof(secret_dir), "%s/secret", fx->dir);
    snprintf(secret, sizeof(secret), "%s/psk", secret_dir);
    snprintf(note, sizeof(note), "%s/note", secret_dir);
    uint64_t now = pair_now();
    uint8_t peer_key[32];
    return mkdir(fx->state, 0700) == 0 && mkdir(fx->dest, 0700) == 0 &&
        pe_route_fixture(fx, 3, now, now + 86400, peer_key) && mkdir(secret_dir, 0700) == 0 &&
        pe_write(secret, pe_blob, sizeof(pe_blob)) && pe_write(note, "", 0);
}

static void pe_fixture_free(struct pe_fx *fx)
{
    if (fx->root[0]) test_rm_rf(fx->root);
}

static bool pe_route_absent(const char *state, const char *peer, uint64_t now)
{
    struct pair_active_route out;
    unsigned char zero[sizeof(out)] = {0};
    memset(&out, 0xa5, sizeof(out));
    return !pair_active_route_find(state, peer, now, &out) && !memcmp(&out, zero, sizeof(out));
}

static bool pe_active_route_matches(const struct pe_fx *fx, uint64_t now, const uint8_t peer_key[32])
{
    char route[1500];
    snprintf(route, sizeof(route), "%s/r2-e2/client.json", fx->state);
    struct pair_active_route out;
    return pair_active_route_find(fx->state, "r2", now, &out) && out.epoch == 2 &&
        !strcmp(out.route_file, route) && !strcmp(out.route_id, "r1-r2-e2") &&
        !strcmp(out.route_address, "127.0.0.1") && out.route_port == 29022 &&
        out.target_port == 28022 && !memcmp(out.peer_key, peer_key, sizeof(out.peer_key));
}

static bool pe_active_route_case(void)
{
    struct pe_fx fx = {0};
    if (!test_mkdtemp(fx.root, sizeof(fx.root), "pair-active-route")) return false;
    snprintf(fx.state, sizeof(fx.state), "%s/state", fx.root);
    uint64_t now = pair_now();
    uint8_t peer_key[32], other_key[32];
    bool ok = mkdir(fx.state, 0700) == 0 &&
        pe_route_fixture(&fx, 1, now, now + 86400, other_key) &&
        pe_route_fixture(&fx, 2, now, now + 86400, peer_key) &&
        pe_route_fixture(&fx, 3, now, now + 60, other_key) &&
        pe_active_route_matches(&fx, now + 60, peer_key) &&
        pe_route_absent(fx.state, "r2", now + 86400) &&
        pe_route_absent(fx.state, "missing", now);
    pe_fixture_free(&fx);
    return ok;
}

static bool pe_history_entry(const char *state, unsigned epoch, bool routed)
{
    char dir[1200], file[1300];
    int n = snprintf(dir, sizeof(dir), "%s/r2-e%u", state, epoch);
    if (n < 0 || (size_t)n >= sizeof(dir) || mkdir(dir, 0700)) return false;
    if (!routed) return true;
    n = snprintf(file, sizeof(file), "%s/client.json", dir);
    return n > 0 && (size_t)n < sizeof(file) && pe_write(file, "", 0);
}

static bool pe_history_case(const char *state)
{
    /* Only route-file presence participates in discovery. Empty markers
     * keep this independent of grant validity and directory iteration order. */
    const unsigned total = PAIR_EPOCH_LIST_MAX + 17;
    for (unsigned i = 0; i < total; ++i) {
        unsigned epoch = i % 2 ? total - i / 2 : i / 2 + 1;
        if (!pe_history_entry(state, epoch, true)) return false;
    }
    if (!pe_history_entry(state, total + 1, false)) return false;
    uint32_t epochs[PAIR_EPOCH_LIST_MAX];
    size_t count = pair_epoch_list(state, "r2", epochs, PAIR_EPOCH_LIST_MAX);
    if (count != PAIR_EPOCH_LIST_MAX) return false;
    printf("    listed=%zu first=%u last=%u latest=%u\n",
           count, epochs[0], epochs[count - 1], total);
    for (size_t i = 0; i < count; ++i)
        if (epochs[i] != total - count + i + 1) return false;
    return pair_epoch_list(state, "r2", epochs, 1) == 1 && epochs[0] == total &&
           pair_epoch_list(state, "r2", epochs, 0) == 0;
}

static int pe_bounded_history(void)
{
    int failures = 0;
    char state[1024] = {0};
    TEST_CASE("pair_epoch: bounded discovery keeps the newest route files in ascending order") {
        ASSERT(test_mkdtemp(state, sizeof(state), "pair-history"));
        ASSERT(pe_history_case(state));
    } TEST_END
    if (state[0]) test_rm_rf(state);
    return failures;
}

static int pe_active_route(void)
{
    int failures = 0;
    TEST_CASE("pair_epoch: active route lookup skips expired epochs and returns exact public facts") {
        ASSERT(pe_active_route_case());
        ASSERT(pe_route_absent("/unused", "../etc", 0));
        ASSERT(pe_route_absent("/unused", "", 0));
        ASSERT(pe_route_absent("/unused", NULL, 0));
        ASSERT(pe_route_absent("relative", "r2", 0));
        ASSERT(pe_route_absent(NULL, "r2", 0));
        ASSERT(!pair_active_route_find("/unused", "r2", 0, NULL));
    } TEST_END
    return failures;
}

static bool pe_revoke_route(const char *state, uint32_t epoch, uint64_t now)
{
    struct pair_epoch ep;
    if (!pair_epoch_load_meta(state, "r2", epoch, &ep) ||
        pair_epoch_state(&ep, now) != PAIR_ACTIVE) return false;
    struct device_identity identity = {0};
    struct device_identity_publication_report report;
    struct device_pairing_store store;
    enum device_pairing_publication publication;
    bool ok = device_identity_open(&identity, ep.profile, false, &report).ok &&
        device_identity_pair_store(&identity, ep.peer_key, &store).ok &&
        db_device_pairing_revoke(&store, ep.peer_key, now, &publication);
    device_identity_close(&identity);
    return ok && pair_epoch_load_meta(state, "r2", epoch, &ep) &&
        pair_epoch_state(&ep, now) == PAIR_REVOKED;
}

static bool pe_revoked_route_case(void)
{
    struct pe_fx fx = {0};
    if (!test_mkdtemp(fx.root, sizeof(fx.root), "pair-revoked-route")) return false;
    snprintf(fx.state, sizeof(fx.state), "%s/state", fx.root);
    uint64_t now = pair_now();
    uint8_t peer_key[32], newer_key[32];
    struct pair_active_route out;
    bool ok = mkdir(fx.state, 0700) == 0 &&
        pe_route_fixture(&fx, 2, now, now + 60, peer_key) &&
        pe_route_fixture(&fx, 3, now, now + 86400, newer_key) &&
        pair_active_route_find(fx.state, "r2", now, &out) && out.epoch == 3 &&
        pe_revoke_route(fx.state, 3, now) &&
        pe_active_route_matches(&fx, now, peer_key) &&
        pair_route_lookup(fx.state, "r2", now + 60, &out) == PAIR_ROUTE_REVOKED &&
        pe_route_absent(fx.state, "r2", now + 60);
    pe_fixture_free(&fx);
    return ok;
}

static int pe_revoked_route(void)
{
    int failures = 0;
    TEST_CASE("pair_epoch: active route lookup skips a revoked newer epoch and clears output when none remain") {
        ASSERT(pe_revoked_route_case());
    } TEST_END
    return failures;
}

static bool pe_export_call(const struct pe_fx *fx, const char *destination, struct zcl_command_reply *reply)
{
    struct json_value in = {0};
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "state_dir", fx->state) && json_push_kv_str(&in, "peer", "r2") &&
              json_push_kv_int(&in, "epoch", 3) && json_push_kv_str(&in, "destination", destination) &&
              pe_call("ops.mesh.device.pair.export", &in, reply);
    json_free(&in);
    return ok;
}

static bool pe_import_call(const char *archive, const char *sha, const char *state_root, struct zcl_command_reply *reply)
{
    struct json_value in = {0};
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "archive", archive) && json_push_kv_str(&in, "expected_sha256", sha) &&
              json_push_kv_str(&in, "state_root", state_root) && pe_call("ops.mesh.device.pair.import", &in, reply);
    json_free(&in);
    return ok;
}

static bool pe_export_sha_stable(const struct zcl_command_reply *a, const struct zcl_command_reply *b,
                                 const char *path_a, const char *path_b)
{
    char sha_a[65], sha_b[65];
    return pe_file_sha256(path_a, sha_a) && pe_file_sha256(path_b, sha_b) && !strcmp(pe_str(a, "sha256"), sha_a) &&
           !strcmp(sha_a, sha_b) && !strcmp(pe_str(b, "sha256"), sha_a);
}

static bool pe_export_result_ok(const struct pe_fx *fx, const struct zcl_command_reply *a, const struct zcl_command_reply *b,
                                const char *path_a, const char *path_b)
{
    return pe_export_sha_stable(a, b, path_a, path_b) && !strcmp(pe_str(a, "peer"), "r2") && pe_int(a, "epoch") == 3 &&
           !strcmp(pe_str(a, "route_id"), "r1-r2-e3") && !strcmp(pe_str(a, "directory"), fx->profile) &&
           !strcmp(pe_str(a, "archive"), path_a) && pe_int(a, "bytes") > 0 && pe_int(a, "bytes") == pe_int(b, "bytes");
}

static bool pe_export_archive_case(void)
{
    struct pe_fx fx;
    struct zcl_command_reply a = {0}, b = {0};
    char path_a[1200], path_b[1200];
    bool ok = pe_fixture(&fx);
    snprintf(path_a, sizeof(path_a), "%s/a.pea", fx.root);
    snprintf(path_b, sizeof(path_b), "%s/b.pea", fx.root);
    ok = ok && pe_export_call(&fx, path_a, &a) && pe_passed(&a) && pe_export_call(&fx, path_b, &b) && pe_passed(&b) &&
        pe_export_result_ok(&fx, &a, &b, path_a, path_b);
    /* The archive carries the PSK: it must exist at mode 0600 exactly. */
    ok = ok && pe_mode_is(path_a, 0600) && pe_mode_is(path_b, 0600);
    zcl_command_reply_free(&a);
    zcl_command_reply_free(&b);
    pe_fixture_free(&fx);
    return ok;
}

static bool pe_import_route_ok(const struct pe_fx *fx, const struct zcl_command_reply *im, const char *want_dir,
                               const char *want_route, char *text, size_t cap)
{
    return !strcmp(pe_str(im, "directory"), want_dir) && !strcmp(pe_str(im, "peer"), "r2") &&
           !strcmp(pe_str(im, "route_id"), "r1-r2-e3") && pe_int(im, "epoch") == 3 && pe_read_text(want_route, text, cap) &&
           strstr(text, fx->dest) != NULL && strstr(text, fx->state) == NULL;
}

static bool pe_import_files_ok(const char *want_dir, const char *want_route, const char *secret, const char *secret_dir)
{
    return pe_bytes_are(secret, pe_blob, sizeof(pe_blob)) && pe_mode_is(want_dir, 0700) && pe_mode_is(want_route, 0600) &&
           pe_mode_is(secret, 0600) && pe_mode_is(secret_dir, 0700);
}

static bool pe_import_rewrite_case(void)
{
    struct pe_fx fx;
    struct zcl_command_reply x = {0}, im = {0};
    char archive[1200], want_dir[1300], want_route[1400], secret[1500], secret_dir[1500], text[1600];
    bool ok = pe_fixture(&fx);
    snprintf(archive, sizeof(archive), "%s/x.pea", fx.root);
    snprintf(want_dir, sizeof(want_dir), "%s/r2-e3", fx.dest);
    snprintf(want_route, sizeof(want_route), "%s/client.json", want_dir);
    snprintf(secret, sizeof(secret), "%s/secret/psk", want_dir);
    snprintf(secret_dir, sizeof(secret_dir), "%s/secret", want_dir);
    ok = ok && pe_export_call(&fx, archive, &x) && pe_passed(&x) &&
        pe_import_call(archive, pe_str(&x, "sha256"), fx.dest, &im) && pe_passed(&im) &&
        pe_import_route_ok(&fx, &im, want_dir, want_route, text, sizeof(text)) &&
        pe_import_files_ok(want_dir, want_route, secret, secret_dir);
    zcl_command_reply_free(&x);
    zcl_command_reply_free(&im);
    pe_fixture_free(&fx);
    return ok;
}

static bool pe_refusals_case(void)
{
    struct pe_fx fx;
    struct zcl_command_reply x = {0}, bad_dest = {0}, bad_sha = {0}, first = {0}, second = {0};
    char archive[1200], other[1200], refused[1300];
    bool ok = pe_fixture(&fx);
    snprintf(archive, sizeof(archive), "%s/used.pea", fx.root);
    snprintf(other, sizeof(other), "%s/other", fx.root);
    ok = ok && pe_export_call(&fx, archive, &x) && pe_passed(&x);
    /* the archive path now exists: exporting onto it refuses typed */
    ok = ok && pe_export_call(&fx, archive, &bad_dest) && pe_code(&bad_dest, "EXPORT_DEST_EXISTS");
    /* a wrong digest refuses before anything is materialized */
    ok = ok && pe_import_call(archive, "0000000000000000000000000000000000000000000000000000000000000000", other, &bad_sha) &&
        pe_code(&bad_sha, "IMPORT_SHA_MISMATCH");
    snprintf(refused, sizeof(refused), "%s/r2-e3", other);
    ok = ok && access(refused, F_OK) != 0;
    /* a real import lands, and importing the same epoch again refuses */
    ok = ok && pe_import_call(archive, pe_str(&x, "sha256"), other, &first) && pe_passed(&first) &&
        pe_import_call(archive, pe_str(&x, "sha256"), other, &second) && pe_code(&second, "IMPORT_EPOCH_EXISTS");
    zcl_command_reply_free(&x);
    zcl_command_reply_free(&bad_dest);
    zcl_command_reply_free(&bad_sha);
    zcl_command_reply_free(&first);
    zcl_command_reply_free(&second);
    pe_fixture_free(&fx);
    return ok;
}

#endif /* __linux__ */

#if defined(__linux__)
static int pe_export_archive(void)
{
    int failures = 0;
    TEST_CASE("pair_epoch: two exports of one epoch are byte-identical and the sha256 names those bytes") {
        ASSERT(pe_export_archive_case());
    } TEST_END
    return failures;
}

static int pe_import_rewrite(void)
{
    int failures = 0;
    TEST_CASE("pair_epoch: import rewrites client.json's directory to the destination root with owner-only modes") {
        ASSERT(pe_import_rewrite_case());
    } TEST_END
    return failures;
}

static int pe_refusals(void)
{
    int failures = 0;
    TEST_CASE("pair_epoch: an existing destination, a sha mismatch and an existing epoch are refused typed") {
        ASSERT(pe_refusals_case());
    } TEST_END
    return failures;
}
#endif

int test_pair_epoch(void)
{
    int failures = 0;
#if defined(__linux__)
    failures += pe_export_archive();
    failures += pe_import_rewrite();
    failures += pe_refusals();
    failures += pe_active_route();
    failures += pe_bounded_history();
    failures += pe_revoked_route();
#endif
    return failures;
}

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: ops.mesh.device.pair.renew executor. Composes the existing device
 * leaves exactly as the rollout's 20-pair.sh and 30-unit.sh did (init, psk new,
 * plan, commit, revoke inspect/confirm) to create epoch N+1, switches the hub
 * unit environment, requires the smoke round trip, and only then retires epoch
 * N. Any failure revokes N+1, restores the environment and leaves N in force.
 * That local executor never reads the PSK: both commits import one private file.
 * The rollover helper below uses an owning PSK snapshot only for HKDF and HMAC,
 * cleanses it on exit, and never prints or logs secret bytes. */
#if !defined(_WIN32)
#include "command/native_pair_renew.h"
#include "config/command_catalog.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "crypto/hkdf_sha3.h"
#include "crypto/hmac_sha3.h"
#include "net/v2_identity.h"
#include "services/device_host_runtime_entry.h"
#include "services/device_identity.h"
#include "platform/rng.h"
#include "sha3/sha3.h"
#include "util/authority_receipt.h"
#include "util/log_macros.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PRR_TAG "native.pair_renew_run"
#define PRR_TEXT_MAX 4096
#define PRR_SMOKE_MS 15000u

struct prr {
    const struct pr_cfg *cfg;
    const struct pr_state *st;
    struct zcl_command_reply *reply;
    char cdir[PAIR_PATH_MAX], hdir[PAIR_PATH_MAX], cprof[PAIR_PATH_MAX], hprof[PAIR_PATH_MAX];
    char csecret_dir[PAIR_PATH_MAX], csecret[PAIR_PATH_MAX], env_path[PAIR_PATH_MAX], route_id[64];
    uint8_t c_pk[32], h_pk[32], c_root[32], h_root[32];
    char cred[65], psk_fp[17];
    uint64_t expires;
    bool made_dirs, c_committed, h_committed, env_changed, env_had_prev, retired_client, retired_hub;
    char env_prev[PRR_TEXT_MAX];
    struct pair_smoke_out smoke;
    const char *code, *stage;
};

/* ── leaf plumbing ───────────────────────────────────────────────────── */

static bool prr_hex(const struct zcl_command_reply *reply, const char *key, uint8_t out[32])
{
    const char *text = json_get_str(json_get(&reply->data, key));
    return text && strlen(text) == 64 && zcl_hex_decode(text, out, 32);
}

static bool prr_str_is(const struct zcl_command_reply *reply, const char *key, const char *want)
{
    const char *text = json_get_str(json_get(&reply->data, key));
    return text && !strcmp(text, want);
}

static bool prr_bool_is(const struct zcl_command_reply *reply, const char *key, bool want)
{
    const struct json_value *value = json_get(&reply->data, key);
    return value && value->type == JSON_BOOL && json_get_bool(value) == want;
}

static bool prr_in(struct json_value *in, const char *dir, const uint8_t peer[32])
{
    char hex[65];
    json_set_object(in);
    if (!json_push_kv_str(in, "directory", dir)) return false;
    if (!peer) return true;
    zcl_hex_encode(peer, 32, hex);
    return json_push_kv_str(in, "peer_key", hex);
}

/* ── revoke (also the inspection both retire and abort use) ──────────── */

enum prr_revoke { PRR_REVOKED, PRR_ALREADY, PRR_FAILED };

static enum prr_revoke prr_revoke_side(const char *profile, const uint8_t peer[32])
{
    struct json_value in = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    uint8_t fingerprint[32];
    char root[65], fp[65];
    bool ok = prr_in(&in, profile, peer) && pr_leaf("ops.mesh.device.revoke", &in, &reply);
    if (!ok) { json_free(&in); zcl_command_reply_free(&reply); return PRR_FAILED; }
    const struct json_value *revoked = json_get(&reply.data, "inspected_revoked_at");
    const char *expected = json_get_str(json_get(&reply.data, "expected_root"));
    if (revoked && revoked->type == JSON_INT && json_get_int(revoked) != 0) {
        json_free(&in); zcl_command_reply_free(&reply);
        return PRR_ALREADY;
    }
    ok = expected && strlen(expected) == 64 && v2_identity_public_fingerprint(peer, fingerprint);
    if (ok) { snprintf(root, sizeof(root), "%s", expected); zcl_hex_encode(fingerprint, 32, fp); }
    zcl_command_reply_free(&reply);
    ok = ok && json_push_kv_str(&in, "expected_root", root) && json_push_kv_str(&in, "fingerprint", fp) &&
         pr_leaf("ops.mesh.device.revoke", &in, &reply) && prr_bool_is(&reply, "committed", true);
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok ? PRR_REVOKED : PRR_FAILED;
}

/* ── file records: validate, write atomically 0600, read back ────────── */

static bool prr_write_checked(const char *dir, const char *name, const char *text, bool receiver)
{
    struct json_value parsed = {0};
    char path[PAIR_PATH_MAX + 32], back[PRR_TEXT_MAX];
    size_t length = strlen(text), got = 0;
    json_init(&parsed);
    bool valid = device_host_runtime_entry_parse(&parsed, text, length, receiver).ok;
    json_free(&parsed);
    if (!valid) { LOG_ERROR(PRR_TAG, "%s refused by the strict runtime parser before writing", name); return false; }
    if (!authority_receipt_write_atomic(dir, name, (const uint8_t *)text, length, path, sizeof(path))) {
        LOG_ERROR(PRR_TAG, "%s could not be written atomically", name);
        return false;
    }
    return zcl_native_device_host_input_file_read(path, back, sizeof(back), &got) && got == length && !memcmp(back, text, length);
}

/* The epoch N route with this epoch's directory, peer, root and route id swapped in. */
static bool prr_rebind(const struct json_value *old, const char *directory, const uint8_t peer[32],
                       const uint8_t root[32], const char *route_id, char *text, size_t cap)
{
    struct json_value fresh = {0};
    char peer_hex[65], root_hex[65];
    zcl_hex_encode(peer, 32, peer_hex);
    zcl_hex_encode(root, 32, root_hex);
    json_set_object(&fresh);
    bool ok = true;
    for (size_t i = 0; ok && i < old->num_children; ++i) {
        const char *key = old->keys[i];
        if (!strcmp(key, "directory")) ok = json_push_kv_str(&fresh, key, directory);
        else if (!strcmp(key, "peer_key")) ok = json_push_kv_str(&fresh, key, peer_hex);
        else if (!strcmp(key, "expected_root")) ok = json_push_kv_str(&fresh, key, root_hex);
        else if (!strcmp(key, "route_id")) ok = json_push_kv_str(&fresh, key, route_id);
        else ok = json_push_kv(&fresh, key, &old->children[i]);
    }
    ok = ok && json_write(&fresh, text, cap) > 0;
    json_free(&fresh);
    return ok;
}

static bool prr_write_route(struct prr *run, bool receiver)
{
    char text[PRR_TEXT_MAX];
    const struct json_value *old = receiver ? &run->st->hub_route : &run->st->client_route;
    bool ok = receiver ? prr_rebind(old, run->hprof, run->c_pk, run->h_root, run->route_id, text, sizeof(text))
                       : prr_rebind(old, run->cprof, run->h_pk, run->c_root, run->route_id, text, sizeof(text));
    return ok && prr_write_checked(receiver ? run->hdir : run->cdir, receiver ? "receiver.json" : "client.json", text, receiver);
}

/* ── hub unit environment (the 30-unit step) ─────────────────────────── */

/* Remembers the current unit environment so an abort can restore it. A file that is
 * unreadable or does not fit the bounded copy is refused: restoring a truncated copy
 * would corrupt the unit environment. A missing file is simply "no previous". */
static bool prr_env_remember(struct prr *run)
{
    int fd = open(run->env_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOCTTY);
    if (fd < 0) {
        run->env_had_prev = false;
        run->env_prev[0] = 0;
        if (errno == ENOENT) return true;
        LOG_ERROR(PRR_TAG, "unit environment unreadable (errno %d)", errno);
        return false;
    }
    ssize_t got;
    do got = read(fd, run->env_prev, sizeof(run->env_prev) - 1); while (got < 0 && errno == EINTR);
    close(fd);
    if (got < 0 || (size_t)got >= sizeof(run->env_prev) - 1) {
        LOG_ERROR(PRR_TAG, "unit environment unreadable or larger than %zu bytes", sizeof(run->env_prev) - 1);
        run->env_prev[0] = 0;
        return false;
    }
    run->env_had_prev = true;
    run->env_prev[got] = 0;
    return true;
}

static bool prr_env_switch(struct prr *run)
{
    char text[PRR_TEXT_MAX], dir[PAIR_PATH_MAX], name[PAIR_NAME_MAX + 32];
    if (!run->cfg->hub_config[0]) return true;
    int dn = snprintf(dir, sizeof(dir), "%s", run->cfg->hub_config);
    int nn = snprintf(name, sizeof(name), "tunnel-receiver-%s.env", run->st->cur.client);
    if (dn < 0 || (size_t)dn >= sizeof(dir) || nn < 0 || (size_t)nn >= sizeof(name)) return false;
    int pn = snprintf(run->env_path, sizeof(run->env_path), "%s/%s", dir, name);
    if (pn < 0 || (size_t)pn >= sizeof(run->env_path) || !prr_env_remember(run)) return false;
    int tn = snprintf(text, sizeof(text), "# z23 tunnel receiver for client %s, epoch %u (written by ops mesh device pair renew)\nZ23_TUNNEL_RECEIVER_INPUT=%s/receiver.json\n",
                      run->st->cur.client, (unsigned)run->st->next, run->hdir);
    if (tn < 0 || (size_t)tn >= sizeof(text)) return false;
    run->env_changed = authority_receipt_write_atomic(dir, name, (const uint8_t *)text, (size_t)tn, NULL, 0);
    return run->env_changed;
}

static void prr_env_restore(struct prr *run)
{
    if (!run->env_changed) return;
    char dir[PAIR_PATH_MAX], name[PAIR_NAME_MAX + 32];
    snprintf(dir, sizeof(dir), "%s", run->cfg->hub_config);
    snprintf(name, sizeof(name), "tunnel-receiver-%s.env", run->st->cur.client);
    if (run->env_had_prev) {
        if (!authority_receipt_write_atomic(dir, name, (const uint8_t *)run->env_prev, strlen(run->env_prev), NULL, 0))
            LOG_ERROR(PRR_TAG, "unit environment could not be restored; restore tunnel-receiver-%s.env by hand", run->st->cur.client);
    }
    else if (unlink(run->env_path) != 0 && errno != ENOENT) LOG_ERROR(PRR_TAG, "new unit environment could not be removed (errno %d)", errno);
    run->env_changed = false;
}

/* ── abort: epoch N is untouched, N+1 is revoked and burned ──────────── */

static void prr_burn(struct prr *run)
{
    char text[96];
    if (!run->made_dirs) return;
    snprintf(text, sizeof(text), "stage=%s\n", run->stage ? run->stage : "unknown");
    (void)authority_receipt_write_atomic(run->cdir, "burned", (const uint8_t *)text, strlen(text), NULL, 0);
}

static bool prr_abort(struct prr *run)
{
    bool clean = true;
    prr_env_restore(run);
    if (run->c_committed && prr_revoke_side(run->cprof, run->h_pk) == PRR_FAILED) clean = false;
    if (run->h_committed && prr_revoke_side(run->hprof, run->c_pk) == PRR_FAILED) clean = false;
    if (run->csecret[0] && unlink(run->csecret) != 0 && errno != ENOENT) clean = false;
    prr_burn(run);
    if (!clean) LOG_ERROR(PRR_TAG, "abort cleanup incomplete: revoke epoch N+1 by hand with ops mesh device revoke");
    return clean;
}

static void prr_fail(struct prr *run, const char *code, const char *stage, const char *message)
{
    run->code = code;
    run->stage = stage;
    bool clean = prr_abort(run);
    json_set_object(&run->reply->data);
    (void)json_push_kv_str(&run->reply->data, "stage", stage);
    (void)json_push_kv_int(&run->reply->data, "failed_epoch", run->st->next);
    (void)json_push_kv_int(&run->reply->data, "epoch_in_force", run->st->cur.epoch);
    (void)json_push_kv_bool(&run->reply->data, "previous_in_force", true);
    (void)json_push_kv_bool(&run->reply->data, "abort_cleanup_complete", clean);
    pr_fail(run->reply, code, stage, message, run->made_dirs);
}

/* ── pairing: the 20-pair.sh steps ───────────────────────────────────── */

static bool prr_paths(struct prr *run)
{
    const struct pr_state *st = run->st;
    int n[7];
    n[0] = snprintf(run->cdir, sizeof(run->cdir), "%s/%s-e%u", run->cfg->state, run->cfg->peer, (unsigned)st->next);
    n[1] = snprintf(run->hdir, sizeof(run->hdir), "%s/%s-e%u", run->cfg->hub_state, st->cur.client, (unsigned)st->next);
    n[2] = snprintf(run->cprof, sizeof(run->cprof), "%s/profile", run->cdir);
    n[3] = snprintf(run->hprof, sizeof(run->hprof), "%s/profile", run->hdir);
    n[4] = snprintf(run->csecret_dir, sizeof(run->csecret_dir), "%s/secret", run->cdir);
    n[5] = snprintf(run->csecret, sizeof(run->csecret), "%s/psk", run->csecret_dir);
    n[6] = snprintf(run->route_id, sizeof(run->route_id), "%s-%s-e%u", st->cur.client, run->cfg->peer, (unsigned)st->next);
    const size_t cap[7] = {sizeof(run->cdir), sizeof(run->hdir), sizeof(run->cprof), sizeof(run->hprof),
                           sizeof(run->csecret_dir), sizeof(run->csecret), sizeof(run->route_id)};
    for (int i = 0; i < 7; ++i) {
        if (n[i] >= 0 && (size_t)n[i] < cap[i]) continue;
        run->csecret[0] = 0; /* possibly truncated: never unlink it on abort */
        prr_fail(run, "RENEW_INPUT_REFUSED", "preflight", "an epoch N+1 path or route id does not fit its bound; use shorter directories or names");
        return false;
    }
    return true;
}

static bool prr_make_dirs(struct prr *run)
{
    if (access(run->cdir, F_OK) == 0 || access(run->hdir, F_OK) == 0) {
        prr_fail(run, "RENEW_EPOCH_EXISTS", "preflight", "The next pairing version already exists on the client or hub. Run the renewal plan again to choose the next unused version.");
        return false;
    }
    run->made_dirs = mkdir(run->cdir, 0700) == 0;
    if (!run->made_dirs || mkdir(run->hdir, 0700) != 0 || mkdir(run->csecret_dir, 0700) != 0) {
        prr_fail(run, "RENEW_DIRS_FAILED", "init", "The new pairing folders could not be created with owner-only access. Check the parent folders and their permissions, then run the renewal plan again.");
        return false;
    }
    return true;
}

static bool prr_init_side(const char *profile, uint8_t key[32])
{
    struct json_value in = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    bool ok = prr_in(&in, profile, NULL) && pr_leaf("ops.mesh.device.init", &in, &reply) &&
              prr_str_is(&reply, "identity_publication", "durable") && prr_hex(&reply, "public_key", key);
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool prr_psk_new(struct prr *run)
{
    struct json_value in = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    json_set_object(&in);
    bool ok = json_push_kv_str(&in, "key", run->csecret) && pr_leaf("ops.mesh.device.psk.new", &in, &reply) &&
              prr_str_is(&reply, "secret_publication", "durable");
    const char *fp = json_get_str(json_get(&reply.data, "psk_fingerprint"));
    if (ok && fp && strlen(fp) == 16) snprintf(run->psk_fp, sizeof(run->psk_fp), "%s", fp);
    else ok = false;
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok;
}

/* Mirrored grant input: client 0/target, hub target/0, one credential, key_epoch 1. */
static bool prr_grant_in(struct prr *run, struct json_value *in, const char *profile, const uint8_t peer[32],
                         unsigned inbound, unsigned outbound)
{
    return prr_in(in, profile, peer) && json_push_kv_str(in, "capability", "host-forward") &&
           json_push_kv_int(in, "backend", 2) && json_push_kv_str(in, "credential_id", run->cred) &&
           json_push_kv_int(in, "key_epoch", 1) && json_push_kv_int(in, "inbound_port", inbound) &&
           json_push_kv_int(in, "outbound_port", outbound) && json_push_kv_int(in, "expires_at", (int64_t)run->expires) &&
           json_push_kv_str(in, "expected_root", "absent");
}

static bool prr_plan_ok(const struct prr *run, const struct zcl_command_reply *reply)
{
    const struct json_value *expires = json_get(&reply->data, "expires_at");
    const struct json_value *paired = json_get(&reply->data, "paired_at");
    return prr_str_is(reply, "credential_id", run->cred) && prr_bool_is(reply, "committed", false) && expires &&
           json_get_int(expires) == (int64_t)run->expires && paired && (uint64_t)json_get_int(paired) + 2592000u >= run->expires;
}

static bool prr_commit_side(struct prr *run, const struct json_value *plan_in, const struct zcl_command_reply *plan, bool *committed)
{
    struct json_value in = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    const char *proposal = json_get_str(json_get(&plan->data, "proposal_root"));
    json_init(&in);
    if (!json_copy_checked(&in, plan_in)) { LOG_ERROR(PRR_TAG, "plan input copy failed"); zcl_command_reply_free(&reply); return false; }
    bool ok = proposal && json_push_kv_int(&in, "paired_at", json_get_int(json_get(&plan->data, "paired_at"))) &&
              json_push_kv_str(&in, "confirmed_proposal_root", proposal) && json_push_kv_str(&in, "secret_file", run->csecret);
    if (!ok) { json_free(&in); zcl_command_reply_free(&reply); return false; }
    ok = pr_leaf("ops.mesh.device.commit", &in, &reply);
    if (reply.error.mutated || ok) *committed = true;
    ok = ok && prr_bool_is(&reply, "committed", true) && prr_str_is(&reply, "secret_publication", "durable") &&
         prr_str_is(&reply, "grant_publication", "durable") && prr_str_is(&reply, "psk_fingerprint", run->psk_fp);
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool prr_plan_commit(struct prr *run)
{
    struct json_value in[2] = {{0}, {0}};
    struct zcl_command_reply plan[2];
    uint8_t cred[32];
    int64_t port = run->st->cur.target_port;
    bool ok = rng_host_fill(cred, sizeof(cred));
    if (ok) zcl_hex_encode(cred, 32, run->cred);
    run->expires = pair_now() + (uint64_t)run->cfg->grant_days * 86400u;
    ok = ok && prr_grant_in(run, &in[0], run->cprof, run->h_pk, 0, (unsigned)port) &&
         prr_grant_in(run, &in[1], run->hprof, run->c_pk, (unsigned)port, 0);
    for (int i = 0; i < 2; ++i) zcl_command_reply_init(&plan[i], NULL);
    for (int i = 0; ok && i < 2; ++i) ok = pr_leaf("ops.mesh.device.plan", &in[i], &plan[i]) && prr_plan_ok(run, &plan[i]);
    ok = ok && prr_str_is(&plan[0], "endpoint_a", json_get_str(json_get(&plan[1].data, "endpoint_a"))) &&
         prr_str_is(&plan[0], "endpoint_b", json_get_str(json_get(&plan[1].data, "endpoint_b")));
    ok = ok && prr_commit_side(run, &in[0], &plan[0], &run->c_committed) && prr_commit_side(run, &in[1], &plan[1], &run->h_committed);
    for (int i = 0; i < 2; ++i) { json_free(&in[i]); zcl_command_reply_free(&plan[i]); }
    return ok;
}

static bool prr_inspect(const char *profile, const uint8_t peer[32], uint8_t root[32])
{
    struct json_value in = {0};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, NULL);
    bool ok = prr_in(&in, profile, peer) && pr_leaf("ops.mesh.device.revoke", &in, &reply) &&
              prr_bool_is(&reply, "committed", false) && prr_hex(&reply, "expected_root", root) &&
              json_get_int(json_get(&reply.data, "inspected_revoked_at")) == 0;
    json_free(&in);
    zcl_command_reply_free(&reply);
    return ok;
}

/* ── the pairing run ─────────────────────────────────────────────────── */

static bool prr_pair(struct prr *run)
{
    if (!prr_make_dirs(run)) return false;
    if (!prr_init_side(run->cprof, run->c_pk) || !prr_init_side(run->hprof, run->h_pk)) {
        prr_fail(run, "RENEW_PAIR_FAILED", "init", "a fresh epoch identity could not be created durably on a side");
        return false;
    }
    if (!prr_psk_new(run)) {
        prr_fail(run, "RENEW_PAIR_FAILED", "psk", "the epoch PSK source could not be minted");
        return false;
    }
    if (!prr_plan_commit(run)) {
        prr_fail(run, "RENEW_PAIR_FAILED", "commit", "the mirrored grants were refused or the PSK fingerprints disagreed");
        return false;
    }
    (void)unlink(run->csecret); /* the profiles now hold the key */
    if (access(run->csecret, F_OK) == 0) {
        prr_fail(run, "RENEW_PAIR_FAILED", "secret_cleanup", "the PSK source file could not be removed after commit");
        return false;
    }
    run->csecret[0] = 0;
    if (!prr_inspect(run->cprof, run->h_pk, run->c_root) || !prr_inspect(run->hprof, run->c_pk, run->h_root)) {
        prr_fail(run, "RENEW_PAIR_FAILED", "inspect", "the new grants could not be inspected for their roots");
        return false;
    }
    return true;
}

/* ── activate, smoke, retire, receipt ────────────────────────────────── */

static bool prr_activate(struct prr *run)
{
    if (!prr_write_route(run, true)) {
        prr_fail(run, "RENEW_ACTIVATE_FAILED", "route", "the hub receiver route for epoch N+1 failed validation or could not be written");
        return false;
    }
    if (!prr_env_switch(run)) {
        prr_fail(run, "RENEW_ACTIVATE_FAILED", "unit_env", "the hub unit environment could not be switched to epoch N+1");
        return false;
    }
    return true;
}

static bool prr_smoke(struct prr *run)
{
    struct pair_smoke_in in = {.client_profile = run->cprof, .hub_profile = run->hprof, .target_port = run->st->cur.target_port,
                               .budget_ms = PRR_SMOKE_MS, .corrupt = run->cfg->fault};
    memcpy(in.client_key, run->c_pk, 32); memcpy(in.hub_key, run->h_pk, 32);
    memcpy(in.client_root, run->c_root, 32); memcpy(in.hub_root, run->h_root, 32);
    pair_smoke_run(&in, &run->smoke);
    if (!run->smoke.passed) {
        LOG_ERROR(PRR_TAG, "smoke failed: %s", run->smoke.reason);
        prr_fail(run, "RENEW_SMOKE_FAILED", "smoke", "epoch N+1 did not carry the target banner through the tunnel; epoch N stays in force");
    }
    return run->smoke.passed;
}

static bool prr_retire(struct prr *run)
{
    enum prr_revoke client = prr_revoke_side(run->st->cur.profile, run->st->cur.peer_key);
    enum prr_revoke hub = prr_revoke_side(run->st->hub_profile, run->st->client_key);
    run->retired_client = client != PRR_FAILED;
    run->retired_hub = hub != PRR_FAILED;
    if (!run->retired_client || !run->retired_hub)
        LOG_ERROR(PRR_TAG, "epoch N revoke incomplete (client %d, hub %d)", (int)run->retired_client, (int)run->retired_hub);
    return run->retired_client && run->retired_hub;
}

static void prr_receipt(struct prr *run, char name[96], char digest_hex[65])
{
    struct authority_receipt_header header = {0};
    struct sha3_256_ctx ctx;
    char final_path[PAIR_PATH_MAX + 96], epoch[32];
    snprintf(name, 96, "renew-%s-%s-e%u.receipt", run->st->cur.client, run->cfg->peer, (unsigned)run->st->next);
    snprintf(header.schema, sizeof(header.schema), "z23.device.pair.renew.v1");
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)run->cred, 64); sha3_256_write(&ctx, run->c_root, 32); sha3_256_write(&ctx, run->h_root, 32);
    sha3_256_finalize(&ctx, header.artifact_digest);
    snprintf(epoch, sizeof(epoch), "%u->%u", (unsigned)run->st->cur.epoch, (unsigned)run->st->next);
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)run->route_id, strlen(run->route_id)); sha3_256_write(&ctx, (const unsigned char *)epoch, strlen(epoch));
    sha3_256_finalize(&ctx, header.context_anchor);
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)run->st->plan_id, 64); sha3_256_write(&ctx, run->st->cur.root, 32);
    sha3_256_write(&ctx, run->st->hub_root, 32); sha3_256_write(&ctx, (const unsigned char *)run->psk_fp, 16);
    sha3_256_finalize(&ctx, header.detail_digest);
    digest_hex[0] = 0;
    if (authority_receipt_header_seal_and_write(&header, run->cfg->state, name, final_path, sizeof(final_path)))
        zcl_hex_encode(header.receipt_digest, 32, digest_hex);
    else name[0] = 0;
}

/* The restarts this leaf never performs: it has no ssh or systemctl, so each
 * is returned as a typed operator_step for a human (or a leaf that owns
 * service control) to carry out. */
static bool prr_operator_step(struct json_value *list, const char *action, const char *host, const char *detail)
{
    struct json_value item = {0};
    json_set_object(&item);
    bool ok = json_push_kv_str(&item, "kind", "operator_step") && json_push_kv_str(&item, "action", action) &&
              json_push_kv_str(&item, "host", host) && json_push_kv_str(&item, "detail", detail) && json_push_back(list, &item);
    json_free(&item);
    return ok;
}

static bool prr_operator_steps(struct json_value *out)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = prr_operator_step(&list, "restart_hub_receiver_unit", "hub",
                                "restart the hub tunnel receiver unit so it serves the new epoch route; the unit environment already names it") &&
              prr_operator_step(&list, "restart_client_tunnel_runtime", "client",
                                "restart the client tunnel runtime so it reads the new client route") &&
              json_push_kv(out, "operator_steps", &list);
    json_free(&list);
    return ok;
}

static bool prr_emit_tail(struct json_value *data, const char *receipt, const char *digest)
{
    return json_push_kv_str(data, "receipt", receipt) && json_push_kv_str(data, "receipt_digest", digest) && prr_operator_steps(data);
}

static void prr_emit(struct prr *run, bool retired)
{
    char receipt[96] = {0}, digest[65] = {0}, cred[65];
    prr_receipt(run, receipt, digest);
    snprintf(cred, sizeof(cred), "%s", run->cred);
    json_set_object(&run->reply->data);
    run->reply->error.mutated = true;
    bool ok = json_push_kv_str(&run->reply->data, "schema", "zcl.device.pair.renew.v1") && json_push_kv_bool(&run->reply->data, "committed", true) &&
              json_push_kv_int(&run->reply->data, "epoch", run->st->next) && json_push_kv_int(&run->reply->data, "previous_epoch", run->st->cur.epoch) &&
              json_push_kv_str(&run->reply->data, "route_id", run->route_id) && json_push_kv_str(&run->reply->data, "credential_id", cred) &&
              json_push_kv_str(&run->reply->data, "psk_fingerprint", run->psk_fp) && json_push_kv_int(&run->reply->data, "expires_at", (int64_t)run->expires) &&
              json_push_kv_bool(&run->reply->data, "smoke_passed", true) && json_push_kv_int(&run->reply->data, "smoke_listen_port", run->smoke.listen_port) &&
              json_push_kv_bool(&run->reply->data, "previous_retired", retired) && prr_emit_tail(&run->reply->data, receipt, digest);
    if (!ok) pr_fail(run->reply, "RENEW_SERIALIZE_FAILED", "emit", "epoch N+1 is in force but its result did not fit the bounded reply", true);
    else if (!receipt[0])
        pr_fail(run->reply, "RENEW_RECEIPT_FAILED", "receipt", "epoch N+1 is in force and smoked but its renewal receipt could not be written under state_dir; the pairing is valid, record it by hand", true);
}

void pair_renew_execute(const struct pr_cfg *cfg, const struct pr_state *state, struct zcl_command_reply *reply)
{
    struct prr run;
    memset(&run, 0, sizeof(run));
    run.cfg = cfg; run.st = state; run.reply = reply;
    if (!prr_paths(&run) || !prr_pair(&run) || !prr_activate(&run) || !prr_smoke(&run)) return;
    if (!prr_write_route(&run, false)) {
        prr_fail(&run, "RENEW_ACTIVATE_FAILED", "client_route", "the client route for epoch N+1 failed validation or could not be written");
        return;
    }
    bool retired = prr_retire(&run);
    prr_emit(&run, retired);
    if (!retired && run.reply->status == ZCL_COMMAND_STATUS_PASSED)
        pr_fail(run.reply, "RENEW_RETIRE_INCOMPLETE", "retire", "epoch N+1 is in force and smoked, but epoch N could not be revoked on every side; revoke it with ops mesh device revoke", true);
}

/* Authenticated epoch rollover: fixed wire, derived shared secret, staged local clone. */
enum {
    PRO_MAGIC = 0, PRO_ROUTE = 8, PRO_INITIATOR = 72, PRO_RESPONDER = 104,
    PRO_CREDENTIAL = 136, PRO_CURRENT_FP = 168, PRO_NEXT_CREDENTIAL = 200,
    PRO_NEXT_FP = 232, PRO_NONCE = 264, PRO_FROM = 296, PRO_TO = 300,
    PRO_NEXT_KEY = 304, PRO_ISSUED = 312, PRO_CURRENT_EXPIRY = 320,
    PRO_NEXT_EXPIRY = 328, PRO_OVERLAP = 336, PRO_TARGET = 344,
    PRO_ROUTE_PORT = 346, PRO_MAC = 348, PRO_BODY = 348
};

struct prr_current {
    struct pair_epoch ep;
    uint8_t local_key[32], secret[32];
};
struct prr_next_key {
    uint8_t secret[32], credential[32], fingerprint[32];
};

static bool pro_json_hex(const struct json_value *object, const char *key, uint8_t out[32])
{
    const char *text = json_get_str(json_get(object, key));
    return text && strlen(text) == 64 && zcl_hex_decode(text, out, 32);
}

static bool pro_route_epoch(const char *route, uint32_t epoch)
{
    char suffix[16];
    int n = snprintf(suffix, sizeof(suffix), "-e%u", (unsigned)epoch);
    size_t length = strlen(route);
    return n > 0 && (size_t)n < sizeof(suffix) && length > (size_t)n && !strcmp(route + length - (size_t)n, suffix);
}

static bool pro_json_u16(const struct json_value *object, const char *key, uint16_t *out)
{
    const struct json_value *value = json_get(object, key);
    if (!value || value->type != JSON_INT) return false;
    int64_t number = json_get_int(value);
    if (number < 1 || number > UINT16_MAX) return false;
    *out = (uint16_t)number;
    return true;
}

static bool pro_receiver_keys(const struct json_value *route, uint32_t epoch, struct pair_epoch *out)
{
    const char *id = json_get_str(json_get(route, "route_id"));
    const char *directory = json_get_str(json_get(route, "directory"));
    if (!id || !directory || strlen(id) >= sizeof(out->route_id) || strlen(directory) >= sizeof(out->profile)) return false;
    if (!pro_json_hex(route, "peer_key", out->peer_key) || !pro_json_hex(route, "expected_root", out->cfg_root) ||
        !pro_route_epoch(id, epoch)) return false;
    char want[PAIR_PATH_MAX + 16];
    snprintf(want, sizeof(want), "%s/profile", out->dir);
    if (strcmp(directory, want)) return false;
    memcpy(out->route_id, id, strlen(id) + 1);
    memcpy(out->profile, directory, strlen(directory) + 1);
    return true;
}

static bool pro_receiver_route(const struct pair_epoch_rollover_side *side, uint32_t epoch, struct pair_epoch *out)
{
    char path[PAIR_PATH_MAX + 32], text[PRR_TEXT_MAX];
    size_t length = 0;
    struct json_value route = {0};
    memset(out, 0, sizeof(*out));
    out->epoch = epoch;
    int n = snprintf(out->dir, sizeof(out->dir), "%s/%s-e%u", side->state_dir, side->peer, (unsigned)epoch);
    if (n < 0 || (size_t)n >= sizeof(out->dir) || snprintf(path, sizeof(path), "%s/receiver.json", out->dir) >= (int)sizeof(path))
        return false;
    bool ok = zcl_native_device_host_input_file_read(path, text, sizeof(text), &length) &&
              json_read(&route, text, length) && route.type == JSON_OBJ && pro_receiver_keys(&route, epoch, out) &&
              pro_json_u16(&route, "target_port", &out->target_port) && pro_json_u16(&route, "listen_port", &out->route_port);
    if (ok) memcpy(out->client, side->peer, strlen(side->peer) + 1);
    json_free(&route);
    return ok;
}

static bool pro_side_valid(const struct pair_epoch_rollover_side *side, uint64_t now)
{
    return side && now && pair_path_ok(side->state_dir) && pair_name_ok(side->peer) &&
           (side->role == PAIR_EPOCH_ROLLOVER_CLIENT || side->role == PAIR_EPOCH_ROLLOVER_RECEIVER);
}

static enum pair_epoch_rollover_status pro_current_secret(const struct device_identity *identity,
    const struct pair_epoch_rollover_side *side, uint64_t now, struct prr_current *out)
{
    struct device_pairing_store store;
    struct device_pairing_guard guard = {0};
    struct device_pairing_psk_snapshot snapshot = {0};
    bool ok = device_identity_pair_store(identity, out->ep.peer_key, &store).ok &&
              db_device_pairing_inspect(&store, out->ep.peer_key, &out->ep.row, out->ep.root) &&
              !memcmp(out->ep.root, out->ep.cfg_root, 32);
    enum pair_epoch_rollover_status status = PAIR_ROLLOVER_STATE;
    if (ok && (out->ep.row.revoked_at || out->ep.row.expires_at <= now)) status = PAIR_ROLLOVER_EXPIRED;
    else if (ok) {
        enum device_pairing_host_direction direction = side->role == PAIR_EPOCH_ROLLOVER_CLIENT ?
            DEVICE_PAIRING_HOST_OUTBOUND : DEVICE_PAIRING_HOST_INBOUND;
        ok = device_pairing_psk_snapshot_acquire(&store, out->ep.peer_key, out->ep.root, now, direction,
                                                 out->ep.target_port, &guard, &snapshot);
        if (ok) {
            memcpy(out->local_key, identity->public_key, 32);
            memcpy(out->secret, snapshot.secret, 32);
            out->ep.row = snapshot.row;
            status = PAIR_ROLLOVER_OK;
        }
    }
    device_pairing_guard_release(&guard);
    device_pairing_psk_snapshot_destroy(&snapshot);
    return status;
}

static enum pair_epoch_rollover_status pro_current_load(const struct pair_epoch_rollover_side *side,
    uint32_t epoch, uint64_t now, struct prr_current *out)
{
    memset(out, 0, sizeof(*out));
    if (!pro_side_valid(side, now)) return PAIR_ROLLOVER_INPUT;
    bool loaded = side->role == PAIR_EPOCH_ROLLOVER_CLIENT ? pair_epoch_load_meta(side->state_dir, side->peer, epoch, &out->ep)
                                                            : pro_receiver_route(side, epoch, &out->ep);
    if (!loaded) return PAIR_ROLLOVER_STATE;
    struct device_identity identity = {0};
    struct device_identity_publication_report report;
    enum pair_epoch_rollover_status status = PAIR_ROLLOVER_STATE;
    if (device_identity_open(&identity, out->ep.profile, false, &report).ok)
        status = pro_current_secret(&identity, side, now, out);
    device_identity_close(&identity);
    if (status != PAIR_ROLLOVER_OK) memory_cleanse(out, sizeof(*out));
    return status;
}

static void pro_psk_digest(const uint8_t secret[32], uint8_t out[32])
{
    static const uint8_t domain[] = "z23.device.host.psk.fingerprint.v1";
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain));
    sha3_256_write(&hash, secret, 32);
    sha3_256_finalize(&hash, out);
    memory_cleanse(&hash, sizeof(hash));
}

static size_t pro_info(uint8_t out[416], const char *domain, const uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES])
{
    size_t n = strlen(domain) + 1;
    memcpy(out, domain, n);
    memcpy(out + n, envelope, PRO_BODY);
    memset(out + n + PRO_NEXT_CREDENTIAL, 0, PRO_NONCE - PRO_NEXT_CREDENTIAL);
    return n + PRO_BODY;
}

static bool pro_derive(const char *domain, const uint8_t secret[32],
    const uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES], uint8_t out[32])
{
    uint8_t info[416];
    size_t length = pro_info(info, domain, envelope);
    bool ok = hkdf_sha3_256(envelope + PRO_NONCE, 32, secret, 32, info, length, out, 32);
    memory_cleanse(info, sizeof(info));
    return ok;
}

static bool pro_next(const uint8_t current[32], const uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES],
    struct prr_next_key *out)
{
    memset(out, 0, sizeof(*out));
    bool ok = pro_derive("z23.pair.epoch.rollover.psk.v1", current, envelope, out->secret) &&
              pro_derive("z23.pair.epoch.rollover.credential.v1", out->secret, envelope, out->credential);
    if (ok) pro_psk_digest(out->secret, out->fingerprint);
    return ok;
}

static void pro_mac(const uint8_t secret[32], const uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES],
    const char *domain, size_t length, uint8_t out[32])
{
    struct hmac_sha3_256_ctx mac;
    hmac_sha3_256_init(&mac, secret, 32);
    hmac_sha3_256_write(&mac, (const uint8_t *)domain, strlen(domain) + 1);
    hmac_sha3_256_write(&mac, envelope, length);
    hmac_sha3_256_finalize(&mac, out);
    memory_cleanse(&mac, sizeof(mac));
}

static bool pro_equal(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t different = 0;
    for (size_t i = 0; i < 32; ++i) different |= (uint8_t)(a[i] ^ b[i]);
    return different == 0;
}

static bool pro_route_text(const uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES], char out[64])
{
    size_t n = 0;
    while (n < 64 && envelope[PRO_ROUTE + n]) ++n;
    if (!n || n >= 64) return false;
    for (size_t i = n + 1; i < 64; ++i) if (envelope[PRO_ROUTE + i]) return false;
    memcpy(out, envelope + PRO_ROUTE, n + 1);
    return true;
}

static bool pro_nonce_ok(const uint8_t envelope[PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES])
{
    uint8_t any = 0;
    for (size_t i = 0; i < 32; ++i) any |= envelope[PRO_NONCE + i];
    return any != 0;
}

static bool pro_epoch_shape(const uint8_t *envelope)
{
    uint32_t from = zcl_read_u32_le(envelope + PRO_FROM), to = zcl_read_u32_le(envelope + PRO_TO);
    return from && from < UINT32_MAX && to == from + 1 && zcl_read_u64_le(envelope + PRO_NEXT_KEY) >= 2;
}

static bool pro_time_shape(const uint8_t *envelope)
{
    uint64_t issued = zcl_read_u64_le(envelope + PRO_ISSUED);
    uint64_t current = zcl_read_u64_le(envelope + PRO_CURRENT_EXPIRY);
    uint64_t next = zcl_read_u64_le(envelope + PRO_NEXT_EXPIRY);
    uint64_t overlap = zcl_read_u64_le(envelope + PRO_OVERLAP);
    return issued && current > issued && next >= current && next - issued >= PAIR_EPOCH_ROLLOVER_MIN_TTL_S &&
           overlap > issued && overlap <= current && overlap - issued <= PAIR_EPOCH_ROLLOVER_OVERLAP_S;
}

static bool pro_shape(const uint8_t *envelope, size_t length)
{
    if (!envelope || length != PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES || memcmp(envelope, "Z23PER01", 8)) return false;
    char route[64];
    return pro_epoch_shape(envelope) && pro_time_shape(envelope) && zcl_read_u16_le(envelope + PRO_TARGET) &&
           zcl_read_u16_le(envelope + PRO_ROUTE_PORT) && pro_route_text(envelope, route) && pro_nonce_ok(envelope);
}

static enum pair_epoch_rollover_status pro_fresh(uint64_t now, const uint8_t *envelope)
{
    uint64_t issued = zcl_read_u64_le(envelope + PRO_ISSUED);
    uint64_t current = zcl_read_u64_le(envelope + PRO_CURRENT_EXPIRY);
    uint64_t next = zcl_read_u64_le(envelope + PRO_NEXT_EXPIRY);
    uint64_t overlap = zcl_read_u64_le(envelope + PRO_OVERLAP);
    if (!now || now >= current || now >= overlap) return PAIR_ROLLOVER_EXPIRED;
    if ((issued > now && issued - now > 300) || (issued <= now && now - issued > PAIR_EPOCH_ROLLOVER_MAX_AGE_S) ||
        next - now < PAIR_EPOCH_ROLLOVER_MIN_TTL_S) return PAIR_ROLLOVER_EXPIRED;
    return PAIR_ROLLOVER_OK;
}

static void pro_current_clear(struct prr_current *current)
{
    memory_cleanse(current, sizeof(*current));
}

const char *pair_epoch_rollover_status_name(enum pair_epoch_rollover_status status)
{
    static const char *const names[] = {
        "ok", "input", "not_due", "format", "state", "expired", "epoch", "replay",
        "peer", "auth", "publication", "activate", "receipt"
    };
    return status >= PAIR_ROLLOVER_OK && status <= PAIR_ROLLOVER_RECEIPT ? names[status] : "unknown";
}

static bool pro_issue_args(const struct pair_epoch_rollover_side *side, uint64_t now, uint64_t *ttl_s,
    const uint8_t *envelope, size_t capacity, const size_t *length)
{
    if (!side || side->role != PAIR_EPOCH_ROLLOVER_CLIENT || !pair_path_ok(side->state_dir) ||
        !pair_name_ok(side->peer) || !envelope || !length || capacity < PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES ||
        !now || now > UINT64_MAX - UINT64_C(2592000)) return false;
    if (!*ttl_s) *ttl_s = PAIR_EPOCH_ROLLOVER_DEFAULT_TTL_S;
    return *ttl_s >= PAIR_EPOCH_ROLLOVER_MIN_TTL_S && *ttl_s <= UINT64_C(2592000);
}

static enum pair_epoch_rollover_status pro_issue_load(const struct pair_epoch_rollover_side *side,
    uint64_t now, uint32_t *from, struct prr_current *current)
{
    uint32_t epochs[PAIR_EPOCH_LIST_MAX];
    size_t count = pair_epoch_list(side->state_dir, side->peer, epochs, PAIR_EPOCH_LIST_MAX);
    if (!count) return PAIR_ROLLOVER_STATE;
    *from = epochs[count - 1];
    if (pair_dir_max(side->state_dir, side->peer) != *from || *from == UINT32_MAX) return PAIR_ROLLOVER_EPOCH;
    return pro_current_load(side, *from, now, current);
}

static enum pair_epoch_rollover_status pro_issue_expiry(const struct prr_current *current,
    uint64_t now, uint64_t ttl_s, bool force, uint64_t *next_expiry)
{
    if (!force && current->ep.row.expires_at > now + PAIR_EPOCH_ROLLOVER_OVERLAP_S) return PAIR_ROLLOVER_NOT_DUE;
    if (current->ep.row.host_scope.binding.psk.key_epoch == UINT64_MAX) return PAIR_ROLLOVER_EPOCH;
    *next_expiry = now + ttl_s;
    if (*next_expiry < current->ep.row.expires_at) *next_expiry = current->ep.row.expires_at;
    return *next_expiry - current->ep.row.paired_at <= UINT64_C(2592000) ? PAIR_ROLLOVER_OK : PAIR_ROLLOVER_INPUT;
}

static bool pro_issue_fill(const struct prr_current *current, uint32_t from, uint64_t now,
    uint64_t next_expiry, uint8_t *envelope, struct prr_next_key *next)
{
    memset(envelope, 0, PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES);
    memcpy(envelope, "Z23PER01", 8);
    memcpy(envelope + PRO_ROUTE, current->ep.route_id, strlen(current->ep.route_id) + 1);
    memcpy(envelope + PRO_INITIATOR, current->local_key, 32);
    memcpy(envelope + PRO_RESPONDER, current->ep.peer_key, 32);
    memcpy(envelope + PRO_CREDENTIAL, current->ep.row.host_scope.binding.psk.credential_id, 32);
    pro_psk_digest(current->secret, envelope + PRO_CURRENT_FP);
    zcl_write_u32_le(envelope + PRO_FROM, from);
    zcl_write_u32_le(envelope + PRO_TO, from + 1);
    zcl_write_u64_le(envelope + PRO_NEXT_KEY, current->ep.row.host_scope.binding.psk.key_epoch + 1);
    zcl_write_u64_le(envelope + PRO_ISSUED, now);
    zcl_write_u64_le(envelope + PRO_CURRENT_EXPIRY, current->ep.row.expires_at);
    zcl_write_u64_le(envelope + PRO_NEXT_EXPIRY, next_expiry);
    uint64_t overlap = now + PAIR_EPOCH_ROLLOVER_OVERLAP_S;
    if (overlap > current->ep.row.expires_at) overlap = current->ep.row.expires_at;
    zcl_write_u64_le(envelope + PRO_OVERLAP, overlap);
    zcl_write_u16_le(envelope + PRO_TARGET, current->ep.target_port);
    zcl_write_u16_le(envelope + PRO_ROUTE_PORT, current->ep.route_port);
    if (!rng_host_fill(envelope + PRO_NONCE, 32) || !pro_next(current->secret, envelope, next)) return false;
    memcpy(envelope + PRO_NEXT_CREDENTIAL, next->credential, 32);
    memcpy(envelope + PRO_NEXT_FP, next->fingerprint, 32);
    pro_mac(current->secret, envelope, "z23.pair.epoch.rollover.mac.v1", PRO_BODY, envelope + PRO_MAC);
    return true;
}

enum pair_epoch_rollover_status pair_epoch_rollover_issue(const struct pair_epoch_rollover_side *side,
    uint64_t now, uint64_t ttl_s, bool force, uint8_t *envelope, size_t capacity, size_t *length)
{
    if (length) *length = 0;
    if (!pro_issue_args(side, now, &ttl_s, envelope, capacity, length)) return PAIR_ROLLOVER_INPUT;
    uint32_t from;
    struct prr_current current;
    enum pair_epoch_rollover_status status = pro_issue_load(side, now, &from, &current);
    if (status != PAIR_ROLLOVER_OK) return status;
    uint64_t next_expiry;
    status = pro_issue_expiry(&current, now, ttl_s, force, &next_expiry);
    struct prr_next_key next = {0};
    if (status == PAIR_ROLLOVER_OK) {
        if (pro_issue_fill(&current, from, now, next_expiry, envelope, &next)) *length = PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES;
        else status = PAIR_ROLLOVER_STATE;
    }
    memory_cleanse(&next, sizeof(next));
    pro_current_clear(&current);
    if (status != PAIR_ROLLOVER_OK) memory_cleanse(envelope, PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES);
    return status;
}

static bool pro_peer_binding(const struct pair_epoch_rollover_side *side, const uint8_t *envelope,
    const struct prr_current *current)
{
    char route[64];
    (void)pro_route_text(envelope, route);
    bool client = side->role == PAIR_EPOCH_ROLLOVER_CLIENT;
    const uint8_t *local = envelope + (client ? PRO_INITIATOR : PRO_RESPONDER);
    const uint8_t *peer = envelope + (client ? PRO_RESPONDER : PRO_INITIATOR);
    return !strcmp(route, current->ep.route_id) && !memcmp(local, current->local_key, 32) &&
           !memcmp(peer, current->ep.peer_key, 32);
}

static bool pro_epoch_binding(const uint8_t *envelope, const struct prr_current *current)
{
    uint64_t old_key = current->ep.row.host_scope.binding.psk.key_epoch;
    return !memcmp(envelope + PRO_CREDENTIAL, current->ep.row.host_scope.binding.psk.credential_id, 32) &&
           zcl_read_u64_le(envelope + PRO_CURRENT_EXPIRY) == current->ep.row.expires_at && old_key != UINT64_MAX &&
           zcl_read_u64_le(envelope + PRO_NEXT_KEY) == old_key + 1 &&
           zcl_read_u16_le(envelope + PRO_TARGET) == current->ep.target_port &&
           zcl_read_u16_le(envelope + PRO_ROUTE_PORT) == current->ep.route_port;
}

static bool pro_crypto_binding(const uint8_t *envelope, const struct prr_current *current, struct prr_next_key *next)
{
    uint8_t current_fp[32], mac[32];
    pro_psk_digest(current->secret, current_fp);
    pro_mac(current->secret, envelope, "z23.pair.epoch.rollover.mac.v1", PRO_BODY, mac);
    bool ok = pro_equal(current_fp, envelope + PRO_CURRENT_FP) && pro_equal(mac, envelope + PRO_MAC) &&
              pro_next(current->secret, envelope, next) &&
              memcmp(next->credential, current->ep.row.host_scope.binding.psk.credential_id, 32) != 0 &&
              pro_equal(next->credential, envelope + PRO_NEXT_CREDENTIAL) && pro_equal(next->fingerprint, envelope + PRO_NEXT_FP);
    memory_cleanse(current_fp, sizeof(current_fp));
    memory_cleanse(mac, sizeof(mac));
    return ok;
}

static enum pair_epoch_rollover_status pro_authenticate(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, size_t length, struct prr_current *current, struct prr_next_key *next)
{
    memset(current, 0, sizeof(*current));
    memset(next, 0, sizeof(*next));
    if (!pro_shape(envelope, length)) return PAIR_ROLLOVER_FORMAT;
    enum pair_epoch_rollover_status status = pro_fresh(now, envelope);
    if (status != PAIR_ROLLOVER_OK) return status;
    status = pro_current_load(side, zcl_read_u32_le(envelope + PRO_FROM), now, current);
    if (status != PAIR_ROLLOVER_OK) return status;
    if (!pro_peer_binding(side, envelope, current)) status = PAIR_ROLLOVER_PEER;
    else if (!pro_epoch_binding(envelope, current)) status = PAIR_ROLLOVER_EPOCH;
    else if (!pro_crypto_binding(envelope, current, next)) status = PAIR_ROLLOVER_AUTH;
    if (status != PAIR_ROLLOVER_OK) {
        pro_current_clear(current);
        memory_cleanse(next, sizeof(*next));
    }
    return status;
}

static bool pro_paths(const struct pair_epoch_rollover_side *side, const uint8_t *envelope,
    char *stage, char *final, size_t capacity)
{
    char nonce[65];
    zcl_hex_encode(envelope + PRO_NONCE, 32, nonce);
    int a = snprintf(stage, capacity, "%s/.rollover-%s-%u-%s", side->state_dir, side->peer,
                     (unsigned)zcl_read_u32_le(envelope + PRO_TO), nonce);
    int b = snprintf(final, capacity, "%s/%s-e%u", side->state_dir, side->peer,
                     (unsigned)zcl_read_u32_le(envelope + PRO_TO));
    return a >= 0 && (size_t)a < capacity && b >= 0 && (size_t)b < capacity;
}

static bool pro_next_route(const char *old, uint32_t from, uint32_t to, char out[64])
{
    char suffix[16];
    int n = snprintf(suffix, sizeof(suffix), "e%u", (unsigned)from);
    size_t length = strlen(old);
    if (n <= 0 || length <= (size_t)n || strcmp(old + length - (size_t)n, suffix)) return false;
    size_t base = length - (size_t)n;
    int written = snprintf(out + base, 64 - base, "e%u", (unsigned)to);
    if (base >= 64 || written < 0 || (size_t)written >= 64 - base) return false;
    memcpy(out, old, base);
    return true;
}

static bool pro_route_write(const struct pair_epoch_rollover_side *side, const struct prr_current *current,
    const char *stage, const char *final, uint32_t to, const uint8_t root[32])
{
    const char *name = side->role == PAIR_EPOCH_ROLLOVER_CLIENT ? "client.json" : "receiver.json";
    char path[PAIR_PATH_MAX + 32], old_text[PRR_TEXT_MAX], text[PRR_TEXT_MAX], profile[PAIR_PATH_MAX];
    char next_route[64] = {0};
    size_t length = 0;
    struct json_value old = {0};
    int n = snprintf(path, sizeof(path), "%s/%s", current->ep.dir, name);
    bool ok = n > 0 && (size_t)n < sizeof(path) && snprintf(profile, sizeof(profile), "%s/profile", final) < (int)sizeof(profile) &&
              pro_next_route(current->ep.route_id, current->ep.epoch, to, next_route) &&
              zcl_native_device_host_input_file_read(path, old_text, sizeof(old_text), &length) &&
              json_read(&old, old_text, length) && old.type == JSON_OBJ &&
              prr_rebind(&old, profile, current->ep.peer_key, root, next_route, text, sizeof(text));
    json_free(&old);
    return ok && prr_write_checked(stage, name, text, side->role == PAIR_EPOCH_ROLLOVER_RECEIVER);
}

static bool pro_rotate(const char *stage, const struct prr_current *current, const uint8_t *envelope,
    const struct prr_next_key *next, uint64_t now, uint8_t root[32], struct device_pairing_psk_publication *report)
{
    char profile[PAIR_PATH_MAX];
    struct device_identity identity = {0};
    struct device_identity_publication_report publication;
    struct device_pairing_store store;
    struct db_device_pairing row = current->ep.row, found;
    uint8_t old_root[32], proposal[32];
    snprintf(profile, sizeof(profile), "%s/profile", stage);
    bool ok = device_identity_open(&identity, profile, false, &publication).ok &&
              device_identity_pair_store(&identity, current->ep.peer_key, &store).ok &&
              db_device_pairing_inspect(&store, current->ep.peer_key, &found, old_root) &&
              !memcmp(old_root, current->ep.root, 32) && !memcmp(found.host_scope.binding.psk.credential_id,
                  current->ep.row.host_scope.binding.psk.credential_id, 32);
    row.expires_at = zcl_read_u64_le(envelope + PRO_NEXT_EXPIRY);
    memcpy(row.host_scope.binding.psk.credential_id, next->credential, 32);
    row.host_scope.binding.psk.key_epoch = zcl_read_u64_le(envelope + PRO_NEXT_KEY);
    if (ok) ok = device_pairing_host_proposal_root(&row, proposal) &&
                 db_device_pairing_rotate_host_psk(&store, &row, next->secret, proposal, old_root, now, report) &&
                 db_device_pairing_inspect(&store, current->ep.peer_key, &found, root) &&
                 found.expires_at == row.expires_at && !memcmp(found.host_scope.binding.psk.credential_id, next->credential, 32);
    device_identity_close(&identity);
    memory_cleanse(&row, sizeof(row));
    return ok;
}

static bool pro_sync_directory(const char *directory)
{
    int fd = open(directory, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    bool ok = fd >= 0 && fsync(fd) == 0;
    return (fd < 0 || close(fd) == 0) && ok;
}

static bool pro_receipt(const struct pair_epoch_rollover_side *side, const struct prr_current *installed,
    const uint8_t *envelope, uint8_t digest_out[32])
{
    struct authority_receipt_header header = {0};
    struct sha3_256_ctx hash;
    char name[96], final_path[PAIR_PATH_MAX + 96];
    snprintf(header.schema, sizeof(header.schema), "z23.device.pair.rollover.v1");
    sha3_256_init(&hash);
    sha3_256_write(&hash, envelope, PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES);
    sha3_256_finalize(&hash, header.artifact_digest);
    sha3_256_init(&hash);
    sha3_256_write(&hash, envelope + PRO_ROUTE, 64);
    sha3_256_write(&hash, envelope + PRO_FROM, 8);
    sha3_256_finalize(&hash, header.context_anchor);
    sha3_256_init(&hash);
    sha3_256_write(&hash, installed->ep.root, 32);
    sha3_256_write(&hash, envelope + PRO_NEXT_FP, 32);
    sha3_256_write(&hash, envelope + PRO_NEXT_EXPIRY, 16);
    sha3_256_finalize(&hash, header.detail_digest);
    snprintf(name, sizeof(name), "rollover-%s-%s-e%u.receipt", installed->ep.client, side->peer, installed->ep.epoch);
    if (!authority_receipt_header_seal_and_write(&header, side->state_dir, name, final_path, sizeof(final_path))) return false;
    memcpy(digest_out, header.receipt_digest, 32);
    return true;
}

static void pro_result_fill(struct pair_epoch_rollover_result *result, const struct prr_next_key *next,
    const uint8_t *envelope)
{
    result->epoch = zcl_read_u32_le(envelope + PRO_TO);
    result->previous_epoch = zcl_read_u32_le(envelope + PRO_FROM);
    result->expires_at = zcl_read_u64_le(envelope + PRO_NEXT_EXPIRY);
    result->overlap_until = zcl_read_u64_le(envelope + PRO_OVERLAP);
    zcl_hex_encode(next->fingerprint, 8, result->psk_fingerprint);
}

static enum pair_epoch_rollover_status pro_apply_preflight(const struct pair_epoch_rollover_side *side,
    const uint8_t *envelope, char stage[PAIR_PATH_MAX], char final[PAIR_PATH_MAX])
{
    uint32_t from = zcl_read_u32_le(envelope + PRO_FROM), to = zcl_read_u32_le(envelope + PRO_TO);
    uint32_t maximum = pair_dir_max(side->state_dir, side->peer);
    if (maximum >= to) return PAIR_ROLLOVER_REPLAY;
    if (maximum != from) return PAIR_ROLLOVER_EPOCH;
    if (!pro_paths(side, envelope, stage, final, PAIR_PATH_MAX)) return PAIR_ROLLOVER_INPUT;
    return access(final, F_OK) == 0 || access(stage, F_OK) == 0 ? PAIR_ROLLOVER_REPLAY : PAIR_ROLLOVER_OK;
}

static enum pair_epoch_rollover_status pro_apply_stage(const struct pair_epoch_rollover_side *side,
    const struct prr_current *current, const uint8_t *envelope, const struct prr_next_key *next,
    uint64_t now, const char *stage, const char *final, uint8_t root[32], struct pair_epoch_rollover_result *result)
{
    if (!pair_epoch_stage_clone(current->ep.dir, stage)) {
        pair_epoch_stage_remove(stage);
        return PAIR_ROLLOVER_PUBLICATION;
    }
    struct device_pairing_psk_publication publication = {0};
    uint32_t to = zcl_read_u32_le(envelope + PRO_TO);
    if (!pro_rotate(stage, current, envelope, next, now, root, &publication) ||
        !pro_route_write(side, current, stage, final, to, root)) {
        if (!publication.mutation_attempted) pair_epoch_stage_remove(stage);
        else memcpy(result->staging_dir, stage, strlen(stage) + 1);
        return PAIR_ROLLOVER_PUBLICATION;
    }
    if (rename(stage, final) != 0) {
        memcpy(result->staging_dir, stage, strlen(stage) + 1);
        return PAIR_ROLLOVER_ACTIVATE;
    }
    result->applied = true;
    return pro_sync_directory(side->state_dir) ? PAIR_ROLLOVER_OK : PAIR_ROLLOVER_ACTIVATE;
}

static enum pair_epoch_rollover_status pro_apply_finish(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, const struct prr_next_key *next,
    const uint8_t root[32], struct pair_epoch_rollover_result *result)
{
    struct prr_current installed;
    enum pair_epoch_rollover_status status = pro_current_load(side, zcl_read_u32_le(envelope + PRO_TO), now, &installed);
    if (status != PAIR_ROLLOVER_OK || memcmp(installed.ep.root, root, 32) || !pro_equal(installed.secret, next->secret))
        status = PAIR_ROLLOVER_ACTIVATE;
    if (status == PAIR_ROLLOVER_OK) {
        pro_result_fill(result, next, envelope);
        result->receipt_written = pro_receipt(side, &installed, envelope, result->receipt_digest);
        if (!result->receipt_written) status = PAIR_ROLLOVER_RECEIPT;
        else pro_mac(next->secret, envelope, "z23.pair.epoch.rollover.ack.v1",
                     PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES, result->acknowledgement);
    }
    pro_current_clear(&installed);
    return status;
}

enum pair_epoch_rollover_status pair_epoch_rollover_verify_apply(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, size_t length, struct pair_epoch_rollover_result *result)
{
    if (!result) return PAIR_ROLLOVER_INPUT;
    memset(result, 0, sizeof(*result));
    struct prr_current current;
    struct prr_next_key next;
    enum pair_epoch_rollover_status status = pro_authenticate(side, now, envelope, length, &current, &next);
    if (status != PAIR_ROLLOVER_OK) return status;
    char stage[PAIR_PATH_MAX] = {0}, final[PAIR_PATH_MAX] = {0};
    uint8_t root[32];
    status = pro_apply_preflight(side, envelope, stage, final);
    if (status == PAIR_ROLLOVER_OK) {
        result->mutation_attempted = true;
        status = pro_apply_stage(side, &current, envelope, &next, now, stage, final, root, result);
    }
    if (status == PAIR_ROLLOVER_OK) status = pro_apply_finish(side, now, envelope, &next, root, result);
    memory_cleanse(&next, sizeof(next));
    pro_current_clear(&current);
    return status;
}

enum pair_epoch_rollover_status pair_epoch_rollover_ack_verify(const struct pair_epoch_rollover_side *side,
    uint64_t now, const uint8_t *envelope, size_t length, const uint8_t acknowledgement[32])
{
    if (!acknowledgement) return PAIR_ROLLOVER_INPUT;
    struct prr_current current;
    struct prr_next_key next;
    enum pair_epoch_rollover_status status = pro_authenticate(side, now, envelope, length, &current, &next);
    if (status == PAIR_ROLLOVER_OK) {
        uint8_t expected[32];
        pro_mac(next.secret, envelope, "z23.pair.epoch.rollover.ack.v1", PAIR_EPOCH_ROLLOVER_ENVELOPE_BYTES, expected);
        if (!pro_equal(expected, acknowledgement)) status = PAIR_ROLLOVER_AUTH;
        memory_cleanse(expected, sizeof(expected));
    }
    memory_cleanse(&next, sizeof(next));
    pro_current_clear(&current);
    return status;
}
#else
typedef int native_pair_renew_run_unsupported_on_windows;
#endif

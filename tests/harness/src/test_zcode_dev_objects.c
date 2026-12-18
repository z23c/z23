/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove canonical ZCODE task/candidate/policy/review/receipt wires. */

#include "test/test_core.h"

#include "test/public_shape_fixture.h"

#include "dev/dev_git_tree.h"
#include "base/hex.h"
#include "base/bytes.h"
#include "codeindex/codeindex_merkle.h"
#include "command/native_command.h"
#include "config/command_catalog.h"
#include "controllers/agent_impact_rules.h"
#include "controllers/rpc_client.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"
#include "json/json.h"
#include "models/build_fabric.h"
#include "models/build_proof_event.h"
#include "models/database.h"
#include "models/database_owner_lease.h"
#include "models/zcode_lane.h"
#include "platform/directory_compat.h"
#include "platform/time_compat.h"
#include "services/build_fabric_service.h"
#include "services/build_fabric_async.h"
#include "services/build_fabric_worker.h"
#include "services/zcode_lane_service.h"
#include "services/zcode_lane_view_service.h"
#include "hotswap/hotswap_service.h"
#include "util/safe_alloc.h"
#include "util/spawn.h"
#include "vcs/package_manifest.h"
#include "vcs/package_mapping.h"
#include "vcs/package_index.h"
#include "vcs/package_deps.h"
#include "vcs/package_recipe.h"
#include "vcs/package_store.h"
#include "vcs/source_package_checkout.h"
#include "vcs/source_package_transport.h"
#include "vcs/vcs_devloop.h"
#include "vcs/vcs_devloop_mirror.h"
#include "vcs/build_action.h"
#include "vcs/build_artifact_manifest.h"
#include "vcs/package_build.h"
#include "vcs/vcs_object.h"
#include "vcs/zcode_dev.h"
#include "vcs/zcode_commons.h"
#include "vcs/zcode_dht_record.h"
#include "vcs/zcode_agent_context.h"
#include "vcs/zcode_app_run_observation.h"
#include "vcs/zcode_lane.h"
#include "vcs/zcode_publication.h"
#include "vcs/zcode_publication_index.h"
#include "vcs/zcode_work_context.h"
#include "vcs/zcode_work_node.h"
#include "vcs/zcode_work_pull_receipt.h"
#include "vcs/zcode_work_swarm.h"
#include "vcs/zcode_observation_mmr.h"
#include "vcs/signed_evidence.h"
#include "vcs/zcode_write_scope.h"
#include "vcs/zcode_patch.h"
#include "vcs/zcode_candidate_bundle.h"
#include "vcs/zcode_candidate_tree.h"
#include "vcs/zcode_action_input.h"
#include "vcs/zcode_task_authority.h"
#include "vcs/zcode_task_authority_bundle.h"
#include "vcs/zcode_task_index.h"
#include "vcs/zcode_task_context.h"
#include "vcs/vcs.h"
#include "config/boot_zcode_async_select.h"
#include "config/db_service.h"
#include "config/runtime.h"

#include <secp256k1.h>
#include <dirent.h>
#if defined(__linux__)
#include <sys/vfs.h>
#include <sys/mount.h>
#include <linux/magic.h>
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static bool zd_index_drop_object(const char *workspace,
                                 const uint8_t root[32]);
#include <unistd.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif

static bool zd_index_drop_object(const char *workspace,
                                 const uint8_t root[32]);

static bool zd_publication_check(struct node_db *ndb, const char *workspace,
    const char *action, const struct zcode_lane_status *lane,
    const struct vcs_zcode_publication_v1 *intent, const uint8_t signer[32],
    struct zcode_accepted_work_status *out)
{
    return zcode_publication_check_accepted_readonly(ndb, workspace,
        lane->receipt_root_sha3, lane->task_root_sha3, lane->proof_policy_root_sha3,
        action, intent, signer, lane->created_at, out).ok;
}

static bool zd_publication_binding_refused(struct node_db *ndb, const char *workspace,
    const char *action, const struct zcode_lane_status *lane,
    const struct vcs_zcode_publication_v1 *intent, const uint8_t signer[32])
{
    struct zcode_accepted_work_status out;
    memset(&out, 0xa5, sizeof(out));
    return !zd_publication_check(ndb, workspace, action, lane, intent, signer, &out) &&
        !zcl_bytes_any_set((const uint8_t *)&out, sizeof(out));
}

static bool zd_publication_binding(struct node_db *ndb, const char *workspace,
    const char *action, const struct zcode_lane_status *lane,
    const uint8_t secret[32], const uint8_t signer[32])
{
    struct vcs_zcode_publication_v1 intent = {
        .schema_version = 1, .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
        .target_ref = "refs/heads/main", .created_unix = lane->created_at,
    };
    memset(intent.target_identity_root, 7, 32);
    memset(intent.authority_root, 8, 32); /* Inert coordinates, not a grant. */
    memset(intent.expected_base, 1, 20);
    memset(intent.head_commit, 2, 20);
    if (!zcl_hex_decode_lower(lane->candidate_root_sha3, intent.candidate_root, 32) ||
        !zcl_hex_decode_lower(lane->proof_set_root_sha3, intent.proof_set_root, 32) ||
        vcs_zcode_publication_seal(&intent, secret, signer) != VCS_ZCODE_DEV_OK)
        return false;
    struct zcode_accepted_work_status out;
    if (!zd_publication_check(ndb, workspace, action, lane, &intent, signer, &out) ||
        memcmp(out.accepted.proof_set_root, intent.proof_set_root, 32) != 0)
        return false;
    for (unsigned i = 0; i < 4; i++) {
        struct vcs_zcode_publication_v1 wrong = intent;
        if (i == 0) wrong.proof_set_root[0] ^= 1;
        if (i == 1) wrong.candidate_root[0] ^= 1;
        if (i == 2) wrong.created_unix++;
        if (i == 3) wrong.created_unix--;
        if (vcs_zcode_publication_seal(&wrong, secret, signer) != VCS_ZCODE_DEV_OK ||
            !zd_publication_binding_refused(ndb, workspace, action, lane, &wrong, signer))
            return false;
    }
    uint8_t wrong_signer[32];
    memcpy(wrong_signer, signer, 32); wrong_signer[0] ^= 1;
    bool key_refused = zd_publication_binding_refused(ndb, workspace, action,
                                                     lane, &intent, wrong_signer);
    intent.signature[0] ^= 1;
    return key_refused &&
        zd_publication_binding_refused(ndb, workspace, action, lane, &intent, signer);
}

static bool zd_query_only(struct node_db *ndb, int *out)
{
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_prepare_v2(ndb->db, "PRAGMA query_only", -1, &stmt, NULL) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_ROW;
    if (ok) *out = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return ok;
}

static bool zd_publication_binding_readonly(struct node_db *ndb, const char *workspace,
    const char *action, const struct zcode_lane_status *lane,
    const uint8_t secret[32], const uint8_t signer[32])
{
    int prior = 0;
    if (!zd_query_only(ndb, &prior)) return false;
    int before = sqlite3_total_changes(ndb->db);
    bool enabled = node_db_exec(ndb, "PRAGMA query_only=ON");
    bool ok = enabled && zd_publication_binding(ndb, workspace, action, lane, secret, signer);
    int after = sqlite3_total_changes(ndb->db);
    bool restored = node_db_exec(ndb, prior ? "PRAGMA query_only=ON" : "PRAGMA query_only=OFF");
    return ok && restored && before == after;
}

static bool zd_publication_binding_persist(struct node_db *ndb,
    const char *workspace, const char *action,
    const struct zcode_lane_status *lane, const uint8_t secret[32],
    const uint8_t signer[32], uint8_t stored_root[32])
{
    struct vcs_zcode_publication_v1 intent = {
        .schema_version = 1,
        .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
        .target_ref = "refs/heads/main",
        .created_unix = lane->created_at,
    };
    memset(intent.target_identity_root, 7, 32);
    memset(intent.authority_root, 8, 32); /* No dispatch grant. */
    memset(intent.expected_base, 1, 20);
    memset(intent.head_commit, 2, 20);
    if (!zcl_hex_decode_lower(lane->candidate_root_sha3, intent.candidate_root, 32) ||
        !zcl_hex_decode_lower(lane->proof_set_root_sha3, intent.proof_set_root, 32) ||
        vcs_zcode_publication_seal(&intent, secret, signer) != VCS_ZCODE_DEV_OK)
        return false;
    struct vcs_zcode_publication_v1 wrong = intent, loaded;
    wrong.proof_set_root[0] ^= 1;
    if (vcs_zcode_publication_seal(&wrong, secret, signer) != VCS_ZCODE_DEV_OK)
        return false;
    uint8_t wrong_root[32], refused_root[32];
    struct zcode_accepted_work_status accepted;
    memset(refused_root, 0xa5, sizeof(refused_root));
    memset(&accepted, 0xa5, sizeof(accepted));
    if (vcs_zcode_publication_root(&wrong, wrong_root) != VCS_ZCODE_DEV_OK ||
        zcode_publication_store_accepted(ndb, workspace,
            lane->receipt_root_sha3, lane->task_root_sha3,
            lane->proof_policy_root_sha3, action, &wrong, signer,
            lane->created_at, refused_root, &accepted).ok ||
        zcl_bytes_any_set(refused_root, sizeof(refused_root)) ||
        zcl_bytes_any_set((const uint8_t *)&accepted, sizeof(accepted)) ||
        vcs_object_has(workspace, wrong_root))
        return false;
    if (!zcode_publication_store_accepted(ndb, workspace,
            lane->receipt_root_sha3, lane->task_root_sha3,
            lane->proof_policy_root_sha3, action, &intent, signer,
            lane->created_at, stored_root, &accepted).ok ||
        memcmp(accepted.accepted.proof_set_root, intent.proof_set_root, 32) != 0 ||
        !vcs_zcode_publication_load_verified(workspace, stored_root,
                                              signer, &loaded) ||
        memcmp(&loaded, &intent, sizeof(intent)) != 0)
        return false;
    uint8_t repeated[32];
    return zcode_publication_store_accepted(ndb, workspace,
        lane->receipt_root_sha3, lane->task_root_sha3,
        lane->proof_policy_root_sha3, action, &intent, signer,
        lane->created_at, repeated, &accepted).ok &&
        memcmp(repeated, stored_root, sizeof(repeated)) == 0;
}

static bool zd_publication_attachment_persist(struct node_db *ndb,
    const char *workspace, const char *action,
    const struct zcode_lane_status *lane, const uint8_t secret[32],
    const uint8_t signer[32], const uint8_t publication_root[32],
    uint8_t attachment_root[32])
{
    struct vcs_zcode_publication_v1 intent;
    if (!vcs_zcode_publication_load_verified(workspace, publication_root,
                                             signer, &intent))
        return false;
    struct vcs_zcode_publication_attachment_v1 attachment = {
        .schema_version = 1,
        .created_unix = lane->created_at,
    };
    memcpy(attachment.publication_root, publication_root, 32);
    memcpy(attachment.expected_base, intent.expected_base, 32);
    memcpy(attachment.head_commit, intent.head_commit, 32);
    memset(attachment.bundle_sha256, 9, 32); /* Isolated fixture bundle. */
    if (vcs_zcode_publication_attachment_seal(&attachment, secret, signer) !=
            VCS_ZCODE_DEV_OK)
        return false;
    struct zcode_accepted_work_status accepted;
    if (!zcode_publication_attachment_store_accepted(ndb, workspace,
            lane->receipt_root_sha3, lane->task_root_sha3,
            lane->proof_policy_root_sha3, action, publication_root,
            &attachment, signer, lane->created_at, attachment_root,
            &accepted).ok ||
        memcmp(accepted.accepted.proof_set_root, intent.proof_set_root, 32) != 0)
        return false;
    struct vcs_zcode_publication_attachment_v1 loaded;
    return vcs_zcode_publication_attachment_load_verified(workspace,
        attachment_root, signer, &loaded) &&
        memcmp(&loaded, &attachment, sizeof(attachment)) == 0;
}

static void zd_root(uint8_t out[32], uint8_t value)
{
    memset(out, value, 32);
}

static unsigned zd_boot_probe_calls;

static bool zd_count_boot_probe(const char *path)
{
    (void)path;
    zd_boot_probe_calls++;
    return false;
}

static bool zd_provider_chain_accept(
    void *context, const struct vcs_zcode_dht_delegation *delegation)
{
    unsigned *calls = context;
    (*calls)++;
    return delegation->beacon_height == 120u;
}

static bool zd_provider_record(
    const uint8_t transport_root[32],
    struct vcs_zcode_dht_record_verify_context *verify,
    struct vcs_zcode_dht_record *record,
    uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES], unsigned *chain_calls)
{
    uint8_t online_seed[32], online_pub[32], online_secret[32];
    uint8_t noise[32], beacon[32], master_seed[32];
    zd_root(online_seed, 0x22);
    zd_root(noise, 0x33);
    zd_root(beacon, 0x44);
    zd_root(master_seed, 0x55);
    ed25519_keypair(online_pub, online_secret, online_seed);
    memset(online_secret, 0, sizeof(online_secret));
    memset(verify, 0, sizeof(*verify));
    zd_root(verify->network_genesis, 0x01);
    verify->now_unix = 1500;
    verify->authority_verify = zd_provider_chain_accept;
    verify->authority_ctx = chain_calls;
    memset(record, 0, sizeof(*record));
    record->kind = VCS_ZCODE_DHT_RECORD_PROVIDER;
    (void)snprintf(record->namespace_name, sizeof(record->namespace_name),
                   "zclassic23.source");
    memcpy(record->network_genesis, verify->network_genesis, 32);
    memcpy(record->transport_root, transport_root, 32);
    record->sequence = 1;
    record->not_before = 1200;
    record->expiry = 1800;
    bool ok = vcs_zcode_dht_delegation_sign(
            &record->delegation, verify->network_genesis, online_pub, noise,
            120, beacon, 1000, 3000, 1, master_seed) ==
            VCS_ZCODE_DHT_DELEGATION_OK &&
        vcs_zcode_dht_delegation_node_id(
            record->provider_node_id, &record->delegation) &&
        vcs_zcode_dht_record_sign(record, online_seed) ==
            VCS_ZCODE_DHT_RECORD_OK &&
        vcs_zcode_dht_record_encode(record, wire) ==
            VCS_ZCODE_DHT_RECORD_OK;
    memset(online_seed, 0, sizeof(online_seed));
    memset(master_seed, 0, sizeof(master_seed));
    return ok;
}

static bool zd_storage_ack_record(
    const uint8_t transport_root[32], uint8_t identity_byte,
    uint8_t owner_group_byte, uint64_t now_unix,
    struct vcs_zcode_dht_record *record,
    uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES])
{
    uint8_t online_seed[32], online_pub[32], online_secret[32];
    uint8_t noise[32], beacon[32], master_seed[32], genesis[32];
    memset(online_seed, identity_byte, sizeof(online_seed));
    memset(noise, (uint8_t)(identity_byte + 1u), sizeof(noise));
    memset(beacon, 0x44, sizeof(beacon));
    memset(master_seed, (uint8_t)(identity_byte + 2u),
           sizeof(master_seed));
    memset(genesis, 0x01, sizeof(genesis));
    ed25519_keypair(online_pub, online_secret, online_seed);
    memset(online_secret, 0, sizeof(online_secret));
    memset(record, 0, sizeof(*record));
    record->kind = VCS_ZCODE_DHT_RECORD_STORAGE_ACK;
    (void)snprintf(record->namespace_name, sizeof(record->namespace_name),
                   "zclassic23.source");
    memcpy(record->network_genesis, genesis, 32);
    memcpy(record->transport_root, transport_root, 32);
    memset(record->owner_group, owner_group_byte,
           sizeof(record->owner_group));
    record->sequence = 1;
    record->not_before = now_unix > 60u ? now_unix - 60u : 0u;
    record->expiry = now_unix + 3600u;
    bool ok = vcs_zcode_dht_delegation_sign(
            &record->delegation, genesis, online_pub, noise, 120, beacon,
            now_unix > 120u ? now_unix - 120u : 0u,
            now_unix + 7200u, 1, master_seed) ==
            VCS_ZCODE_DHT_DELEGATION_OK &&
        vcs_zcode_dht_delegation_node_id(
            record->provider_node_id, &record->delegation) &&
        vcs_zcode_dht_record_sign(record, online_seed) ==
            VCS_ZCODE_DHT_RECORD_OK &&
        vcs_zcode_dht_record_encode(record, wire) ==
            VCS_ZCODE_DHT_RECORD_OK;
    memset(online_seed, 0, sizeof(online_seed));
    memset(master_seed, 0, sizeof(master_seed));
    return ok;
}

static bool zd_source_reproduction_record(
    const uint8_t transport_root[32], const uint8_t source_root[32],
    uint8_t identity_byte, uint8_t master_byte, uint8_t owner_group_byte,
    const char *namespace_name, uint64_t now_unix,
    struct vcs_zcode_dht_record *record,
    uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES])
{
    uint8_t online_seed[32], online_pub[32], online_secret[32];
    uint8_t noise[32], beacon[32], master_seed[32], genesis[32];
    memset(online_seed, identity_byte, sizeof(online_seed));
    memset(noise, (uint8_t)(identity_byte + 1u), sizeof(noise));
    memset(beacon, 0x44, sizeof(beacon));
    memset(master_seed, master_byte, sizeof(master_seed));
    memset(genesis, 0x01, sizeof(genesis));
    ed25519_keypair(online_pub, online_secret, online_seed);
    memset(online_secret, 0, sizeof(online_secret));
    memset(record, 0, sizeof(*record));
    record->kind = VCS_ZCODE_DHT_RECORD_SOURCE_REPRODUCTION_ACK;
    (void)snprintf(record->namespace_name,
                   sizeof(record->namespace_name), "%s", namespace_name);
    memcpy(record->network_genesis, genesis, 32);
    memcpy(record->semantic_root, source_root, 32);
    memcpy(record->transport_root, transport_root, 32);
    memset(record->owner_group, owner_group_byte,
           sizeof(record->owner_group));
    record->sequence = 1;
    record->not_before = now_unix > 60u ? now_unix - 60u : 0u;
    record->expiry = now_unix + 3600u;
    bool ok = vcs_zcode_dht_delegation_sign(
            &record->delegation, genesis, online_pub, noise, 120, beacon,
            now_unix > 120u ? now_unix - 120u : 0u,
            now_unix + 7200u, 1, master_seed) ==
            VCS_ZCODE_DHT_DELEGATION_OK &&
        vcs_zcode_dht_delegation_node_id(
            record->provider_node_id, &record->delegation) &&
        vcs_zcode_dht_record_sign(record, online_seed) ==
            VCS_ZCODE_DHT_RECORD_OK &&
        vcs_zcode_dht_record_encode(record, wire) ==
            VCS_ZCODE_DHT_RECORD_OK;
    memset(online_seed, 0, sizeof(online_seed));
    memset(master_seed, 0, sizeof(master_seed));
    return ok;
}

static char zd_collect_ack_wires[2]
    [VCS_ZCODE_DHT_RECORD_WIRE_BYTES * 2u + 1u];
static char zd_collect_transport_hex[65];
static size_t zd_collect_ack_wire_count;
static const char *zd_collect_kind = "storage_ack";
static unsigned zd_collect_genesis_calls;
static unsigned zd_collect_begin_calls;
static unsigned zd_collect_poll_calls;
static unsigned zd_collect_cancel_calls;
static bool zd_collect_selector_exact;

static bool zd_collect_begin_selector_exact(const char *params_json)
{
    char kind_selector[96];
    int kind_len = snprintf(kind_selector, sizeof(kind_selector),
                            "\"kind\":\"%s\"", zd_collect_kind);
    return params_json &&
        kind_len > 0 && (size_t)kind_len < sizeof(kind_selector) &&
        strstr(params_json, kind_selector) &&
        strstr(params_json, "\"namespace\":\"zclassic23.source\"") &&
        strstr(params_json, "\"include_evidence_wires\":true") &&
        strstr(params_json, zd_collect_transport_hex);
}

static char *zd_collect_poll_body(void)
{
    size_t cap = 256u + zd_collect_ack_wire_count *
        (VCS_ZCODE_DHT_RECORD_WIRE_BYTES * 2u + 32u);
    char *body = zcl_malloc(cap, "test.zcode_dev.collect_poll");
    if (!body)
        return NULL;
    int n = zd_collect_ack_wire_count == 0u
        ? snprintf(body, cap,
                   "{\"ok\":true,\"state\":\"complete\","
                   "\"records\":[]}")
        : zd_collect_ack_wire_count == 1u
        ? snprintf(body, cap,
                   "{\"ok\":true,\"state\":\"complete\","
                   "\"records\":[{\"record_wire\":\"%s\"}]}",
                   zd_collect_ack_wires[0])
        : snprintf(body, cap,
                   "{\"ok\":true,\"state\":\"complete\","
                   "\"records\":[{\"record_wire\":\"%s\"},"
                   "{\"record_wire\":\"%s\"}]}",
                   zd_collect_ack_wires[0],
                   zd_collect_ack_wires[1]);
    if (n <= 0 || (size_t)n >= cap) {
        free(body);
        return NULL;
    }
    return body;
}

static char *zd_collect_rpc_hook(const char *method, const char *params_json)
{
    if (strcmp(method, "getblockhash") == 0) {
        zd_collect_genesis_calls++;
        return zcl_strdup(
            "\"0101010101010101010101010101010101010101010101010101010101010101\"",
            "test.zcode_dev.collect_genesis");
    }
    if (strcmp(method, "zcode_dht_record_begin") == 0) {
        zd_collect_begin_calls++;
        zd_collect_selector_exact = zd_collect_begin_selector_exact(params_json);
        return zcl_strdup(
            "{\"ok\":true,\"state\":\"pending\","
            "\"lookup_id\":\"11111111111111111111111111111111\","
            "\"owner_token\":\"22222222222222222222222222222222\"}",
            "test.zcode_dev.collect_begin");
    }
    if (strcmp(method, "zcode_dht_record_poll") == 0) {
        zd_collect_poll_calls++;
        return zd_collect_poll_body();
    }
    if (strcmp(method, "zcode_dht_record_cancel") == 0) {
        zd_collect_cancel_calls++;
        return zcl_strdup("{\"ok\":true,\"canceled\":true}",
                          "test.zcode_dev.collect_cancel");
    }
    return zcl_strdup("{\"ok\":false,\"code\":\"UNEXPECTED_RPC\"}",
                      "test.zcode_dev.collect_unexpected");
}

static bool zd_secp_pubkey(secp256k1_context *ctx,
                           const uint8_t secret[32], uint8_t out[33])
{
    secp256k1_pubkey key;
    size_t len = 33;
    return secp256k1_ec_pubkey_create(ctx, &key, secret) == 1 &&
        secp256k1_ec_pubkey_serialize(
            ctx, out, &len, &key, SECP256K1_EC_COMPRESSED) == 1 &&
        len == 33;
}

static bool zd_secp_signature(secp256k1_context *ctx,
                              const uint8_t secret[32],
                              const uint8_t digest[32], uint8_t out[64])
{
    secp256k1_ecdsa_signature signature, normalized;
    if (secp256k1_ecdsa_sign(
            ctx, &signature, digest, secret, NULL, NULL) != 1)
        return false;
    (void)secp256k1_ecdsa_signature_normalize(
        ctx, &normalized, &signature);
    return secp256k1_ecdsa_signature_serialize_compact(
               ctx, out, &normalized) == 1;
}

static bool zd_write_text(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool zd_seed_offline_vendor_inputs(const char *workspace)
{
    static const char *const names[] = {
        "leveldb-1.23.tar.gz",
        "libevent-2.1.12.tar.gz",
        "openssl-3.0.16.tar.gz",
        "sqlite-amalgamation-3510300.zip",
        "zlib-1.3.1.tar.gz",
    };
    char vendor[1024], cache[1024], path[1200];
    int vn = snprintf(vendor, sizeof(vendor), "%s/vendor", workspace);
    int cn = snprintf(cache, sizeof(cache), "%s/.cache", vendor);
    if (vn <= 0 || (size_t)vn >= sizeof(vendor) ||
        cn <= 0 || (size_t)cn >= sizeof(cache) ||
        (platform_directory_create(vendor, 0700) != 0 && errno != EEXIST) ||
        (platform_directory_create(cache, 0700) != 0 && errno != EEXIST))
        return false;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        int n = snprintf(path, sizeof(path), "%s/%s", cache, names[i]);
        if (n <= 0 || (size_t)n >= sizeof(path) ||
            !zd_write_text(path, names[i]))
            return false;
    }
    return true;
}

static bool zd_copy_tagged_object(
    const char *source_store, const char *destination_store,
    const uint8_t root[32], uint8_t tag)
{
    uint8_t *wire = NULL, copied[32];
    size_t wire_len = 0;
    bool ok = vcs_object_get(source_store, root, tag,
                             &wire, &wire_len) == 0 &&
        vcs_object_put(destination_store, wire, wire_len, tag, copied) &&
        memcmp(copied, root, 32) == 0;
    free(wire);
    return ok;
}

static bool zd_no_accept_publish_stage(const char *datadir)
{
    DIR *dir = opendir(datadir);
    if (!dir) return false;
    bool clean = true;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strncmp(entry->d_name, ".accept-publish-", 16) == 0) {
            clean = false;
            break;
        }
    }
    closedir(dir);
    return clean;
}

static bool zd_copy_executable(const char *source, const char *destination)
{
    FILE *in = fopen(source, "rb");
    FILE *out = in ? fopen(destination, "wb") : NULL;
    if (!in || !out) {
        if (out) fclose(out);
        if (in) fclose(in);
        return false;
    }
    uint8_t buffer[16384]; bool ok = true;
    for (;;) {
        size_t got = fread(buffer, 1, sizeof(buffer), in);
        if (got > 0 && fwrite(buffer, 1, got, out) != got) ok = false;
        if (got < sizeof(buffer)) {
            if (ferror(in)) ok = false;
            break;
        }
    }
    ok = fclose(out) == 0 && fclose(in) == 0 && ok;
    return ok && chmod(destination, 0500) == 0;
}

static void zd_policy(struct vcs_zcode_proof_policy_v1 *p)
{
    memset(p, 0, sizeof(*p));
    p->schema_version = VCS_ZCODE_DEV_VERSION;
    p->required_proofs = VCS_ZCODE_PROOF_COMPILE | VCS_ZCODE_PROOF_TEST |
                         VCS_ZCODE_PROOF_FUZZ | VCS_ZCODE_PROOF_REVIEW |
                         VCS_ZCODE_PROOF_LOCAL_REPRODUCTION;
    p->minimum_compile_receipts = 2;
    p->minimum_test_receipts = 2;
    p->minimum_fuzz_receipts = 1;
    p->minimum_reviews = 1;
    p->minimum_matching_receipts = 2;
    p->flags = VCS_ZCODE_POLICY_INDEPENDENT_SIGNERS |
               VCS_ZCODE_POLICY_RELEASE_BYTE_IDENTITY;
    p->deterministic_fuzz_seeds = 64;
    p->audit_basis_points = 100;
    p->maximum_proof_age_seconds = 3600;
}

static void zd_task(struct vcs_zcode_task_v1 *t,
                    const uint8_t policy_root[32])
{
    memset(t, 0, sizeof(*t));
    t->schema_version = VCS_ZCODE_DEV_VERSION;
    zd_root(t->source_root, 1);
    zd_root(t->dependency_lock_root, 2);
    zd_root(t->toolchain_capsule_root, 3);
    zd_root(t->write_scope_root, 4);
    zd_root(t->acceptance_tests_root, 5);
    memcpy(t->proof_policy_root, policy_root, 32);
    zd_root(t->model_policy_root, 7);
    zd_root(t->goal_root, 8);
    t->capabilities = VCS_ZCODE_TASK_CAP_V1_MASK;
    t->max_changed_files = 32;
    t->max_patch_bytes = 1024 * 1024;
    t->max_context_bytes = 2 * 1024 * 1024;
    t->max_cpu_seconds = 120;
    t->max_memory_bytes = UINT64_C(512) * 1024 * 1024;
    t->max_output_bytes = UINT64_C(64) * 1024 * 1024;
    t->expires_unix = 2000;
}

static void zd_candidate(struct vcs_zcode_candidate_v1 *c,
                         const struct vcs_zcode_task_v1 *task,
                         const uint8_t task_root[32])
{
    memset(c, 0, sizeof(*c));
    c->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(c->task_root, task_root, 32);
    memcpy(c->base_source_root, task->source_root, 32);
    zd_root(c->patch_root, 9);
    zd_root(c->candidate_source_root, 10);
    zd_root(c->adapter_policy_root, 11);
    zd_root(c->author_pubkey, 12);
    c->sequence = 1;
    c->created_unix = 1000;
}

static bool zd_object_equals_bytes(const char *repo_root,
                                   const uint8_t root[32],
                                   const uint8_t *expected, size_t expected_len)
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool equal = vcs_object_load_raw(repo_root, root, &wire, &wire_len) == 0 &&
        wire_len == expected_len &&
        (wire_len == 0 || memcmp(wire, expected, wire_len) == 0);
    free(wire);
    return equal;
}

static bool zd_object_equals_store(const char *left_root,
                                   const char *right_root,
                                   const uint8_t root[32])
{
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool equal = vcs_object_load_raw(left_root, root, &wire, &wire_len) == 0 &&
        zd_object_equals_bytes(right_root, root, wire, wire_len);
    free(wire);
    return equal;
}

static int test_zd_agent_context(void)
{
    int failures = 0;
    TEST("zcode_dev: agent context is canonical bounded source evidence") {
        static const char header[] = "int widget(int);\n";
        static const char source[] =
            "int widget(int x) { return x + 1; }\n";
        struct vcs_zcode_agent_context_v1 context;
        vcs_zcode_agent_context_init(&context);
        zd_root(context.task_root, 1);
        zd_root(context.source_root, 2);
        zd_root(context.goal_root, 3);
        zd_root(context.source_tree_root, 4);
        (void)snprintf(context.query, sizeof(context.query), "widget");
        context.file_count = 2;
        (void)snprintf(context.files[0].path,
                       sizeof(context.files[0].path), "include/widget.h");
        context.files[0].start_line = 1;
        context.files[0].full_file_bytes = sizeof(header) - 1u;
        context.files[0].content_len = sizeof(header) - 1u;
        context.files[0].content = zcl_malloc(
            context.files[0].content_len, "test.agent_context.header");
        ASSERT(context.files[0].content != NULL);
        memcpy(context.files[0].content, header,
               context.files[0].content_len);
        sha3_256(context.files[0].content, context.files[0].content_len,
                 context.files[0].content_root);
        (void)snprintf(context.files[1].path,
                       sizeof(context.files[1].path), "src/widget.c");
        context.files[1].start_line = 7;
        context.files[1].full_file_bytes = sizeof(source) - 1u;
        context.files[1].content_len = sizeof(source) - 1u;
        context.files[1].content = zcl_malloc(
            context.files[1].content_len, "test.agent_context.source");
        ASSERT(context.files[1].content != NULL);
        memcpy(context.files[1].content, source,
               context.files[1].content_len);
        sha3_256(context.files[1].content, context.files[1].content_len,
                 context.files[1].content_root);

        uint8_t root[32]; char root_hex[65];
        ASSERT_EQ(vcs_zcode_agent_context_validate(&context, 4096),
                  VCS_ZCODE_AGENT_CONTEXT_OK);
        ASSERT_EQ(vcs_zcode_agent_context_validate(&context, 374),
                  VCS_ZCODE_AGENT_CONTEXT_LIMIT);
        ASSERT_EQ(vcs_zcode_agent_context_root(&context, 4096, root),
                  VCS_ZCODE_AGENT_CONTEXT_OK);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "261759f65d9bc99924d7f45375f73b598d8f695a740e28f7b7b9135623e0c1ed");
        uint8_t *wire = NULL; size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_agent_context_serialize(
                      &context, 4096, &wire, &wire_len),
                  VCS_ZCODE_AGENT_CONTEXT_OK);
        ASSERT_EQ(wire_len, 375);
        struct vcs_zcode_agent_context_v1 parsed;
        ASSERT_EQ(vcs_zcode_agent_context_parse(
                      wire, wire_len, 4096, &parsed),
                  VCS_ZCODE_AGENT_CONTEXT_OK);
        uint8_t parsed_root[32];
        ASSERT_EQ(vcs_zcode_agent_context_root(&parsed, 4096, parsed_root),
                  VCS_ZCODE_AGENT_CONTEXT_OK);
        ASSERT(memcmp(root, parsed_root, 32) == 0);
        ASSERT_STR_EQ(parsed.files[0].path, "include/widget.h");
        ASSERT_STR_EQ(parsed.files[1].path, "src/widget.c");
        vcs_zcode_agent_context_free(&parsed);

        wire[152] ^= 1u;
        ASSERT_EQ(vcs_zcode_agent_context_parse(
                      wire, wire_len, 4096, &parsed),
                  VCS_ZCODE_AGENT_CONTEXT_ROOT);
        wire[152] ^= 1u;
        wire[wire_len - 1u] ^= 1u;
        ASSERT_EQ(vcs_zcode_agent_context_parse(
                      wire, wire_len, 4096, &parsed),
                  VCS_ZCODE_AGENT_CONTEXT_ROOT);
        wire[wire_len - 1u] ^= 1u;
        uint8_t *trailed = zcl_malloc(wire_len + 1u,
                                      "test.agent_context.trailing");
        ASSERT(trailed != NULL);
        memcpy(trailed, wire, wire_len); trailed[wire_len] = 0;
        ASSERT_EQ(vcs_zcode_agent_context_parse(
                      trailed, wire_len + 1u, 4096, &parsed),
                  VCS_ZCODE_AGENT_CONTEXT_SHAPE);
        free(trailed); free(wire);
        (void)snprintf(context.files[0].path,
                       sizeof(context.files[0].path), "z/widget.h");
        ASSERT_EQ(vcs_zcode_agent_context_validate(&context, 4096),
                  VCS_ZCODE_AGENT_CONTEXT_SHAPE);
        vcs_zcode_agent_context_free(&context);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_write_scope(void)
{
    int failures = 0;
    TEST("zcode_dev: write scope is canonical component-bounded authority") {
        struct vcs_zcode_write_scope_v1 scope, parsed;
        vcs_zcode_write_scope_init(&scope);
        ASSERT_EQ(vcs_zcode_write_scope_add(&scope, "src"),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        ASSERT_EQ(vcs_zcode_write_scope_add(&scope, "include"),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        ASSERT_STR_EQ(scope.paths[0], "include");
        ASSERT_STR_EQ(scope.paths[1], "src");
        ASSERT_EQ(vcs_zcode_write_scope_add(&scope, "src"),
                  VCS_ZCODE_WRITE_SCOPE_SHAPE);
        ASSERT_EQ(vcs_zcode_write_scope_add(&scope, "../wallet"),
                  VCS_ZCODE_WRITE_SCOPE_SHAPE);
        ASSERT(vcs_zcode_write_scope_contains(&scope, "src/widget.c"));
        ASSERT(vcs_zcode_write_scope_contains(&scope, "include"));
        ASSERT(!vcs_zcode_write_scope_contains(&scope, "src-old/widget.c"));
        ASSERT(!vcs_zcode_write_scope_contains(&scope, "wallet/key.c"));
        struct vcs_zcode_write_scope_v1 child, disjoint;
        vcs_zcode_write_scope_init(&child);
        vcs_zcode_write_scope_init(&disjoint);
        ASSERT_EQ(vcs_zcode_write_scope_add(&child, "src/widget.c"),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        ASSERT_EQ(vcs_zcode_write_scope_add(&disjoint, "src-old"),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        ASSERT(vcs_zcode_write_scope_overlaps(&scope, &child));
        ASSERT(vcs_zcode_write_scope_overlaps(&child, &scope));
        ASSERT(!vcs_zcode_write_scope_overlaps(&scope, &disjoint));
        ASSERT(!vcs_zcode_write_scope_overlaps(&disjoint, &scope));
        uint8_t root[32]; char root_hex[65];
        ASSERT_EQ(vcs_zcode_write_scope_root(&scope, root),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "a3e7d3ed2af5c6efe7385b9a95ea4971200cee292853da5a0a43db48b9ea504d");
        uint8_t *wire = NULL; size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_write_scope_serialize(&scope, &wire, &wire_len),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        ASSERT_EQ(wire_len, 30);
        ASSERT_EQ(vcs_zcode_write_scope_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        uint8_t parsed_root[32];
        ASSERT_EQ(vcs_zcode_write_scope_root(&parsed, parsed_root),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        ASSERT(memcmp(root, parsed_root, 32) == 0);
        wire[wire_len - 1u] = '/';
        ASSERT_EQ(vcs_zcode_write_scope_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_WRITE_SCOPE_SHAPE);
        wire[wire_len - 1u] = 'c';
        uint8_t *trailed = zcl_malloc(wire_len + 1u,
                                      "test.write_scope.trailing");
        ASSERT(trailed != NULL);
        memcpy(trailed, wire, wire_len); trailed[wire_len] = 0;
        ASSERT_EQ(vcs_zcode_write_scope_parse(
                      trailed, wire_len + 1u, &parsed),
                  VCS_ZCODE_WRITE_SCOPE_SHAPE);
        free(trailed);
        char scope_dir[4096];
        test_make_tmpdir(scope_dir, sizeof(scope_dir), "zcode_scope", "load");
        ASSERT(!vcs_zcode_write_scope_load(scope_dir, root, true, &parsed));
        ASSERT(!vcs_object_store_initialized(scope_dir));
        ASSERT(vcs_object_store_init(scope_dir));
        ASSERT(vcs_object_put_addressed(scope_dir, root, wire, wire_len));
        ASSERT(vcs_zcode_write_scope_load(scope_dir, root, true, &parsed));
        ASSERT(vcs_zcode_write_scope_load(scope_dir, root, false, &parsed));
        ASSERT_STR_EQ(parsed.paths[0], "include");
        uint8_t wrong_root[32];
        memcpy(wrong_root, root, sizeof(wrong_root)); wrong_root[0] ^= 1u;
        ASSERT(vcs_object_put_addressed(scope_dir, wrong_root, wire, wire_len));
        ASSERT(!vcs_zcode_write_scope_load(scope_dir, wrong_root, true, &parsed));
        ASSERT(!vcs_zcode_write_scope_load(scope_dir, wrong_root, false, &parsed));
        test_rm_rf(scope_dir);
        free(wire);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_patch(void)
{
    int failures = 0;
    TEST("zcode_dev: patch is derived from manifests and planned scope") {
        struct vcs_manifest base, candidate, outside;
        vcs_manifest_init(&base); vcs_manifest_init(&candidate);
        vcs_manifest_init(&outside);
        uint8_t a_blob[32], b_blob[32], c_blob[32], d_blob[32];
        zd_root(a_blob, 101); zd_root(b_blob, 102);
        zd_root(c_blob, 103); zd_root(d_blob, 104);
        ASSERT(vcs_manifest_add(&base, "include/api.h", 0100644, 2, b_blob));
        ASSERT(vcs_manifest_add(&base, "src/a.c", 0100644, 3, a_blob));
        ASSERT(vcs_manifest_add(&candidate, "include/api.h", 0100644, 2,
                                b_blob));
        ASSERT(vcs_manifest_add(&candidate, "src/a.c", 0100644, 4, c_blob));
        ASSERT(vcs_manifest_add(&candidate, "src/new.c", 0100644, 5,
                                d_blob));
        uint8_t base_root[32], candidate_root[32];
        ASSERT(vcs_manifest_tree_hash(&base, base_root));
        ASSERT(vcs_manifest_tree_hash(&candidate, candidate_root));
        struct vcs_zcode_write_scope_v1 scope;
        vcs_zcode_write_scope_init(&scope);
        ASSERT_EQ(vcs_zcode_write_scope_add(&scope, "src"),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        struct vcs_zcode_patch_v1 patch, parsed;
        ASSERT_EQ(vcs_zcode_patch_derive(
                      &base, base_root, &candidate, candidate_root, &scope,
                      4, 9, &patch), VCS_ZCODE_PATCH_OK);
        ASSERT_EQ(patch.count, 2); ASSERT_EQ(patch.content_bytes, 9);
        ASSERT_STR_EQ(patch.changes[0].path, "src/a.c");
        ASSERT_EQ(patch.changes[0].kind, VCS_DIFF_MODIFIED);
        ASSERT_STR_EQ(patch.changes[1].path, "src/new.c");
        ASSERT_EQ(patch.changes[1].kind, VCS_DIFF_ADDED);
        uint8_t root[32]; char root_hex[65];
        ASSERT_EQ(vcs_zcode_patch_root(&patch, root), VCS_ZCODE_PATCH_OK);
        zcl_hex_encode(root, 32, root_hex);
        ASSERT_STR_EQ(root_hex,
            "c1e813f265783c205ae98a8b27da5698905c32a74d1faf2a5f87a176c11493da");
        uint8_t *wire = NULL; size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_patch_serialize(&patch, &wire, &wire_len),
                  VCS_ZCODE_PATCH_OK);
        ASSERT_EQ(vcs_zcode_patch_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_PATCH_OK);
        uint8_t parsed_root[32];
        ASSERT_EQ(vcs_zcode_patch_root(&parsed, parsed_root),
                  VCS_ZCODE_PATCH_OK);
        ASSERT(memcmp(root, parsed_root, 32) == 0);
        vcs_zcode_patch_free(&parsed);
        wire[89] = 1;
        ASSERT_EQ(vcs_zcode_patch_parse(wire, wire_len, &parsed),
                  VCS_ZCODE_PATCH_SHAPE);
        free(wire);
        ASSERT_EQ(vcs_zcode_patch_derive(
                      &base, base_root, &candidate, candidate_root, &scope,
                      1, 9, &parsed), VCS_ZCODE_PATCH_LIMIT);
        ASSERT_EQ(vcs_zcode_patch_derive(
                      &base, base_root, &candidate, candidate_root, &scope,
                      4, 8, &parsed), VCS_ZCODE_PATCH_LIMIT);
        uint8_t wrong_root[32]; zd_root(wrong_root, 77);
        ASSERT_EQ(vcs_zcode_patch_derive(
                      &base, wrong_root, &candidate, candidate_root, &scope,
                      4, 9, &parsed), VCS_ZCODE_PATCH_MANIFEST_MISMATCH);
        ASSERT(vcs_manifest_add(&outside, "include/api.h", 0100644, 2,
                                b_blob));
        ASSERT(vcs_manifest_add(&outside, "src/a.c", 0100644, 4, c_blob));
        ASSERT(vcs_manifest_add(&outside, "src/new.c", 0100644, 5, d_blob));
        ASSERT(vcs_manifest_add(&outside, "wallet/key.c", 0100600, 1,
                                a_blob));
        uint8_t outside_root[32];
        ASSERT(vcs_manifest_tree_hash(&outside, outside_root));
        ASSERT_EQ(vcs_zcode_patch_derive(
                      &base, base_root, &outside, outside_root, &scope,
                      4, 10, &parsed), VCS_ZCODE_PATCH_SCOPE);
        vcs_zcode_patch_free(&patch);
        vcs_manifest_free(&outside); vcs_manifest_free(&candidate);
        vcs_manifest_free(&base);
        PASS();
    } _test_next:;
    return failures;
}

/* One tiny package tree: src/lib.c plus its acceptance test
 * tests/test_lib.c, captured into the base workspace's ZVCS CAS. */
static bool zd_acceptance_tree(const char *store, const char *tag,
                               const char *lib, const char *test,
                               uint8_t root[32], char real[4096])
{
    char dir[256], path[4400];
    test_make_tmpdir(dir, sizeof(dir), "zcode_dev", tag);
    if (!platform_directory_canonical_real(dir, real, 4096)) return false;
    (void)snprintf(path, sizeof(path), "%s/src", real);
    if (platform_directory_create(path, 0700) != 0) return false;
    (void)snprintf(path, sizeof(path), "%s/tests", real);
    if (platform_directory_create(path, 0700) != 0) return false;
    (void)snprintf(path, sizeof(path), "%s/src/lib.c", real);
    if (!zd_write_text(path, lib)) return false;
    (void)snprintf(path, sizeof(path), "%s/tests/test_lib.c", real);
    if (!zd_write_text(path, test)) return false;
    return store
        ? vcs_tree_capture_into(real, store, root) == VCS_OK
        : vcs_tree_capture_path(real, root) == VCS_OK;
}

/* Store the canonical lock and a recipe naming tests/test_lib.c. */
static bool zd_acceptance_authority(const char *store,
                                    const uint8_t base_root[32],
                                    struct vcs_zcode_task_v1 *task)
{
    struct vcs_package_lock lock;
    vcs_package_lock_init(&lock);
    lock.count = 1;
    memcpy(lock.nodes[0].root, base_root, 32);
    (void)snprintf(lock.nodes[0].name, sizeof(lock.nodes[0].name),
                   "publisher/fixture");
    (void)snprintf(lock.nodes[0].semver, sizeof(lock.nodes[0].semver),
                   "1.0.0");
    struct vcs_package_recipe recipe;
    vcs_package_recipe_init(&recipe);
    enum vcs_package_recipe_error error;
    uint8_t *lock_wire = NULL, *recipe_wire = NULL;
    size_t lock_len = 0, recipe_len = 0;
    bool ok = vcs_package_recipe_add_source(&recipe, "src/lib.c", &error) &&
        vcs_package_recipe_add_test_source(
            &recipe, "tests/test_lib.c", &error);
    vcs_package_recipe_set_test_limits(
        &recipe, 0, 30, UINT64_C(64) * 1024u * 1024u);
    ok = ok && vcs_package_lock_serialize(&lock, &lock_wire, &lock_len) ==
            VCS_PACKAGE_DEPS_OK &&
        vcs_package_recipe_serialize(&recipe, &recipe_wire, &recipe_len) ==
            VCS_PACKAGE_RECIPE_OK &&
        vcs_zcode_task_authority_store(
            store, lock_wire, lock_len, recipe_wire, recipe_len,
            task->dependency_lock_root, task->acceptance_tests_root) ==
            VCS_ZCODE_TASK_AUTHORITY_OK;
    vcs_package_recipe_free(&recipe);
    free(recipe_wire); free(lock_wire);
    return ok;
}

static int test_zd_acceptance_tests_bound(void)
{
    int failures = 0;
    TEST("zcode_dev: task acceptance binds exact test bytes; candidates cannot edit them") {
        static const char lib[] = "int lib(int x) { return x; }\n";
        static const char lib_fixed[] = "int lib(int x) { return x + 0; }\n";
        static const char test[] =
            "int lib(int);\nint main(void) { return lib(1) == 1 ? 0 : 1; }\n";
        static const char weakened[] = "int main(void) { return 0; }\n";
        char store[4096], scan[4096];
        uint8_t base_root[32], source_edit[32], test_edit[32], both_edit[32];
        ASSERT(zd_acceptance_tree(NULL, "acc-base", lib, test, base_root,
                                  store));
        ASSERT(zd_acceptance_tree(store, "acc-source", lib_fixed, test,
                                  source_edit, scan));
        ASSERT(zd_acceptance_tree(store, "acc-test", lib, weakened,
                                  test_edit, scan));
        ASSERT(zd_acceptance_tree(store, "acc-both", lib_fixed, weakened,
                                  both_edit, scan));
        uint8_t policy_root[32];
        zd_root(policy_root, 6);
        struct vcs_zcode_task_v1 task;
        zd_task(&task, policy_root);
        memcpy(task.source_root, base_root, 32);
        ASSERT(zd_acceptance_authority(store, base_root, &task));

        /* Changed test bytes change the root; source-only edits do not. */
        uint8_t tests_root[32], same_tests[32], new_tests[32];
        ASSERT_EQ(vcs_zcode_task_acceptance_tests_bytes_root(
                      store, &task, tests_root), VCS_ZCODE_TASK_AUTHORITY_OK);
        struct vcs_zcode_task_v1 moved = task;
        memcpy(moved.source_root, source_edit, 32);
        ASSERT_EQ(vcs_zcode_task_acceptance_tests_bytes_root(
                      store, &moved, same_tests), VCS_ZCODE_TASK_AUTHORITY_OK);
        ASSERT(memcmp(tests_root, same_tests, 32) == 0);
        struct vcs_zcode_task_v1 next_task = task;
        memcpy(next_task.source_root, test_edit, 32);
        ASSERT_EQ(vcs_zcode_task_acceptance_tests_bytes_root(
                      store, &next_task, new_tests),
                  VCS_ZCODE_TASK_AUTHORITY_OK);
        ASSERT(memcmp(tests_root, new_tests, 32) != 0);
        /* The recipe root names paths only: it cannot see the edit. */
        ASSERT(memcmp(task.acceptance_tests_root,
                      next_task.acceptance_tests_root, 32) == 0);

        struct vcs_zcode_candidate_v1 candidate;
        memset(&candidate, 0, sizeof(candidate));
        memcpy(candidate.candidate_source_root, source_edit, 32);
        ASSERT_EQ(vcs_zcode_task_authority_validate_for_candidate(
                      store, &task, &candidate), VCS_ZCODE_TASK_AUTHORITY_OK);
        memcpy(candidate.candidate_source_root, test_edit, 32);
        ASSERT_EQ(vcs_zcode_task_authority_validate_for_candidate(
                      store, &task, &candidate),
                  VCS_ZCODE_TASK_AUTHORITY_ACCEPTANCE_TESTS_MODIFIED);
        ASSERT_STR_EQ(vcs_zcode_task_authority_result_string(
                          VCS_ZCODE_TASK_AUTHORITY_ACCEPTANCE_TESTS_MODIFIED),
                      "candidate-modified-acceptance-tests");
        memcpy(candidate.candidate_source_root, both_edit, 32);
        ASSERT_EQ(vcs_zcode_task_authority_validate_for_candidate(
                      store, &task, &candidate),
                  VCS_ZCODE_TASK_AUTHORITY_ACCEPTANCE_TESTS_MODIFIED);
        /* New tests need a new task whose base already carries them. */
        ASSERT_EQ(vcs_zcode_task_authority_validate_for_candidate(
                      store, &next_task, &candidate),
                  VCS_ZCODE_TASK_AUTHORITY_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_policy_and_task(void)
{
    int failures = 0;
    TEST("zcode_dev: proof policy and task are canonical closed wires") {
        struct vcs_zcode_proof_policy_v1 policy, policy2;
        zd_policy(&policy);
        uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
        uint8_t policy_root[32], policy_root2[32];
        ASSERT_EQ(vcs_zcode_proof_policy_serialize(&policy, policy_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(policy_wire, "ZCPOLY\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_proof_policy_parse(policy_wire,
                  sizeof(policy_wire), &policy2), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, policy_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy2, policy_root2),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(policy_root, policy_root2, 32) == 0);

        struct vcs_zcode_task_v1 task, task2;
        zd_task(&task, policy_root);
        uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
        uint8_t task_root[32], task_root2[32];
        ASSERT_EQ(vcs_zcode_task_serialize(&task, task_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(task_wire, "ZCTASK\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_task_parse(task_wire, sizeof(task_wire), &task2),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_task_root(&task, task_root), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_task_root(&task2, task_root2), VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(task_root, task_root2, 32) == 0);
        char policy_hex[65], task_hex[65];
        zcl_hex_encode(policy_root, 32, policy_hex);
        zcl_hex_encode(task_root, 32, task_hex);
        ASSERT_STR_EQ(policy_hex,
            "ab021a505c125b7aacc05499a4ec0ca153d7762a394d5bf612ce4ca83a2c9346");
        ASSERT_STR_EQ(task_hex,
            "973ef3c8d799329d22e6b802878ddfe20659f419fe8b5076259549a81d1282fd");
        ASSERT_EQ(vcs_zcode_task_validate_at(&task, 1999), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_task_validate_at(&task, 2000),
                  VCS_ZCODE_DEV_ERR_EXPIRY);

        task2.capabilities |= 1u << 31;
        ASSERT_EQ(vcs_zcode_task_validate(&task2),
                  VCS_ZCODE_DEV_ERR_CAPABILITY);
        policy2.deterministic_fuzz_seeds = VCS_ZCODE_FUZZ_SEEDS_MAX + 1u;
        ASSERT_EQ(vcs_zcode_proof_policy_validate(&policy2),
                  VCS_ZCODE_DEV_ERR_POLICY);
        policy2 = policy;
        policy2.required_proofs &= ~VCS_ZCODE_PROOF_FUZZ;
        ASSERT_EQ(vcs_zcode_proof_policy_validate(&policy2),
                  VCS_ZCODE_DEV_ERR_POLICY);
        policy_wire[0] ^= 1;
        ASSERT_EQ(vcs_zcode_proof_policy_parse(policy_wire,
                  sizeof(policy_wire), &policy2),
                  VCS_ZCODE_DEV_ERR_WIRE_MAGIC);
        ASSERT_EQ(vcs_zcode_task_parse(task_wire, sizeof(task_wire) - 1,
                                       &task2),
                  VCS_ZCODE_DEV_ERR_WIRE_SIZE);
        uint8_t proof_roots[2][32], parsed_roots[2][32], proof_set_root[32];
        zd_root(proof_roots[0], 21); zd_root(proof_roots[1], 22);
        uint8_t proof_set_wire[VCS_ZCODE_PROOF_SET_WIRE_MAX];
        size_t proof_set_len = 0, parsed_count = 0;
        ASSERT_EQ(vcs_zcode_proof_set_serialize(
            (const uint8_t (*)[32])proof_roots, 2, proof_set_wire,
            sizeof(proof_set_wire), &proof_set_len), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_proof_set_parse(
            proof_set_wire, proof_set_len, parsed_roots, 2, &parsed_count),
            VCS_ZCODE_DEV_OK);
        ASSERT_EQ(parsed_count, 2);
        ASSERT_EQ(vcs_zcode_proof_set_root(
            (const uint8_t (*)[32])proof_roots, 2, proof_set_root),
            VCS_ZCODE_DEV_OK);
        uint8_t swap[32]; memcpy(swap, proof_roots[0], 32);
        memcpy(proof_roots[0], proof_roots[1], 32);
        memcpy(proof_roots[1], swap, 32);
        ASSERT_EQ(vcs_zcode_proof_set_serialize(
            (const uint8_t (*)[32])proof_roots, 2, proof_set_wire,
            sizeof(proof_set_wire), &proof_set_len),
            VCS_ZCODE_DEV_ERR_POLICY);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_candidate_review(void)
{
    int failures = 0;
    TEST("zcode_dev: candidates and reviews bind the exact task and source") {
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate, candidate2;
        struct vcs_zcode_review_v1 review, review2;
        uint8_t policy_root[32], task_root[32], candidate_root[32];
        zd_policy(&policy);
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, policy_root),
                  VCS_ZCODE_DEV_OK);
        zd_task(&task, policy_root);
        ASSERT_EQ(vcs_zcode_task_root(&task, task_root), VCS_ZCODE_DEV_OK);
        zd_candidate(&candidate, &task, task_root);
        ASSERT_EQ(vcs_zcode_candidate_validate_for_task(
                      &task, &candidate, 1500), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_candidate_root(&candidate, candidate_root),
                  VCS_ZCODE_DEV_OK);

        uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_candidate_serialize(&candidate, candidate_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(candidate_wire, "ZCCAND\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_candidate_parse(candidate_wire,
                  sizeof(candidate_wire), &candidate2), VCS_ZCODE_DEV_OK);

        memset(&review, 0, sizeof(review));
        review.schema_version = VCS_ZCODE_DEV_VERSION;
        memcpy(review.task_root, task_root, 32);
        memcpy(review.candidate_root, candidate_root, 32);
        memcpy(review.proof_policy_root, policy_root, 32);
        zd_root(review.proof_set_root, 13);
        zd_root(review.findings_root, 14);
        zd_root(review.reviewer_pubkey, 15);
        review.verdict = VCS_ZCODE_REVIEW_APPROVE;
        review.sequence = 1;
        review.created_unix = 1300;
        ASSERT_EQ(vcs_zcode_review_validate_for_candidate(
                      &task, &candidate, &review, 1500), VCS_ZCODE_DEV_OK);
        uint8_t review_wire[VCS_ZCODE_REVIEW_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_review_serialize(&review, review_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(review_wire, "ZCREVW\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_review_parse(review_wire, sizeof(review_wire),
                                         &review2), VCS_ZCODE_DEV_OK);
        uint8_t review_root[32];
        char candidate_hex[65], review_hex[65];
        ASSERT_EQ(vcs_zcode_review_root(&review, review_root),
                  VCS_ZCODE_DEV_OK);
        zcl_hex_encode(candidate_root, 32, candidate_hex);
        zcl_hex_encode(review_root, 32, review_hex);
        ASSERT_STR_EQ(candidate_hex,
            "fc65669e05d9a84cee90be08469cb00640fbe92eb1254b39cb24d40731235ca6");
        ASSERT_STR_EQ(review_hex,
            "a6f77d69c421c5cfee7b8f40578f53fc22abcaa88a8b789f4b59448fdac53713");

        candidate2.base_source_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_candidate_validate_for_task(
                      &task, &candidate2, 1500),
                  VCS_ZCODE_DEV_ERR_SOURCE_STALE);
        review2.candidate_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_review_validate_for_candidate(
                      &task, &candidate, &review2, 1500),
                  VCS_ZCODE_DEV_ERR_OUTPUT_MISMATCH);
        PASS();
    } _test_next:;
    return failures;
}

static bool zd_bad_view(uint8_t lane, struct zcode_lane_view_result_v1 *out)
{
    if (!zcode_lane_view_service_builtin()->render(lane, out)) return false;
    memset(out->capability, 'x', sizeof(out->capability));
    return true;
}

static int zd_lane_view_edges(void)
{
    int failures = 0;
    TEST("zcode_dev: lane views reject incomplete and invalid results") {
        struct zcode_lane_view_service_v1 bad = { .render = zd_bad_view };
        char why[160];
        ASSERT(!zcode_lane_view_service_contract()->frozen_kat(
            &bad, why, sizeof(why)));
        const struct zcode_lane_view_service_v1 *service =
            zcode_lane_view_service_builtin();
        struct zcode_lane_view_result_v1 view;
        enum { samples = 60000 };
        int64_t start = platform_time_monotonic_us();
        for (int i = 0; i < samples; i++) {
            uint8_t lane = (uint8_t)(VCS_ZCODE_LANE_FRONTIER + i % 3);
            ASSERT(service->render(lane, &view) && view.valid);
        }
        int64_t elapsed = platform_time_monotonic_us() - start;
        printf("G7 lane view %.4f us/op (%d)\n", (double)elapsed / samples, samples);
        ASSERT(!service->render(UINT8_MAX, &view));
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&view, sizeof(view)));
        struct zcode_accepted_work_status accepted;
        memset(&accepted, 0xa5, sizeof(accepted));
        ASSERT(!zcode_accepted_work_find(NULL, "", "bad", 1, false, &accepted).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&accepted, sizeof(accepted)));
        PASS();
    } _test_next:;
    return failures;
}

#ifndef _WIN32
static bool zd_lane_view_publish(const struct zcode_lane_view_service_v1 *view)
{
    const struct zcl_hotswap_service_contract *c = zcode_lane_view_service_contract();
    struct zcl_hotswap_service_candidate publication = {
        .service_id = c->service_id, .source_tu = c->source_tu,
        .abi_version = c->abi_version, .vtable_size = sizeof(*view),
        .abi_fingerprint = c->abi_fingerprint, .schema_fingerprint = c->schema_fingerprint,
        .wire_fingerprint = c->wire_fingerprint, .kat_fingerprint = c->kat_fingerprint,
        .vtable = view,
    };
    struct zcl_hotswap_service_report report = {0};
    return zcl_hotswap_service_publish(c, &publication, true, &report);
}

static bool zd_retire_view(uint8_t lane, struct zcode_lane_view_result_v1 *out)
{
    /* The publication probe sees generation zero. Retire only on live use. */
    if (zcl_hotswap_service_generation()) zcl_hotswap_service_reset();
    return zcode_lane_view_service_builtin()->render(lane, out);
}

static bool zd_lane_generation(struct node_db *ndb, const char *workspace,
                               const char *source)
{
    static const struct zcode_lane_view_service_v1 view = { .render = zd_retire_view };
    struct zcode_lane_status status;
    zcl_hotswap_service_reset();
    if (!zd_lane_view_publish(&view)) return false;
    struct zcl_result result = zcode_lane_find(ndb, workspace, source, &status);
    zcl_hotswap_service_reset();
    return !result.ok && strstr(result.message, "view-mismatch") &&
        !zcl_bytes_any_set((const uint8_t *)&status, sizeof(status)) &&
        zcl_hotswap_service_all_retired_quiesced();
}

static bool zd_receipt_object_path(const char *workspace,
                                   const uint8_t root[32], char *path,
                                   size_t cap);

/* Even byte-identical signed evidence must be read beneath the workspace. */
static bool zd_lane_link_refused(struct node_db *ndb, const char *workspace,
                                 const struct zcode_lane_status *lane)
{
    uint8_t root[32];
    char path[4608], saved[4624];
    if (!zcl_hex_decode_lower(lane->receipt_root_sha3, root, 32) ||
        !zd_receipt_object_path(workspace, root, path, sizeof(path)))
        return false;
    snprintf(saved, sizeof(saved), "%s.saved", path);
    if (rename(path, saved) != 0) return false;
    struct zcode_lane_status status = *lane;
    bool linked = symlink(strrchr(saved, '/') + 1, path) == 0;
    bool refused = linked &&
        !zcode_lane_find(ndb, workspace, lane->source_root_sha3, &status).ok &&
        !zcl_bytes_any_set((const uint8_t *)&status, sizeof(status));
    if (linked && unlink(path) != 0) return false;
    return rename(saved, path) == 0 && refused;
}
static int zd_lane_republish_after_insert(unsigned event, void *ctx,
                                           void *stmt, void *elapsed)
{
    (void)event;
    (void)elapsed;
    bool *republished = ctx;
    const char *sql = sqlite3_sql(stmt);
    if (sql && strstr(sql, "INSERT INTO zcode_lane_receipts"))
        *republished = zd_lane_view_publish(zcode_lane_view_service_builtin());
    return 0;
}

static bool zd_lane_commit_generation(struct node_db *ndb, const char *workspace,
    const char *source, const char *action, int64_t now,
    const uint8_t secret[32], const uint8_t key[32])
{
    zcl_hotswap_service_reset();
    if (!zd_lane_view_publish(zcode_lane_view_service_builtin())) return false;
    uint32_t rendered_generation = zcl_hotswap_service_generation();
    bool republished = false;
    sqlite3_trace_v2(ndb->db, SQLITE_TRACE_PROFILE,
                     zd_lane_republish_after_insert, &republished);
    struct zcode_lane_status status;
    memset(&status, 0xa5, sizeof(status));
    struct zcl_result refused = zcode_lane_advance(ndb, workspace, action,
        VCS_ZCODE_LANE_PROVEN, now, secret, key, &status);
    sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
    bool advanced = zcl_hotswap_service_generation() > rendered_generation;
    zcl_hotswap_service_reset();
    return republished && advanced && !refused.ok &&
        strstr(refused.message, "view-mismatch") &&
        sqlite3_get_autocommit(ndb->db) &&
        !zcl_bytes_any_set((const uint8_t *)&status, sizeof(status)) &&
        zcode_lane_find(ndb, workspace, source, &status).ok &&
        status.lane == VCS_ZCODE_LANE_CANDIDATE;
}
#endif

struct zd_lane_replay_race {
    struct node_db *writer;
    const char *workspace;
    const char *action;
    int64_t now;
    const uint8_t *secret;
    const uint8_t *key;
    struct zcode_lane_status *proven;
    unsigned target_read;
    unsigned seen;
    bool fired;
    bool advanced;
};

static int zd_lane_advance_after_latest(unsigned event, void *ctx,
                                        void *stmt, void *elapsed)
{
    (void)event;
    (void)elapsed;
    struct zd_lane_replay_race *race = ctx;
    const char *sql = sqlite3_sql(stmt);
    if (!race->fired && sql && strstr(sql, "FROM zcode_lane_receipts") &&
        strstr(sql, "ORDER BY lane DESC") && ++race->seen == race->target_read) {
        race->fired = true;
        race->advanced = zcode_lane_advance(race->writer, race->workspace,
            race->action, VCS_ZCODE_LANE_PROVEN, race->now, race->secret,
            race->key, race->proven).ok;
    }
    return 0;
}

static bool zd_lane_replay_race(struct node_db *ndb, const char *db_path,
    const char *workspace, const char *action, int64_t now,
    const uint8_t secret[32], const uint8_t key[32],
    struct zcode_lane_status *proven)
{
    struct zcode_lane_status locked_replay = {0};
    struct zcode_lane_status replay;
    if (!zcode_lane_advance(ndb, workspace, action, VCS_ZCODE_LANE_CANDIDATE,
                            now, secret, key, &replay).ok)
        return false;
    struct node_db writer;
    if (!node_db_open(&writer, db_path)) return false;
    sqlite3_busy_timeout(writer.db, 0);
    struct zd_lane_replay_race locked = {
        .writer = &writer, .workspace = workspace, .action = action,
        .now = now, .secret = secret, .key = key, .proven = proven,
        .target_read = 2,
    };
    sqlite3_trace_v2(ndb->db, SQLITE_TRACE_PROFILE,
                     zd_lane_advance_after_latest, &locked);
    struct zcl_result locked_ok = zcode_lane_advance(ndb, workspace, action,
        VCS_ZCODE_LANE_CANDIDATE, now, secret, key, &locked_replay);
    sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
    struct zd_lane_replay_race race = {
        .writer = &writer, .workspace = workspace, .action = action,
        .now = now, .secret = secret, .key = key, .proven = proven,
        .target_read = 1,
    };
    /* The independent WAL writer commits after the optimistic latest read. */
    sqlite3_trace_v2(ndb->db, SQLITE_TRACE_PROFILE,
                     zd_lane_advance_after_latest, &race);
    struct zcl_result refused = zcode_lane_advance(ndb, workspace, action,
        VCS_ZCODE_LANE_CANDIDATE, now, secret, key, &replay);
    sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
    node_db_close(&writer);
    return locked.fired && !locked.advanced && locked_ok.ok &&
        locked_replay.lane == VCS_ZCODE_LANE_CANDIDATE &&
        race.advanced && !refused.ok && strstr(refused.message, "prior-changed") &&
        sqlite3_get_autocommit(ndb->db) &&
        !zcl_bytes_any_set((const uint8_t *)&replay, sizeof(replay));
}

struct zd_projection_race {
    sqlite3_stmt *update;
    unsigned reads;
    int write_result;
};

static int zd_projection_change_after_count(unsigned event, void *ctx,
                                             void *stmt, void *elapsed)
{
    (void)event;
    (void)elapsed;
    struct zd_projection_race *race = ctx;
    const char *sql = sqlite3_sql(stmt);
    if (sql && strstr(sql, "FROM zcode_lane_receipts WHERE receipt_id=?") &&
        ++race->reads == 3)
        race->write_result = sqlite3_step(race->update);
    return 0;
}

static bool zd_projection_snapshot(struct node_db *ndb, const char *db_path,
    const char *workspace, const struct zcode_lane_status *lane)
{
    sqlite3 *writer = NULL;
    struct zd_projection_race race = {0};
    if (sqlite3_open_v2(db_path, &writer, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(writer,
            "UPDATE zcode_lane_receipts SET created_at=? WHERE receipt_id=?",
            -1, &race.update, NULL) != SQLITE_OK) {
        sqlite3_close(writer);
        return false;
    }
    sqlite3_bind_int64(race.update, 1, lane->created_at + 1);
    sqlite3_bind_text(race.update, 2, lane->receipt_root_sha3, -1, SQLITE_STATIC);
    sqlite3_trace_v2(ndb->db, SQLITE_TRACE_PROFILE,
                     zd_projection_change_after_count, &race);
    struct zcode_accepted_work_status work;
    struct zcl_result consistent = zcode_accepted_work_find(ndb, workspace,
        lane->source_root_sha3, lane->created_at, false, &work);
    sqlite3_trace_v2(ndb->db, 0, NULL, NULL);
    bool released = sqlite3_get_autocommit(ndb->db) && !work.projection_rebuilt;
    struct zcl_result current = zcode_accepted_work_find(ndb, workspace,
        lane->source_root_sha3, lane->created_at, false, &work);
    released = released && sqlite3_get_autocommit(ndb->db);
    sqlite3_reset(race.update);
    sqlite3_bind_int64(race.update, 1, lane->created_at);
    bool restored = sqlite3_step(race.update) == SQLITE_DONE;
    sqlite3_finalize(race.update);
    sqlite3_close(writer);
    return race.write_result == SQLITE_DONE && race.reads == 6 && restored &&
        consistent.ok && released && !current.ok &&
        strstr(current.message, "projection-cas-disagreement") &&
        !zcl_bytes_any_set((const uint8_t *)&work, sizeof(work));
}

static bool zd_lane_rollback(struct node_db *ndb, const char *workspace,
    const char *source, const char *action, int64_t now,
    const uint8_t secret[32], const uint8_t key[32])
{
    struct zcode_lane_status status;
    memset(&status, 0xa5, sizeof(status));
    if (zcode_lane_find(ndb, workspace, "../bad", &status).ok ||
        zcl_bytes_any_set((const uint8_t *)&status, sizeof(status)))
        return false;
    if (!node_db_exec(ndb, "CREATE TEMP TRIGGER zd_bad_readback AFTER INSERT "
            "ON zcode_lane_receipts WHEN NEW.lane=3 BEGIN "
            "UPDATE zcode_lane_receipts SET created_at=created_at+1 "
            "WHERE receipt_id=NEW.receipt_id; END")) return false;
    memset(&status, 0xa5, sizeof(status));
    struct zcl_result refused = zcode_lane_advance(ndb, workspace, action,
        VCS_ZCODE_LANE_PROVEN, now, secret, key, &status);
    return node_db_exec(ndb, "DROP TRIGGER zd_bad_readback") &&
        !refused.ok && strstr(refused.message, "projection-verify-failed") &&
        !zcl_bytes_any_set((const uint8_t *)&status, sizeof(status)) &&
        zcode_lane_find(ndb, workspace, source, &status).ok &&
        status.lane == VCS_ZCODE_LANE_CANDIDATE;
}

static bool zd_lane_rebuild(struct node_db *ndb, const char *workspace,
                            const struct zcode_lane_status *lane)
{
    struct zcode_accepted_work_status work;
    struct zcode_lane_status status;
    if (!node_db_exec(ndb, "DELETE FROM zcode_lane_receipts") ||
        !node_db_exec(ndb, "CREATE TEMP TRIGGER zd_skip_second BEFORE INSERT "
            "ON zcode_lane_receipts WHEN NEW.lane=2 BEGIN SELECT RAISE(IGNORE); END"))
        return false;
    struct zcl_result failed = zcode_accepted_work_find(ndb, workspace,
        lane->source_root_sha3, lane->created_at, true, &work);
    return node_db_exec(ndb, "DROP TRIGGER zd_skip_second") &&
        !failed.ok && strstr(failed.message, "projection-cas-disagreement") &&
        !zcl_bytes_any_set((const uint8_t *)&work, sizeof(work)) &&
        !zcode_lane_find(ndb, workspace, lane->source_root_sha3, &status).ok &&
        zcode_accepted_work_find(ndb, workspace, lane->source_root_sha3,
            lane->created_at, true, &work).ok && work.projection_rebuilt &&
        zcode_lane_find(ndb, workspace, lane->source_root_sha3, &status).ok &&
        strcmp(status.receipt_root_sha3, lane->receipt_root_sha3) == 0;
}

static int test_zd_lane_receipt(void)
{
    int failures = 0;
    TEST("zcode_dev: signed lane receipts are canonical chained CAS objects") {
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate;
        uint8_t policy_root[32], task_root[32], candidate_root[32];
        zd_policy(&policy);
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, policy_root),
                  VCS_ZCODE_DEV_OK);
        zd_task(&task, policy_root);
        ASSERT_EQ(vcs_zcode_task_root(&task, task_root), VCS_ZCODE_DEV_OK);
        zd_candidate(&candidate, &task, task_root);
        ASSERT_EQ(vcs_zcode_candidate_root(&candidate, candidate_root),
                  VCS_ZCODE_DEV_OK);
        uint8_t seed[32], signer_secret[32], signer_pubkey[32];
        zd_root(seed, 0x42);
        ed25519_keypair(signer_pubkey, signer_secret, seed);
        struct vcs_zcode_lane_receipt_v1 frontier = {
            .schema_version = VCS_ZCODE_DEV_VERSION,
            .lane = VCS_ZCODE_LANE_FRONTIER,
            .created_unix = 1500,
        };
        memcpy(frontier.source_root, candidate.candidate_source_root, 32);
        memcpy(frontier.task_root, task_root, 32);
        memcpy(frontier.candidate_root, candidate_root, 32);
        memcpy(frontier.proof_policy_root, policy_root, 32);
        ASSERT_EQ(vcs_zcode_lane_receipt_seal(
                      &frontier, signer_secret, signer_pubkey),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_lane_receipt_verify(&frontier, signer_pubkey),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_lane_receipt_validate_for_candidate(
                      &frontier, &task, &candidate, &policy),
                  VCS_ZCODE_DEV_OK);
        uint8_t wire[VCS_ZCODE_LANE_WIRE_BYTES], frontier_root[32];
        struct vcs_zcode_lane_receipt_v1 parsed;
        ASSERT_EQ(vcs_zcode_lane_receipt_serialize(&frontier, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(wire, "ZCLANE\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_lane_receipt_parse(wire, sizeof(wire), &parsed),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_lane_receipt_id(&frontier, frontier_root),
                  VCS_ZCODE_DEV_OK);
        char frontier_hex[65];
        zcl_hex_encode(frontier_root, 32, frontier_hex);
        ASSERT_STR_EQ(frontier_hex,
            "f2b5a2d11457039dbda6a82c756b38ae80b60e84ba82aaf4e35bbe6fa181e4c2");
        uint8_t parsed_root[32];
        ASSERT_EQ(vcs_zcode_lane_receipt_id(&parsed, parsed_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(frontier_root, parsed_root, 32) == 0);

        struct vcs_zcode_lane_receipt_v1 promoted = frontier;
        promoted.lane = VCS_ZCODE_LANE_CANDIDATE;
        promoted.created_unix = 1600;
        zd_root(promoted.proof_set_root, 0x16);
        memcpy(promoted.prior_receipt_root, frontier_root, 32);
        memset(promoted.signature, 0, sizeof(promoted.signature));
        ASSERT_EQ(vcs_zcode_lane_receipt_seal(
                      &promoted, signer_secret, signer_pubkey),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_lane_receipt_validate_for_candidate(
                      &promoted, &task, &candidate, &policy),
                  VCS_ZCODE_DEV_OK);
        promoted.prior_receipt_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_lane_receipt_verify(&promoted, signer_pubkey),
                  VCS_ZCODE_DEV_ERR_SIGNATURE);
        promoted.prior_receipt_root[0] ^= 1;
        wire[11] = 1;
        ASSERT_EQ(vcs_zcode_lane_receipt_parse(wire, sizeof(wire), &parsed),
                  VCS_ZCODE_DEV_ERR_WIRE_MAGIC);
        ASSERT_EQ(vcs_zcode_lane_receipt_parse(wire, sizeof(wire) - 1,
                                               &parsed),
                  VCS_ZCODE_DEV_ERR_WIRE_SIZE);
        memset(signer_secret, 0, sizeof(signer_secret));
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_receipt(void)
{
    int failures = 0;
    TEST("zcode_dev: signed work receipts refuse stale task inputs") {
        struct vcs_zcode_proof_policy_v1 policy;
        struct vcs_zcode_task_v1 task;
        struct vcs_zcode_candidate_v1 candidate;
        struct vcs_zcode_work_receipt_v1 receipt, parsed;
        uint8_t policy_root[32], task_root[32], candidate_root[32];
        zd_policy(&policy);
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, policy_root),
                  VCS_ZCODE_DEV_OK);
        zd_task(&task, policy_root);
        ASSERT_EQ(vcs_zcode_task_root(&task, task_root), VCS_ZCODE_DEV_OK);
        zd_candidate(&candidate, &task, task_root);
        ASSERT_EQ(vcs_zcode_candidate_root(&candidate, candidate_root),
                  VCS_ZCODE_DEV_OK);

        memset(&receipt, 0, sizeof(receipt));
        receipt.schema_version = VCS_ZCODE_DEV_VERSION;
        memcpy(receipt.task_root, task_root, 32);
        memcpy(receipt.candidate_root, candidate_root, 32);
        zd_root(receipt.action_root, 16);
        memcpy(receipt.input_root, task.source_root, 32);
        memcpy(receipt.output_root, candidate_root, 32);
        memcpy(receipt.proof_policy_root, policy_root, 32);
        memcpy(receipt.toolchain_capsule_root,
               task.toolchain_capsule_root, 32);
        zd_root(receipt.lease_id, 17);
        zd_root(receipt.evidence_root, 18);
        zd_root(receipt.confinement_root, 19);
        receipt.work_kind = VCS_ZCODE_WORK_PROPOSE;
        receipt.status = VCS_ZCODE_WORK_PASS;
        receipt.exit_status = 0;
        receipt.started_unix = 1100;
        receipt.finished_unix = 1200;

        uint8_t seed[32], secret[32], pubkey[32];
        zd_root(seed, 20);
        ed25519_keypair(pubkey, secret, seed);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&receipt, secret, pubkey),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_verify(&receipt, pubkey),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
                      &task, &candidate, &receipt, 1500), VCS_ZCODE_DEV_OK);

        uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&receipt, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(wire, "ZCWRCP\r\n", 8) == 0);
        ASSERT_EQ(vcs_zcode_work_receipt_parse(wire, sizeof(wire), &parsed),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_verify(&parsed, pubkey),
                  VCS_ZCODE_DEV_OK);
        uint8_t receipt_id[32];
        char receipt_hex[65];
        ASSERT_EQ(vcs_zcode_work_receipt_id(&receipt, receipt_id),
                  VCS_ZCODE_DEV_OK);
        zcl_hex_encode(receipt_id, 32, receipt_hex);
        ASSERT_STR_EQ(receipt_hex,
            "20483010b65179890c2a7bc9d0f4a19444e68c9a8346723dd49be13676848822");

        parsed.toolchain_capsule_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
                      &task, &candidate, &parsed, 1500),
                  VCS_ZCODE_DEV_ERR_TOOLCHAIN_STALE);
        parsed = receipt;
        parsed.input_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
                      &task, &candidate, &parsed, 1500),
                  VCS_ZCODE_DEV_ERR_SOURCE_STALE);
        parsed = receipt;
        parsed.signature[0] ^= 1;
        ASSERT_EQ(vcs_zcode_work_receipt_verify(&parsed, pubkey),
                  VCS_ZCODE_DEV_ERR_SIGNATURE);
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
                      &task, &candidate, &receipt, 2000),
                  VCS_ZCODE_DEV_ERR_EXPIRY);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_context(void)
{
    int failures = 0;
    TEST("zcode_dev: content.v2 context reconstructs the exact action") {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "context");
        struct vcs_package_store *store = vcs_package_store_open(
            dir, UINT64_C(256) * 1024u * 1024u);
        ASSERT(store != NULL);
        struct vcs_zcode_work_context_v1 context;
        vcs_zcode_work_context_init(&context);
        zd_policy(&context.proof_policy);
        uint8_t policy_root[32], task_root[32];
        ASSERT_EQ(vcs_zcode_proof_policy_root(&context.proof_policy,
                                              policy_root),
                  VCS_ZCODE_DEV_OK);
        zd_task(&context.task, policy_root);
        ASSERT_EQ(vcs_zcode_task_root(&context.task, task_root),
                  VCS_ZCODE_DEV_OK);
        zd_candidate(&context.candidate, &context.task, task_root);
        zd_root(context.source_sha256, 90);
        (void)snprintf(context.profile, sizeof(context.profile), "dev");
        context.fixed_input_len = VCS_PACKAGE_CHUNK_BYTES + 73u;
        context.fixed_input = malloc(context.fixed_input_len);
        ASSERT(context.fixed_input != NULL);
        for (size_t i = 0; i < context.fixed_input_len; i++)
            context.fixed_input[i] = (uint8_t)(i * 31u + 7u);
        context.candidate_authority_len = 73;
        context.candidate_authority = zcl_malloc(
            context.candidate_authority_len, "test.context.authority");
        ASSERT(context.candidate_authority != NULL);
        for (size_t i = 0; i < context.candidate_authority_len; i++)
            context.candidate_authority[i] = (uint8_t)(i * 17u + 3u);
        uint8_t package_root[32], action_root[32], direct_action[32];
        uint8_t input_root[32];
        ASSERT_EQ(vcs_zcode_work_context_action_root(
                      &context, 1500, direct_action, input_root),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT_EQ(vcs_zcode_work_context_put(
                      store, &context, 1500, package_root, action_root),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(action_root, direct_action, 32) == 0);
        struct vcs_package_store_status status;
        ASSERT(vcs_package_store_package_status(store, package_root,
                                                 &status));
        ASSERT(status.complete);
        ASSERT_EQ(status.total_chunks, 3);
        struct vcs_zcode_work_context_v1 loaded;
        ASSERT_EQ(vcs_zcode_work_context_get(store, package_root, 1500,
                                              &loaded),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        uint8_t loaded_action[32], loaded_input[32];
        ASSERT_EQ(vcs_zcode_work_context_action_root(
                      &loaded, 1500, loaded_action, loaded_input),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(loaded_action, action_root, 32) == 0);
        ASSERT(memcmp(loaded_input, input_root, 32) == 0);
        ASSERT_EQ(loaded.fixed_input_len, context.fixed_input_len);
        ASSERT(memcmp(loaded.fixed_input, context.fixed_input,
                      context.fixed_input_len) == 0);
        ASSERT_EQ(loaded.candidate_authority_len,
                  context.candidate_authority_len);
        ASSERT(memcmp(loaded.candidate_authority,
                      context.candidate_authority,
                      context.candidate_authority_len) == 0);
        uint8_t test_action[32], test_input[32];
        ASSERT_EQ(vcs_zcode_work_context_action_root_for_kind(
                      &loaded, VCS_BUILD_ACTION_KIND_TEST_V1, 1500,
                      test_action, test_input),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(test_action, loaded_action, 32) != 0);
        ASSERT(memcmp(test_input, loaded_input, 32) == 0);
        ASSERT_EQ(vcs_zcode_work_context_action_root_for_kind(
                      &loaded, "c23.shell.v1", 1500,
                      test_action, test_input),
                  VCS_ZCODE_WORK_CONTEXT_ACTION);
        uint8_t *wire = NULL; size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_work_context_serialize(
                      &context, 1500, &wire, &wire_len),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        wire[12] = 1;
        struct vcs_zcode_work_context_v1 rejected;
        ASSERT_EQ(vcs_zcode_work_context_parse(wire, wire_len, 1500,
                                                &rejected),
                  VCS_ZCODE_WORK_CONTEXT_SHAPE);
        free(wire);
        vcs_zcode_work_context_free(&loaded);
        vcs_zcode_work_context_free(&context);
        vcs_package_store_close(store);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_review_context(void)
{
    int failures = 0;
    TEST("zcode_dev: review context keeps candidate input and sequence") {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "review_context");
        struct vcs_package_store *store = vcs_package_store_open(
            dir, UINT64_C(256) * 1024u * 1024u);
        ASSERT(store != NULL);
        struct vcs_zcode_work_context_v1 context;
        vcs_zcode_work_context_init(&context);
        zd_policy(&context.proof_policy);
        uint8_t policy_root[32], task_root[32], candidate_root[32];
        ASSERT_EQ(vcs_zcode_proof_policy_root(&context.proof_policy,
            policy_root), VCS_ZCODE_DEV_OK);
        zd_task(&context.task, policy_root);
        ASSERT_EQ(vcs_zcode_task_root(&context.task, task_root), VCS_ZCODE_DEV_OK);
        zd_candidate(&context.candidate, &context.task, task_root);
        ASSERT_EQ(vcs_zcode_candidate_root(&context.candidate, candidate_root),
                  VCS_ZCODE_DEV_OK);
        zd_root(context.source_sha256, 90);
        (void)snprintf(context.profile, sizeof(context.profile), "dev");
        context.fixed_input_len = VCS_ZCODE_CANDIDATE_WIRE_BYTES;
        context.fixed_input = malloc(context.fixed_input_len);
        ASSERT(context.fixed_input != NULL);
        ASSERT_EQ(vcs_zcode_candidate_serialize(&context.candidate,
            context.fixed_input), VCS_ZCODE_DEV_OK);
        context.review_context_len = VCS_ZCODE_WORK_REVIEW_HEADER_BYTES;
        context.review_context = calloc(1, context.review_context_len);
        ASSERT(context.review_context != NULL);
        memcpy(context.review_context, VCS_ZCODE_WORK_REVIEW_MAGIC, 8);
        context.review_context[8] = 1;
        uint8_t package[32], action[32], input[32], other[32];
        ASSERT_EQ(vcs_zcode_work_context_action_root_for_kind(&context,
            VCS_BUILD_ACTION_KIND_REVIEW_V1, 1500, action, input),
            VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(input, candidate_root, 32) == 0);
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind(store, &context,
            VCS_BUILD_ACTION_KIND_REVIEW_V1, 1500, package, other),
            VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(action, other, 32) == 0);
        struct vcs_zcode_work_context_v1 received;
        ASSERT_EQ(vcs_zcode_work_context_get(store, package, 1500, &received),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT_EQ(received.review_context_len, context.review_context_len);
        ASSERT(memcmp(received.review_context, context.review_context,
                      context.review_context_len) == 0);
        received.review_context[8] = 2;
        ASSERT_EQ(vcs_zcode_work_context_action_root_for_kind(&received,
            VCS_BUILD_ACTION_KIND_REVIEW_V1, 1500, other, input),
            VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(action, other, 32) != 0);
        received.review_context[0] ^= 1;
        ASSERT_EQ(vcs_zcode_work_context_action_root_for_kind(&received,
            VCS_BUILD_ACTION_KIND_REVIEW_V1, 1500, other, input),
            VCS_ZCODE_WORK_CONTEXT_ACTION);
        vcs_zcode_work_context_free(&received);
        vcs_zcode_work_context_free(&context);
        vcs_package_store_close(store);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static void zd_swarm_result(
    struct vcs_zcode_work_result_v1 *result,
    const struct vcs_zcode_work_request_v1 *request,
    uint8_t output_value, uint8_t signer_value)
{
    memset(result, 0, sizeof(*result));
    result->request_id = request->request_id;
    memcpy(result->task_root, request->task_root, 32);
    memcpy(result->candidate_root, request->candidate_root, 32);
    memcpy(result->action_root, request->action_root, 32);
    zd_root(result->output_root, output_value);
    struct vcs_zcode_work_receipt_v1 *receipt = &result->receipt;
    receipt->schema_version = VCS_ZCODE_DEV_VERSION;
    memcpy(receipt->task_root, request->task_root, 32);
    memcpy(receipt->candidate_root, request->candidate_root, 32);
    memcpy(receipt->action_root, request->action_root, 32);
    memcpy(receipt->input_root, request->input_root, 32);
    memcpy(receipt->output_root, result->output_root, 32);
    memcpy(receipt->proof_policy_root, request->proof_policy_root, 32);
    memcpy(receipt->toolchain_capsule_root,
           request->toolchain_capsule_root, 32);
    zd_root(receipt->lease_id, 40);
    zd_root(receipt->evidence_root, 41);
    zd_root(receipt->confinement_root, 42);
    receipt->work_kind = request->work_kind;
    receipt->status = VCS_ZCODE_WORK_PASS;
    receipt->started_unix = 1000;
    receipt->finished_unix = 1001;
    uint8_t seed[32], secret[32], public_key[32];
    zd_root(seed, signer_value);
    ed25519_keypair(public_key, secret, seed);
    (void)vcs_zcode_work_receipt_seal(receipt, secret, public_key);
}

/* Private resident recovery seam; this test exercises existing node_state. */
int boot_review_recovery_store(struct node_db *, uint64_t, int64_t,
    const struct vcs_zcode_work_request_v1 *, const struct vcs_zcode_work_admission_v1 *,
    const struct vcs_zcode_work_review_result_v1 *);
int boot_review_recovery_load(struct node_db *, unsigned, uint64_t *, int64_t *,
    struct vcs_zcode_work_request_v1 *, struct vcs_zcode_work_admission_v1 *,
    struct vcs_zcode_work_review_result_v1 *);
bool boot_review_recovery_clear(struct node_db *, unsigned);
bool boot_review_recovery_on_time(const struct vcs_zcode_work_request_v1 *,
    const struct vcs_zcode_work_admission_v1 *,
    const struct vcs_zcode_work_review_result_v1 *, int64_t, int64_t);

static int test_zd_review_recovery_restart(void)
{
    int failures = 0; struct node_db ndb = {0}; char dir[256] = "", path[320];
    TEST("zcode_dev: signed review recovery survives restart and deadline") {
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "review_recovery");
        ASSERT(dir[0]);
        ASSERT(snprintf(path, sizeof(path), "%s/node.db", dir) > 0);
        ASSERT(node_db_open(&ndb, path));
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        zd_root(requester_seed, 0x31); zd_root(worker_seed, 0x32);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 100; request.work_kind = VCS_ZCODE_WORK_REVIEW;
        request.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request.max_cpu_seconds = 60; request.max_memory_bytes = 1024 * 1024;
        request.max_output_bytes = 1024 * 1024; request.deadline_unix = 1100;
        zd_root(request.task_root, 0x41); zd_root(request.candidate_root, 0x42);
        zd_root(request.action_root, 0x43); zd_root(request.input_root, 0x44);
        zd_root(request.context_root, 0x45); zd_root(request.proof_policy_root, 0x46);
        zd_root(request.toolchain_capsule_root, 0x47);
        ASSERT(vcs_zcode_work_request_seal(&request, requester_secret, requester_key));
        struct vcs_zcode_work_admission_v1 admission = {0};
        admission.request_id = request.request_id;
        memcpy(admission.requester_pubkey, request.requester_pubkey, 32);
        memcpy(admission.action_root, request.action_root, 32);
        admission.lease_generation = 1; admission.deadline_unix = 1090;
        admission.slot = 1; admission.disposition = VCS_ZCODE_WORK_ADMISSION_GRANTED;
        admission.reason = VCS_ZCODE_WORK_ADMISSION_REASON_NONE;
        ASSERT(vcs_zcode_work_admission_seal(&admission, worker_secret, worker_key));
        struct vcs_zcode_work_review_result_v1 review = {0};
        zd_swarm_result(&review.result, &request, 0x48, 0x32);
        ASSERT(vcs_zcode_work_review_lease_id(&request, &admission, worker_key,
            review.result.receipt.lease_id));
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&review.result.receipt, worker_secret, worker_key),
                  VCS_ZCODE_DEV_OK);
        zd_root(review.carrier_root, 0x49);
        ASSERT(vcs_zcode_work_review_result_seal(&request, &review, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_review_result_verify(&request, &review, worker_key));
        int slot = boot_review_recovery_store(&ndb, 17, 1002, &request, &admission, &review);
        ASSERT(slot >= 0);
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        uint64_t peer = 0; int64_t observed = 0;
        struct vcs_zcode_work_request_v1 loaded_request;
        struct vcs_zcode_work_admission_v1 loaded_admission;
        struct vcs_zcode_work_review_result_v1 loaded_review;
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed,
            &loaded_request, &loaded_admission, &loaded_review), 1);
        ASSERT_EQ(peer, 17); ASSERT_EQ(observed, 1002);
        ASSERT(vcs_zcode_work_review_result_verify(&loaded_request, &loaded_review, worker_key));
        ASSERT(boot_review_recovery_on_time(&loaded_request, &loaded_admission, &loaded_review, observed, 1080));
        ASSERT(!boot_review_recovery_on_time(&loaded_request, &loaded_admission,
            &loaded_review, loaded_review.result.receipt.finished_unix - 1, 1080));
        /* The original authenticated observation remains on time after 600 seconds. */
        ASSERT(2000 > loaded_request.deadline_unix);
        ASSERT_EQ(boot_review_recovery_store(&ndb, 99, 2000, &request, &admission, &review), slot);
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed,
            &loaded_request, &loaded_admission, &loaded_review), 1);
        ASSERT_EQ(peer, 17); ASSERT_EQ(observed, 1002);
        ASSERT(!boot_review_recovery_on_time(&loaded_request, &loaded_admission,
            &loaded_review, observed, observed));
        struct vcs_zcode_work_review_result_v1 forged = review;
        forged.signature[0] ^= 1;
        ASSERT_EQ(boot_review_recovery_store(&ndb, 17, 1002, &request, &admission, &forged), -1);
        ASSERT(boot_review_recovery_clear(&ndb, (unsigned)slot));
        ASSERT_EQ(boot_review_recovery_store(&ndb, 17, 1090, &request, &admission, &review), slot);
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed,
            &loaded_request, &loaded_admission, &loaded_review), 1);
        ASSERT_EQ(observed, 1090);
        ASSERT(!boot_review_recovery_on_time(&loaded_request, &loaded_admission, &loaded_review, observed, 1080));
        /* Late observations remain retained and cannot be promoted by changing now. */
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed,
            &loaded_request, &loaded_admission, &loaded_review), 1);
        char key[48];
        ASSERT(snprintf(key, sizeof(key), "zcode.review.pending.v1.%02u", (unsigned)slot) > 0);
        uint8_t damaged[32u + 3u * VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t damaged_len = 0; bool present = false;
        ASSERT(node_db_state_read(&ndb, key, damaged, sizeof(damaged), &damaged_len, &present));
        ASSERT(present && damaged_len > 24);
        memset(damaged + 16, 0, 8);
        ASSERT(node_db_state_set(&ndb, key, damaged, damaged_len));
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed,
            &loaded_request, &loaded_admission, &loaded_review), -1);
        ASSERT_EQ(boot_review_recovery_store(&ndb, 17, 1002, &request, &admission, &review), -1);
        PASS();
    } _test_next:;
    if (ndb.open) node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static void zd_swarm_progress(
    struct vcs_zcode_work_progress_v1 *progress,
    const struct vcs_zcode_work_request_v1 *request, uint8_t stage,
    int64_t observed_unix, uint8_t signer_value)
{
    memset(progress, 0, sizeof(*progress));
    progress->request_id = request->request_id;
    memcpy(progress->task_root, request->task_root, 32);
    memcpy(progress->candidate_root, request->candidate_root, 32);
    memcpy(progress->action_root, request->action_root, 32);
    progress->stage = stage;
    progress->observed_unix = observed_unix;
    uint8_t seed[32], secret[32], public_key[32];
    zd_root(seed, signer_value);
    ed25519_keypair(public_key, secret, seed);
    (void)vcs_zcode_work_progress_seal(
        progress, secret, public_key);
}

static bool zd_kind_action(
    struct node_db *ndb, const struct db_build_job *job,
    const struct db_build_action *base, const char *kind, int64_t sequence,
    const uint8_t input_root[32], struct db_build_action *out)
{
    memset(out, 0, sizeof(*out));
    out->sequence = sequence;
    (void)snprintf(out->kind, sizeof(out->kind), "%s", kind);
    (void)snprintf(out->state, sizeof(out->state), "SNAPSHOTTED");
    zcl_hex_encode(input_root, 32, out->input_root_sha3);
    (void)snprintf(out->task_root_sha3, sizeof(out->task_root_sha3), "%s",
                   base->task_root_sha3);
    (void)snprintf(out->candidate_root_sha3,
                   sizeof(out->candidate_root_sha3), "%s",
                   base->candidate_root_sha3);
    (void)snprintf(out->proof_policy_root_sha3,
                   sizeof(out->proof_policy_root_sha3), "%s",
                   base->proof_policy_root_sha3);
    (void)snprintf(out->target, sizeof(out->target), "%s",
                   VCS_BUILD_TARGET_V1);
    uint8_t flags[32], environment[32];
    if (!vcs_build_action_v1_fixed_flags_root_for_kind(kind, flags) ||
        !vcs_build_action_v1_fixed_environment_root_for_kind(
            kind, environment))
        return false;
    zcl_hex_encode(flags, 32, out->flags_sha3);
    zcl_hex_encode(environment, 32, out->environment_sha3);
    if (strcmp(kind, VCS_BUILD_ACTION_KIND_TEST_V1) == 0) {
        (void)snprintf(out->virtual_workdir, sizeof(out->virtual_workdir),
                       "%s", VCS_BUILD_PACKAGE_VIRTUAL_ROOT_V1);
        (void)snprintf(out->declared_outputs,
                       sizeof(out->declared_outputs), "%s",
                       VCS_BUILD_TEST_OUTPUT_V1);
        (void)snprintf(out->resource_policy,
                       sizeof(out->resource_policy), "%s",
                       VCS_BUILD_TEST_RESOURCE_POLICY_V1);
    } else if (strcmp(kind, VCS_BUILD_ACTION_KIND_FUZZ_V1) == 0) {
        (void)snprintf(out->virtual_workdir, sizeof(out->virtual_workdir),
                       "%s", VCS_BUILD_PACKAGE_VIRTUAL_ROOT_V1);
        (void)snprintf(out->declared_outputs,
                       sizeof(out->declared_outputs), "%s",
                       VCS_BUILD_FUZZ_OUTPUT_V1);
        (void)snprintf(out->resource_policy,
                       sizeof(out->resource_policy), "%s",
                       VCS_BUILD_FUZZ_RESOURCE_POLICY_V1);
    } else if (strcmp(kind, VCS_BUILD_ACTION_KIND_REVIEW_V1) == 0) {
        (void)snprintf(out->virtual_workdir, sizeof(out->virtual_workdir),
                       "%s", VCS_BUILD_REVIEW_VIRTUAL_ROOT_V1);
        (void)snprintf(out->declared_outputs,
                       sizeof(out->declared_outputs), "%s",
                       VCS_BUILD_REVIEW_OUTPUT_V1);
        (void)snprintf(out->resource_policy,
                       sizeof(out->resource_policy), "%s",
                       VCS_BUILD_REVIEW_RESOURCE_POLICY_V1);
    } else {
        return false;
    }
    out->created_at = out->updated_at = base->created_at;
    struct db_build_job kind_job = *job;
    kind_job.job_id[0] = '\0';
    (void)snprintf(kind_job.state, sizeof(kind_job.state), "PLANNED");
    kind_job.outcome[0] = '\0';
    if (!build_fabric_action_id(&kind_job, out, out->action_id).ok ||
        !build_fabric_job_id(
            &kind_job, out->action_id, kind_job.job_id).ok)
        return false;
    (void)snprintf(out->job_id, sizeof(out->job_id), "%s", kind_job.job_id);
    return db_build_job_save(ndb, &kind_job) && db_build_action_save(ndb, out);
}

bool boot_review_recovery_reconcile(struct node_db *, unsigned);
int boot_review_recovery_archive_terminal(struct node_db *, unsigned);

/* Persist the same signed receipt and projection a successful import writes,
 * leaving its recovery slot intact to model a crash before slot cleanup. */
static bool zd_reconcile_prepare_result(struct node_db *ndb, const char *dir,
    const struct db_build_action *base, const uint8_t worker_secret[32],
    const uint8_t worker_key[32], struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission,
    struct vcs_zcode_work_review_result_v1 *result, uint8_t binding_root[32], int *slot)
{
    memset(admission, 0, sizeof(*admission));
    admission->request_id = request->request_id;
    memcpy(admission->requester_pubkey, request->requester_pubkey, 32);
    memcpy(admission->action_root, request->action_root, 32);
    admission->lease_generation = 1; admission->deadline_unix = 1090;
    admission->slot = 1; admission->disposition = VCS_ZCODE_WORK_ADMISSION_GRANTED;
    if (!vcs_zcode_work_admission_seal(admission, worker_secret, worker_key)) return false;
    uint8_t members[1][32], proof[32], proof_wire[VCS_ZCODE_PROOF_SET_WIRE_MAX];
    size_t proof_len = 0; zd_root(members[0], 0x58);
    if (vcs_zcode_proof_set_root((const uint8_t (*)[32])members, 1, proof) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_proof_set_serialize((const uint8_t (*)[32])members, 1, proof_wire,
            sizeof(proof_wire), &proof_len) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(dir, proof, proof_wire, proof_len)) return false;
    uint8_t binding[72];
    memcpy(binding, "ZCRBND1\n", 8);
    if (!zcl_hex_decode_lower(base->action_id, binding + 8, 32)) return false;
    memcpy(binding + 40, proof, 32); sha3_256(binding, sizeof(binding), binding_root);
    if (!vcs_object_put_addressed(dir, binding_root, binding, sizeof(binding))) return false;
    memset(result, 0, sizeof(*result));
    zd_swarm_result(&result->result, request, 0x59, 0x32);
    memcpy(result->result.receipt.evidence_root, proof, 32);
    if (!vcs_zcode_work_review_lease_id(request, admission, worker_key,
            result->result.receipt.lease_id) ||
        vcs_zcode_work_receipt_seal(&result->result.receipt, worker_secret, worker_key) != VCS_ZCODE_DEV_OK)
        return false;
    zd_root(result->carrier_root, 0x5a);
    if (!vcs_zcode_work_review_result_seal(request, result, worker_secret, worker_key)) return false;
    *slot = boot_review_recovery_store(ndb, 17, 1002, request, admission, result);
    if (*slot < 0) return false;
    return true;
}

static bool zd_reconcile_write_projection(struct node_db *ndb, const char *dir,
    const struct db_build_job *job, const struct db_build_action *review,
    const uint8_t binding_root[32], const char *context_hex,
    const uint8_t worker_key[32], const struct vcs_zcode_work_request_v1 *request,
    const struct vcs_zcode_work_review_result_v1 *result)
{
    uint8_t value[32];
    uint8_t receipt_root[32]; char receipt_id[65], worker_id[65];
    if (vcs_zcode_work_receipt_id(&result->result.receipt, receipt_root) != VCS_ZCODE_DEV_OK) return false;
    zcl_hex_encode(receipt_root, 32, receipt_id);
    static const char domain[] = "zcl.build_worker.v1";
    struct sha3_256_ctx sha; sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&sha, worker_key, 32); sha3_256_finalize(&sha, value);
    zcl_hex_encode(value, 32, worker_id);
    struct db_build_worker worker = {0};
    (void)snprintf(worker.worker_id, sizeof(worker.worker_id), "%s", worker_id);
    zcl_hex_encode(worker_key, 32, worker.signer_pubkey);
    (void)snprintf(worker.capabilities, sizeof(worker.capabilities), "review-fixture");
    worker.last_seen_at = 1002;
    if (!db_build_worker_save(ndb, &worker)) return false;
    struct db_build_receipt row = {0};
    (void)snprintf(row.receipt_id, sizeof(row.receipt_id), "%s", receipt_id);
    (void)snprintf(row.work_receipt_sha3, sizeof(row.work_receipt_sha3), "%s", receipt_id);
    (void)snprintf(row.action_id, sizeof(row.action_id), "%s", review->action_id);
    (void)snprintf(row.action_sha3, sizeof(row.action_sha3), "%s", review->action_id);
    (void)snprintf(row.job_id, sizeof(row.job_id), "%s", review->job_id);
    (void)snprintf(row.worker_id, sizeof(row.worker_id), "%s", worker_id);
    zcl_hex_encode(result->result.receipt.lease_id, 32, row.lease_id);
    zcl_hex_encode(result->result.receipt.output_root, 32, row.output_sha3);
    zcl_hex_encode(result->result.receipt.signature, 64, row.signature);
    (void)snprintf(row.confinement, sizeof(row.confinement), "review-commit-fixture");
    (void)snprintf(row.trust_state, sizeof(row.trust_state), "REMOTE_OBSERVED");
    row.created_at = result->result.receipt.finished_unix;
    if (!db_build_receipt_save(ndb, &row)) return false;
    struct db_build_proof_event event = {0};
    (void)snprintf(event.action_id, sizeof(event.action_id), "%s", review->action_id);
    (void)snprintf(event.source_root_sha3, sizeof(event.source_root_sha3), "%s", job->source_cas_sha3);
    (void)snprintf(event.task_root_sha3, sizeof(event.task_root_sha3), "%s", review->task_root_sha3);
    (void)snprintf(event.candidate_root_sha3, sizeof(event.candidate_root_sha3), "%s", review->candidate_root_sha3);
    (void)snprintf(event.proof_policy_root_sha3, sizeof(event.proof_policy_root_sha3), "%s", review->proof_policy_root_sha3);
    zcl_hex_encode(binding_root, 32, event.context_root_sha3);
    (void)snprintf(event.workspace, sizeof(event.workspace), "%s", dir);
    (void)snprintf(event.state, sizeof(event.state), "REQUESTED");
    event.request_id = request->request_id; event.created_at = 999;
    if (!db_build_proof_event_root(&event, event.event_root) || !db_build_proof_event_save(ndb, &event)) return false;
    (void)snprintf(event.prior_event_root, sizeof(event.prior_event_root), "%s", event.event_root);
    (void)snprintf(event.state, sizeof(event.state), "RECEIPT_VERIFIED");
    (void)snprintf(event.context_root_sha3, sizeof(event.context_root_sha3), "%s", context_hex);
    (void)snprintf(event.receipt_root_sha3, sizeof(event.receipt_root_sha3), "%s", receipt_id);
    event.peer_id = 17; event.deadline_at = 1080; event.created_at = 1003;
    return db_build_proof_event_root(&event, event.event_root) && db_build_proof_event_save(ndb, &event);
}

static bool zd_reconcile_projection_fixture(struct node_db *ndb, const char *dir,
    struct vcs_zcode_work_request_v1 *request,
    struct vcs_zcode_work_admission_v1 *admission,
    struct vcs_zcode_work_review_result_v1 *result, int *slot)
{
    uint8_t requester_seed[32], requester_secret[32], requester_key[32];
    uint8_t worker_seed[32], worker_secret[32], worker_key[32], value[32];
    zd_root(requester_seed, 0x31); zd_root(worker_seed, 0x32);
    ed25519_keypair(requester_key, requester_secret, requester_seed);
    ed25519_keypair(worker_key, worker_secret, worker_seed);
    struct db_build_job job = {0}; struct db_build_action seed = {0}, base, review;
    zd_root(value, 0x50); zcl_hex_encode(value, 32, job.source_sha256);
    zd_root(value, 0x51); zcl_hex_encode(value, 32, job.source_cas_sha3);
    zd_root(value, 0x52); zcl_hex_encode(value, 32, job.toolchain_sha3);
    (void)snprintf(job.profile, sizeof(job.profile), "dev");
    (void)snprintf(job.state, sizeof(job.state), "PLANNED");
    job.created_at = job.updated_at = 900;
    seed.created_at = seed.updated_at = 900;
    zd_root(value, 0x53); zcl_hex_encode(value, 32, seed.task_root_sha3);
    zd_root(value, 0x54); zcl_hex_encode(value, 32, seed.candidate_root_sha3);
    zd_root(value, 0x55); zcl_hex_encode(value, 32, seed.proof_policy_root_sha3);
    uint8_t input[32]; zd_root(input, 0x56);
    if (!zd_kind_action(ndb, &job, &seed, VCS_BUILD_ACTION_KIND_TEST_V1, 0, input, &base) ||
        !zcl_hex_decode_lower(seed.candidate_root_sha3, input, 32) ||
        !zd_kind_action(ndb, &job, &base, VCS_BUILD_ACTION_KIND_REVIEW_V1, 1, input, &review))
        return false;
    memset(request, 0, sizeof(*request));
    request->request_id = build_fabric_proof_request_id(review.action_id);
    request->work_kind = VCS_ZCODE_WORK_REVIEW;
    request->target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
    request->max_cpu_seconds = 60; request->max_memory_bytes = 1024 * 1024;
    request->max_output_bytes = 1024 * 1024; request->deadline_unix = 1100;
    if (!zcl_hex_decode_lower(review.task_root_sha3, request->task_root, 32) ||
        !zcl_hex_decode_lower(review.candidate_root_sha3, request->candidate_root, 32) ||
        !zcl_hex_decode_lower(review.action_id, request->action_root, 32) ||
        !zcl_hex_decode_lower(review.input_root_sha3, request->input_root, 32) ||
        !zcl_hex_decode_lower(review.proof_policy_root_sha3, request->proof_policy_root, 32) ||
        !zcl_hex_decode_lower(job.toolchain_sha3, request->toolchain_capsule_root, 32)) return false;
    zd_root(request->context_root, 0x57); char context_hex[65];
    zcl_hex_encode(request->context_root, 32, context_hex);
    if (!db_build_action_bind_context(ndb, review.action_id, context_hex) ||
        !vcs_zcode_work_request_seal(request, requester_secret, requester_key)) return false;
    uint8_t binding_root[32];
    if (!zd_reconcile_prepare_result(ndb, dir, &base, worker_secret, worker_key,
            request, admission, result, binding_root, slot)) return false;
    return zd_reconcile_write_projection(ndb, dir, &job, &review, binding_root,
                                          context_hex, worker_key, request, result);
}

static int test_zd_review_recovery_committed(void)
{
    int failures = 0; struct node_db ndb = {0}; char dir[256] = "", path[320];
    TEST("zcode_dev: committed review reconciles retained slot after restart") {
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "review_reconcile");
        ASSERT(dir[0] && vcs_object_store_init(dir));
        ASSERT(snprintf(path, sizeof(path), "%s/node.db", dir) > 0);
        ASSERT(node_db_open(&ndb, path));
        struct vcs_zcode_work_request_v1 request;
        struct vcs_zcode_work_admission_v1 admission;
        struct vcs_zcode_work_review_result_v1 result; int slot = -1;
        ASSERT(zd_reconcile_projection_fixture(&ndb, dir, &request, &admission, &result, &slot));
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        uint8_t root[32]; char id[65]; struct db_build_receipt row;
        ASSERT_EQ(vcs_zcode_work_receipt_id(&result.result.receipt, root), VCS_ZCODE_DEV_OK);
        zcl_hex_encode(root, 32, id); ASSERT(db_build_receipt_find(&ndb, id, &row));
        row.signature[0] = row.signature[0] == '0' ? '1' : '0';
        ASSERT(db_build_receipt_save(&ndb, &row));
        ASSERT(!boot_review_recovery_reconcile(&ndb, (unsigned)slot));
        uint64_t peer; int64_t observed; struct vcs_zcode_work_request_v1 q;
        struct vcs_zcode_work_admission_v1 a; struct vcs_zcode_work_review_result_v1 r;
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed, &q, &a, &r), 1);
        zcl_hex_encode(result.result.receipt.signature, 64, row.signature);
        ASSERT(db_build_receipt_save(&ndb, &row));
        ASSERT(boot_review_recovery_reconcile(&ndb, (unsigned)slot));
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        ASSERT_EQ(boot_review_recovery_load(&ndb, (unsigned)slot, &peer, &observed, &q, &a, &r), 0);
        ASSERT(db_build_receipt_find(&ndb, id, &row));
        PASS();
    } _test_next:;
    if (ndb.open) node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static int test_zd_review_recovery_terminal(void)
{
    int failures = 0; struct node_db ndb = {0}; char dir[256] = "", path[320];
    TEST("zcode_dev: terminal review archive survives restart and full diagnostics") {
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "review_terminal");
        ASSERT(dir[0] && vcs_object_store_init(dir));
        ASSERT(snprintf(path, sizeof(path), "%s/node.db", dir) > 0);
        ASSERT(node_db_open(&ndb, path));
        struct vcs_zcode_work_request_v1 request;
        struct vcs_zcode_work_admission_v1 admission;
        struct vcs_zcode_work_review_result_v1 result; int slot = -1;
        ASSERT(zd_reconcile_projection_fixture(&ndb, dir, &request, &admission, &result, &slot));
        char key[48], action[65];
        ASSERT(snprintf(key, sizeof(key), "zcode.review.pending.v1.%02u", (unsigned)slot) > 0);
        uint8_t original[32u + 3u * VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t len = 0; bool present = false;
        ASSERT(node_db_state_read(&ndb, key, original, sizeof(original), &len, &present) && present);
        ASSERT_EQ(boot_review_recovery_archive_terminal(&ndb, (unsigned)slot), 0);
        zcl_hex_encode(request.action_root, 32, action);
        struct db_build_proof_event prior, terminal;
        ASSERT(db_build_proof_event_latest(&ndb, action, &prior));
        ASSERT(build_fabric_proof_transition(&ndb, action, "SUPERSEDED", prior.peer_id,
            prior.request_id, NULL, NULL, prior.deadline_at, prior.elapsed_us, 1004, &terminal).ok);
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        for (unsigned i = 0; i < VCS_ZCODE_WORK_NODE_MAX_RESULTS; i++) {
            char diagnostic[48];
            ASSERT(snprintf(diagnostic, sizeof(diagnostic), "zcode.review.terminal.v1.%02u", i) > 0);
            ASSERT(node_db_state_set(&ndb, diagnostic, "occupied", 8));
        }
        ASSERT_EQ(boot_review_recovery_archive_terminal(&ndb, (unsigned)slot), -1);
        size_t retained = 0;
        ASSERT(node_db_state_read(&ndb, key, original, sizeof(original), &retained, &present) && present && retained == len);
        for (unsigned i = 0; i < VCS_ZCODE_WORK_NODE_MAX_RESULTS; i++) {
            char diagnostic[48];
            ASSERT(snprintf(diagnostic, sizeof(diagnostic), "zcode.review.terminal.v1.%02u", i) > 0);
            ASSERT(node_db_state_delete(&ndb, diagnostic));
        }
        ASSERT_EQ(boot_review_recovery_archive_terminal(&ndb, (unsigned)slot), 1);
        node_db_close(&ndb); ASSERT(node_db_open(&ndb, path));
        ASSERT(node_db_state_read(&ndb, key, original, sizeof(original), &retained, &present) && !present);
        uint8_t pointer[105], *saved = NULL, event_root[32], receipt[32]; size_t pointer_len = 0, saved_len = 0;
        ASSERT(node_db_state_read(&ndb, "zcode.review.terminal.v1.00", pointer, sizeof(pointer), &pointer_len, &present));
        ASSERT(present && pointer_len == sizeof(pointer) && memcmp(pointer, "ZCRTERM1", 8) == 0 && pointer[8] == 1);
        ASSERT(zcl_hex_decode_lower(terminal.event_root, event_root, 32));
        ASSERT_EQ(vcs_zcode_work_receipt_id(&result.result.receipt, receipt), VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(pointer + 41, event_root, 32) == 0 && memcmp(pointer + 73, receipt, 32) == 0);
        ASSERT_EQ(vcs_object_load_raw_readonly_bounded(dir, pointer + 9, len, &saved, &saved_len), 0);
        ASSERT(saved_len == len && memcmp(saved, original, len) == 0); free(saved);
        PASS();
    } _test_next:;
    if (ndb.open) node_db_close(&ndb);
    if (dir[0]) test_rm_rf(dir);
    return failures;
}

static bool zd_observe_kind(
    struct node_db *ndb, const char *workspace,
    const struct vcs_zcode_task_v1 *task,
    const struct db_build_action *action, uint8_t work_kind,
    const uint8_t output_root[32], uint8_t signer_value, int64_t now,
    char observed_id[65])
{
    struct vcs_zcode_work_request_v1 request = {
        .request_id = UINT64_C(10000) + signer_value,
        .work_kind = work_kind,
        .target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3,
        .max_cpu_seconds = 60,
        .max_memory_bytes = UINT64_C(512) * 1024u * 1024u,
        .max_output_bytes = UINT64_C(64) * 1024u * 1024u,
        .deadline_unix = task->expires_unix - 1,
    };
    if (!zcl_hex_decode_lower(action->task_root_sha3,
                              request.task_root, 32) ||
        !zcl_hex_decode_lower(action->candidate_root_sha3,
                              request.candidate_root, 32) ||
        !zcl_hex_decode_lower(action->action_id,
                              request.action_root, 32) ||
        !zcl_hex_decode_lower(action->input_root_sha3,
                              request.input_root, 32) ||
        !zcl_hex_decode_lower(action->proof_policy_root_sha3,
                              request.proof_policy_root, 32))
        return false;
    zd_root(request.context_root, (uint8_t)(signer_value + 1u));
    memcpy(request.toolchain_capsule_root,
           task->toolchain_capsule_root, 32);
    uint8_t requester_seed[32], requester_secret[32], requester_key[32];
    zd_root(requester_seed, (uint8_t)(signer_value + 2u));
    ed25519_keypair(requester_key, requester_secret, requester_seed);
    if (!vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key))
        return false;
    struct vcs_zcode_work_result_v1 result;
    zd_swarm_result(&result, &request, 1, signer_value);
    memcpy(result.output_root, output_root, 32);
    memcpy(result.receipt.output_root, output_root, 32);
    result.receipt.started_unix = now > 0 ? now - 1 : 0;
    result.receipt.finished_unix = now;
    uint8_t seed[32], secret[32], public_key[32];
    zd_root(seed, signer_value);
    ed25519_keypair(public_key, secret, seed);
    if (vcs_zcode_work_receipt_seal(
            &result.receipt, secret, public_key) != VCS_ZCODE_DEV_OK ||
        !build_fabric_receipt_observe_remote(
            ndb, workspace, &request, &result, now, observed_id).ok)
        return false;
    struct db_build_receipt observed;
    struct db_build_worker worker;
    return db_build_receipt_find(ndb, observed_id, &observed) &&
           db_build_worker_find(ndb, observed.worker_id, &worker) &&
           build_fabric_worker_approve(ndb, &worker, now).ok;
}

static int test_zd_work_swarm(void)
{
    int failures = 0;
    TEST("zcode_dev: work swarm binds requests and counts signer quorum") {
        struct vcs_zcode_work_swarm_message message = {0}, parsed = {0};
        message.type = VCS_ZCODE_WORK_SWARM_CAPABILITY;
        zd_root(message.body.capability.toolchain_capsule_root, 31);
        message.body.capability.work_kinds =
            (UINT32_C(1) << VCS_ZCODE_WORK_BUILD) |
            (UINT32_C(1) << VCS_ZCODE_WORK_TEST);
        message.body.capability.target =
            VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        message.body.capability.confinement =
            VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        message.body.capability.max_cpu_seconds = 60;
        message.body.capability.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        message.body.capability.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        message.body.capability.max_lease_seconds = 120;
        message.body.capability.slots = 2;
        message.body.capability.queue_headroom = 2;
        message.body.capability.expires_unix = 2000;
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(requester_seed, 30);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        ASSERT(vcs_zcode_work_capability_seal(&message.body.capability,
                                              requester_secret,
                                              requester_key));
        uint8_t wire[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t wire_len = 0;
        ASSERT_EQ(vcs_zcode_work_swarm_wire_size(&message), 184);
        ASSERT(vcs_zcode_work_swarm_serialize(&message, wire, sizeof(wire),
                                              &wire_len));
        ASSERT_EQ(wire_len, 184);
        ASSERT(vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));
        ASSERT_EQ(parsed.body.capability.slots, 2);
        wire[110] ^= 1;
        ASSERT(!vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));

        memset(&message, 0, sizeof(message));
        message.type = VCS_ZCODE_WORK_SWARM_REQUEST;
        struct vcs_zcode_work_request_v1 *request = &message.body.request;
        request->request_id = 77;
        zd_root(request->task_root, 33);
        zd_root(request->candidate_root, 34);
        zd_root(request->action_root, 35);
        zd_root(request->input_root, 36);
        zd_root(request->context_root, 39);
        zd_root(request->proof_policy_root, 37);
        zd_root(request->toolchain_capsule_root, 38);
        request->work_kind = VCS_ZCODE_WORK_BUILD;
        request->target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request->max_cpu_seconds = 60;
        request->max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        request->max_output_bytes = UINT64_C(64) * 1024 * 1024;
        request->deadline_unix = 2000;
        ASSERT(vcs_zcode_work_request_seal(request, requester_secret,
                                           requester_key));
        ASSERT(vcs_zcode_work_swarm_serialize(&message, wire, sizeof(wire),
                                              &wire_len));
        ASSERT_EQ(wire_len, 372);
        ASSERT(vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));
        ASSERT_EQ(parsed.body.request.request_id, 77);
        struct vcs_zcode_work_request_v1 pinned_request = parsed.body.request;
        request = &pinned_request;

        struct vcs_zcode_work_progress_v1 progress;
        zd_swarm_progress(&progress, request,
                          VCS_ZCODE_WORK_PROGRESS_CONTEXT_READY, 1000, 44);
        ASSERT(vcs_zcode_work_progress_verify(&progress));
        ASSERT(vcs_zcode_work_progress_verify_for_request(
            request, &progress, progress.signer_pubkey));
        memset(&message, 0, sizeof(message));
        message.type = VCS_ZCODE_WORK_SWARM_PROGRESS;
        message.body.progress = progress;
        ASSERT_EQ(vcs_zcode_work_swarm_wire_size(&message), 224);
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, wire, sizeof(wire), &wire_len));
        ASSERT_EQ(wire_len, 224);
        ASSERT(vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));
        wire[wire_len - 1u] ^= 1u;
        ASSERT(!vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));

        memset(&message, 0, sizeof(message));
        message.type = VCS_ZCODE_WORK_SWARM_ADMISSION;
        struct vcs_zcode_work_admission_v1 *admission =
            &message.body.admission;
        admission->request_id = request->request_id;
        memcpy(admission->requester_pubkey, request->requester_pubkey, 32);
        memcpy(admission->action_root, request->action_root, 32);
        admission->lease_generation = 9;
        admission->deadline_unix = request->deadline_unix;
        admission->slot = 1;
        admission->disposition = VCS_ZCODE_WORK_ADMISSION_GRANTED;
        ASSERT(vcs_zcode_work_admission_seal(
            admission, requester_secret, requester_key));
        ASSERT(vcs_zcode_work_admission_verify_for_request(
            request, admission, requester_key));
        ASSERT_EQ(vcs_zcode_work_swarm_wire_size(&message), 200);
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, wire, sizeof(wire), &wire_len));
        ASSERT_EQ(wire_len, 200);
        ASSERT(vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));
        wire[wire_len - 1u] ^= 1u;
        ASSERT(!vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));

        struct vcs_zcode_work_result_v1 results[2], mismatched[2];
        zd_swarm_result(&results[0], request, 43, 44);
        zd_swarm_result(&results[1], request, 43, 45);
        uint8_t approved[2][32];
        memcpy(approved[0], results[0].receipt.signer_pubkey, 32);
        memcpy(approved[1], results[1].receipt.signer_pubkey, 32);
        ASSERT(vcs_zcode_work_result_verify(request, &results[0],
                                            approved[0]));
        ASSERT(!vcs_zcode_work_result_verify(request, &results[0],
                                             approved[1]));
        memset(&message, 0, sizeof(message));
        message.type = VCS_ZCODE_WORK_SWARM_RESULT;
        message.body.result = results[0];
        ASSERT(vcs_zcode_work_swarm_serialize(&message, wire, sizeof(wire),
                                              &wire_len));
        ASSERT_EQ(wire_len, 592);
        ASSERT(vcs_zcode_work_swarm_parse(wire, wire_len, &parsed));
        ASSERT(vcs_zcode_work_result_verify(request, &parsed.body.result,
                                            approved[0]));
        uint8_t agreed_root[32];
        ASSERT_EQ(vcs_zcode_work_result_quorum(request, results, 2, approved,
                  2, 2, agreed_root), 2);
        ASSERT(memcmp(agreed_root, results[0].output_root, 32) == 0);

        mismatched[0] = results[0];
        zd_swarm_result(&mismatched[1], request, 46, 45);
        ASSERT_EQ(vcs_zcode_work_result_quorum(request, mismatched, 2,
                  approved, 2, 2, agreed_root), 1);
        uint8_t zero[32] = {0};
        ASSERT(memcmp(agreed_root, zero, 32) == 0);
        zd_swarm_result(&results[1], request, 43, 45);
        results[1].receipt.status = VCS_ZCODE_WORK_FAIL;
        uint8_t failed_seed[32], failed_secret[32], failed_key[32];
        zd_root(failed_seed, 45);
        ed25519_keypair(failed_key, failed_secret, failed_seed);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(
            &results[1].receipt, failed_secret, failed_key),
            VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_work_result_verify(request, &results[1],
                                            approved[1]));
        ASSERT_EQ(vcs_zcode_work_result_quorum(request, results, 2,
                  approved, 2, 2, agreed_root), 1);
        ASSERT(memcmp(agreed_root, zero, 32) == 0);
        results[1] = results[0];
        ASSERT_EQ(vcs_zcode_work_result_quorum(request, results, 2, approved,
                  2, 2, agreed_root), 1);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_duplicate_sessions(void)
{
    int failures = 0;
    TEST("zcode_dev: duplicate peer sessions cannot multiply worker slots") {
        struct vcs_zcode_work_node *requester = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        ASSERT(requester && worker);
        ASSERT(vcs_zcode_work_node_peer_add(requester, 11));
        ASSERT(vcs_zcode_work_node_peer_add(requester, 12));
        ASSERT(vcs_zcode_work_node_peer_add(worker, 21));
        ASSERT(vcs_zcode_work_node_peer_add(worker, 22));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(worker_seed, 61); zd_root(requester_seed, 62);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        struct vcs_zcode_work_capability_v1 capability = {0};
        memcpy(capability.signer_pubkey, worker_key, 32);
        zd_root(capability.toolchain_capsule_root, 63);
        capability.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        capability.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        capability.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        capability.max_cpu_seconds = 60;
        capability.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        capability.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        capability.max_lease_seconds = 120;
        capability.slots = capability.queue_headroom = 1;
        capability.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(
            &capability, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(
            worker, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &capability));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        uint64_t peer = 0; size_t frame_len = 0;
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 12, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);

        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 600;
        zd_root(request.task_root, 64); zd_root(request.candidate_root, 65);
        zd_root(request.action_root, 66); zd_root(request.input_root, 67);
        zd_root(request.context_root, 68); zd_root(request.proof_policy_root, 69);
        memcpy(request.toolchain_capsule_root,
               capability.toolchain_capsule_root, 32);
        request.work_kind = VCS_ZCODE_WORK_BUILD;
        request.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request.max_cpu_seconds = 60;
        request.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        request.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 11, &request, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 retry = request;
        struct vcs_zcode_work_capability_v1 effective;
        ASSERT(vcs_zcode_work_node_peer_capability(
            requester, 12, 1000, &effective));
        ASSERT_EQ(effective.queue_headroom, 0);
        vcs_zcode_work_node_peer_drop(requester, 11);
        ASSERT(vcs_zcode_work_node_peer_capability(
            requester, 12, 1000, &effective));
        ASSERT_EQ(effective.queue_headroom, 0);
        request.request_id = 601;
        zd_root(request.action_root, 70);
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 12, &request, 1000),
                  VCS_ZCODE_WORK_NODE_CAPABILITY_MISMATCH);
        vcs_zcode_work_node_tick(requester, 1100);
        ASSERT(vcs_zcode_work_node_peer_capability(
            requester, 12, 1100, &effective));
        ASSERT_EQ(effective.queue_headroom, 1);

        /* A lost result and capacity-refresh frame leave the alternate
         * worker's last signed headroom at zero.  Once the original exact
         * lease expires, the requester may transmit that same immutable
         * binding to the alternate peer; the worker still owns admission. */
        capability.queue_headroom = 0;
        capability.expires_unix = 2100;
        ASSERT(vcs_zcode_work_capability_seal(
            &capability, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &capability));
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 12, frame, frame_len, 1100),
            VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_peer_capability(
            requester, 12, 1100, &effective));
        ASSERT_EQ(effective.queue_headroom, 0);
        retry.deadline_unix = 1200;
        ASSERT(vcs_zcode_work_request_seal(
            &retry, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 12, &retry, 1100),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 12, &peer, frame, &frame_len));
        vcs_zcode_work_node_free(requester);
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

/* Across two hosts the same-IP inbound eviction can replace the requester's
 * session to its worker while the worker is executing. The worker then
 * queues its RESULT to the dead session, and session ids never return, so
 * nothing can redeliver it. The requester must move the exact binding to the
 * worker's new session at once, not after the whole lease has lapsed, and
 * without granting itself a second physical slot on that worker. */
static int test_zd_work_node_session_moved(void)
{
    int failures = 0;
    TEST("zcode_dev: a dropped session moves the exact binding to the worker's new session") {
        struct vcs_zcode_work_node *a = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *b = vcs_zcode_work_node_create();
        ASSERT(a && b);
        ASSERT(vcs_zcode_work_node_peer_add(a, 11));
        ASSERT(vcs_zcode_work_node_peer_add(b, 21));
        uint8_t a_seed[32], a_secret[32], a_key[32];
        uint8_t b_seed[32], b_secret[32], b_key[32];
        zd_root(a_seed, 131); zd_root(b_seed, 130);
        ed25519_keypair(a_key, a_secret, a_seed);
        ed25519_keypair(b_key, b_secret, b_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        memcpy(cap.signer_pubkey, b_key, 32);
        zd_root(cap.toolchain_capsule_root, 132);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 1;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(&cap, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(b, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(b, &cap));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);

        struct vcs_zcode_work_request_v1 qa = {0};
        qa.request_id = 950;
        zd_root(qa.task_root, 133); zd_root(qa.candidate_root, 134);
        zd_root(qa.action_root, 135); zd_root(qa.input_root, 136);
        zd_root(qa.context_root, 137); zd_root(qa.proof_policy_root, 138);
        memcpy(qa.toolchain_capsule_root, cap.toolchain_capsule_root, 32);
        qa.work_kind = VCS_ZCODE_WORK_BUILD;
        qa.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        qa.max_cpu_seconds = 60;
        qa.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        qa.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        qa.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(&qa, a_secret, a_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 11, &qa, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            a, 11, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 physical;
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(physical.request_id, qa.request_id);
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 21, qa.request_id, 1000, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);

        /* The session drops mid-run, and the worker finishes while no
         * session exists: its RESULT goes to the dead session and the
         * worker's own requeue can never reach the requester again. */
        vcs_zcode_work_node_peer_drop(a, 11);
        vcs_zcode_work_node_peer_drop(b, 21);
        ASSERT(!vcs_zcode_work_node_peer_present(a, 11));
        struct vcs_zcode_work_result_v1 result;
        zd_swarm_result(&result, &qa, 139, 130);
        size_t queued = 0;
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      b, 21, &result, &queued), VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(queued, 1u);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len)); /* lost with its session */
        ASSERT_EQ(vcs_zcode_work_node_requeue_results(b, 1005), 0u);
        ASSERT_EQ(vcs_zcode_work_node_requeue_results(b, 1011), 0u);

        /* A new session to the same worker forms. */
        ASSERT(vcs_zcode_work_node_peer_add(a, 12));
        ASSERT(vcs_zcode_work_node_peer_add(b, 22));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 12, frame, frame_len, 1006), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_peer_present(a, 12));

        /* The durable proof event still names the dead session; selection
         * treats that as a retry and chooses the worker's new session. */
        struct db_build_proof_event event;
        memset(&event, 0, sizeof(event));
        (void)snprintf(event.state, sizeof(event.state), "RUNNING");
        event.peer_id = 11;
        event.request_id = qa.request_id;
        event.deadline_at = qa.deadline_unix;
        struct db_build_job job;
        memset(&job, 0, sizeof(job));
        zcl_hex_encode(cap.toolchain_capsule_root, 32, job.toolchain_sha3);
        ASSERT(boot_zcode_async_session_lost(a, &event));
        struct vcs_zcode_work_capability_v1 chosen;
        uint64_t chosen_peer = 0;
        ASSERT(boot_zcode_async_select_peer(
            a, &event, &job, VCS_ZCODE_WORK_BUILD, 1006, &chosen_peer,
            &chosen));
        ASSERT_EQ(chosen_peer, 12u);
        event.peer_id = 12;
        ASSERT(!boot_zcode_async_session_lost(a, &event));

        /* A different action still waits for the one physical slot. */
        struct vcs_zcode_work_request_v1 other = qa;
        other.request_id = 951;
        zd_root(other.action_root, 140);
        ASSERT(vcs_zcode_work_request_seal(&other, a_secret, a_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 12, &other, 1006),
                  VCS_ZCODE_WORK_NODE_CAPABILITY_MISMATCH);
        /* The exact binding moves to the new session... */
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 12, &qa, 1006),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 12, &other, 1006),
                  VCS_ZCODE_WORK_NODE_CAPABILITY_MISMATCH);
        ASSERT(vcs_zcode_work_node_next_outbound(
            a, 12, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1006), VCS_ZCODE_WORK_NODE_OK);
        /* ...and the worker admits and answers it there itself. */
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(peer, 22u);
        ASSERT_EQ(physical.request_id, qa.request_id);
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 22, qa.request_id, 1006, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 12, frame, frame_len, 1006), VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      b, 22, &result, &queued), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 12, frame, frame_len, 1007), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_result_v1 got;
        ASSERT(vcs_zcode_work_node_next_result(a, &peer, &got));
        ASSERT_EQ(peer, 12u);
        ASSERT_EQ(got.request_id, qa.request_id);
        struct vcs_zcode_work_request_v1 bound;
        ASSERT(vcs_zcode_work_node_outbound_request(
            a, 12, qa.request_id, &bound));
        ASSERT(vcs_zcode_work_same_action_binding(&bound, &qa));
        vcs_zcode_work_node_free(a);
        vcs_zcode_work_node_free(b);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_cancel_generation(void)
{
    int failures = 0;
    TEST("zcode_dev: old cancellation cannot cancel a new action lease") {
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        ASSERT(worker);
        ASSERT(vcs_zcode_work_node_peer_add(worker, 21));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(worker_seed, 180); zd_root(requester_seed, 181);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 182);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 1;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(&cap, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(
            worker, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &cap));
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 950;
        zd_root(request.task_root, 183);
        zd_root(request.candidate_root, 184);
        zd_root(request.action_root, 185);
        zd_root(request.input_root, 186);
        zd_root(request.context_root, 187);
        zd_root(request.proof_policy_root, 188);
        memcpy(request.toolchain_capsule_root, cap.toolchain_capsule_root, 32);
        request.work_kind = VCS_ZCODE_WORK_BUILD;
        request.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request.max_cpu_seconds = 60;
        request.max_memory_bytes = cap.max_memory_bytes;
        request.max_output_bytes = cap.max_output_bytes;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST, .body.request = request,
        };
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 drained;
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &drained));
        ASSERT_EQ(drained.request_id, 950);
        struct vcs_zcode_work_cancel_v1 cancel = { .request_id = 950 };
        memcpy(cancel.task_root, request.task_root, 32);
        ASSERT(vcs_zcode_work_cancel_seal(
            &cancel, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_CANCEL;
        message.body.cancel = cancel;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        /* Keep the old cancel queued while the same physical action is
         * re-admitted under a new lease generation. */
        request.request_id = 951;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_REQUEST;
        message.body.request = request;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_cancel_v1 drained_cancel;
        ASSERT(vcs_zcode_work_node_next_cancel(
            worker, &peer, &drained_cancel));
        ASSERT_EQ(drained_cancel.request_id, 950);
        ASSERT(!vcs_zcode_work_node_cancel_still_current(
            worker, peer, 950, request.action_root));
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &drained));
        ASSERT_EQ(drained.request_id, 951);
        ASSERT(!vcs_zcode_work_node_next_request(worker, &peer, &drained));
        cancel.request_id = 951;
        ASSERT(vcs_zcode_work_cancel_seal(
            &cancel, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_CANCEL;
        message.body.cancel = cancel;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1003), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_cancel(
            worker, &peer, &drained_cancel));
        ASSERT_EQ(drained_cancel.request_id, 951);
        ASSERT(vcs_zcode_work_node_cancel_still_current(
            worker, peer, 951, request.action_root));
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_atomic_admission(void)
{
    int failures = 0;
    TEST("zcode_dev: worker atomically grants attaches and refuses busy work") {
        struct vcs_zcode_work_node *a = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *b = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *c = vcs_zcode_work_node_create();
        ASSERT(a && b && c);
        ASSERT(vcs_zcode_work_node_peer_add(a, 11));
        ASSERT(vcs_zcode_work_node_peer_add(c, 12));
        ASSERT(vcs_zcode_work_node_peer_add(b, 21));
        ASSERT(vcs_zcode_work_node_peer_add(b, 22));
        uint8_t b_seed[32], b_secret[32], b_key[32];
        uint8_t a_seed[32], a_secret[32], a_key[32];
        uint8_t c_seed[32], c_secret[32], c_key[32];
        zd_root(b_seed, 110); zd_root(a_seed, 111); zd_root(c_seed, 112);
        ed25519_keypair(b_key, b_secret, b_seed);
        ed25519_keypair(a_key, a_secret, a_seed);
        ed25519_keypair(c_key, c_secret, c_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 113);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 1;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(&cap, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(b, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(b, &cap));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 12, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);

        struct vcs_zcode_work_request_v1 qa = {0};
        qa.request_id = 900;
        zd_root(qa.task_root, 114); zd_root(qa.candidate_root, 115);
        zd_root(qa.action_root, 116); zd_root(qa.input_root, 117);
        zd_root(qa.context_root, 118); zd_root(qa.proof_policy_root, 119);
        memcpy(qa.toolchain_capsule_root, cap.toolchain_capsule_root, 32);
        qa.work_kind = VCS_ZCODE_WORK_BUILD;
        qa.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        qa.max_cpu_seconds = 60;
        qa.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        qa.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        qa.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(&qa, a_secret, a_key));
        struct vcs_zcode_work_request_v1 qc = qa;
        qc.request_id = 901;
        zd_root(qc.action_root, 120);
        ASSERT(vcs_zcode_work_request_seal(&qc, c_secret, c_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 11, &qa, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_submit(c, 12, &qc, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            a, 11, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 12, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_admission_v1 admission;
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 12, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(c, &peer, &admission));
        ASSERT_EQ(admission.disposition, VCS_ZCODE_WORK_ADMISSION_BUSY);
        ASSERT_EQ(admission.reason, VCS_ZCODE_WORK_ADMISSION_REASON_NO_SLOT);
        struct vcs_zcode_work_capability_v1 observed_capability;
        ASSERT(vcs_zcode_work_node_peer_capability(
            c, 12, 1000, &observed_capability));
        ASSERT_EQ(observed_capability.queue_headroom, 0);
        cap.expires_unix++;
        ASSERT(vcs_zcode_work_capability_seal(&cap, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(b, &cap));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 12, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_peer_capability(
            c, 12, 1000, &observed_capability));
        ASSERT_EQ(observed_capability.queue_headroom, 1);
        struct vcs_zcode_work_request_v1 physical;
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(physical.request_id, qa.request_id);
        ASSERT(!vcs_zcode_work_node_next_request(b, &peer, &physical));
        uint64_t context_bytes = 0;
        ASSERT(!vcs_zcode_work_node_action_ready(
            b, 21, qa.request_id, 1000, &context_bytes));
        ASSERT(!vcs_zcode_work_node_mark_action_ready(
            b, 22, qa.request_id, 1000, 4096));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 21, qa.request_id, 1000, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len)); /* refreshed capability */
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(a, &peer, &admission));
        ASSERT_EQ(admission.disposition, VCS_ZCODE_WORK_ADMISSION_GRANTED);

        struct vcs_zcode_work_swarm_message replay = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST, .body.request = qa,
        };
        zd_root(replay.body.request.action_root, 121);
        ASSERT(vcs_zcode_work_request_seal(
            &replay.body.request, a_secret, a_key));
        ASSERT(vcs_zcode_work_swarm_serialize(
            &replay, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_REPLAY);
        ASSERT(!vcs_zcode_work_node_next_request(b, &peer, &physical));

        struct vcs_zcode_work_request_v1 attached = qa;
        attached.request_id = 902;
        ASSERT(vcs_zcode_work_request_seal(&attached, c_secret, c_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(c, 12, &attached, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 12, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(physical.request_id, attached.request_id);
        ASSERT(!vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT(vcs_zcode_work_node_action_ready(
            b, 22, attached.request_id, 1000, &context_bytes));
        ASSERT_EQ(context_bytes, 4096);
        ASSERT(!vcs_zcode_work_node_action_ready(
            b, 22, attached.request_id, 1100, NULL));

        /* A second exact subscriber is pending until receiver admission.
         * It must not inherit the admitted subscriber's result. */
        struct vcs_zcode_work_request_v1 refused = attached;
        refused.request_id = 904;
        ASSERT(vcs_zcode_work_request_seal(&refused, c_secret, c_key));
        struct vcs_zcode_work_swarm_message refused_message = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST,
            .body.request = refused,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &refused_message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(physical.request_id, refused.request_id);
        ASSERT(vcs_zcode_work_node_refuse_inbound(b, 22, refused.request_id));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        struct vcs_zcode_work_swarm_message refused_admission;
        ASSERT(vcs_zcode_work_swarm_parse(
            frame, frame_len, &refused_admission));
        ASSERT_EQ(refused_admission.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_REFUSED);

        struct vcs_zcode_work_request_v1 smaller_limit = attached;
        smaller_limit.request_id = 905;
        smaller_limit.max_output_bytes = 1;
        ASSERT(vcs_zcode_work_request_seal(
            &smaller_limit, c_secret, c_key));
        refused_message.body.request = smaller_limit;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &refused_message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(
            frame, frame_len, &refused_admission));
        ASSERT_EQ(refused_admission.type, VCS_ZCODE_WORK_SWARM_ADMISSION);
        ASSERT_EQ(refused_admission.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_REFUSED);
        ASSERT_EQ(refused_admission.body.admission.reason,
                  VCS_ZCODE_WORK_ADMISSION_REASON_BINDING);
        ASSERT(!vcs_zcode_work_node_next_request(b, &peer, &physical));

        struct vcs_zcode_work_swarm_message request_message = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST, .body.request = qa,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &request_message, frame, sizeof(frame), &frame_len));
        vcs_zcode_work_node_peer_drop(b, 21);
        ASSERT(vcs_zcode_work_node_peer_add(b, 21));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 21, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len)); /* refreshed capability */
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len)); /* repeated grant */
        struct vcs_zcode_work_swarm_message parsed;
        ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &parsed));
        ASSERT_EQ(parsed.type, VCS_ZCODE_WORK_SWARM_ADMISSION);
        ASSERT_EQ(parsed.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_GRANTED);
        struct vcs_zcode_work_request_v1 qbusy = qc;
        qbusy.request_id = 903;
        zd_root(qbusy.action_root, 121);
        ASSERT(vcs_zcode_work_request_seal(&qbusy, c_secret, c_key));
        request_message.body.request = qbusy;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &request_message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 21, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &parsed));
        ASSERT_EQ(parsed.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_BUSY);

        struct vcs_zcode_work_result_v1 result;
        zd_swarm_result(&result, &qa, 122, 110);
        struct vcs_zcode_work_result_v1 unadmitted = result;
        unadmitted.request_id = attached.request_id;
        size_t result_requests_queued = 99;
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      b, 22, &unadmitted, &result_requests_queued),
                  VCS_ZCODE_WORK_NODE_BINDING);
        ASSERT_EQ(result_requests_queued, 0u);
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 22, attached.request_id, 1001, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 12, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(c, &peer, &admission));
        ASSERT_EQ(admission.disposition, VCS_ZCODE_WORK_ADMISSION_ATTACHED);
        /* A later requester lease cannot attach to a physical slot whose
         * earlier deadline would expire it before the signed request does. */
        struct vcs_zcode_work_request_v1 later_deadline = attached;
        later_deadline.request_id = 906;
        later_deadline.deadline_unix++;
        ASSERT(vcs_zcode_work_request_seal(
            &later_deadline, c_secret, c_key));
        refused_message.body.request = later_deadline;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &refused_message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(
            frame, frame_len, &refused_admission));
        ASSERT_EQ(refused_admission.type, VCS_ZCODE_WORK_SWARM_ADMISSION);
        ASSERT_EQ(refused_admission.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_BUSY);
        ASSERT_EQ(refused_admission.body.admission.reason,
                  VCS_ZCODE_WORK_ADMISSION_REASON_NO_SLOT);
        ASSERT(!vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      b, 21, &result, &result_requests_queued),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(result_requests_queued, 2u);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 12, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        struct vcs_zcode_work_result_v1 received;
        ASSERT(vcs_zcode_work_node_next_result(a, &peer, &received));
        ASSERT_EQ(received.request_id, qa.request_id);
        ASSERT(vcs_zcode_work_result_verify(&qa, &received, b_key));
        uint8_t first_observation[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        uint8_t second_observation[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(
                      &received.receipt, first_observation), VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_work_node_next_result(c, &peer, &received));
        ASSERT_EQ(received.request_id, attached.request_id);
        ASSERT(vcs_zcode_work_result_verify(&attached, &received, b_key));
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(
                      &received.receipt, second_observation), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(memcmp(first_observation, second_observation,
                         sizeof(first_observation)), 0);
        ASSERT(!vcs_zcode_work_node_next_result(c, &peer, &received));
        ASSERT(!vcs_zcode_work_node_action_ready(
            b, 22, attached.request_id, 1002, NULL));

        /* Slot release is a capacity transition, not a timer event. The
         * worker publishes a strictly newer signed capability immediately;
         * that fact clears C's earlier BUSY observation and makes a distinct
         * immutable action admissible without waiting for expiry. */
        cap.expires_unix++;
        ASSERT(vcs_zcode_work_capability_seal(&cap, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(b, &cap));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 12, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_peer_capability(
            c, 12, 1002, &observed_capability));
        ASSERT_EQ(observed_capability.queue_headroom, 1);
        ASSERT_EQ(vcs_zcode_work_node_submit(c, 12, &qbusy, 1002),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 12, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 22, physical.request_id, 1002, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &parsed));
        ASSERT_EQ(parsed.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_GRANTED);
        struct vcs_zcode_work_request_v1 surviving = qbusy;
        surviving.request_id = 907;
        ASSERT(vcs_zcode_work_request_seal(&surviving, c_secret, c_key));
        request_message.body.request = surviving;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &request_message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &physical));
        ASSERT_EQ(physical.request_id, surviving.request_id);
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 22, surviving.request_id, 1002, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &parsed));
        ASSERT_EQ(parsed.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_ATTACHED);
        struct vcs_zcode_work_cancel_v1 cancel_one = {
            .request_id = qbusy.request_id,
        };
        memcpy(cancel_one.task_root, qbusy.task_root, 32);
        ASSERT(vcs_zcode_work_cancel_seal(
            &cancel_one, c_secret, c_key));
        request_message.type = VCS_ZCODE_WORK_SWARM_CANCEL;
        request_message.body.cancel = cancel_one;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &request_message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 22, frame, frame_len, 1002), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_cancel(b, &peer, &cancel_one));
        zd_swarm_result(&result, &surviving, 123, 110);
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      b, 22, &result, &result_requests_queued),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(result_requests_queued, 1u);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &parsed));
        ASSERT_EQ(parsed.type, VCS_ZCODE_WORK_SWARM_RESULT);
        ASSERT_EQ(parsed.body.result.request_id, surviving.request_id);
        ASSERT(vcs_zcode_work_result_verify(
            &surviving, &parsed.body.result, b_key));
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 22, &peer, frame, &frame_len));
        vcs_zcode_work_node_free(a);
        vcs_zcode_work_node_free(b);
        vcs_zcode_work_node_free(c);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_reclaims_expired_tracks(void)
{
    int failures = 0;
    TEST("zcode_dev: expired terminal requests do not exhaust worker tracks") {
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        ASSERT(worker);
        ASSERT(vcs_zcode_work_node_peer_add(worker, 21));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        uint8_t caller_seed[32], caller_secret[32], caller_key[32];
        zd_root(worker_seed, 181); zd_root(caller_seed, 182);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        ed25519_keypair(caller_key, caller_secret, caller_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 183);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 1;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(
            &cap, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(
            worker, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &cap));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        while (vcs_zcode_work_node_next_outbound(
                   worker, 21, &peer, frame, &frame_len)) {}
        struct vcs_zcode_work_request_v1 first = {0};
        for (uint64_t i = 0; i <=
             VCS_ZCODE_WORK_NODE_MAX_REQUESTS * 2u; i++) {
            int64_t now = 1000 + (int64_t)(2u * i);
            struct vcs_zcode_work_request_v1 request = {0};
            request.request_id = 1000 + i;
            zd_root(request.task_root, 184);
            zd_root(request.candidate_root, 185);
            zd_root(request.action_root, (uint8_t)(i + 1u));
            zd_root(request.input_root, 186);
            zd_root(request.context_root, 187);
            zd_root(request.proof_policy_root, 188);
            memcpy(request.toolchain_capsule_root,
                   cap.toolchain_capsule_root, 32);
            request.work_kind = VCS_ZCODE_WORK_BUILD;
            request.target = cap.target;
            request.max_cpu_seconds = cap.max_cpu_seconds;
            request.max_memory_bytes = cap.max_memory_bytes;
            request.max_output_bytes = cap.max_output_bytes;
            request.deadline_unix = now + 1;
            ASSERT(vcs_zcode_work_request_seal(
                &request, caller_secret, caller_key));
            if (i == 0) first = request;
            struct vcs_zcode_work_swarm_message message = {
                .type = VCS_ZCODE_WORK_SWARM_REQUEST,
                .body.request = request,
            };
            ASSERT(vcs_zcode_work_swarm_serialize(
                &message, frame, sizeof(frame), &frame_len));
            ASSERT_EQ(vcs_zcode_work_node_handle_frame(
                worker, 21, frame, frame_len, now), VCS_ZCODE_WORK_NODE_OK);
            struct vcs_zcode_work_request_v1 physical;
            ASSERT(vcs_zcode_work_node_next_request(
                worker, &peer, &physical));
            ASSERT_EQ(physical.request_id, request.request_id);
            ASSERT(vcs_zcode_work_node_refuse_inbound(
                worker, 21, request.request_id));
            ASSERT(vcs_zcode_work_node_next_outbound(
                worker, 21, &peer, frame, &frame_len));
            if (i == 0) {
                ASSERT(vcs_zcode_work_swarm_serialize(
                    &message, frame, sizeof(frame), &frame_len));
                ASSERT_EQ(vcs_zcode_work_node_handle_frame(
                    worker, 21, frame, frame_len, now),
                    VCS_ZCODE_WORK_NODE_OK);
                ASSERT(!vcs_zcode_work_node_next_request(
                    worker, &peer, &physical));
                ASSERT(vcs_zcode_work_node_next_outbound(
                    worker, 21, &peer, frame, &frame_len));
            }
        }
        struct vcs_zcode_work_swarm_message stale = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST,
            .body.request = first,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &stale, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1130), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_request(
            worker, &peer, &first));
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_pending_result_keeps_binding(void)
{
    int failures = 0;
    TEST("zcode_dev: track pressure keeps an undrained result bound") {
        struct vcs_zcode_work_node *requester = vcs_zcode_work_node_create();
        ASSERT(requester);
        ASSERT(vcs_zcode_work_node_peer_add(requester, 11));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        uint8_t caller_seed[32], caller_secret[32], caller_key[32];
        zd_root(worker_seed, 189); zd_root(caller_seed, 190);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        ed25519_keypair(caller_key, caller_secret, caller_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 191);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 1;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(
            &cap, worker_secret, worker_key));
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_CAPABILITY,
            .body.capability = cap,
        };
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 first = {0};
        for (uint64_t i = 0; i <=
             VCS_ZCODE_WORK_NODE_MAX_REQUESTS * 2u; i++) {
            int64_t now = 1000 + (int64_t)(2u * i);
            struct vcs_zcode_work_request_v1 request = {0};
            request.request_id = 2000 + i;
            zd_root(request.task_root, 192);
            zd_root(request.candidate_root, 193);
            zd_root(request.action_root, (uint8_t)(i + 67u));
            zd_root(request.input_root, 194);
            zd_root(request.context_root, 195);
            zd_root(request.proof_policy_root, 196);
            memcpy(request.toolchain_capsule_root,
                   cap.toolchain_capsule_root, 32);
            request.work_kind = VCS_ZCODE_WORK_BUILD;
            request.target = cap.target;
            request.max_cpu_seconds = cap.max_cpu_seconds;
            request.max_memory_bytes = cap.max_memory_bytes;
            request.max_output_bytes = cap.max_output_bytes;
            request.deadline_unix = now + 1;
            ASSERT(vcs_zcode_work_request_seal(
                &request, caller_secret, caller_key));
            ASSERT_EQ(vcs_zcode_work_node_submit(
                requester, 11, &request, now), VCS_ZCODE_WORK_NODE_OK);
            ASSERT(vcs_zcode_work_node_next_outbound(
                requester, 11, &peer, frame, &frame_len));
            if (i == 0) {
                first = request;
                struct vcs_zcode_work_result_v1 result;
                zd_swarm_result(&result, &request, 197, 189);
                message.type = VCS_ZCODE_WORK_SWARM_RESULT;
                message.body.result = result;
                ASSERT(vcs_zcode_work_swarm_serialize(
                    &message, frame, sizeof(frame), &frame_len));
                ASSERT_EQ(vcs_zcode_work_node_handle_frame(
                    requester, 11, frame, frame_len, now),
                    VCS_ZCODE_WORK_NODE_OK);
            } else if (i < VCS_ZCODE_WORK_NODE_MAX_REQUESTS * 2u) {
                struct vcs_zcode_work_cancel_v1 cancel = {
                    .request_id = request.request_id,
                };
                memcpy(cancel.task_root, request.task_root, 32);
                ASSERT(vcs_zcode_work_cancel_seal(
                    &cancel, caller_secret, caller_key));
                ASSERT_EQ(vcs_zcode_work_node_cancel(
                    requester, 11, &cancel), VCS_ZCODE_WORK_NODE_OK);
                ASSERT(vcs_zcode_work_node_next_outbound(
                    requester, 11, &peer, frame, &frame_len));
            }
        }
        struct vcs_zcode_work_request_v1 bound;
        ASSERT(vcs_zcode_work_node_outbound_request(
            requester, 11, first.request_id, &bound));
        ASSERT_EQ(bound.request_id, first.request_id);
        struct vcs_zcode_work_result_v1 pending;
        ASSERT(vcs_zcode_work_node_peek_result(
            requester, &peer, &pending));
        ASSERT_EQ(pending.request_id, first.request_id);
        ASSERT(vcs_zcode_work_node_next_result(
            requester, &peer, &pending));
        vcs_zcode_work_node_free(requester);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_pinned_worker_signer(void)
{
    int failures = 0;
    TEST("zcode_dev: capability rotation cannot rebind an outstanding request") {
        struct vcs_zcode_work_node *requester = vcs_zcode_work_node_create();
        ASSERT(requester);
        ASSERT(vcs_zcode_work_node_peer_add(requester, 11));
        uint8_t a_seed[32], a_secret[32], a_key[32];
        uint8_t b_seed[32], b_secret[32], b_key[32];
        uint8_t r_seed[32], r_secret[32], r_key[32];
        zd_root(a_seed, 170); zd_root(b_seed, 171); zd_root(r_seed, 172);
        ed25519_keypair(a_key, a_secret, a_seed);
        ed25519_keypair(b_key, b_secret, b_seed);
        ed25519_keypair(r_key, r_secret, r_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 173);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 1;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(&cap, a_secret, a_key));
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_CAPABILITY,
            .body.capability = cap,
        };
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 970;
        zd_root(request.task_root, 174);
        zd_root(request.candidate_root, 175);
        zd_root(request.action_root, 176);
        zd_root(request.input_root, 177);
        zd_root(request.context_root, 178);
        zd_root(request.proof_policy_root, 179);
        memcpy(request.toolchain_capsule_root, cap.toolchain_capsule_root, 32);
        request.work_kind = VCS_ZCODE_WORK_BUILD;
        request.target = cap.target;
        request.max_cpu_seconds = cap.max_cpu_seconds;
        request.max_memory_bytes = cap.max_memory_bytes;
        request.max_output_bytes = cap.max_output_bytes;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(&request, r_secret, r_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(
            requester, 11, &request, 1000), VCS_ZCODE_WORK_NODE_OK);
        uint64_t peer = 0;
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 11, &peer, frame, &frame_len));
        cap.expires_unix = 2001;
        ASSERT(vcs_zcode_work_capability_seal(&cap, b_secret, b_key));
        message.body.capability = cap;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);

        struct vcs_zcode_work_progress_v1 progress;
        zd_swarm_progress(&progress, &request,
                          VCS_ZCODE_WORK_PROGRESS_CONTEXT_READY, 1000, 171);
        message.type = VCS_ZCODE_WORK_SWARM_PROGRESS;
        message.body.progress = progress;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000),
            VCS_ZCODE_WORK_NODE_BINDING);
        ASSERT(!vcs_zcode_work_node_next_progress(
            requester, &peer, &progress));
        zd_swarm_progress(&progress, &request,
                          VCS_ZCODE_WORK_PROGRESS_CONTEXT_READY, 1000, 170);
        message.body.progress = progress;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_progress(
            requester, &peer, &progress));

        struct vcs_zcode_work_admission_v1 admission = {
            .request_id = request.request_id,
            .lease_generation = 1,
            .deadline_unix = request.deadline_unix,
            .slot = 0,
            .disposition = VCS_ZCODE_WORK_ADMISSION_GRANTED,
        };
        memcpy(admission.requester_pubkey, request.requester_pubkey, 32);
        memcpy(admission.action_root, request.action_root, 32);
        ASSERT(vcs_zcode_work_admission_seal(
            &admission, b_secret, b_key));
        message.type = VCS_ZCODE_WORK_SWARM_ADMISSION;
        message.body.admission = admission;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000),
            VCS_ZCODE_WORK_NODE_BINDING);
        ASSERT(!vcs_zcode_work_node_next_admission(
            requester, &peer, &admission));
        ASSERT(vcs_zcode_work_admission_seal(
            &admission, a_secret, a_key));
        message.body.admission = admission;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(
            requester, &peer, &admission));

        struct vcs_zcode_work_result_v1 result;
        zd_swarm_result(&result, &request, 180, 171);
        message.type = VCS_ZCODE_WORK_SWARM_RESULT;
        message.body.result = result;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001),
            VCS_ZCODE_WORK_NODE_BINDING);
        ASSERT(!vcs_zcode_work_node_next_result(requester, &peer, &result));
        zd_swarm_result(&result, &request, 180, 170);
        message.body.result = result;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_result(requester, &peer, &result));
        ASSERT(vcs_zcode_work_result_verify(&request, &result, a_key));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_result(requester, &peer, &result));
        vcs_zcode_work_node_free(requester);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_independent_domains(void)
{
    int failures = 0;
    TEST("zcode_dev: TEST and FUZZ requests never attach to one run") {
        const uint8_t kinds[] = { VCS_ZCODE_WORK_TEST,
                                  VCS_ZCODE_WORK_FUZZ };
        for (size_t i = 0; i < sizeof(kinds); i++) {
            struct vcs_zcode_work_node *worker =
                vcs_zcode_work_node_create();
            ASSERT(worker);
            ASSERT(vcs_zcode_work_node_peer_add(worker, 21));
            ASSERT(vcs_zcode_work_node_peer_add(worker, 22));
            uint8_t worker_seed[32], worker_secret[32], worker_key[32];
            uint8_t requester_seed[32], requester_secret[32], requester_key[32];
            zd_root(worker_seed, (uint8_t)(130 + i));
            zd_root(requester_seed, (uint8_t)(132 + i));
            ed25519_keypair(worker_key, worker_secret, worker_seed);
            ed25519_keypair(requester_key, requester_secret, requester_seed);
            struct vcs_zcode_work_capability_v1 cap = {0};
            zd_root(cap.toolchain_capsule_root, (uint8_t)(134 + i));
            cap.work_kinds = UINT32_C(1) << kinds[i];
            cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
            cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
            cap.max_cpu_seconds = 60;
            cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
            cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
            cap.max_lease_seconds = 120;
            cap.slots = cap.queue_headroom = 1;
            cap.expires_unix = 2000;
            ASSERT(vcs_zcode_work_capability_seal(
                &cap, worker_secret, worker_key));
            ASSERT(vcs_zcode_work_node_set_local_signer(
                worker, worker_secret, worker_key));
            ASSERT(vcs_zcode_work_node_set_local_capability(worker, &cap));
            uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
            size_t frame_len = 0;
            uint64_t peer = 0;
            ASSERT(vcs_zcode_work_node_next_outbound(
                worker, 21, &peer, frame, &frame_len));
            ASSERT(vcs_zcode_work_node_next_outbound(
                worker, 22, &peer, frame, &frame_len));
            struct vcs_zcode_work_request_v1 request = {0};
            request.request_id = 930 + i * 2;
            zd_root(request.task_root, (uint8_t)(140 + i));
            zd_root(request.candidate_root, (uint8_t)(142 + i));
            zd_root(request.action_root, (uint8_t)(144 + i));
            zd_root(request.input_root, (uint8_t)(146 + i));
            zd_root(request.context_root, (uint8_t)(148 + i));
            zd_root(request.proof_policy_root, (uint8_t)(150 + i));
            memcpy(request.toolchain_capsule_root,
                   cap.toolchain_capsule_root, 32);
            request.work_kind = kinds[i];
            request.target = cap.target;
            request.max_cpu_seconds = cap.max_cpu_seconds;
            request.max_memory_bytes = cap.max_memory_bytes;
            request.max_output_bytes = cap.max_output_bytes;
            request.deadline_unix = 1100;
            ASSERT(vcs_zcode_work_request_seal(
                &request, requester_secret, requester_key));
            struct vcs_zcode_work_swarm_message message = {
                .type = VCS_ZCODE_WORK_SWARM_REQUEST,
                .body.request = request,
            };
            ASSERT(vcs_zcode_work_swarm_serialize(
                &message, frame, sizeof(frame), &frame_len));
            ASSERT_EQ(vcs_zcode_work_node_handle_frame(
                worker, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
            ASSERT(!vcs_zcode_work_node_next_outbound(
                worker, 21, &peer, frame, &frame_len));
            struct vcs_zcode_work_request_v1 physical;
            ASSERT(vcs_zcode_work_node_next_request(
                worker, &peer, &physical));
            ASSERT(vcs_zcode_work_node_mark_action_ready(
                worker, 21, physical.request_id, 1000, 4096));
            ASSERT(vcs_zcode_work_node_next_outbound(
                worker, 21, &peer, frame, &frame_len));
            struct vcs_zcode_work_swarm_message admission;
            ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &admission));
            ASSERT_EQ(admission.body.admission.disposition,
                      VCS_ZCODE_WORK_ADMISSION_GRANTED);
            request.request_id++;
            ASSERT(vcs_zcode_work_request_seal(
                &request, requester_secret, requester_key));
            message.body.request = request;
            ASSERT(vcs_zcode_work_swarm_serialize(
                &message, frame, sizeof(frame), &frame_len));
            ASSERT_EQ(vcs_zcode_work_node_handle_frame(
                worker, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
            ASSERT(vcs_zcode_work_node_next_outbound(
                worker, 22, &peer, frame, &frame_len));
            ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &admission));
            ASSERT_EQ(admission.body.admission.disposition,
                      VCS_ZCODE_WORK_ADMISSION_BUSY);
            ASSERT(!vcs_zcode_work_node_next_request(
                worker, &peer, &physical));
            vcs_zcode_work_node_free(worker);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_refused_attachment_cancel(void)
{
    int failures = 0;
    TEST("zcode_dev: rejected attachment cannot keep a physical run alive") {
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *requester = vcs_zcode_work_node_create();
        ASSERT(worker && requester);
        ASSERT(vcs_zcode_work_node_peer_add(worker, 21));
        ASSERT(vcs_zcode_work_node_peer_add(worker, 22));
        ASSERT(vcs_zcode_work_node_peer_add(requester, 22));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(worker_seed, 160);
        zd_root(requester_seed, 161);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 162);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 2;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(
            &cap, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(
            worker, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &cap));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 21, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 960;
        zd_root(request.task_root, 163);
        zd_root(request.candidate_root, 164);
        zd_root(request.action_root, 165);
        zd_root(request.input_root, 166);
        zd_root(request.context_root, 167);
        zd_root(request.proof_policy_root, 168);
        memcpy(request.toolchain_capsule_root, cap.toolchain_capsule_root, 32);
        request.work_kind = VCS_ZCODE_WORK_BUILD;
        request.target = cap.target;
        request.max_cpu_seconds = cap.max_cpu_seconds;
        request.max_memory_bytes = cap.max_memory_bytes;
        request.max_output_bytes = cap.max_output_bytes;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST,
            .body.request = request,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            worker, 21, &peer, frame, &frame_len));
        struct vcs_zcode_work_request_v1 physical;
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &physical));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            worker, 21, request.request_id, 1000, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 21, &peer, frame, &frame_len));
        struct vcs_zcode_work_request_v1 attached = request;
        attached.request_id++;
        ASSERT(vcs_zcode_work_request_seal(
            &attached, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(
            requester, 22, &attached, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 22, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            worker, 22, &peer, frame, &frame_len));
        struct vcs_zcode_work_swarm_message admission;
        struct vcs_zcode_work_admission_v1 observed;
        ASSERT(!vcs_zcode_work_node_next_admission(
            requester, &peer, &observed));
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &physical));
        ASSERT_EQ(physical.request_id, attached.request_id);
        /* A completed action or expired task makes the receiver refuse B. */
        ASSERT(vcs_zcode_work_node_refuse_inbound(
            worker, 22, attached.request_id));
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_swarm_parse(frame, frame_len, &admission));
        ASSERT_EQ(admission.body.admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_REFUSED);
        ASSERT(vcs_zcode_work_admission_verify_for_request(
            &attached, &admission.body.admission, worker_key));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 22, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(
            requester, &peer, &observed));
        ASSERT_EQ(observed.disposition, VCS_ZCODE_WORK_ADMISSION_REFUSED);
        ASSERT(!vcs_zcode_work_node_next_admission(
            requester, &peer, &observed));
        struct vcs_zcode_work_request_v1 pending = attached;
        pending.request_id++;
        ASSERT(vcs_zcode_work_request_seal(
            &pending, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_REQUEST;
        message.body.request = pending;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_request_v1 following = pending;
        following.request_id++;
        zd_root(following.action_root, 169);
        ASSERT(vcs_zcode_work_request_seal(
            &following, requester_secret, requester_key));
        message.body.request = following;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        /* Pending context A must not hold ready C behind it. A stays
         * tracked, so later cancellation still removes only A. */
        ASSERT(!vcs_zcode_work_node_defer_request(
            worker, 22, following.request_id));
        ASSERT(vcs_zcode_work_node_defer_request(
            worker, 22, pending.request_id));
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &physical));
        ASSERT_EQ(physical.request_id, following.request_id);
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            worker, 22, following.request_id, 1001, 4096));
        struct vcs_zcode_work_cancel_v1 pending_cancel = {
            .request_id = pending.request_id,
        };
        memcpy(pending_cancel.task_root, pending.task_root, 32);
        ASSERT(vcs_zcode_work_cancel_seal(
            &pending_cancel, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_CANCEL;
        message.body.cancel = pending_cancel;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_request(worker, &peer, &physical));
        struct vcs_zcode_work_cancel_v1 cancel = {
            .request_id = request.request_id,
        };
        memcpy(cancel.task_root, request.task_root, 32);
        ASSERT(vcs_zcode_work_cancel_seal(
            &cancel, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_CANCEL;
        message.body.cancel = cancel;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_cancel_v1 queued_cancel;
        ASSERT(vcs_zcode_work_node_next_cancel(
            worker, &peer, &queued_cancel));
        ASSERT_EQ(queued_cancel.request_id, request.request_id);
        ASSERT(!vcs_zcode_work_node_next_cancel(
            worker, &peer, &queued_cancel));
        vcs_zcode_work_node_free(requester);
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

/* An attached subscriber that the receiver has not admitted yet still holds
 * the physical lease: cancelling the admitted request must neither queue a
 * cancellation of the run nor free the slot under it. */
static int test_zd_work_node_unadmitted_attachment_holds_slot(void)
{
    int failures = 0;
    TEST("zcode_dev: cancelling one request keeps the lease of a pending attachment") {
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        ASSERT(worker);
        ASSERT(vcs_zcode_work_node_peer_add(worker, 21));
        ASSERT(vcs_zcode_work_node_peer_add(worker, 22));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(worker_seed, 190);
        zd_root(requester_seed, 191);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        zd_root(cap.toolchain_capsule_root, 192);
        cap.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 2;
        cap.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(
            &cap, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(
            worker, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &cap));
        struct vcs_zcode_work_request_v1 first = {0};
        first.request_id = 970;
        zd_root(first.task_root, 193);
        zd_root(first.candidate_root, 194);
        zd_root(first.action_root, 195);
        zd_root(first.input_root, 196);
        zd_root(first.context_root, 197);
        zd_root(first.proof_policy_root, 198);
        memcpy(first.toolchain_capsule_root, cap.toolchain_capsule_root, 32);
        first.work_kind = VCS_ZCODE_WORK_BUILD;
        first.target = cap.target;
        first.max_cpu_seconds = cap.max_cpu_seconds;
        first.max_memory_bytes = cap.max_memory_bytes;
        first.max_output_bytes = cap.max_output_bytes;
        first.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(
            &first, requester_secret, requester_key));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST,
            .body.request = first,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        uint64_t peer = 0;
        struct vcs_zcode_work_request_v1 physical;
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &physical));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            worker, 21, first.request_id, 1000, 4096));
        struct vcs_zcode_work_request_v1 second = first;
        second.request_id++;
        ASSERT(vcs_zcode_work_request_seal(
            &second, requester_secret, requester_key));
        message.body.request = second;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer, &physical));
        ASSERT_EQ(physical.request_id, second.request_id);
        struct vcs_zcode_work_cancel_v1 cancel = {
            .request_id = first.request_id,
        };
        memcpy(cancel.task_root, first.task_root, 32);
        ASSERT(vcs_zcode_work_cancel_seal(
            &cancel, requester_secret, requester_key));
        message.type = VCS_ZCODE_WORK_SWARM_CANCEL;
        message.body.cancel = cancel;
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 21, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_cancel_v1 queued_cancel;
        ASSERT(!vcs_zcode_work_node_next_cancel(
            worker, &peer, &queued_cancel));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            worker, 22, second.request_id, 1001, 4096));
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node(void)
{
    int failures = 0;
    TEST("zcode_dev: existing package peers carry requester-owned work") {
        struct vcs_zcode_work_node *requester = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        ASSERT(requester && worker);
        ASSERT(vcs_zcode_work_node_peer_add(requester, 11));
        ASSERT(vcs_zcode_work_node_peer_add(worker, 22));
        uint8_t worker_seed[32], worker_secret[32], worker_key[32];
        zd_root(worker_seed, 71);
        ed25519_keypair(worker_key, worker_secret, worker_seed);
        struct vcs_zcode_work_capability_v1 capability = {0};
        memcpy(capability.signer_pubkey, worker_key, 32);
        zd_root(capability.toolchain_capsule_root, 72);
        capability.work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
        capability.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        capability.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        capability.max_cpu_seconds = 60;
        capability.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        capability.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        capability.max_lease_seconds = 120;
        capability.slots = 2;
        capability.queue_headroom = 2;
        capability.expires_unix = INT64_MAX;
        ASSERT(vcs_zcode_work_capability_seal(
            &capability, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(
            worker, worker_secret, worker_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &capability));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        uint64_t peer_out = 0; size_t frame_len = 0;
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT_EQ(peer_out, 22);
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_capability_v1 observed;
        ASSERT(vcs_zcode_work_node_peer_capability(
            requester, 11, 1000, &observed));
        ASSERT(memcmp(observed.signer_pubkey, worker_key, 32) == 0);
        uint64_t capable_peers[2] = {0};
        struct vcs_zcode_work_capability_v1 capable[2];
        ASSERT_EQ(vcs_zcode_work_node_capable_peers(
            requester, 1000, capable_peers, capable, 2), 1);
        ASSERT_EQ(capable_peers[0], 11);
        ASSERT(memcmp(capable[0].signer_pubkey, worker_key, 32) == 0);
        struct vcs_zcode_work_node *prior = vcs_zcode_work_node_global();
        struct json_value dump;
        char requester_next[160] = {0}, worker_next[160] = {0};
        int64_t requester_capable = -1;
        bool requester_dumped = false, worker_dumped = false;
        bool requester_enabled = true, worker_enabled = false;
        vcs_zcode_work_node_set_global(requester);
        json_init(&dump);
        requester_dumped = vcs_zcode_work_node_dump_state_json(&dump, NULL);
        if (requester_dumped) {
            requester_capable = json_get_int(json_get(&dump, "capable_peers"));
            requester_enabled = json_get_bool(json_get(&dump, "enabled"));
            (void)snprintf(requester_next, sizeof(requester_next), "%s",
                           json_get_str(json_get(&dump, "next_action")));
        }
        json_free(&dump);
        vcs_zcode_work_node_set_global(worker);
        json_init(&dump);
        worker_dumped = vcs_zcode_work_node_dump_state_json(&dump, NULL);
        if (worker_dumped) {
            worker_enabled = json_get_bool(json_get(&dump, "enabled"));
            (void)snprintf(worker_next, sizeof(worker_next), "%s",
                           json_get_str(json_get(&dump, "next_action")));
        }
        json_free(&dump);
        vcs_zcode_work_node_set_global(prior);
        ASSERT(requester_dumped && worker_dumped);
        ASSERT_EQ(requester_capable, 1);
        ASSERT(!requester_enabled);
        ASSERT(strstr(requester_next, "z23 join") != NULL);
        ASSERT(strstr(requester_next, "-buildworker=1") == NULL);
        ASSERT(worker_enabled);
        ASSERT(strstr(worker_next, "zcode work toolchain") != NULL);

        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(requester_seed, 73);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 700;
        zd_root(request.task_root, 74); zd_root(request.candidate_root, 75);
        zd_root(request.action_root, 76); zd_root(request.input_root, 77);
        zd_root(request.context_root, 78); zd_root(request.proof_policy_root, 79);
        memcpy(request.toolchain_capsule_root,
               capability.toolchain_capsule_root, 32);
        request.work_kind = VCS_ZCODE_WORK_BUILD;
        request.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request.max_cpu_seconds = 60;
        request.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        request.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 11, &request, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 11, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_admission_v1 observed_admission;
        ASSERT(!vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        struct vcs_zcode_work_request_v1 received;
        ASSERT(vcs_zcode_work_node_peek_request(
            worker, &peer_out, &received));
        ASSERT_EQ(received.request_id, 700);
        uint64_t inbound_peers[2];
        struct vcs_zcode_work_request_v1 inbound_requests[2];
        ASSERT_EQ(vcs_zcode_work_node_inbound_requests(
            worker, inbound_peers, inbound_requests, 2), 0);
        ASSERT(vcs_zcode_work_node_next_request(worker, &peer_out, &received));
        ASSERT_EQ(received.request_id, 700);
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            worker, 22, received.request_id, 1000, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(
            requester, &peer_out, &observed_admission));
        ASSERT_EQ(observed_admission.disposition,
                  VCS_ZCODE_WORK_ADMISSION_GRANTED);
        ASSERT_EQ(vcs_zcode_work_node_inbound_requests(
            worker, inbound_peers, inbound_requests, 2), 1);
        struct vcs_zcode_work_progress_v1 progress;
        zd_swarm_progress(&progress, &received,
                          VCS_ZCODE_WORK_PROGRESS_EXECUTION_STARTED,
                          1000, 71);
        ASSERT_EQ(vcs_zcode_work_node_publish_progress(
            worker, 22, &progress), VCS_ZCODE_WORK_NODE_BINDING);
        zd_swarm_progress(&progress, &received,
                          VCS_ZCODE_WORK_PROGRESS_CONTEXT_READY, 1000, 71);
        ASSERT_EQ(vcs_zcode_work_node_publish_progress(
            worker, 22, &progress), VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_publish_progress(
            worker, 22, &progress), VCS_ZCODE_WORK_NODE_REPLAY);
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000),
            VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1000),
            VCS_ZCODE_WORK_NODE_REPLAY);
        struct vcs_zcode_work_progress_v1 observed_progress;
        ASSERT(vcs_zcode_work_node_next_progress(
            requester, &peer_out, &observed_progress));
        ASSERT_EQ(observed_progress.stage,
                  VCS_ZCODE_WORK_PROGRESS_CONTEXT_READY);
        zd_swarm_progress(&progress, &received,
                          VCS_ZCODE_WORK_PROGRESS_EXECUTION_STARTED,
                          1001, 71);
        struct vcs_zcode_work_swarm_message corrupt_progress = {
            .type = VCS_ZCODE_WORK_SWARM_PROGRESS,
            .body.progress = progress,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &corrupt_progress, frame, sizeof(frame), &frame_len));
        frame[frame_len - 1u] ^= 1u;
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001),
            VCS_ZCODE_WORK_NODE_MALFORMED);
        ASSERT_EQ(vcs_zcode_work_node_publish_progress(
            worker, 22, &progress), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001),
            VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_progress(
            requester, &peer_out, &observed_progress));
        ASSERT_EQ(observed_progress.stage,
                  VCS_ZCODE_WORK_PROGRESS_EXECUTION_STARTED);
        struct vcs_zcode_work_result_v1 result;
        zd_swarm_result(&result, &received, 80, 71);
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      worker, 22, &result, NULL),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1001),
                  VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_result_v1 accepted;
        ASSERT(vcs_zcode_work_node_next_result(
            requester, &peer_out, &accepted));
        ASSERT(vcs_zcode_work_result_verify(&request, &accepted, worker_key));
        ASSERT(!vcs_zcode_work_node_next_result(
            requester, &peer_out, &accepted));
        ASSERT_EQ(vcs_zcode_work_node_requeue_results(worker, 1001), 0);
        ASSERT_EQ(vcs_zcode_work_node_requeue_results(worker, 1005), 0);
        ASSERT_EQ(vcs_zcode_work_node_requeue_results(worker, 1006), 1);
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1006), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_result(
            requester, &peer_out, &accepted));

        struct vcs_zcode_work_request_v1 completed = request;
        request.request_id = 701;
        request.deadline_unix = 1110;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 11, &request, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 11, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        struct vcs_zcode_work_swarm_message old_request = {
            .type = VCS_ZCODE_WORK_SWARM_REQUEST,
            .body.request = completed,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &old_request, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        struct vcs_zcode_work_cancel_v1 cancel = { .request_id = 701 };
        memcpy(cancel.task_root, request.task_root, 32);
        ASSERT(vcs_zcode_work_cancel_seal(
            &cancel, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_cancel(requester, 11, &cancel),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 11, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1001), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_cancel_v1 received_cancel;
        ASSERT(vcs_zcode_work_node_next_cancel(
            worker, &peer_out, &received_cancel));
        ASSERT_EQ(received_cancel.request_id, 701);
        bool was_cancelled = false;
        ASSERT(vcs_zcode_work_node_inbound_request(
            worker, 22, 701, &received, &was_cancelled));
        ASSERT(was_cancelled);
        request.request_id = 702;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 11, &request, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        vcs_zcode_work_node_tick(requester, 1100);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            requester, 11, &peer_out, frame, &frame_len));
        request.deadline_unix = 1150;
        request.request_id = 703;
        ASSERT(vcs_zcode_work_request_seal(
            &request, requester_secret, requester_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(requester, 11, &request, 1100),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            requester, 11, &peer_out, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            worker, 22, frame, frame_len, 1100), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_request(
            worker, &peer_out, &received));
        zd_swarm_result(&result, &received, 81, 71);
        vcs_zcode_work_node_tick(worker, 1150);
        ASSERT(vcs_zcode_work_node_inbound_request(
            worker, 22, 703, &received, NULL));
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      worker, 22, &result, NULL),
                  VCS_ZCODE_WORK_NODE_LEASE_EXPIRED);
        ASSERT(vcs_zcode_work_node_inbound_request(
            worker, 22, 703, &received, NULL));
        ASSERT(vcs_zcode_work_node_next_outbound(
            worker, 22, &peer_out, frame, &frame_len) == false);
        zd_swarm_progress(&progress, &received,
                          VCS_ZCODE_WORK_PROGRESS_CONTEXT_READY, 1149, 71);
        struct vcs_zcode_work_swarm_message late_progress = {
            .type = VCS_ZCODE_WORK_SWARM_PROGRESS,
            .body.progress = progress,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &late_progress, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1150),
            VCS_ZCODE_WORK_NODE_LEASE_EXPIRED);
        struct vcs_zcode_work_swarm_message late = {
            .type = VCS_ZCODE_WORK_SWARM_RESULT, .body.result = result,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &late, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 11, frame, frame_len, 1150),
            VCS_ZCODE_WORK_NODE_LEASE_EXPIRED);
        vcs_zcode_work_node_free(requester);
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_projection(void)
{
    int failures = 0;
    TEST("zcode_dev: work diagnostics bound fresh verified worker facts") {
        struct vcs_zcode_work_node *requester = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *worker = vcs_zcode_work_node_create();
        ASSERT(requester && worker);
        for (uint64_t i = 0; i < 9; i++) {
            ASSERT(vcs_zcode_work_node_peer_add(requester, 100 + i));
            ASSERT(vcs_zcode_work_node_peer_add(worker, 200 + i));
        }
        uint8_t seed[32], secret[32], key[32];
        zd_root(seed, 151);
        ed25519_keypair(key, secret, seed);
        struct vcs_zcode_work_capability_v1 cap = {0};
        memcpy(cap.signer_pubkey, key, 32);
        zd_root(cap.toolchain_capsule_root, 152);
        cap.work_kinds = (UINT32_C(1) << VCS_ZCODE_WORK_BUILD) |
                         (UINT32_C(1) << VCS_ZCODE_WORK_TEST);
        cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
        cap.max_cpu_seconds = 60;
        cap.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        cap.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        cap.max_lease_seconds = 120;
        cap.slots = cap.queue_headroom = 2;
        cap.expires_unix = INT64_MAX;
        ASSERT(vcs_zcode_work_capability_seal(&cap, secret, key));
        ASSERT(vcs_zcode_work_node_set_local_signer(worker, secret, key));
        ASSERT(vcs_zcode_work_node_set_local_capability(worker, &cap));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        size_t frame_len = 0;
        uint64_t peer = 0;
        for (uint64_t i = 0; i < 9; i++) {
            ASSERT(vcs_zcode_work_node_next_outbound(
                worker, 200 + i, &peer, frame, &frame_len));
            ASSERT_EQ(peer, 200 + i);
            ASSERT_EQ(vcs_zcode_work_node_handle_frame(
                requester, 100 + i, frame, frame_len, 1000),
                VCS_ZCODE_WORK_NODE_OK);
        }

        uint8_t stale_seed[32], stale_secret[32], stale_key[32];
        zd_root(stale_seed, 153);
        ed25519_keypair(stale_key, stale_secret, stale_seed);
        struct vcs_zcode_work_capability_v1 stale = cap;
        memcpy(stale.signer_pubkey, stale_key, 32);
        stale.expires_unix = 2000;
        ASSERT(vcs_zcode_work_capability_seal(
            &stale, stale_secret, stale_key));
        struct vcs_zcode_work_swarm_message message = {
            .type = VCS_ZCODE_WORK_SWARM_CAPABILITY,
            .body.capability = stale,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &message, frame, sizeof(frame), &frame_len));
        ASSERT(vcs_zcode_work_node_peer_add(requester, 999));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            requester, 999, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);

        struct vcs_zcode_work_node *prior = vcs_zcode_work_node_global();
        vcs_zcode_work_node_set_global(requester);
        struct json_value dump = {0};
        ASSERT(vcs_zcode_work_node_dump_state_json(&dump, NULL));
        ASSERT_EQ(json_get_int(json_get(&dump, "capable_peers")), 9);
        ASSERT_EQ(json_get_int(json_get(&dump, "total")), 9);
        ASSERT_EQ(json_get_int(json_get(&dump, "returned")), 8);
        ASSERT(json_get_bool(json_get(&dump, "truncated")));
        const struct json_value *workers = json_get(&dump, "workers");
        ASSERT(workers && workers->type == JSON_ARR);
        ASSERT_EQ(json_size(workers), 8);
        const struct json_value *row = json_at(workers, 0);
        ASSERT(row && row->type == JSON_OBJ);
        ASSERT_EQ(json_get_int(json_get(row, "peer_id")), 100);
        char expected[65], toolchain[65];
        struct sha3_256_ctx hash;
        static const char domain[] =
            "zcl.zcode.work.signer.fingerprint.v1";
        uint8_t digest[32];
        sha3_256_init(&hash);
        sha3_256_write(&hash, (const uint8_t *)domain,
                       sizeof(domain) - 1u);
        sha3_256_write(&hash, key, 32);
        sha3_256_finalize(&hash, digest);
        zcl_hex_encode(digest, 32, expected);
        zcl_hex_encode(cap.toolchain_capsule_root, 32, toolchain);
        ASSERT_STR_EQ(json_get_str(json_get(row, "signer_fingerprint_sha3")),
                      expected);
        ASSERT_STR_EQ(json_get_str(json_get(row, "toolchain_capsule_root")),
                      toolchain);
        ASSERT_STR_EQ(json_get_str(json_get(row, "target")),
                      "linux-x86_64-v3");
        ASSERT_EQ(json_get_int(json_get(row, "work_kinds_mask")),
                  cap.work_kinds);
        ASSERT_EQ(json_get_int(json_get(row, "confinement_mask")),
                  cap.confinement);
        ASSERT_EQ(json_get_int(json_get(row, "max_memory_bytes")),
                  (int64_t)cap.max_memory_bytes);
        ASSERT_EQ(json_get_int(json_get(row, "slots")), 2);
        ASSERT_EQ(json_get_int(json_get(row, "queue_headroom")), 2);
        ASSERT_STR_EQ(json_get_str(json_get(row, "freshness")), "fresh");
        ASSERT(json_get(row, "signature") == NULL);
        ASSERT(json_get(row, "signer_pubkey") == NULL);
        json_free(&dump);
        vcs_zcode_work_node_set_global(prior);
        vcs_zcode_work_node_free(requester);
        vcs_zcode_work_node_free(worker);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_node_three(void)
{
    int failures = 0;
    TEST("zcode_dev: three equal nodes retry a dead peer and refuse stale proof") {
        struct vcs_zcode_work_node *a = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *b = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *c = vcs_zcode_work_node_create();
        ASSERT(a && b && c);
        ASSERT(vcs_zcode_work_node_peer_add(a, 11));
        ASSERT(vcs_zcode_work_node_peer_add(a, 12));
        ASSERT(vcs_zcode_work_node_peer_add(b, 21));
        ASSERT(vcs_zcode_work_node_peer_add(b, 23));
        ASSERT(vcs_zcode_work_node_peer_add(c, 31));
        ASSERT(vcs_zcode_work_node_peer_add(c, 32));
        uint8_t a_seed[32], a_secret[32], a_key[32];
        uint8_t b_seed[32], b_secret[32], b_key[32];
        uint8_t c_seed[32], c_secret[32], c_key[32];
        zd_root(a_seed, 89); zd_root(b_seed, 90); zd_root(c_seed, 91);
        ed25519_keypair(a_key, a_secret, a_seed);
        ed25519_keypair(b_key, b_secret, b_seed);
        ed25519_keypair(c_key, c_secret, c_seed);
        struct vcs_zcode_work_capability_v1 cap_a = {0}, cap_b = {0},
            cap_c = {0};
        zd_root(cap_a.toolchain_capsule_root, 92);
        cap_b = cap_a; cap_c = cap_a;
        memcpy(cap_a.signer_pubkey, a_key, 32);
        memcpy(cap_b.signer_pubkey, b_key, 32);
        memcpy(cap_c.signer_pubkey, c_key, 32);
        struct vcs_zcode_work_capability_v1 *caps[] = {
            &cap_a, &cap_b, &cap_c,
        };
        for (size_t i = 0; i < 3; i++) {
            caps[i]->work_kinds = UINT32_C(1) << VCS_ZCODE_WORK_BUILD;
            caps[i]->target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
            caps[i]->confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
            caps[i]->max_cpu_seconds = 60;
            caps[i]->max_memory_bytes = UINT64_C(512) * 1024 * 1024;
            caps[i]->max_output_bytes = UINT64_C(64) * 1024 * 1024;
            caps[i]->max_lease_seconds = 100;
            caps[i]->slots = 2; caps[i]->queue_headroom = 2;
            caps[i]->expires_unix = 2000;
        }
        ASSERT(vcs_zcode_work_capability_seal(&cap_a, a_secret, a_key));
        ASSERT(vcs_zcode_work_capability_seal(&cap_b, b_secret, b_key));
        ASSERT(vcs_zcode_work_capability_seal(&cap_c, c_secret, c_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(a, a_secret, a_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(b, b_secret, b_key));
        ASSERT(vcs_zcode_work_node_set_local_signer(c, c_secret, c_key));
        ASSERT(vcs_zcode_work_node_set_local_capability(a, &cap_a));
        ASSERT(vcs_zcode_work_node_set_local_capability(b, &cap_b));
        ASSERT(vcs_zcode_work_node_set_local_capability(c, &cap_c));
        uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
        uint64_t peer = 0; size_t frame_len = 0;
#define ZD_DELIVER_CAP(from, filter, to, seen) do { \
    ASSERT(vcs_zcode_work_node_next_outbound( \
        (from), (filter), &peer, frame, &frame_len)); \
    ASSERT_EQ(vcs_zcode_work_node_handle_frame( \
        (to), (seen), frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK); \
} while (0)
        ZD_DELIVER_CAP(a, 11, b, 21); ZD_DELIVER_CAP(a, 12, c, 31);
        ZD_DELIVER_CAP(b, 21, a, 11); ZD_DELIVER_CAP(b, 23, c, 32);
        ZD_DELIVER_CAP(c, 31, a, 12); ZD_DELIVER_CAP(c, 32, b, 23);
#undef ZD_DELIVER_CAP
        struct vcs_zcode_work_request_v1 request = {0};
        request.request_id = 800;
        zd_root(request.task_root, 93); zd_root(request.candidate_root, 94);
        zd_root(request.action_root, 95); zd_root(request.input_root, 96);
        zd_root(request.context_root, 97); zd_root(request.proof_policy_root, 98);
        memcpy(request.toolchain_capsule_root,
               cap_a.toolchain_capsule_root, 32);
        request.work_kind = VCS_ZCODE_WORK_BUILD;
        request.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        request.max_cpu_seconds = 60;
        request.max_memory_bytes = UINT64_C(512) * 1024 * 1024;
        request.max_output_bytes = UINT64_C(64) * 1024 * 1024;
        request.deadline_unix = 1100;
        ASSERT(vcs_zcode_work_request_seal(&request, a_secret, a_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 11, &request, 1000),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            a, 11, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 21, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        struct vcs_zcode_work_request_v1 stale_request;
        ASSERT(vcs_zcode_work_node_next_request(b, &peer, &stale_request));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            b, 21, stale_request.request_id, 1000, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 21, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1000), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_admission_v1 observed_admission;
        ASSERT(vcs_zcode_work_node_next_admission(
            a, &peer, &observed_admission));
        vcs_zcode_work_node_tick(a, 1100);
        request.deadline_unix = 1200;
        ASSERT(vcs_zcode_work_request_seal(&request, a_secret, a_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(a, 12, &request, 1100),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            a, 12, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 31, frame, frame_len, 1100), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            c, 31, &peer, frame, &frame_len));
        struct vcs_zcode_work_request_v1 c_request;
        ASSERT(vcs_zcode_work_node_next_request(c, &peer, &c_request));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            c, 31, c_request.request_id, 1100, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 31, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 12, frame, frame_len, 1100), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(
            a, &peer, &observed_admission));
        struct vcs_zcode_work_result_v1 result;
        zd_swarm_result(&result, &c_request, 99, 91);
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      c, 31, &result, NULL),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 31, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 12, frame, frame_len, 1101), VCS_ZCODE_WORK_NODE_OK);
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 12, frame, frame_len, 1101), VCS_ZCODE_WORK_NODE_OK);
        struct vcs_zcode_work_result_v1 accepted;
        ASSERT(vcs_zcode_work_node_next_result(a, &peer, &accepted));
        ASSERT(vcs_zcode_work_result_verify(&c_request, &accepted, c_key));
        zd_swarm_result(&result, &stale_request, 100, 90);
        struct vcs_zcode_work_swarm_message stale = {
            .type = VCS_ZCODE_WORK_SWARM_RESULT, .body.result = result,
        };
        ASSERT(vcs_zcode_work_swarm_serialize(
            &stale, frame, sizeof(frame), &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            a, 11, frame, frame_len, 1101),
            VCS_ZCODE_WORK_NODE_LEASE_EXPIRED);
        vcs_zcode_work_node_free(a); /* A dies; B and C remain full peers. */
        request.request_id = 801; request.deadline_unix = 1300;
        ASSERT(vcs_zcode_work_request_seal(&request, b_secret, b_key));
        ASSERT_EQ(vcs_zcode_work_node_submit(b, 23, &request, 1200),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            b, 23, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            c, 32, frame, frame_len, 1200), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(!vcs_zcode_work_node_next_outbound(
            c, 32, &peer, frame, &frame_len));
        ASSERT(vcs_zcode_work_node_next_request(c, &peer, &c_request));
        ASSERT(vcs_zcode_work_node_mark_action_ready(
            c, 32, c_request.request_id, 1200, 4096));
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 32, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 23, frame, frame_len, 1200), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_admission(
            b, &peer, &observed_admission));
        zd_swarm_result(&result, &c_request, 101, 91);
        ASSERT_EQ(vcs_zcode_work_node_publish_result(
                      c, 32, &result, NULL),
                  VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_outbound(
            c, 32, &peer, frame, &frame_len));
        ASSERT_EQ(vcs_zcode_work_node_handle_frame(
            b, 23, frame, frame_len, 1201), VCS_ZCODE_WORK_NODE_OK);
        ASSERT(vcs_zcode_work_node_next_result(b, &peer, &accepted));
        ASSERT(vcs_zcode_work_result_verify(&c_request, &accepted, c_key));
        vcs_zcode_work_node_free(b); vcs_zcode_work_node_free(c);
        PASS();
    } _test_next:;
    return failures;
}

static bool zd_missing_source_blob_refuses_key(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_action_input_v1 *input,
    const uint8_t task_root[32], const uint8_t candidate_root[32],
    const struct vcs_zcode_component_execution_v1 *execution,
    const uint8_t expected_key[32])
{
    struct vcs_manifest tree;
    if (!vcs_tree_load(workspace, candidate->candidate_source_root, &tree))
        return false;
    size_t at = 0;
    while (at < tree.count && strcmp(tree.entries[at].path, input->path) == 0)
        at++;
    bool okay = false;
    if (at < tree.count) {
        uint8_t missing[32], restored[32], key[32];
        uint8_t *saved = NULL;
        size_t len = 0;
        memcpy(missing, tree.entries[at].blob, 32);
        if (vcs_object_get(workspace, missing, VCS_TAG_BLOB,
                           &saved, &len) == 0) {
            bool dropped = zd_index_drop_object(workspace, missing);
            enum vcs_zcode_action_input_result refused = dropped
                ? vcs_zcode_component_input_key_derive_cas(
                      workspace, task, candidate, input, task_root,
                      candidate_root, execution, key)
                : VCS_ZCODE_ACTION_INPUT_OK;
            bool repaired = dropped && vcs_object_put(
                workspace, saved, len, VCS_TAG_BLOB, restored);
            okay = repaired && memcmp(missing, restored, 32) == 0 &&
                refused == VCS_ZCODE_ACTION_INPUT_CAS &&
                vcs_zcode_component_input_key_derive_cas(
                    workspace, task, candidate, input, task_root,
                    candidate_root, execution, key) ==
                    VCS_ZCODE_ACTION_INPUT_OK &&
                memcmp(key, expected_key, 32) == 0;
            free(saved);
        }
    }
    vcs_manifest_free(&tree);
    return okay;
}

/* The host, not the sandboxed child, counts what it launched for one
 * executed action: exactly one confined executor, plus any toolchain probe
 * the capsule recheck needed, all on the executing thread. */
static bool zd_compile_host_accounted(
    struct zcl_result executed, const struct build_fabric_host_accounting *a,
    uint64_t host_launched, uint64_t thread_launched)
{
    printf("  measured: execute host_processes=%llu executor=%llu "
           "process_wide=%llu wall_us=%lld cpu_user_us=%lld "
           "cpu_system_us=%lld max_rss_kib=%lld in_blocks=%lld "
           "out_blocks=%lld io_observed=%d io_error=%d read_bytes=%llu "
           "write_bytes=%llu storage_read=%llu storage_write=%llu "
           "child_reported_unverified=%llu/%llu/%llu\n",
           (unsigned long long)a->host_processes_launched,
           (unsigned long long)a->host_executor_launches,
           (unsigned long long)host_launched, (long long)a->host_wall_us,
           (long long)a->host_cpu_user_us, (long long)a->host_cpu_system_us,
           (long long)a->host_max_rss_kib, (long long)a->host_in_blocks,
           (long long)a->host_out_blocks, a->io_observed ? 1 : 0,
           a->io_error, (unsigned long long)a->host_read_bytes,
           (unsigned long long)a->host_write_bytes,
           (unsigned long long)a->host_storage_read_bytes,
           (unsigned long long)a->host_storage_write_bytes,
           (unsigned long long)a->child_reported_processes_unverified,
           (unsigned long long)
               a->child_reported_compiler_processes_unverified,
           (unsigned long long)a->child_reported_test_processes_unverified);
    if (!executed.ok) {
        printf("  compile execution failed: %s\n", executed.message);
        return false;
    }
    bool counted = a->measured && a->reaped &&
        a->host_executor_launches == 1u &&
        a->host_processes_launched == thread_launched &&
        a->host_processes_launched >= 1u && host_launched >= thread_launched;
    bool observed = a->host_wall_us > 0 &&
        a->host_cpu_user_us + a->host_cpu_system_us > 0 &&
        (!a->io_observed || a->host_write_bytes > 0);
    return counted && observed;
}

static bool zd_bundle_task_binding_refuses(
    const char *workspace, const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    uint8_t *bundle, size_t bundle_len)
{
    char receiver[256];
    test_make_tmpdir(receiver, sizeof(receiver), "zcode_dev",
                     "bundle_task_binding");
    bool ok = true;
    for (unsigned mismatch = 0; ok && mismatch < 4; mismatch++) {
        struct vcs_zcode_candidate_v1 wrong = *candidate;
        if (mismatch == 0) wrong.task_root[0] ^= 1u;
        else if (mismatch == 1) wrong.base_source_root[0] ^= 1u;
        else if (mismatch == 2) wrong.schema_version++;
        else wrong.candidate_source_root[0] ^= 1u;
        uint8_t *refused = bundle;
        size_t refused_len = bundle_len;
        ok = vcs_zcode_candidate_bundle_export(
                workspace, task, &wrong, &refused, &refused_len) ==
                VCS_ZCODE_CANDIDATE_BUNDLE_AUTHORITY &&
            refused == NULL && refused_len == 0 &&
            vcs_zcode_candidate_bundle_import(
                receiver, task, &wrong, bundle, bundle_len) ==
                VCS_ZCODE_CANDIDATE_BUNDLE_AUTHORITY &&
            !vcs_object_store_initialized(receiver);
    }
    test_rm_rf(receiver);
    return ok;
}

static void zd_improve_tmpdir(char *out, size_t cap, const char *prefix,
                              const char *tag)
{
#if defined(__linux__)
    struct statfs fs;
    if (!getenv("ZCL_TEST_IMPROVE_DISK") && statfs("/dev/shm", &fs) == 0 &&
        (unsigned long)fs.f_type == (unsigned long)TMPFS_MAGIC &&
        test_tmpfs_space_available(&fs) && !(fs.f_flags & MS_NOEXEC)) {
        int n = snprintf(out, cap, "/dev/shm/z23zd%d_%s_XXXXXX", (int)getpid(), tag);
        if (n > 0 && (size_t)n < cap && mkdtemp(out)) {
            if (strcmp(tag, "improve") == 0) printf("[improve fixture: tmpfs] ");
            return;
        }
    }
#endif
    if (strcmp(tag, "improve") == 0) printf("[improve fixture: disk fallback] ");
    test_make_tmpdir(out, cap, prefix, tag);
}

static bool zd_is_hex64(const char *value)
{
    return value && strlen(value) == 64;
}

static char zd_flip_digit(char digit)
{
    return digit == '0' ? '1' : '0';
}

static bool zd_str_differs(const char *value, const char *other)
{
    return value && strcmp(value, other) != 0;
}

static bool zd_mkdir_ok(const char *path)
{
    return platform_directory_create(path, 0700) == 0 || errno == EEXIST;
}

static const struct vcs_entry *zd_manifest_find_last(
    const struct vcs_manifest *manifest, const char *path)
{
    const struct vcs_entry *found = NULL;
    for (size_t i = 0; i < manifest->count; i++)
        if (strcmp(manifest->entries[i].path, path) == 0)
            found = &manifest->entries[i];
    return found;
}

static void zd_improve_fill_roots(char roots[10][65])
{
    for (size_t i = 0; i < 10; i++) {
        uint8_t root[32];
        zd_root(root, (uint8_t)(i + 1));
        zcl_hex_encode(root, 32, roots[i]);
    }
}

static void zd_note_drift_admit(const struct zcl_command_reply *reply)
{
    if (reply->exit_code != ZCL_COMMAND_EXIT_OK)
        printf("dependency drift admit: %s: %s\n",
               reply->error.code, reply->error.message);
}

static void zd_note_proof_counts(
    const struct build_fabric_proof_evaluation *complete)
{
    if (complete->compile_receipts != 3 || complete->test_receipts != 3 ||
        complete->fuzz_receipts != 2 || complete->review_receipts != 1)
        printf("proof counts: valid=%zu compile=%zu test=%zu fuzz=%zu "
               "review=%zu approved_signers=%zu local_reproduced=%d\n",
               complete->valid_receipts, complete->compile_receipts,
               complete->test_receipts, complete->fuzz_receipts,
               complete->review_receipts,
               complete->approved_distinct_signers,
               complete->local_reproduced ? 1 : 0);
}

static void zd_note_reconstruction(
    enum vcs_source_package_checkout_result result)
{
    if (result != VCS_SOURCE_PACKAGE_CHECKOUT_OK)
        printf("source reconstruction result: %s\n",
               vcs_source_package_checkout_result_string(result));
}

static bool zd_package_manifest_has_path(
    const struct vcs_package_manifest *manifest, const char *path)
{
    for (size_t i = 0; i < manifest->count; i++)
        if (strcmp(manifest->files[i].path, path) == 0)
            return true;
    return false;
}

static int64_t zd_started_before(int64_t now)
{
    return now > 0 ? now - 1 : 0;
}

static void zd_fill_mirror_oid(uint8_t *oid, size_t len)
{
    for (size_t i = 0; i < len; i++)
        oid[i] = (uint8_t)(0xb1u + i);
}

/* The CAS loader owns canonical bytes. Neither public load path needs a
 * second wire allocation, and the payload returned to the caller is owned. */
static bool zd_action_loads_once(
    const char *workspace, const uint8_t root[32],
    const struct vcs_zcode_task_v1 *task,
    const struct vcs_zcode_candidate_v1 *candidate,
    const struct vcs_zcode_action_input_v1 *expected)
{
    uint8_t *payload = NULL;
    size_t len = 0;
    zcl_alloc_fault_fail_next("zcode.action_input.wire");
    enum vcs_zcode_action_input_result verified =
        vcs_zcode_action_input_verify_cas(
            workspace, root, task, candidate, VCS_ZCODE_WORK_BUILD);
    enum vcs_zcode_action_input_result loaded =
        vcs_zcode_action_input_load_payload_cas(
            workspace, root, task, candidate, VCS_ZCODE_WORK_BUILD, &payload, &len);
    bool unused = zcl_alloc_fault_armed_label() != NULL;
    zcl_alloc_fault_clear();
    bool ok = unused && verified == VCS_ZCODE_ACTION_INPUT_OK &&
        loaded == VCS_ZCODE_ACTION_INPUT_OK && payload &&
        len == expected->payload_len && memcmp(payload, expected->payload, len) == 0;
    free(payload);
    return ok;
}

static int test_zd_improve_command(void)
{
    int failures = 0;
    TEST("zcode_dev: improve stores canonical task and queues existing ZBuild") {
        char dir[256], candidate_dir[256], preprocessed[320], source_dir[320];
        char source_path[384], workspace[4096], candidate_workspace[4096];
        char base_true[4352], base_false[4352];
        zd_improve_tmpdir(dir, sizeof(dir), "zcode_dev", "improve");
        ASSERT(platform_directory_canonical_real(dir, workspace,
                                                 sizeof(workspace)));
        (void)snprintf(source_dir, sizeof(source_dir), "%s/src", workspace);
        ASSERT(platform_directory_create(source_dir, 0700) == 0);
        (void)snprintf(source_path, sizeof(source_path), "%s/widget.c",
                       source_dir);
        FILE *source_file = fopen(source_path, "wb");
        ASSERT(source_file != NULL);
        static const char indexed_source[] =
            "int context_widget(int x) { return x + 1; }\n";
        ASSERT(fwrite(indexed_source, 1, sizeof(indexed_source) - 1u,
                      source_file) == sizeof(indexed_source) - 1u);
        ASSERT(fclose(source_file) == 0);
        char license_path[4352];
        (void)snprintf(license_path, sizeof(license_path), "%s/LICENSE",
                       workspace);
        ASSERT(zd_write_text(license_path, TEST_LICENSE_TEXT_APACHE_2_0));
        static const char package_meta[] =
            "{\"schema\":1,\"name\":\"fixture/accepted\","
            "\"semver\":\"1.0.0\",\"language\":\"c23\","
            "\"license\":\"Apache-2.0\",\"include_dir\":\"include\","
            "\"source_dir\":\"src\",\"dependencies\":[]}\n";
        char package_meta_path[4352];
        (void)snprintf(package_meta_path, sizeof(package_meta_path),
                       "%s/zcode-package.json", workspace);
        ASSERT(zd_write_text(package_meta_path, package_meta));
        (void)snprintf(preprocessed, sizeof(preprocessed), "%s/unit.i",
                       workspace);
        FILE *f = fopen(preprocessed, "wb");
        ASSERT(f != NULL);
        static const char source[] = "int zcode_improve_fixture(void){return 1;}\n";
        ASSERT(fwrite(source, 1, sizeof(source) - 1u, f) ==
               sizeof(source) - 1u);
        ASSERT(fclose(f) == 0);
        (void)snprintf(base_true, sizeof(base_true), "%s/test.true",
                       workspace);
        (void)snprintf(base_false, sizeof(base_false), "%s/test.false",
                       workspace);
        ASSERT(zd_copy_executable("/usr/bin/true", base_true));
        ASSERT(zd_copy_executable("/usr/bin/false", base_false));
        zd_improve_tmpdir(candidate_dir, sizeof(candidate_dir), "zcode_dev",
                         "candidate");
        ASSERT(platform_directory_canonical_real(
            candidate_dir, candidate_workspace, sizeof(candidate_workspace)));
        char candidate_source_dir[4352], candidate_source_path[4608];
        char candidate_input_path[4352];
        char candidate_true[4352], candidate_false[4352];
        (void)snprintf(candidate_source_dir, sizeof(candidate_source_dir),
                       "%s/src", candidate_workspace);
        ASSERT(platform_directory_create(candidate_source_dir, 0700) == 0);
        (void)snprintf(candidate_source_path, sizeof(candidate_source_path),
                       "%s/widget.c", candidate_source_dir);
        source_file = fopen(candidate_source_path, "wb");
        ASSERT(source_file != NULL);
        static const char candidate_source[] =
            "int context_widget(int x) { return x + 2; }\n";
        ASSERT(fwrite(candidate_source, 1, sizeof(candidate_source) - 1u,
                      source_file) == sizeof(candidate_source) - 1u);
        ASSERT(fclose(source_file) == 0);
        (void)snprintf(license_path, sizeof(license_path), "%s/LICENSE",
                       candidate_workspace);
        ASSERT(zd_write_text(license_path, TEST_LICENSE_TEXT_APACHE_2_0));
        (void)snprintf(package_meta_path, sizeof(package_meta_path),
                       "%s/zcode-package.json", candidate_workspace);
        ASSERT(zd_write_text(package_meta_path, package_meta));
        (void)snprintf(candidate_input_path, sizeof(candidate_input_path),
                       "%s/unit.i", candidate_workspace);
        f = fopen(candidate_input_path, "wb");
        ASSERT(f != NULL);
        ASSERT(fwrite(source, 1, sizeof(source) - 1u, f) ==
               sizeof(source) - 1u);
        ASSERT(fclose(f) == 0);
        (void)snprintf(candidate_true, sizeof(candidate_true),
                       "%s/test.true", candidate_workspace);
        (void)snprintf(candidate_false, sizeof(candidate_false),
                       "%s/test.false", candidate_workspace);
        ASSERT(zd_copy_executable("/usr/bin/true", candidate_true));
        ASSERT(zd_copy_executable("/usr/bin/false", candidate_false));

        struct vcs_zcode_proof_policy_v1 policy;
        zd_policy(&policy);
        policy.flags &= (uint16_t)~VCS_ZCODE_POLICY_RELEASE_BYTE_IDENTITY;
        uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
        char policy_hex[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES * 2u + 1u];
        ASSERT_EQ(vcs_zcode_proof_policy_serialize(&policy, policy_wire),
                  VCS_ZCODE_DEV_OK);
        zcl_hex_encode(policy_wire, sizeof(policy_wire), policy_hex);
        char roots[10][65];
        zd_improve_fill_roots(roots);
        struct db_build_worker admission_worker;
        uint8_t admission_secret[32], admission_key[32];
        ASSERT(build_fabric_worker_identity_load(
            workspace, &admission_worker,
            admission_secret, admission_key).ok);
        zcl_hex_encode(admission_key, 32, roots[8]);
        memset(admission_secret, 0, sizeof(admission_secret));
        struct ci_merkle *source_tree = ci_merkle_build_cold(workspace, NULL);
        struct ci_merkle_node source_tree_root;
        char indexed_source_root[65];
        ASSERT(source_tree != NULL);
        ASSERT(ci_merkle_root(source_tree, &source_tree_root));
        ci_merkle_hex(&source_tree_root.digest, indexed_source_root);
        ci_merkle_free(source_tree);
        uint8_t captured_source_root[32];
        ASSERT_EQ(vcs_tree_capture_path(workspace, captured_source_root),
                  VCS_OK);
        uint8_t captured_source_root_again[32];
        ASSERT_EQ(vcs_tree_capture_path(workspace, captured_source_root_again),
                  VCS_OK);
        ASSERT(memcmp(captured_source_root, captured_source_root_again, 32) ==
               0);
        struct vcs_manifest captured_manifest;
        ASSERT(vcs_tree_load(workspace, captured_source_root,
                             &captured_manifest));
        ASSERT_EQ(captured_manifest.count, 6);
        ASSERT_STR_EQ(captured_manifest.entries[0].path, "LICENSE");
        ASSERT_STR_EQ(captured_manifest.entries[1].path, "src/widget.c");
        ASSERT_STR_EQ(captured_manifest.entries[2].path, "test.false");
        ASSERT_STR_EQ(captured_manifest.entries[3].path, "test.true");
        ASSERT_STR_EQ(captured_manifest.entries[4].path, "unit.i");
        vcs_manifest_free(&captured_manifest);
        zcl_hex_encode(captured_source_root, 32, roots[0]);
        struct vcs_package_lock task_lock;
        vcs_package_lock_init(&task_lock);
        uint8_t fixture_dependency_root[32];
        zd_root(fixture_dependency_root, 209);
        task_lock.count = 2;
        memcpy(task_lock.nodes[0].root, fixture_dependency_root, 32);
        (void)snprintf(task_lock.nodes[0].name,
                       sizeof(task_lock.nodes[0].name), "publisher/dependency");
        (void)snprintf(task_lock.nodes[0].semver,
                       sizeof(task_lock.nodes[0].semver), "1.0.0");
        task_lock.nodes[0].depth = 1;
        memcpy(task_lock.nodes[1].root, captured_source_root, 32);
        (void)snprintf(task_lock.nodes[1].name,
                       sizeof(task_lock.nodes[1].name), "publisher/fixture");
        (void)snprintf(task_lock.nodes[1].semver,
                       sizeof(task_lock.nodes[1].semver), "1.0.0");
        task_lock.nodes[1].direct_deps = 1;
        uint8_t *task_lock_wire = NULL; size_t task_lock_wire_len = 0;
        uint8_t task_lock_root[32];
        ASSERT_EQ(vcs_package_lock_serialize(
                      &task_lock, &task_lock_wire, &task_lock_wire_len),
                  VCS_PACKAGE_DEPS_OK);
        ASSERT_EQ(vcs_package_lock_root(&task_lock, task_lock_root),
                  VCS_PACKAGE_DEPS_OK);
        zcl_hex_encode(task_lock_root, 32, roots[1]);
        char *task_lock_hex = zcl_malloc(
            task_lock_wire_len * 2u + 1u, "test.task_lock_hex");
        ASSERT(task_lock_hex != NULL);
        zcl_hex_encode(task_lock_wire, task_lock_wire_len, task_lock_hex);
        struct vcs_package_recipe task_recipe;
        vcs_package_recipe_init(&task_recipe);
        enum vcs_package_recipe_error recipe_error;
        ASSERT(vcs_package_recipe_add_source(
            &task_recipe, "src/widget.c", &recipe_error));
        vcs_package_recipe_set_test_limits(
            &task_recipe, 0, 30, UINT64_C(64) * 1024u * 1024u);
        uint8_t *task_recipe_wire = NULL; size_t task_recipe_wire_len = 0;
        uint8_t task_recipe_root[32];
        ASSERT_EQ(vcs_package_recipe_serialize(
                      &task_recipe, &task_recipe_wire,
                      &task_recipe_wire_len), VCS_PACKAGE_RECIPE_OK);
        ASSERT_EQ(vcs_package_recipe_root(&task_recipe, task_recipe_root),
                  VCS_PACKAGE_RECIPE_OK);
        zcl_hex_encode(task_recipe_root, 32, roots[3]);
        char *task_recipe_hex = zcl_malloc(
            task_recipe_wire_len * 2u + 1u, "test.task_recipe_hex");
        ASSERT(task_recipe_hex != NULL);
        zcl_hex_encode(task_recipe_wire, task_recipe_wire_len,
                       task_recipe_hex);
        vcs_package_recipe_free(&task_recipe);
        int64_t expires = (int64_t)platform_time_wall_unix() + 3600;
        int64_t candidate_created = expires - 3600;

        /* Planning is a model-neutral handoff. It needs no candidate, patch,
         * fixed executable, agent process, or ZBuild database mutation. */
        struct json_value plan_input;
        json_init(&plan_input); json_set_object(&plan_input);
        (void)json_push_kv_str(&plan_input, "mode", "plan");
        (void)json_push_kv_str(&plan_input, "workspace", workspace);
        (void)json_push_kv_str(&plan_input, "datadir", workspace);
        (void)json_push_kv_str(&plan_input, "dependency_lock_root", roots[1]);
        (void)json_push_kv_str(&plan_input, "dependency_lock_hex",
                               task_lock_hex);
        (void)json_push_kv_str(&plan_input, "write_scope_csv", "src");
        (void)json_push_kv_str(&plan_input, "acceptance_tests_root", roots[3]);
        (void)json_push_kv_str(&plan_input, "acceptance_recipe_hex",
                               task_recipe_hex);
        (void)json_push_kv_str(&plan_input, "model_policy_root", roots[4]);
        (void)json_push_kv_str(&plan_input, "goal",
                               "fix deterministic fixture");
        (void)json_push_kv_str(&plan_input, "proof_policy_hex", policy_hex);
        (void)json_push_kv_str(&plan_input, "context_symbol",
                               "context_widget");
        (void)json_push_kv_int(&plan_input, "expires_unix", expires);
        struct zcl_command_request plan_request = { .input = &plan_input };
        /* A refused context must not leave an active task that blocks retry. */
        json_set_str((struct json_value *)json_get(&plan_input, "context_symbol"),
                     "missing_context_symbol");
        json_set_str((struct json_value *)json_get(&plan_input, "model_policy_root"),
                     roots[5]);
        struct zcl_command_reply refused_context_reply;
        zcl_command_reply_init(&refused_context_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&plan_request, &refused_context_reply);
        ASSERT_EQ(refused_context_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(refused_context_reply.error.code, "AGENT_CONTEXT_FAILED");
        zcl_command_reply_free(&refused_context_reply);
        json_set_str((struct json_value *)json_get(&plan_input, "context_symbol"),
                     "context_widget");
        json_set_str((struct json_value *)json_get(&plan_input, "model_policy_root"),
                     roots[4]);
        struct zcl_command_reply plan_reply;
        zcl_command_reply_init(&plan_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&plan_request, &plan_reply);
        ASSERT_EQ(plan_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&plan_reply.data, "mode")),
                      "plan");
        ASSERT_STR_EQ(json_get_str(json_get(&plan_reply.data, "state")),
                      "AWAITING_CANDIDATE");
        ASSERT_STR_EQ(json_get_str(json_get(&plan_reply.data, "authority")),
                      "TASK_CONTEXT_AND_SCOPE_ROOTS");
        const char *planned_task = json_get_str(json_get(
            &plan_reply.data, "task_root"));
        const char *planned_context = json_get_str(json_get(
            &plan_reply.data, "agent_context_root"));
        const char *planned_scope = json_get_str(json_get(
            &plan_reply.data, "write_scope_root"));
        ASSERT(zd_is_hex64(planned_task));
        ASSERT(zd_is_hex64(planned_context));
        ASSERT(zd_is_hex64(planned_scope));
        ASSERT_STR_EQ(json_get_str(json_get(&plan_reply.data, "source_root")),
                      roots[0]);
        char planned_task_saved[65], planned_context_saved[65];
        char planned_scope_saved[65], planned_goal_saved[65];
        uint8_t planned_goal_root[32];
        (void)snprintf(planned_task_saved, sizeof(planned_task_saved), "%s",
                       planned_task);
        (void)snprintf(planned_context_saved,
                       sizeof(planned_context_saved), "%s", planned_context);
        (void)snprintf(planned_scope_saved, sizeof(planned_scope_saved), "%s",
                       planned_scope);
        sha3_256((const uint8_t *)"fix deterministic fixture",
                 strlen("fix deterministic fixture"), planned_goal_root);
        zcl_hex_encode(planned_goal_root, 32, planned_goal_saved);
        ASSERT(json_get(&plan_reply.data, "candidate_root") == NULL);
        ASSERT(json_get(&plan_reply.data, "action_id") == NULL);

        /* A distinct task wire for the same exact source and goal is refused
         * before task/context persistence. Preflight may already have filed
         * source, authority, and scope objects, so the receipt reports that
         * mutation honestly. The handoff is structured and rooted; assignment
         * and execution are deliberately not inferred. */
        json_set_str((struct json_value *)json_get(
                         &plan_input, "model_policy_root"), roots[5]);
        struct zcl_command_reply conflict_reply;
        zcl_command_reply_init(&conflict_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&plan_request, &conflict_reply);
        ASSERT_EQ(conflict_reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(conflict_reply.error.code, "ACTIVE_TASK_CONFLICT");
        ASSERT(conflict_reply.error.mutated);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "conflict_kind")),
                      "DUPLICATE_ACTIVE_WORK");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "task_root")),
                      planned_task_saved);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "source_root")), roots[0]);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "goal_root")),
                      planned_goal_saved);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "write_scope_root")),
                      planned_scope_saved);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "agent_context_root")),
                      planned_context_saved);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "assignment_status")),
                      "UNOBSERVED");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &conflict_reply.data, "active_execution")),
                      "UNOBSERVED");
        ASSERT_EQ(conflict_reply.next_count, 1u);
        ASSERT_STR_EQ(conflict_reply.next[0].command, "zcode.tasks");
        ASSERT(strstr(conflict_reply.next[0].input_json,
                      planned_task_saved) != NULL);
        zcl_command_reply_free(&conflict_reply);
        json_set_str((struct json_value *)json_get(
                         &plan_input, "model_policy_root"), roots[4]);

        char recipe_magic = task_recipe_hex[0];
        task_recipe_hex[0] = zd_flip_digit(recipe_magic);
        json_set_str((struct json_value *)json_get(
                         &plan_input, "acceptance_recipe_hex"),
                     task_recipe_hex);
        struct zcl_command_reply corrupt_recipe_reply;
        zcl_command_reply_init(&corrupt_recipe_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&plan_request,
                                        &corrupt_recipe_reply);
        ASSERT_EQ(corrupt_recipe_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(corrupt_recipe_reply.error.code,
                      "TASK_AUTHORITY_REFUSED");
        zcl_command_reply_free(&corrupt_recipe_reply);
        task_recipe_hex[0] = recipe_magic;
        json_set_str((struct json_value *)json_get(
                         &plan_input, "acceptance_recipe_hex"),
                     task_recipe_hex);
        json_set_str((struct json_value *)json_get(
                         &plan_input, "acceptance_tests_root"), roots[5]);
        struct zcl_command_reply false_recipe_root_reply;
        zcl_command_reply_init(&false_recipe_root_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&plan_request,
                                        &false_recipe_root_reply);
        ASSERT_EQ(false_recipe_root_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(false_recipe_root_reply.error.code,
                      "TASK_AUTHORITY_ROOT_MISMATCH");
        zcl_command_reply_free(&false_recipe_root_reply);
        json_set_str((struct json_value *)json_get(
                         &plan_input, "acceptance_tests_root"), roots[3]);
        char plan_db[320];
        (void)snprintf(plan_db, sizeof(plan_db), "%s/node.db", workspace);
        ASSERT(access(plan_db, F_OK) != 0);

        struct json_value input;
        json_init(&input); json_set_object(&input);
        (void)json_push_kv_str(&input, "mode", "admit");
        (void)json_push_kv_str(&input, "planned_task_root",
                               planned_task_saved);
        (void)json_push_kv_str(&input, "planned_context_root",
                               planned_context_saved);
        (void)json_push_kv_str(&input, "write_scope_csv", "src");
        (void)json_push_kv_str(&input, "workspace", workspace);
        (void)json_push_kv_str(&input, "datadir", workspace);
        (void)json_push_kv_str(&input, "candidate_workspace",
                               candidate_workspace);
        (void)json_push_kv_str(&input, "source_root", roots[0]);
        (void)json_push_kv_str(&input, "dependency_lock_root", roots[1]);
        (void)json_push_kv_str(&input, "dependency_lock_hex", task_lock_hex);
        (void)json_push_kv_str(&input, "write_scope_root",
                               planned_scope_saved);
        (void)json_push_kv_str(&input, "acceptance_tests_root", roots[3]);
        (void)json_push_kv_str(&input, "acceptance_recipe_hex",
                               task_recipe_hex);
        (void)json_push_kv_str(&input, "model_policy_root", roots[4]);
        (void)json_push_kv_str(&input, "adapter_policy_root", roots[7]);
        (void)json_push_kv_str(&input, "author_pubkey", roots[8]);
        (void)json_push_kv_int(&input, "remote_peer", 99);
        (void)json_push_kv_str(&input, "goal", "fix deterministic fixture");
        (void)json_push_kv_str(&input, "proof_policy_hex", policy_hex);
        (void)json_push_kv_str(&input, "fixed_input_path",
                               candidate_input_path);
        (void)json_push_kv_str(&input, "context_symbol", "context_widget");
        (void)json_push_kv_int(&input, "candidate_created_unix",
                               candidate_created);
        (void)json_push_kv_int(&input, "expires_unix", expires);
        struct zcl_command_request request = { .input = &input };
        struct zcl_command_reply reply;
        zcl_command_reply_init(&reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &reply);
        ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *task_hex = json_get_str(json_get(&reply.data, "task_root"));
        const char *candidate_hex =
            json_get_str(json_get(&reply.data, "candidate_root"));
        const char *action_id = json_get_str(json_get(&reply.data, "action_id"));
        const char *agent_context_hex = json_get_str(json_get(
            &reply.data, "agent_context_root"));
        const char *candidate_source_hex = json_get_str(json_get(
            &reply.data, "candidate_source_root"));
        const char *patch_hex = json_get_str(json_get(
            &reply.data, "patch_root"));
        const char *candidate_sha256 = json_get_str(json_get(
            &reply.data, "candidate_source_sha256"));
        ASSERT(task_hex);
        ASSERT(candidate_hex);
        ASSERT(action_id);
        ASSERT(agent_context_hex);
        ASSERT(candidate_source_hex);
        ASSERT(patch_hex);
        ASSERT(candidate_sha256);
        ASSERT(zd_is_hex64(candidate_source_hex));
        ASSERT(zd_is_hex64(patch_hex));
        ASSERT(zd_is_hex64(candidate_sha256));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "source_sha256_schema")),
                      VCS_SOURCE_MANIFEST_ID_SCHEMA);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "input_schema")),
                      "zcl.zcode.action_input.v1");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "fixed_input_relpath")), "unit.i");
        ASSERT_EQ(json_get_int(json_get(&reply.data, "changed_files")), 1);
        ASSERT_EQ(json_get_int(json_get(
                      &reply.data, "patch_content_bytes")),
                  (int64_t)(sizeof(candidate_source) - 1u));
        char candidate_source_saved[65], patch_saved[65], sha256_saved[65];
        (void)snprintf(candidate_source_saved,
                       sizeof(candidate_source_saved), "%s",
                       candidate_source_hex);
        (void)snprintf(patch_saved, sizeof(patch_saved), "%s", patch_hex);
        (void)snprintf(sha256_saved, sizeof(sha256_saved), "%s",
                       candidate_sha256);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "mode")), "admit");
        ASSERT_STR_EQ(task_hex, planned_task);
        ASSERT_STR_EQ(agent_context_hex, planned_context);
        zcl_command_reply_free(&plan_reply);
        json_free(&plan_input);
        ASSERT(strlen(agent_context_hex) == 64);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "agent_context_source_tree_root")),
                      indexed_source_root);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "agent_context_symbol")),
                      "context_widget");
        ASSERT(json_get_int(json_get(
                   &reply.data, "agent_context_files")) >= 1);
        uint8_t scope_root[32], *scope_wire = NULL;
        size_t scope_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(planned_scope_saved, scope_root, 32));
        ASSERT_EQ(vcs_object_load_raw(workspace, scope_root, &scope_wire,
                                      &scope_wire_len), 0);
        struct vcs_zcode_write_scope_v1 stored_scope;
        ASSERT_EQ(vcs_zcode_write_scope_parse(
                      scope_wire, scope_wire_len, &stored_scope),
                  VCS_ZCODE_WRITE_SCOPE_OK);
        free(scope_wire);
        ASSERT(vcs_zcode_write_scope_contains(&stored_scope,
                                               "src/widget.c"));
        ASSERT(!vcs_zcode_write_scope_contains(&stored_scope, "unit.i"));
        uint8_t patch_root[32], *patch_wire = NULL;
        size_t patch_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(patch_saved, patch_root, 32));
        ASSERT_EQ(vcs_object_load_raw(workspace, patch_root, &patch_wire,
                                      &patch_wire_len), 0);
        struct vcs_zcode_patch_v1 stored_patch;
        ASSERT_EQ(vcs_zcode_patch_parse(patch_wire, patch_wire_len,
                                        &stored_patch), VCS_ZCODE_PATCH_OK);
        free(patch_wire);
        ASSERT_EQ(stored_patch.count, 1);
        ASSERT_STR_EQ(stored_patch.changes[0].path, "src/widget.c");
        ASSERT_EQ(stored_patch.changes[0].kind, VCS_DIFF_MODIFIED);
        ASSERT(memcmp(stored_patch.base_source_root, captured_source_root,
                      32) == 0);
        vcs_zcode_patch_free(&stored_patch);
        (void)json_push_kv_str(&input, "patch_root", patch_saved);
        (void)json_push_kv_str(&input, "candidate_source_root",
                               candidate_source_saved);
        (void)json_push_kv_str(&input, "candidate_source_sha256",
                               sha256_saved);
        json_set_str((struct json_value *)json_get(&input, "mode"), "");
        struct zcl_command_reply legacy_reply;
        zcl_command_reply_init(&legacy_reply, "zcl.zcode_improve.v1");
        zd_boot_probe_calls = 0;
        node_db_set_quick_check_skip_probe(zd_count_boot_probe);
        zcl_native_handle_zcode_improve(&request, &legacy_reply);
        node_db_set_quick_check_skip_probe(NULL);
        ASSERT_EQ(zd_boot_probe_calls, 0);
        ASSERT_EQ(legacy_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&legacy_reply.data, "task_root")),
                      task_hex);
        ASSERT_STR_EQ(json_get_str(json_get(&legacy_reply.data, "action_id")),
                      action_id);
        zcl_command_reply_free(&legacy_reply);
        json_set_str((struct json_value *)json_get(&input, "mode"), "admit");
        /* Own temp dir: the captured workspace tree must stay unchanged. */
        char fixed_dir[256], fixed_real[4096];
        char outside_fixed[4352], outside_link[4352];
        zd_improve_tmpdir(fixed_dir, sizeof(fixed_dir), "zcode_dev",
                         "fixed_outside");
        ASSERT(platform_directory_canonical_real(fixed_dir, fixed_real,
                                                 sizeof(fixed_real)));
        (void)snprintf(outside_fixed, sizeof(outside_fixed),
                       "%s/fixed_outside.bin", fixed_real);
        ASSERT(zd_write_text(outside_fixed, "fixed input outside\n"));
        (void)snprintf(outside_link, sizeof(outside_link),
                       "%s/fixed_link.bin", fixed_real);
        ASSERT(symlink(outside_fixed, outside_link) == 0);
        json_set_str((struct json_value *)json_get(
                         &input, "fixed_input_path"), outside_fixed);
        struct zcl_command_reply detached_input_reply;
        zcl_command_reply_init(&detached_input_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &detached_input_reply);
        ASSERT_EQ(detached_input_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(detached_input_reply.error.code,
                      "FIXED_INPUT_OUTSIDE_CANDIDATE");
        zcl_command_reply_free(&detached_input_reply);
        json_set_str((struct json_value *)json_get(
                         &input, "fixed_input_path"), outside_link);
        struct zcl_command_reply symlink_input_reply;
        zcl_command_reply_init(&symlink_input_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &symlink_input_reply);
        ASSERT_EQ(symlink_input_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(symlink_input_reply.error.code, "BAD_FIXED_INPUT");
        zcl_command_reply_free(&symlink_input_reply);
        ASSERT(unlink(outside_link) == 0);
        ASSERT(unlink(outside_fixed) == 0);
        json_set_str((struct json_value *)json_get(
                         &input, "fixed_input_path"), candidate_input_path);
        json_set_str((struct json_value *)json_get(&input, "patch_root"), "");
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_root"), "");
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_sha256"), "");
        ASSERT(unlink(candidate_source_path) == 0);
        struct zcl_command_reply missing_recipe_path_reply;
        zcl_command_reply_init(&missing_recipe_path_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request,
                                        &missing_recipe_path_reply);
        ASSERT_EQ(missing_recipe_path_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(missing_recipe_path_reply.error.code,
                      "CANDIDATE_RECIPE_REFUSED");
        zcl_command_reply_free(&missing_recipe_path_reply);
        source_file = fopen(candidate_source_path, "wb");
        ASSERT(source_file != NULL);
        ASSERT(fwrite(candidate_source, 1, sizeof(candidate_source) - 1u,
                      source_file) == sizeof(candidate_source) - 1u);
        ASSERT(fclose(source_file) == 0);
        char outside_path[4352];
        (void)snprintf(outside_path, sizeof(outside_path), "%s/outside.c",
                       candidate_workspace);
        FILE *outside_file = fopen(outside_path, "wb");
        ASSERT(outside_file != NULL);
        ASSERT(fwrite("int outside;\n", 1, 13, outside_file) == 13);
        ASSERT(fclose(outside_file) == 0);
        struct zcl_command_reply outside_reply;
        zcl_command_reply_init(&outside_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &outside_reply);
        ASSERT_EQ(outside_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(outside_reply.error.code, "PATCH_OUTSIDE_SCOPE");
        zcl_command_reply_free(&outside_reply);
        ASSERT(unlink(outside_path) == 0);
        json_set_str((struct json_value *)json_get(&input, "patch_root"),
                     roots[5]);
        struct zcl_command_reply false_claim_reply;
        zcl_command_reply_init(&false_claim_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &false_claim_reply);
        ASSERT_EQ(false_claim_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(false_claim_reply.error.code,
                      "CANDIDATE_ROOT_MISMATCH");
        zcl_command_reply_free(&false_claim_reply);
        json_set_str((struct json_value *)json_get(&input, "patch_root"),
                     patch_saved);
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_root"),
                     candidate_source_saved);
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_sha256"), sha256_saved);
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "state")), "QUEUED");
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "lane")), "FRONTIER");
        const char *frontier_receipt = json_get_str(json_get(
            &reply.data, "lane_receipt_root"));
        ASSERT(zd_is_hex64(frontier_receipt));
        ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "remote_outcome")),
                      "BACKGROUND_PENDING");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &reply.data, "async_proof_state")), "REQUESTED");
        const char *async_event = json_get_str(json_get(
            &reply.data, "async_proof_event_root"));
        ASSERT(zd_is_hex64(async_event));
        uint8_t task_root[32], *task_wire = NULL;
        size_t task_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(task_hex, task_root, 32));
        ASSERT_EQ(vcs_object_load_raw(workspace, task_root, &task_wire,
                                      &task_wire_len), 0);
        struct vcs_zcode_task_v1 task;
        ASSERT_EQ(vcs_zcode_task_parse(task_wire, task_wire_len, &task),
                  VCS_ZCODE_DEV_OK);
        free(task_wire);
        ASSERT_EQ(task.expires_unix, expires);
        uint8_t agent_context_root[32], *agent_context_wire = NULL;
        size_t agent_context_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(agent_context_hex,
                                    agent_context_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, agent_context_root, &agent_context_wire,
                      &agent_context_wire_len), 0);
        struct vcs_zcode_agent_context_v1 agent_context;
        ASSERT_EQ(vcs_zcode_agent_context_parse(
                      agent_context_wire, agent_context_wire_len,
                      (size_t)task.max_context_bytes, &agent_context),
                  VCS_ZCODE_AGENT_CONTEXT_OK);
        free(agent_context_wire);
        ASSERT(memcmp(agent_context.task_root, task_root, 32) == 0);
        ASSERT(memcmp(agent_context.source_root, task.source_root, 32) == 0);
        ASSERT_STR_EQ(agent_context.query, "context_widget");
        ASSERT_STR_EQ(agent_context.files[0].path, "src/widget.c");
        ASSERT_EQ(agent_context.files[0].content_len,
                  sizeof(indexed_source) - 1u);
        ASSERT(memcmp(agent_context.files[0].content, indexed_source,
                      sizeof(indexed_source) - 1u) == 0);
        uint8_t agent_context_check[32];
        ASSERT_EQ(vcs_zcode_agent_context_root(
                      &agent_context, (size_t)task.max_context_bytes,
                      agent_context_check), VCS_ZCODE_AGENT_CONTEXT_OK);
        ASSERT(memcmp(agent_context_root, agent_context_check, 32) == 0);
        vcs_zcode_agent_context_free(&agent_context);

        /* Context capture is source-authoritative and refuses a task whose
         * claimed source identity is stale before creating a ZBuild job. */
        json_set_str((struct json_value *)json_get(&input, "source_root"),
                     roots[1]);
        struct zcl_command_reply stale_reply;
        zcl_command_reply_init(&stale_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &stale_reply);
        ASSERT_EQ(stale_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(stale_reply.error.code, "SOURCE_ROOT_MISMATCH");
        zcl_command_reply_free(&stale_reply);
        json_set_str((struct json_value *)json_get(&input, "source_root"),
                     roots[0]);
        FILE *drift_file = fopen(source_path, "ab");
        ASSERT(drift_file != NULL);
        static const char drift[] = "/* drift */\n";
        ASSERT(fwrite(drift, 1, sizeof(drift) - 1u, drift_file) ==
               sizeof(drift) - 1u);
        ASSERT(fclose(drift_file) == 0);
        json_set_str((struct json_value *)json_get(&input, "source_root"), "");
        struct zcl_command_reply drift_reply;
        zcl_command_reply_init(&drift_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &drift_reply);
        ASSERT_EQ(drift_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(drift_reply.error.code, "PLANNED_TASK_MISMATCH");
        ASSERT_STR_EQ(drift_reply.error.message,
                      "admit parameters changed planned source_root");
        zcl_command_reply_free(&drift_reply);
        drift_file = fopen(source_path, "wb");
        ASSERT(drift_file != NULL);
        ASSERT(fwrite(indexed_source, 1, sizeof(indexed_source) - 1u,
                      drift_file) == sizeof(indexed_source) - 1u);
        ASSERT(fclose(drift_file) == 0);
        json_set_str((struct json_value *)json_get(&input, "source_root"),
                     roots[0]);
        json_set_str((struct json_value *)json_get(&input, "write_scope_csv"),
                     "include");
        json_set_str((struct json_value *)json_get(&input, "write_scope_root"),
                     "");
        struct zcl_command_reply scope_mismatch_reply;
        zcl_command_reply_init(&scope_mismatch_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &scope_mismatch_reply);
        ASSERT_EQ(scope_mismatch_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(scope_mismatch_reply.error.code,
                      "PLANNED_TASK_MISMATCH");
        ASSERT_STR_EQ(scope_mismatch_reply.error.message,
                      "admit parameters changed planned write_scope_root");
        zcl_command_reply_free(&scope_mismatch_reply);
        json_set_str((struct json_value *)json_get(&input, "write_scope_csv"),
                     "src");
        json_set_str((struct json_value *)json_get(&input, "write_scope_root"),
                     planned_scope_saved);
        json_set_str((struct json_value *)json_get(
                         &input, "planned_context_root"), roots[1]);
        struct zcl_command_reply context_mismatch_reply;
        zcl_command_reply_init(&context_mismatch_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &context_mismatch_reply);
        ASSERT_EQ(context_mismatch_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(context_mismatch_reply.error.code,
                      "PLANNED_CONTEXT_MISMATCH");
        zcl_command_reply_free(&context_mismatch_reply);
        json_set_str((struct json_value *)json_get(
                         &input, "planned_context_root"),
                     planned_context_saved);
        json_set_str((struct json_value *)json_get(
                         &input, "planned_task_root"), "");
        struct zcl_command_reply missing_binding_reply;
        zcl_command_reply_init(&missing_binding_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &missing_binding_reply);
        ASSERT_EQ(missing_binding_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(missing_binding_reply.error.code, "MISSING_INPUT");
        zcl_command_reply_free(&missing_binding_reply);
        json_set_str((struct json_value *)json_get(
                         &input, "planned_task_root"), planned_task_saved);
        json_set_str((struct json_value *)json_get(&input, "mode"), "invalid");
        struct zcl_command_reply mode_reply;
        zcl_command_reply_init(&mode_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &mode_reply);
        ASSERT_EQ(mode_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(mode_reply.error.code, "BAD_MODE");
        zcl_command_reply_free(&mode_reply);
        json_set_str((struct json_value *)json_get(&input, "mode"), "admit");
        char db_path[320];
        (void)snprintf(db_path, sizeof(db_path), "%s/node.db", workspace);
        struct node_db ndb = {0};
        ASSERT(node_db_open(&ndb, db_path));
        struct db_build_proof_event timing_requested;
        ASSERT(db_build_proof_event_requested(
            &ndb, action_id, build_fabric_proof_request_id(action_id),
            &timing_requested));
        struct zcode_lane_status frontier_status;
        ASSERT(zcode_lane_find(&ndb, workspace, candidate_source_saved,
                               &frontier_status).ok);
        ASSERT_EQ(frontier_status.lane, VCS_ZCODE_LANE_FRONTIER);
        ASSERT_STR_EQ(frontier_status.lane_name, "FRONTIER");
        ASSERT_STR_EQ(frontier_status.receipt_root_sha3, frontier_receipt);
#ifndef _WIN32
        ASSERT(zd_lane_link_refused(&ndb, workspace, &frontier_status));
        ASSERT(zd_lane_generation(&ndb, workspace, candidate_source_saved));
#endif
        ASSERT(frontier_status.capability[0] != '\0');
        ASSERT_STR_EQ(
            frontier_status.next_action,
            "zcode accept --input='<action_id and lane CANDIDATE>'");
        struct db_build_action action;
        ASSERT(db_build_action_find(&ndb, action_id, &action));
        ASSERT_STR_EQ(action.state, "QUEUED");
        ASSERT_STR_EQ(action.task_root_sha3, task_hex);
        ASSERT_STR_EQ(action.candidate_root_sha3, candidate_hex);
        ASSERT_STR_EQ(action.context_root_sha3, "");
        uint8_t candidate_root[32], *candidate_wire = NULL;
        size_t candidate_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(candidate_hex, candidate_root, 32));
        ASSERT_EQ(vcs_object_load_raw(workspace, candidate_root,
                                      &candidate_wire,
                                      &candidate_wire_len), 0);
        struct vcs_zcode_candidate_v1 candidate;
        ASSERT_EQ(vcs_zcode_candidate_parse(candidate_wire,
                  candidate_wire_len, &candidate), VCS_ZCODE_DEV_OK);
        free(candidate_wire);
        uint8_t action_input_root[32], *action_input_wire = NULL;
        size_t action_input_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(action.input_root_sha3,
                                    action_input_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, action_input_root, &action_input_wire,
                      &action_input_wire_len), 0);
        struct vcs_zcode_action_input_v1 action_input;
        ASSERT_EQ(vcs_zcode_action_input_parse(
                      action_input_wire, action_input_wire_len,
                      &action_input), VCS_ZCODE_ACTION_INPUT_OK);
        uint8_t *corrupt_action_input = zcl_malloc(
            action_input_wire_len + 1u, "test.action_input.corrupt");
        ASSERT(corrupt_action_input != NULL);
        memcpy(corrupt_action_input, action_input_wire,
               action_input_wire_len);
        corrupt_action_input[action_input_wire_len - 1u] ^= 1u;
        struct vcs_zcode_action_input_v1 refused_action_input;
        ASSERT_EQ(vcs_zcode_action_input_parse(
                      corrupt_action_input, action_input_wire_len,
                      &refused_action_input),
                  VCS_ZCODE_ACTION_INPUT_BINDING);
        memcpy(corrupt_action_input, action_input_wire,
               action_input_wire_len);
        corrupt_action_input[action_input_wire_len] = 0;
        ASSERT_EQ(vcs_zcode_action_input_parse(
                      corrupt_action_input, action_input_wire_len + 1u,
                      &refused_action_input),
                  VCS_ZCODE_ACTION_INPUT_SHAPE);
        corrupt_action_input[11] = 1; /* reserved */
        ASSERT_EQ(vcs_zcode_action_input_parse(
                      corrupt_action_input, action_input_wire_len,
                      &refused_action_input),
                  VCS_ZCODE_ACTION_INPUT_SHAPE);
        corrupt_action_input[11] = 0;
        corrupt_action_input[VCS_ZCODE_ACTION_INPUT_HEADER_BYTES + 1u] = 0;
        ASSERT_EQ(vcs_zcode_action_input_parse(
                      corrupt_action_input, action_input_wire_len,
                      &refused_action_input),
                  VCS_ZCODE_ACTION_INPUT_SHAPE);
        free(corrupt_action_input);
        ASSERT_STR_EQ(action_input.path, "unit.i");
        uint8_t action_input_check[32];
        ASSERT_EQ(vcs_zcode_action_input_root(
                      &action_input, action_input_check),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(memcmp(action_input_check, action_input_root, 32) == 0);
        ASSERT_EQ(vcs_zcode_action_input_validate_for_candidate(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, VCS_ZCODE_WORK_BUILD),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(zd_action_loads_once(workspace, action_input_root, &task,
                                    &candidate, &action_input));
        ASSERT_EQ(vcs_zcode_action_input_verify_cas(
                      workspace, action_input_root, &task, &candidate,
                      VCS_ZCODE_WORK_TEST), VCS_ZCODE_ACTION_INPUT_BINDING);
        /* Canonical wire under the blob domain is the wrong action address. */
        uint8_t blob_address[32];
        ASSERT(vcs_object_put(workspace, action_input_wire, action_input_wire_len,
                              VCS_TAG_BLOB, blob_address));
        ASSERT_EQ(vcs_zcode_action_input_verify_cas(
                      workspace, blob_address, &task, &candidate,
                      VCS_ZCODE_WORK_BUILD), VCS_ZCODE_ACTION_INPUT_BINDING);
        /* An empty stored object has no wire buffer to parse or release. */
        ASSERT(vcs_object_put(workspace, NULL, 0, VCS_TAG_BLOB, blob_address));
        ASSERT(vcs_zcode_action_input_verify_cas(
                   workspace, blob_address, &task, &candidate,
                   VCS_ZCODE_WORK_BUILD) != VCS_ZCODE_ACTION_INPUT_OK);
        struct vcs_zcode_component_execution_v1 execution = {0};
        memcpy(execution.toolchain_capsule_root,
               task.toolchain_capsule_root, 32);
        memcpy(execution.proof_policy_root, task.proof_policy_root, 32);
        zd_root(execution.compiler_root, 202);
        zd_root(execution.flags_root, 203);
        zd_root(execution.environment_root, 204);
        zd_root(execution.build_graph_root, 205);
        zd_root(execution.harness_root, 206);
        zd_root(execution.sandbox_policy_root, 207);
        execution.policy_generation = 1;
        execution.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
        execution.max_cpu_seconds = task.max_cpu_seconds;
        execution.max_memory_bytes = task.max_memory_bytes;
        execution.max_output_bytes = task.max_output_bytes;
        uint8_t component_key[32], same_key[32], drift_key[32];
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, &execution, component_key),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, &execution, same_key),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(memcmp(component_key, same_key, 32) == 0);
        ASSERT(zd_missing_source_blob_refuses_key(
            workspace, &task, &candidate, &action_input,
            task_root, candidate_root, &execution, component_key));
        struct vcs_zcode_candidate_v1 repeated_candidate = candidate;
        repeated_candidate.sequence++;
        repeated_candidate.created_unix++;
        uint8_t repeated_candidate_root[32];
        ASSERT_EQ(vcs_zcode_candidate_root(&repeated_candidate,
                                           repeated_candidate_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(candidate_root, repeated_candidate_root, 32) != 0);
        struct vcs_zcode_action_input_v1 repeated_input = action_input;
        memcpy(repeated_input.candidate_root, repeated_candidate_root, 32);
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &repeated_candidate,
                      &repeated_input, task_root, repeated_candidate_root,
                      &execution, same_key),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(memcmp(component_key, same_key, 32) == 0);
        struct vcs_zcode_task_v1 repeated_task = task;
        repeated_task.expires_unix++;
        uint8_t repeated_task_root[32];
        ASSERT_EQ(vcs_zcode_task_root(&repeated_task, repeated_task_root),
                  VCS_ZCODE_DEV_OK);
        memcpy(repeated_candidate.task_root, repeated_task_root, 32);
        ASSERT_EQ(vcs_zcode_candidate_root(&repeated_candidate,
                                           repeated_candidate_root),
                  VCS_ZCODE_DEV_OK);
        memcpy(repeated_input.task_root, repeated_task_root, 32);
        memcpy(repeated_input.candidate_root, repeated_candidate_root, 32);
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &repeated_task, &repeated_candidate,
                      &repeated_input, repeated_task_root,
                      repeated_candidate_root, &execution, same_key),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(memcmp(component_key, same_key, 32) == 0);
        execution.policy_generation++;
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, &execution, drift_key),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(memcmp(component_key, drift_key, 32) != 0);
        execution.policy_generation--;
        execution.flags_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, &execution, drift_key),
                  VCS_ZCODE_ACTION_INPUT_OK);
        ASSERT(memcmp(component_key, drift_key, 32) != 0);
        execution.flags_root[0] ^= 1u;
        memset(execution.environment_root, 0, 32);
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, &execution, drift_key),
                  VCS_ZCODE_ACTION_INPUT_BINDING);
        zd_root(execution.environment_root, 204);
        action_input.payload[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_component_input_key_derive_cas(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, &execution, drift_key),
                  VCS_ZCODE_ACTION_INPUT_BINDING);
        action_input.payload[0] ^= 1u;
        action_input.payload[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_action_input_validate_for_candidate(
                      workspace, &task, &candidate, &action_input,
                      task_root, candidate_root, VCS_ZCODE_WORK_BUILD),
                  VCS_ZCODE_ACTION_INPUT_BINDING);
        action_input.payload[0] ^= 1u;
        vcs_zcode_action_input_free(&action_input);
        ASSERT_EQ(vcs_zcode_patch_verify_cas(workspace, &task, &candidate),
                  VCS_ZCODE_PATCH_OK);
        struct vcs_zcode_candidate_v1 missing_patch = candidate;
        zd_root(missing_patch.patch_root, 201);
        ASSERT_EQ(vcs_zcode_patch_verify_cas(
                      workspace, &task, &missing_patch),
                  VCS_ZCODE_PATCH_CAS);
        uint8_t *authority_bundle = NULL, *authority_bundle_again = NULL;
        size_t authority_bundle_len = 0, authority_bundle_again_len = 0;
        ASSERT_EQ(vcs_zcode_candidate_bundle_export(
                      workspace, &task, &candidate, &authority_bundle,
                      &authority_bundle_len),
                  VCS_ZCODE_CANDIDATE_BUNDLE_OK);
        ASSERT_EQ(vcs_zcode_candidate_bundle_export(
                      workspace, &task, &candidate, &authority_bundle_again,
                      &authority_bundle_again_len),
                  VCS_ZCODE_CANDIDATE_BUNDLE_OK);
        ASSERT_EQ(authority_bundle_len, authority_bundle_again_len);
        ASSERT(memcmp(authority_bundle, authority_bundle_again,
                      authority_bundle_len) == 0);
        uint8_t *refused_bundle = authority_bundle;
        size_t refused_bundle_len = authority_bundle_len;
        ASSERT_EQ(vcs_zcode_candidate_bundle_export(
                      workspace, NULL, &candidate, &refused_bundle,
                      &refused_bundle_len), VCS_ZCODE_CANDIDATE_BUNDLE_NULL);
        ASSERT(refused_bundle == NULL);
        ASSERT_EQ(refused_bundle_len, 0);
        free(authority_bundle_again);
        /* Shared source bytes do not make a candidate belong to another task.
         * Refuse mismatched envelopes before creating any receiving CAS. */
        ASSERT(zd_bundle_task_binding_refuses(workspace, &task, &candidate,
                                              authority_bundle,
                                              authority_bundle_len));
        char transfer_dir[256], receiver[256], restored_receiver[256];
        char restored_checkout[256];
        char mismatched_receiver[256], unbound_receiver[256];
        char corrupt_receiver[256];
        char task_corrupt_receiver[256], task_mismatch_receiver[256];
        zd_improve_tmpdir(transfer_dir, sizeof(transfer_dir), "zcode_dev",
                         "authority_transfer");
        struct vcs_package_store *transfer_store = vcs_package_store_open(
            transfer_dir, UINT64_C(256) * 1024u * 1024u);
        ASSERT(transfer_store != NULL);
        struct vcs_zcode_work_context_v1 transfer;
        vcs_zcode_work_context_init(&transfer);
        transfer.task = task; transfer.candidate = candidate;
        transfer.proof_policy = policy;
        ASSERT(zcl_hex_decode_lower(sha256_saved, transfer.source_sha256, 32));
        (void)snprintf(transfer.profile, sizeof(transfer.profile), "dev");
        transfer.fixed_input_len = action_input_wire_len;
        transfer.fixed_input = zcl_malloc(transfer.fixed_input_len,
                                          "test.transfer.input");
        ASSERT(transfer.fixed_input != NULL);
        memcpy(transfer.fixed_input, action_input_wire,
               transfer.fixed_input_len);
        free(action_input_wire);
        transfer.candidate_authority_len = authority_bundle_len;
        transfer.candidate_authority = zcl_malloc(
            authority_bundle_len, "test.transfer.authority");
        ASSERT(transfer.candidate_authority != NULL);
        memcpy(transfer.candidate_authority, authority_bundle,
               authority_bundle_len);
        ASSERT_EQ(vcs_zcode_task_authority_bundle_export(
                      workspace, &task, &transfer.task_authority,
                      &transfer.task_authority_len),
                  VCS_ZCODE_TASK_AUTHORITY_OK);
        int64_t transfer_now = (int64_t)platform_time_wall_unix();
        uint8_t refused_transfer_root[32], refused_transfer_action[32];
        memset(refused_transfer_root, 0xa5, sizeof(refused_transfer_root));
        memset(refused_transfer_action, 0xa5, sizeof(refused_transfer_action));
        ASSERT(vcs_zcode_work_context_put_for_kind_with_candidate(
                   transfer_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                   transfer_now, transfer_dir, refused_transfer_root,
                   refused_transfer_action) != VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(!zcl_bytes_any_set(
            refused_transfer_root, sizeof(refused_transfer_root)));
        ASSERT(!zcl_bytes_any_set(
            refused_transfer_action, sizeof(refused_transfer_action)));
        uint8_t aliased_root[32];
        memset(aliased_root, 0xa5, sizeof(aliased_root));
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      transfer_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, aliased_root, aliased_root),
                  VCS_ZCODE_WORK_CONTEXT_NULL);
        ASSERT_EQ(aliased_root[0], 0xa5);
        uint8_t source_before[32];
        memcpy(source_before, transfer.source_sha256, sizeof(source_before));
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      transfer_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, (uint8_t *)&transfer,
                      aliased_root), VCS_ZCODE_WORK_CONTEXT_NULL);
        ASSERT(memcmp(source_before, transfer.source_sha256,
                      sizeof(source_before)) == 0);
        struct vcs_package_manifest bounded_tree_manifest;
        vcs_package_manifest_init(&bounded_tree_manifest);
        uint64_t bounded_tree_bytes = 0;
        struct vcs_manifest budget_tree;
        ASSERT(vcs_tree_load(workspace, candidate.candidate_source_root,
                             &budget_tree));
        ASSERT(budget_tree.count > 1);
        ASSERT(budget_tree.entries[0].size > 0);
        ASSERT(budget_tree.entries[1].size > 0);
        ASSERT(vcs_package_content_add_file(
            &bounded_tree_manifest, "existing.txt", VCS_PACKAGE_MODE_FILE,
            (const uint8_t *)"seed", 4));
        uint8_t before_tree_root[32], after_tree_root[32];
        ASSERT(vcs_package_manifest_root(
            &bounded_tree_manifest, before_tree_root));
        size_t candidate_tree_files = budget_tree.count;
        ASSERT_EQ(vcs_zcode_candidate_tree_add_manifest(
                      workspace, &task, &candidate,
                      budget_tree.entries[0].size, &bounded_tree_manifest,
                      &bounded_tree_bytes),
                  VCS_ZCODE_CANDIDATE_TREE_LIMIT);
        ASSERT_EQ(bounded_tree_manifest.count, 1);
        ASSERT_STR_EQ(bounded_tree_manifest.files[0].path, "existing.txt");
        ASSERT(vcs_package_manifest_root(
            &bounded_tree_manifest, after_tree_root));
        ASSERT(memcmp(before_tree_root, after_tree_root, 32) == 0);
        vcs_manifest_free(&budget_tree);
        ASSERT_EQ(vcs_zcode_candidate_tree_add_manifest(
                      workspace, &task, &candidate, 1,
                      &bounded_tree_manifest, &bounded_tree_bytes),
                  VCS_ZCODE_CANDIDATE_TREE_LIMIT);
        ASSERT(vcs_package_manifest_root(
            &bounded_tree_manifest, after_tree_root));
        ASSERT(memcmp(before_tree_root, after_tree_root, 32) == 0);
        ASSERT_EQ(vcs_zcode_candidate_tree_add_manifest(
                      workspace, &task, &candidate,
                      task.max_context_bytes, &bounded_tree_manifest,
                      &bounded_tree_bytes),
                  VCS_ZCODE_CANDIDATE_TREE_OK);
        ASSERT_EQ(bounded_tree_manifest.count, candidate_tree_files + 1u);
        uint8_t retried_tree_root[32], fresh_tree_root[32];
        ASSERT(vcs_package_manifest_root(
            &bounded_tree_manifest, retried_tree_root));
        struct vcs_package_manifest fresh_tree_manifest;
        vcs_package_manifest_init(&fresh_tree_manifest);
        ASSERT(vcs_package_content_add_file(
            &fresh_tree_manifest, "existing.txt", VCS_PACKAGE_MODE_FILE,
            (const uint8_t *)"seed", 4));
        ASSERT_EQ(vcs_zcode_candidate_tree_add_manifest(
                      workspace, &task, &candidate,
                      task.max_context_bytes, &fresh_tree_manifest,
                      &bounded_tree_bytes),
                  VCS_ZCODE_CANDIDATE_TREE_OK);
        ASSERT(vcs_package_manifest_root(
            &fresh_tree_manifest, fresh_tree_root));
        ASSERT(memcmp(retried_tree_root, fresh_tree_root, 32) == 0);
        vcs_package_manifest_free(&fresh_tree_manifest);
        vcs_package_manifest_free(&bounded_tree_manifest);
        uint8_t transfer_root[32], transfer_action[32];
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      transfer_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, transfer_root,
                      transfer_action),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        char quota_dir[256];
        zd_improve_tmpdir(quota_dir, sizeof(quota_dir), "zcode_dev",
                         "authority_quota_retry");
        struct vcs_package_store *quota_store =
            vcs_package_store_open(quota_dir, 1);
        ASSERT(quota_store != NULL);
        memset(refused_transfer_root, 0xa5, sizeof(refused_transfer_root));
        memset(refused_transfer_action, 0xa5, sizeof(refused_transfer_action));
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      quota_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, refused_transfer_root,
                      refused_transfer_action), VCS_ZCODE_WORK_CONTEXT_STORE);
        ASSERT(!zcl_bytes_any_set(
            refused_transfer_root, sizeof(refused_transfer_root)));
        ASSERT(!zcl_bytes_any_set(
            refused_transfer_action, sizeof(refused_transfer_action)));
        vcs_package_store_close(quota_store);
        quota_store = vcs_package_store_open(
            quota_dir, UINT64_C(256) * 1024u * 1024u);
        ASSERT(quota_store != NULL);
        uint8_t quota_retry_root[32], quota_retry_action[32];
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      quota_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, quota_retry_root,
                      quota_retry_action), VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(quota_retry_root, transfer_root, 32) == 0);
        ASSERT(memcmp(quota_retry_action, transfer_action, 32) == 0);
        vcs_package_store_close(quota_store);
        uint8_t *transfer_manifest_wire = NULL;
        size_t transfer_manifest_len = 0;
        ASSERT_EQ(vcs_package_store_get_manifest_wire(
                      transfer_store, transfer_root,
                      &transfer_manifest_wire, &transfer_manifest_len),
                  VCS_PACKAGE_STORE_OK);
        struct vcs_package_manifest transfer_manifest;
        ASSERT(vcs_package_manifest_parse(
            transfer_manifest_wire, transfer_manifest_len,
            &transfer_manifest));
        ASSERT_EQ(transfer_manifest.count, 9);
        vcs_package_manifest_free(&transfer_manifest);
        free(transfer_manifest_wire);
        struct vcs_zcode_work_context_v1 received_transfer;
        ASSERT_EQ(vcs_zcode_work_context_get(
                      transfer_store, transfer_root, transfer_now,
                      &received_transfer), VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT_EQ(received_transfer.candidate_authority_len,
                  authority_bundle_len);
        ASSERT(received_transfer.task_authority_len > 0);
        zd_improve_tmpdir(receiver, sizeof(receiver), "zcode_dev",
                         "authority_receiver");
        ASSERT(vcs_object_store_init(receiver));
        const uint8_t poisoned_task_object[] = "interrupted-task-import";
        ASSERT(vcs_object_put_addressed(
            receiver, task.dependency_lock_root, poisoned_task_object,
            sizeof(poisoned_task_object)));
        ASSERT(vcs_object_put_addressed(
            receiver, task.acceptance_tests_root, poisoned_task_object,
            sizeof(poisoned_task_object)));
        uint8_t *tampered_task_authority = zcl_malloc(
            received_transfer.task_authority_len,
            "test.task_authority.tampered");
        ASSERT(tampered_task_authority != NULL);
        memcpy(tampered_task_authority, received_transfer.task_authority,
               received_transfer.task_authority_len);
        tampered_task_authority[received_transfer.task_authority_len - 1u] ^= 1u;
        ASSERT(vcs_zcode_task_authority_bundle_import(
                   receiver, &received_transfer.task,
                   tampered_task_authority,
                   received_transfer.task_authority_len) !=
               VCS_ZCODE_TASK_AUTHORITY_OK);
        free(tampered_task_authority);
        ASSERT(zd_object_equals_bytes(receiver, task.dependency_lock_root,
                                      poisoned_task_object,
                                      sizeof(poisoned_task_object)));
        ASSERT(zd_object_equals_bytes(receiver, task.acceptance_tests_root,
                                      poisoned_task_object,
                                      sizeof(poisoned_task_object)));
        ASSERT_EQ(vcs_zcode_task_authority_bundle_import(
                      receiver, &received_transfer.task,
                      received_transfer.task_authority,
                      received_transfer.task_authority_len),
                  VCS_ZCODE_TASK_AUTHORITY_OK);
        ASSERT(zd_object_equals_store(workspace, receiver,
                                      task.dependency_lock_root));
        ASSERT(zd_object_equals_store(workspace, receiver,
                                      task.acceptance_tests_root));
        /* A receiver may retain a corrupt addressed object across a crash.
         * A verified bundle must repair it so the exact retry can finish. */
        uint8_t *repair_patch_wire = NULL;
        size_t repair_patch_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, candidate.patch_root, &repair_patch_wire,
                      &repair_patch_len), 0);
        struct vcs_zcode_patch_v1 repair_patch;
        ASSERT_EQ(vcs_zcode_patch_parse(
                      repair_patch_wire, repair_patch_len, &repair_patch),
                  VCS_ZCODE_PATCH_OK);
        ASSERT_EQ(repair_patch.count, 1);
        ASSERT_EQ(repair_patch.changes[0].kind, VCS_DIFF_MODIFIED);
        const uint8_t corrupt_object[] = "interrupted-import";
        ASSERT(vcs_object_put_addressed(
            receiver, candidate.patch_root, corrupt_object,
            sizeof(corrupt_object)));
        ASSERT(vcs_object_put_addressed(
            receiver, repair_patch.changes[0].new_blob, corrupt_object,
            sizeof(corrupt_object)));
        uint8_t *tampered_authority = zcl_malloc(
            received_transfer.candidate_authority_len,
            "test.candidate_bundle.tampered");
        ASSERT(tampered_authority != NULL);
        memcpy(tampered_authority, received_transfer.candidate_authority,
               received_transfer.candidate_authority_len);
        tampered_authority[received_transfer.candidate_authority_len - 1u] ^= 1u;
        ASSERT_EQ(vcs_zcode_candidate_bundle_import(
                      receiver, &received_transfer.task,
                      &received_transfer.candidate, tampered_authority,
                      received_transfer.candidate_authority_len),
                  VCS_ZCODE_CANDIDATE_BUNDLE_AUTHORITY);
        free(tampered_authority);
        uint8_t *still_corrupt = NULL;
        size_t still_corrupt_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
                      receiver, candidate.patch_root, &still_corrupt,
                      &still_corrupt_len), 0);
        ASSERT_EQ(still_corrupt_len, sizeof(corrupt_object));
        ASSERT(memcmp(still_corrupt, corrupt_object,
                      sizeof(corrupt_object)) == 0);
        free(still_corrupt);
        ASSERT_EQ(vcs_zcode_candidate_bundle_import(
                      receiver, &received_transfer.task,
                      &received_transfer.candidate,
                      received_transfer.candidate_authority,
                      received_transfer.candidate_authority_len),
                  VCS_ZCODE_CANDIDATE_BUNDLE_OK);
        ASSERT_EQ(vcs_zcode_patch_verify_cas(receiver, &task, &candidate),
                  VCS_ZCODE_PATCH_OK);
        uint8_t *repaired_blob = NULL;
        size_t repaired_blob_len = 0;
        ASSERT_EQ(vcs_object_get(
                      receiver, repair_patch.changes[0].new_blob,
                      VCS_TAG_BLOB, &repaired_blob, &repaired_blob_len), 0);
        ASSERT_EQ(repaired_blob_len, repair_patch.changes[0].new_size);
        free(repaired_blob);
        vcs_zcode_patch_free(&repair_patch);
        free(repair_patch_wire);
        struct vcs_manifest remote_candidate_manifest;
        ASSERT(vcs_tree_load(receiver, candidate.candidate_source_root,
                             &remote_candidate_manifest));
        const struct vcs_entry *unchanged_input =
            zd_manifest_find_last(&remote_candidate_manifest, "unit.i");
        ASSERT(unchanged_input != NULL);
        uint8_t unchanged_blob[32];
        memcpy(unchanged_blob, unchanged_input->blob, 32);
        ASSERT(!vcs_object_has(receiver, unchanged_blob));
        vcs_manifest_free(&remote_candidate_manifest);
        const uint8_t poisoned_tree_blob[] = "interrupted-tree-import";
        ASSERT(vcs_object_put_addressed(
            receiver, unchanged_blob, poisoned_tree_blob,
            sizeof(poisoned_tree_blob)));
        struct vcs_zcode_task_v1 wrong_tree_task = task;
        wrong_tree_task.source_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_candidate_tree_import(
                      transfer_store, transfer_root, receiver,
                      &wrong_tree_task, &candidate),
                  VCS_ZCODE_CANDIDATE_TREE_AUTHORITY);
        ASSERT(zd_object_equals_bytes(receiver, unchanged_blob,
                                      poisoned_tree_blob,
                                      sizeof(poisoned_tree_blob)));
        ASSERT_EQ(vcs_zcode_candidate_tree_import(
                      transfer_store, transfer_root, receiver, &task,
                      &candidate), VCS_ZCODE_CANDIDATE_TREE_OK);
        ASSERT(zd_object_equals_store(workspace, receiver, unchanged_blob));
        ASSERT(vcs_object_has(receiver, unchanged_blob));
        ASSERT_EQ(vcs_zcode_patch_verify_cas(receiver, &task, &candidate),
                  VCS_ZCODE_PATCH_OK);
        ASSERT_EQ(vcs_zcode_task_authority_validate_for_candidate(
                      receiver, &task, &candidate),
                  VCS_ZCODE_TASK_AUTHORITY_OK);
        zd_improve_tmpdir(restored_receiver, sizeof(restored_receiver),
                         "zcode_dev", "context-restored-receiver");
        uint8_t restore_policy_root[32], restore_input_root[32];
        uint8_t restore_action_root[32];
        uint8_t restore_task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
        uint8_t restore_candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
        uint8_t restore_policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_proof_policy_root(
                      &policy, restore_policy_root), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_context_action_root_for_kind(
                      &transfer, VCS_BUILD_ACTION_KIND_V1, transfer_now,
                      restore_action_root, restore_input_root),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        ASSERT(memcmp(restore_action_root, transfer_action, 32) == 0);
        ASSERT_EQ(vcs_zcode_task_serialize(
                      &task, restore_task_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_candidate_serialize(
                      &candidate, restore_candidate_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_proof_policy_serialize(
                      &policy, restore_policy_wire), VCS_ZCODE_DEV_OK);
        const uint8_t *restore_roots[] = {
            task_root, candidate_root, restore_policy_root, restore_input_root
        };
        const uint8_t *restore_wires[] = {
            restore_task_wire, restore_candidate_wire, restore_policy_wire,
            transfer.fixed_input
        };
        const size_t restore_wire_lens[] = {
            sizeof(restore_task_wire), sizeof(restore_candidate_wire),
            sizeof(restore_policy_wire), transfer.fixed_input_len
        };
        ASSERT(vcs_object_store_init(restored_receiver));
        for (size_t i = 0;
             i < sizeof(restore_roots) / sizeof(restore_roots[0]); i++) {
            uint8_t *poisoned = zcl_malloc(
                restore_wire_lens[i], "test.context.restore.poison");
            ASSERT(poisoned != NULL);
            memset(poisoned, 0xa5, restore_wire_lens[i]);
            if (memcmp(poisoned, restore_wires[i],
                       restore_wire_lens[i]) == 0)
                poisoned[0] ^= 1u;
            ASSERT(vcs_object_put_addressed(
                restored_receiver, restore_roots[i], poisoned,
                restore_wire_lens[i]));
            free(poisoned);
        }
        struct vcs_zcode_work_context_roots restored_roots;
        ASSERT_EQ(vcs_zcode_work_context_restore_for_kind(
                      transfer_store, transfer_root, restored_receiver,
                      VCS_BUILD_ACTION_KIND_V1, transfer_now,
                      &restored_roots), VCS_ZCODE_WORK_CONTEXT_OK);
        for (size_t i = 0;
             i < sizeof(restore_roots) / sizeof(restore_roots[0]); i++) {
            uint8_t *canonical = NULL;
            size_t canonical_len = 0;
            ASSERT_EQ(vcs_object_load_raw_bounded(
                          restored_receiver, restore_roots[i],
                          restore_wire_lens[i], &canonical,
                          &canonical_len), 0);
            ASSERT_EQ(canonical_len, restore_wire_lens[i]);
            ASSERT(memcmp(canonical, restore_wires[i], canonical_len) == 0);
            free(canonical);
        }
        uint8_t restored_manifest_id[32];
        uint8_t *restored_manifest_wire = NULL;
        size_t restored_manifest_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
                      restored_receiver, candidate.candidate_source_root,
                      &restored_manifest_wire, &restored_manifest_len), 0);
        vcs_source_manifest_id(restored_manifest_wire, restored_manifest_len,
                               restored_manifest_id);
        free(restored_manifest_wire);
        ASSERT(memcmp(restored_roots.source_root,
                      candidate.candidate_source_root, 32) == 0);
        ASSERT(memcmp(restored_roots.source_manifest_id,
                      restored_manifest_id, 32) == 0);
        ASSERT(memcmp(restored_roots.action_root, transfer_action, 32) == 0);
        ASSERT(vcs_object_has(restored_receiver, restored_roots.input_root));
        zd_improve_tmpdir(restored_checkout, sizeof(restored_checkout),
                         "zcode_dev", "context-restored-checkout");
        ASSERT_EQ(vcs_tree_materialize(
                      restored_receiver, restored_roots.source_root,
                      restored_checkout, task.max_context_bytes, 0u), VCS_OK);
        uint8_t recaptured_source_root[32];
        ASSERT_EQ(vcs_tree_capture_path(
                      restored_checkout, recaptured_source_root), VCS_OK);
        ASSERT(memcmp(recaptured_source_root, restored_roots.source_root,
                      32) == 0);

        transfer.source_sha256[0] ^= 1u;
        uint8_t mismatched_root[32], mismatched_action[32];
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      transfer_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, mismatched_root,
                      mismatched_action), VCS_ZCODE_WORK_CONTEXT_OK);
        zd_improve_tmpdir(mismatched_receiver, sizeof(mismatched_receiver),
                         "zcode_dev", "context-mismatched-receiver");
        struct vcs_zcode_work_context_roots mismatched_roots;
        ASSERT_EQ(vcs_zcode_work_context_restore_for_kind(
                      transfer_store, mismatched_root, mismatched_receiver,
                      VCS_BUILD_ACTION_KIND_V1, transfer_now,
                      &mismatched_roots), VCS_ZCODE_WORK_CONTEXT_ACTION);
        struct vcs_zcode_work_context_roots zero_roots = {0};
        ASSERT(memcmp(&mismatched_roots, &zero_roots,
                      sizeof(mismatched_roots)) == 0);
        transfer.source_sha256[0] ^= 1u;

        struct vcs_zcode_action_input_v1 unbound_input;
        ASSERT_EQ(vcs_zcode_action_input_parse(
                      transfer.fixed_input, transfer.fixed_input_len,
                      &unbound_input), VCS_ZCODE_ACTION_INPUT_OK);
        free(unbound_input.path);
        static const char absent_path[] = "absent.i";
        unbound_input.path = zcl_malloc(sizeof(absent_path),
                                        "test.transfer.absent_path");
        ASSERT(unbound_input.path != NULL);
        memcpy(unbound_input.path, absent_path, sizeof(absent_path));
        uint8_t *unbound_wire = NULL;
        size_t unbound_wire_len = 0;
        ASSERT_EQ(vcs_zcode_action_input_serialize(
                      &unbound_input, &unbound_wire, &unbound_wire_len),
                  VCS_ZCODE_ACTION_INPUT_OK);
        vcs_zcode_action_input_free(&unbound_input);
        uint8_t *bound_wire = transfer.fixed_input;
        size_t bound_wire_len = transfer.fixed_input_len;
        transfer.fixed_input = unbound_wire;
        transfer.fixed_input_len = unbound_wire_len;
        uint8_t unbound_root[32], unbound_action[32];
        ASSERT_EQ(vcs_zcode_work_context_put_for_kind_with_candidate(
                      transfer_store, &transfer, VCS_BUILD_ACTION_KIND_V1,
                      transfer_now, workspace, unbound_root, unbound_action),
                  VCS_ZCODE_WORK_CONTEXT_OK);
        transfer.fixed_input = bound_wire;
        transfer.fixed_input_len = bound_wire_len;
        free(unbound_wire);
        zd_improve_tmpdir(unbound_receiver, sizeof(unbound_receiver),
                         "zcode_dev", "context-unbound-receiver");
        ASSERT_EQ(vcs_zcode_work_context_restore_for_kind(
                      transfer_store, unbound_root, unbound_receiver,
                      VCS_BUILD_ACTION_KIND_V1, transfer_now,
                      &mismatched_roots), VCS_ZCODE_WORK_CONTEXT_ACTION);
        ASSERT(memcmp(&mismatched_roots, &zero_roots,
                      sizeof(mismatched_roots)) == 0);
        struct vcs_zcode_task_v1 mismatched_task = received_transfer.task;
        mismatched_task.acceptance_tests_root[0] ^= 1u;
        zd_improve_tmpdir(task_mismatch_receiver,
                         sizeof(task_mismatch_receiver), "zcode_dev",
                         "task_authority_mismatch");
        ASSERT_EQ(vcs_zcode_task_authority_bundle_import(
                      task_mismatch_receiver, &mismatched_task,
                      received_transfer.task_authority,
                      received_transfer.task_authority_len),
                  VCS_ZCODE_TASK_AUTHORITY_CAS);
        ASSERT(!vcs_object_has(task_mismatch_receiver,
                               task.dependency_lock_root));
        received_transfer.task_authority[
            received_transfer.task_authority_len - 1u] ^= 1u;
        zd_improve_tmpdir(task_corrupt_receiver,
                         sizeof(task_corrupt_receiver), "zcode_dev",
                         "task_authority_corrupt");
        ASSERT(vcs_zcode_task_authority_bundle_import(
                   task_corrupt_receiver, &received_transfer.task,
                   received_transfer.task_authority,
                   received_transfer.task_authority_len) !=
               VCS_ZCODE_TASK_AUTHORITY_OK);
        ASSERT(!vcs_object_has(task_corrupt_receiver,
                               task.dependency_lock_root));
        received_transfer.task_authority[
            received_transfer.task_authority_len - 1u] ^= 1u;
        vcs_zcode_work_context_free(&received_transfer);
        vcs_zcode_work_context_free(&transfer);
        vcs_package_store_close(transfer_store);
        test_rm_rf(transfer_dir);
        authority_bundle[authority_bundle_len - 1u] ^= 1u;
        zd_improve_tmpdir(corrupt_receiver, sizeof(corrupt_receiver),
                         "zcode_dev", "authority_corrupt");
        ASSERT_EQ(vcs_zcode_candidate_bundle_import(
                      corrupt_receiver, &task, &candidate, authority_bundle,
                      authority_bundle_len),
                  VCS_ZCODE_CANDIDATE_BUNDLE_AUTHORITY);
        ASSERT(!vcs_object_has(corrupt_receiver, candidate.patch_root));
        free(authority_bundle);
        test_rm_rf(task_mismatch_receiver); test_rm_rf(task_corrupt_receiver);
        test_rm_rf(corrupt_receiver);
        test_rm_rf(restored_checkout);
        test_rm_rf(unbound_receiver);
        test_rm_rf(mismatched_receiver); test_rm_rf(restored_receiver);
        test_rm_rf(receiver);
        struct db_build_worker worker;
        uint8_t worker_secret[32], worker_key[32];
        ASSERT(build_fabric_worker_identity_load(
            workspace, &worker, worker_secret, worker_key).ok);
        int64_t now = (int64_t)platform_time_wall_unix();
        ASSERT(build_fabric_worker_approve(&ndb, &worker, now).ok);
        uint8_t lease_root[32]; char lease_hex[65];
        zd_root(lease_root, 60); zcl_hex_encode(lease_root, 32, lease_hex);
        bool claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, lease_hex, now,
                                  300, &action, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt receipt;
        struct build_fabric_host_accounting compile_accounting;
        uint64_t host_launches = zcl_spawn_launch_count();
        uint64_t thread_launches = zcl_spawn_thread_launch_count();
        struct zcl_result executed_compile =
            build_fabric_worker_execute(
                &ndb, workspace, workspace, action_id, lease_hex,
                worker_secret, worker_key, &receipt, NULL,
                &compile_accounting);
        uint64_t host_launched = zcl_spawn_launch_count() - host_launches;
        uint64_t thread_launched =
            zcl_spawn_thread_launch_count() - thread_launches;
        ASSERT(zd_compile_host_accounted(executed_compile, &compile_accounting,
                                         host_launched, thread_launched));
        ASSERT(build_fabric_receipt_admit(
            &ndb, workspace, receipt.receipt_id, now + 1).ok);
        ASSERT(strlen(receipt.work_receipt_sha3) == 64);
        uint8_t receipt_root[32], *receipt_wire = NULL;
        size_t receipt_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(receipt.work_receipt_sha3,
                                    receipt_root, 32));
        ASSERT_EQ(vcs_object_load_raw(workspace, receipt_root, &receipt_wire,
                                      &receipt_wire_len), 0);
        struct vcs_zcode_work_receipt_v1 work_receipt;
        ASSERT_EQ(vcs_zcode_work_receipt_parse(
            receipt_wire, receipt_wire_len, &work_receipt), VCS_ZCODE_DEV_OK);
        free(receipt_wire);
        ASSERT_EQ(vcs_zcode_work_receipt_verify(&work_receipt, worker_key),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_validate_for_candidate(
            &task, &candidate, &work_receipt,
            (int64_t)platform_time_wall_unix()), VCS_ZCODE_DEV_OK);
        uint8_t compile_output_root[32];
        memcpy(compile_output_root, work_receipt.output_root, 32);

        /* Install one receipt-checked dependency closure member. The recipe
         * action must refuse if either this report or its output bytes drift. */
        char dependency_hex[65], installed_dir[512], installed_lib[560];
        char installed_archive[640], installed_report[640];
        zcl_hex_encode(fixture_dependency_root, 32, dependency_hex);
        (void)snprintf(installed_dir, sizeof(installed_dir),
                       "%s/zcode/installed", workspace);
        ASSERT(zd_mkdir_ok(installed_dir));
        (void)snprintf(installed_dir, sizeof(installed_dir),
                       "%s/zcode/installed/%s", workspace, dependency_hex);
        ASSERT(platform_directory_create(installed_dir, 0700) == 0);
        (void)snprintf(installed_lib, sizeof(installed_lib), "%s/lib",
                       installed_dir);
        ASSERT(platform_directory_create(installed_lib, 0700) == 0);
        (void)snprintf(installed_archive, sizeof(installed_archive),
                       "%s/libdependency.a", installed_lib);
        static const uint8_t dependency_bytes[] = "fixed-dependency-artifact";
        FILE *dependency_file = fopen(installed_archive, "wb");
        ASSERT(dependency_file != NULL);
        ASSERT(fwrite(dependency_bytes, 1, sizeof(dependency_bytes) - 1u,
                      dependency_file) == sizeof(dependency_bytes) - 1u);
        ASSERT(fclose(dependency_file) == 0);
        struct vcs_package_build_receipt dependency_receipt;
        vcs_package_build_receipt_init(&dependency_receipt);
        memcpy(dependency_receipt.package_root, fixture_dependency_root, 32);
        zd_root(dependency_receipt.recipe_root, 211);
        zd_root(dependency_receipt.lock_root, 212);
        (void)snprintf(dependency_receipt.compiler_id,
                       sizeof(dependency_receipt.compiler_id), "gcc");
        (void)snprintf(dependency_receipt.compiler_version,
                       sizeof(dependency_receipt.compiler_version), "fixture");
        (void)snprintf(dependency_receipt.flags,
                       sizeof(dependency_receipt.flags), "-std=c23 -O1 -c");
        dependency_receipt.result_class =
            VCS_PACKAGE_BUILD_RESULT_BUILD_PASS;
        dependency_receipt.isolation = VCS_PACKAGE_BUILD_ISOLATION_FULL;
        uint8_t dependency_sha[32];
        sha3_256(dependency_bytes, sizeof(dependency_bytes) - 1u,
                 dependency_sha);
        ASSERT_EQ(vcs_package_build_add_output(
                      &dependency_receipt, "lib/libdependency.a",
                      dependency_sha, sizeof(dependency_bytes) - 1u),
                  VCS_PACKAGE_BUILD_OK);
        uint8_t *dependency_report_wire = NULL;
        size_t dependency_report_len = 0;
        ASSERT_EQ(vcs_package_build_serialize(
                      &dependency_receipt, &dependency_report_wire,
                      &dependency_report_len), VCS_PACKAGE_BUILD_OK);
        (void)snprintf(installed_report, sizeof(installed_report),
                       "%s/build-report", installed_dir);
        dependency_file = fopen(installed_report, "wb");
        ASSERT(dependency_file != NULL);
        ASSERT(fwrite(dependency_report_wire, 1, dependency_report_len,
                      dependency_file) == dependency_report_len);
        ASSERT(fclose(dependency_file) == 0);
        free(dependency_report_wire);

        /* The recipe-package action accepts no prebuilt executable. It
         * rebuilds the complete candidate tree selected by the canonical
         * recipe and emits a checked package build receipt. */
        (void)json_push_kv_str(&input, "action_kind",
                               VCS_BUILD_ACTION_KIND_PACKAGE_V1);
        struct zcl_command_reply package_prebuilt_reply;
        zcl_command_reply_init(&package_prebuilt_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &package_prebuilt_reply);
        ASSERT_EQ(package_prebuilt_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(package_prebuilt_reply.error.code, "BAD_ACTION_INPUT");
        zcl_command_reply_free(&package_prebuilt_reply);
        json_set_str((struct json_value *)json_get(
                         &input, "fixed_input_path"), "");
        struct zcl_command_reply package_reply;
        zcl_command_reply_init(&package_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &package_reply);
        ASSERT_EQ(package_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &package_reply.data, "input_schema")),
                      "zcl.zcode.package_action_input.v1");
        ASSERT(json_get(&package_reply.data, "fixed_input_relpath") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &package_reply.data, "action_kind")),
                      VCS_BUILD_ACTION_KIND_PACKAGE_V1);
        const char *package_action_id = json_get_str(json_get(
            &package_reply.data, "action_id"));
        ASSERT(zd_str_differs(package_action_id, action_id));
        char package_action_saved[65];
        (void)snprintf(package_action_saved, sizeof(package_action_saved),
                       "%s", package_action_id);
        struct db_build_action package_action_row;
        ASSERT(db_build_action_find(&ndb, package_action_saved,
                                    &package_action_row));
        uint8_t package_input_root[32], *package_input_wire = NULL;
        size_t package_input_wire_len = 0;
        ASSERT(zcl_hex_decode_lower(package_action_row.input_root_sha3,
                                    package_input_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, package_input_root, &package_input_wire,
                      &package_input_wire_len), 0);
        struct vcs_zcode_package_action_input_v1 package_input;
        ASSERT_EQ(vcs_zcode_package_action_input_parse(
                      package_input_wire, package_input_wire_len,
                      &package_input), VCS_ZCODE_ACTION_INPUT_OK);
        uint8_t package_input_corrupt[
            VCS_ZCODE_PACKAGE_ACTION_INPUT_WIRE_BYTES + 1u];
        memcpy(package_input_corrupt, package_input_wire,
               package_input_wire_len);
        package_input_corrupt[package_input_wire_len] = 0;
        struct vcs_zcode_package_action_input_v1 refused_package_input;
        ASSERT_EQ(vcs_zcode_package_action_input_parse(
                      package_input_corrupt, package_input_wire_len + 1u,
                      &refused_package_input),
                  VCS_ZCODE_ACTION_INPUT_SHAPE);
        package_input_corrupt[10] = 1;
        ASSERT_EQ(vcs_zcode_package_action_input_parse(
                      package_input_corrupt, package_input_wire_len,
                      &refused_package_input),
                  VCS_ZCODE_ACTION_INPUT_SHAPE);
        free(package_input_wire);
        ASSERT_EQ(vcs_zcode_package_action_input_validate_for_candidate(
                      workspace, &task, &candidate, &package_input,
                      task_root, candidate_root),
                  VCS_ZCODE_ACTION_INPUT_OK);
        package_input.base_source_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_package_action_input_validate_for_candidate(
                      workspace, &task, &candidate, &package_input,
                      task_root, candidate_root),
                  VCS_ZCODE_ACTION_INPUT_BINDING);
        uint8_t package_lease_root[32]; char package_lease_hex[65];
        zd_root(package_lease_root, 64);
        zcl_hex_encode(package_lease_root, 32, package_lease_hex);
        claimed = false;
        ASSERT(build_fabric_claim(
            &ndb, worker.worker_id, package_lease_hex, now, 300,
            &package_action_row, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt package_receipt;
        struct zcl_result package_executed = build_fabric_worker_execute(
            &ndb, workspace, workspace, package_action_saved,
            package_lease_hex, worker_secret, worker_key, &package_receipt,
            NULL, NULL);
        if (!package_executed.ok)
            printf("package worker detail: %s\n", package_executed.message);
        ASSERT(package_executed.ok);
        ASSERT_EQ(package_receipt.exit_status, 0);
#if defined(__APPLE__)
        ASSERT_STR_EQ(package_action_row.target, "darwin-arm64");
        ASSERT_STR_EQ(package_receipt.confinement,
                      "platform=darwin,target=darwin-arm64,seatbelt=1,rlimits=1,network=0,"
                      "package=recipe,source=cas,dependencies=receipted");
#else
        ASSERT_STR_EQ(package_receipt.confinement,
                      "landlock=1,seccomp=1,rlimits=1,network=0,package=recipe,source=cas,dependencies=receipted");
#endif
        uint8_t package_work_root[32];
        ASSERT(zcl_hex_decode_lower(package_receipt.work_receipt_sha3,
                                    package_work_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, package_work_root, &receipt_wire,
                      &receipt_wire_len), 0);
        ASSERT_EQ(vcs_zcode_work_receipt_parse(
                      receipt_wire, receipt_wire_len, &work_receipt),
                  VCS_ZCODE_DEV_OK);
        free(receipt_wire); receipt_wire = NULL;
        ASSERT_EQ(work_receipt.work_kind, VCS_ZCODE_WORK_BUILD);
        ASSERT_EQ(work_receipt.status, VCS_ZCODE_WORK_PASS);
        uint8_t *artifact_wire = NULL; size_t artifact_wire_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, work_receipt.output_root, &artifact_wire,
                      &artifact_wire_len), 0);
        struct vcs_build_artifact_manifest_v1 artifact;
        ASSERT(vcs_build_artifact_manifest_v1_parse(
            artifact_wire, artifact_wire_len, &artifact));
        free(artifact_wire);
        ASSERT_EQ(artifact.chunk_count, 1);
        uint8_t *build_report = NULL; size_t build_report_len = 0;
        ASSERT_EQ(vcs_object_load_raw(
                      workspace, artifact.chunk_sha3[0], &build_report,
                      &build_report_len), 0);
        ASSERT(vcs_build_artifact_manifest_v1_verify_chunk(
            &artifact, 0, build_report, build_report_len));
        struct vcs_package_build_receipt package_build;
        ASSERT_EQ(vcs_package_build_parse(
                      build_report, build_report_len, &package_build),
                  VCS_PACKAGE_BUILD_OK);
        free(build_report);
        ASSERT(memcmp(package_build.package_root,
                      candidate.candidate_source_root, 32) == 0);
        ASSERT(memcmp(package_build.recipe_root,
                      task.acceptance_tests_root, 32) == 0);
        ASSERT(memcmp(package_build.lock_root,
                      task.dependency_lock_root, 32) == 0);
        ASSERT_EQ(package_build.dep_count, 1);
        ASSERT(memcmp(package_build.dep_roots[0], fixture_dependency_root,
                      32) == 0);
        ASSERT_EQ(package_build.result_class,
                  VCS_PACKAGE_BUILD_RESULT_BUILD_PASS);
        ASSERT_EQ(package_build.output_count, 1);
        ASSERT_STR_EQ(package_build.outputs[0].path,
                      "lib/libfixture.a");

        dependency_file = fopen(installed_archive, "ab");
        ASSERT(dependency_file != NULL);
        ASSERT(fputc('x', dependency_file) == 'x');
        ASSERT(fclose(dependency_file) == 0);
        (void)json_push_kv_int(&input, "candidate_sequence", 2);
        dependency_file = fopen(candidate_source_path, "wb");
        ASSERT(dependency_file != NULL);
        static const char candidate_source_v2[] =
            "int context_widget(int x) { return x + 3; }\n";
        ASSERT(fwrite(candidate_source_v2, 1,
                      sizeof(candidate_source_v2) - 1u, dependency_file) ==
               sizeof(candidate_source_v2) - 1u);
        ASSERT(fclose(dependency_file) == 0);
        json_set_str((struct json_value *)json_get(&input, "patch_root"), "");
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_root"), "");
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_sha256"), "");
        struct zcl_command_reply dependency_drift_reply;
        zcl_command_reply_init(&dependency_drift_reply,
                               "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &dependency_drift_reply);
        zd_note_drift_admit(&dependency_drift_reply);
        ASSERT_EQ(dependency_drift_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        dependency_file = fopen(candidate_source_path, "wb");
        ASSERT(dependency_file != NULL);
        ASSERT(fwrite(candidate_source, 1, sizeof(candidate_source) - 1u,
                      dependency_file) == sizeof(candidate_source) - 1u);
        ASSERT(fclose(dependency_file) == 0);
        json_set_str((struct json_value *)json_get(&input, "patch_root"),
                     patch_saved);
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_root"),
                     candidate_source_saved);
        json_set_str((struct json_value *)json_get(
                         &input, "candidate_source_sha256"), sha256_saved);
        const char *dependency_drift_action = json_get_str(json_get(
            &dependency_drift_reply.data, "action_id"));
        ASSERT(zd_str_differs(dependency_drift_action, package_action_saved));
        struct db_build_action dependency_drift_row;
        ASSERT(db_build_action_find(&ndb, dependency_drift_action,
                                    &dependency_drift_row));
        uint8_t drift_lease_root[32]; char drift_lease_hex[65];
        zd_root(drift_lease_root, 65);
        zcl_hex_encode(drift_lease_root, 32, drift_lease_hex);
        claimed = false;
        ASSERT(build_fabric_claim(
            &ndb, worker.worker_id, drift_lease_hex, now, 300,
            &dependency_drift_row, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt refused_dependency_receipt;
        struct zcl_result dependency_refused = build_fabric_worker_execute(
            &ndb, workspace, workspace, dependency_drift_action,
            drift_lease_hex, worker_secret, worker_key,
            &refused_dependency_receipt, NULL, NULL);
        ASSERT(!dependency_refused.ok);
        ASSERT(strstr(dependency_refused.message,
                      "dependency-output-mismatch") != NULL);
        ASSERT(db_build_action_find(&ndb, dependency_drift_action,
                                    &dependency_drift_row));
        ASSERT_STR_EQ(dependency_drift_row.state, "LOCAL_FALLBACK");
        zcl_command_reply_free(&dependency_drift_reply);
        dependency_file = fopen(installed_archive, "wb");
        ASSERT(dependency_file != NULL);
        ASSERT(fwrite(dependency_bytes, 1, sizeof(dependency_bytes) - 1u,
                      dependency_file) == sizeof(dependency_bytes) - 1u);
        ASSERT(fclose(dependency_file) == 0);
        json_set_int((struct json_value *)json_get(
                         &input, "candidate_sequence"), 1);
        zcl_command_reply_free(&package_reply);

        /* Reuse the exact candidate timestamp to queue a second fixed proof
         * action in a distinct job. Evidence aggregation is candidate-bound,
         * not accidentally job-bound. */
        ASSERT_EQ(json_get_int(json_get(
                      &reply.data, "candidate_created_unix")),
                  candidate_created);
        json_set_str((struct json_value *)json_get(
                         &input, "fixed_input_path"), candidate_true);
        json_set_str((struct json_value *)json_get(&input, "action_kind"),
                     VCS_BUILD_ACTION_KIND_TEST_V1);
        struct zcl_command_reply test_reply;
        zcl_command_reply_init(&test_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &test_reply);
        ASSERT_EQ(test_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&test_reply.data, "task_root")),
                      task_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &test_reply.data, "agent_context_root")),
                      agent_context_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &test_reply.data, "candidate_root")), candidate_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &test_reply.data, "action_kind")),
                      VCS_BUILD_ACTION_KIND_TEST_V1);
        const char *test_action_id = json_get_str(json_get(
            &test_reply.data, "action_id"));
        ASSERT(zd_str_differs(test_action_id, action_id));
        char test_action_id_saved[65];
        (void)snprintf(test_action_id_saved, sizeof(test_action_id_saved),
                       "%s", test_action_id);
        struct db_build_action local_test_action;
        ASSERT(db_build_action_find(&ndb, test_action_id,
                                    &local_test_action));
        uint8_t test_lease_root[32]; char test_lease_hex[65];
        zd_root(test_lease_root, 61);
        zcl_hex_encode(test_lease_root, 32, test_lease_hex);
        claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, test_lease_hex,
                                  now, 300, &local_test_action, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt local_test_receipt;
        struct zcl_result executed_test = build_fabric_worker_execute(
            &ndb, workspace, workspace, test_action_id, test_lease_hex,
            worker_secret, worker_key, &local_test_receipt, NULL, NULL);
        ASSERT_RESULT_OK(executed_test);
        uint8_t local_test_receipt_root[32];
        ASSERT(zcl_hex_decode_lower(local_test_receipt.work_receipt_sha3,
                                    local_test_receipt_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
            workspace, local_test_receipt_root, &receipt_wire,
            &receipt_wire_len), 0);
        ASSERT_EQ(vcs_zcode_work_receipt_parse(
            receipt_wire, receipt_wire_len, &work_receipt),
            VCS_ZCODE_DEV_OK);
        free(receipt_wire); receipt_wire = NULL;
        ASSERT_EQ(work_receipt.work_kind, VCS_ZCODE_WORK_TEST);
        ASSERT_EQ(work_receipt.status, VCS_ZCODE_WORK_PASS);
        zcl_command_reply_free(&test_reply);

        /* The same immutable candidate also executes the policy's exact
         * deterministic seed range in the fixed fuzz sandbox. */
        json_set_str((struct json_value *)json_get(&input, "action_kind"),
                     VCS_BUILD_ACTION_KIND_FUZZ_V1);
        struct zcl_command_reply fuzz_reply;
        zcl_command_reply_init(&fuzz_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &fuzz_reply);
        ASSERT_EQ(fuzz_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&fuzz_reply.data, "task_root")),
                      task_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &fuzz_reply.data, "candidate_root")), candidate_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &fuzz_reply.data, "action_kind")),
                      VCS_BUILD_ACTION_KIND_FUZZ_V1);
        const char *local_fuzz_action_id = json_get_str(json_get(
            &fuzz_reply.data, "action_id"));
        ASSERT(zd_str_differs(local_fuzz_action_id, action_id));
        ASSERT(zd_str_differs(local_fuzz_action_id, test_action_id_saved));
        char local_fuzz_action_id_saved[65];
        (void)snprintf(local_fuzz_action_id_saved,
                       sizeof(local_fuzz_action_id_saved), "%s",
                       local_fuzz_action_id);
        struct db_build_action local_fuzz_action;
        ASSERT(db_build_action_find(&ndb, local_fuzz_action_id,
                                    &local_fuzz_action));
        uint8_t fuzz_lease_root[32]; char fuzz_lease_hex[65];
        zd_root(fuzz_lease_root, 62);
        zcl_hex_encode(fuzz_lease_root, 32, fuzz_lease_hex);
        claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, fuzz_lease_hex,
                                  now, 300, &local_fuzz_action, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt local_fuzz_receipt;
        struct zcl_result executed_fuzz = build_fabric_worker_execute(
            &ndb, workspace, workspace, local_fuzz_action_id, fuzz_lease_hex,
            worker_secret, worker_key, &local_fuzz_receipt, NULL, NULL);
        ASSERT_RESULT_OK(executed_fuzz);
        uint8_t local_fuzz_receipt_root[32];
        ASSERT(zcl_hex_decode_lower(local_fuzz_receipt.work_receipt_sha3,
                                    local_fuzz_receipt_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
            workspace, local_fuzz_receipt_root, &receipt_wire,
            &receipt_wire_len), 0);
        ASSERT_EQ(vcs_zcode_work_receipt_parse(
            receipt_wire, receipt_wire_len, &work_receipt),
            VCS_ZCODE_DEV_OK);
        free(receipt_wire); receipt_wire = NULL;
        ASSERT_EQ(work_receipt.work_kind, VCS_ZCODE_WORK_FUZZ);
        ASSERT_EQ(work_receipt.status, VCS_ZCODE_WORK_PASS);
        zcl_command_reply_free(&fuzz_reply);

        /* A target-found defect is durable FAIL evidence, not a sandbox
         * transport error and never a false passing proof. */
        json_set_str((struct json_value *)json_get(
                         &input, "fixed_input_path"), candidate_false);
        struct zcl_command_reply fuzz_fail_reply;
        zcl_command_reply_init(&fuzz_fail_reply, "zcl.zcode_improve.v1");
        zcl_native_handle_zcode_improve(&request, &fuzz_fail_reply);
        ASSERT_EQ(fuzz_fail_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *fuzz_fail_action_id = json_get_str(json_get(
            &fuzz_fail_reply.data, "action_id"));
        ASSERT(zd_str_differs(fuzz_fail_action_id,
                              local_fuzz_action_id_saved));
        struct db_build_action fuzz_fail_action;
        ASSERT(db_build_action_find(&ndb, fuzz_fail_action_id,
                                    &fuzz_fail_action));
        uint8_t fail_lease_root[32]; char fail_lease_hex[65];
        zd_root(fail_lease_root, 63);
        zcl_hex_encode(fail_lease_root, 32, fail_lease_hex);
        claimed = false;
        ASSERT(build_fabric_claim(&ndb, worker.worker_id, fail_lease_hex,
                                  now, 300, &fuzz_fail_action, &claimed).ok);
        ASSERT(claimed);
        struct db_build_receipt fuzz_fail_receipt;
        struct zcl_result executed_fuzz_fail = build_fabric_worker_execute(
            &ndb, workspace, workspace, fuzz_fail_action_id, fail_lease_hex,
            worker_secret, worker_key, &fuzz_fail_receipt, NULL, NULL);
        ASSERT_RESULT_OK(executed_fuzz_fail);
#if defined(__APPLE__)
        /* Relocated Apple platform utilities that return failure are killed
         * by the kernel under Seatbelt; the closed receipt represents a
         * signaled target as 255.  The durable outcome below remains FAIL. */
        ASSERT_EQ(fuzz_fail_receipt.exit_status, 255);
#else
        ASSERT_EQ(fuzz_fail_receipt.exit_status, 1);
#endif
        ASSERT(db_build_action_find(&ndb, fuzz_fail_action_id,
                                    &fuzz_fail_action));
        ASSERT_STR_EQ(fuzz_fail_action.state, "VERIFYING");
        ASSERT(build_fabric_receipt_admit(
            &ndb, workspace, fuzz_fail_receipt.receipt_id, now + 1).ok);
        ASSERT(db_build_action_find(&ndb, fuzz_fail_action_id,
                                    &fuzz_fail_action));
        ASSERT_STR_EQ(fuzz_fail_action.state, "FAILED");
        ASSERT(zcl_hex_decode_lower(fuzz_fail_receipt.work_receipt_sha3,
                                    local_fuzz_receipt_root, 32));
        ASSERT_EQ(vcs_object_load_raw(
            workspace, local_fuzz_receipt_root, &receipt_wire,
            &receipt_wire_len), 0);
        ASSERT_EQ(vcs_zcode_work_receipt_parse(
            receipt_wire, receipt_wire_len, &work_receipt),
            VCS_ZCODE_DEV_OK);
        free(receipt_wire); receipt_wire = NULL;
        ASSERT_EQ(work_receipt.work_kind, VCS_ZCODE_WORK_FUZZ);
        ASSERT_EQ(work_receipt.status, VCS_ZCODE_WORK_FAIL);
        zcl_command_reply_free(&fuzz_fail_reply);

        struct vcs_zcode_work_request_v1 remote_request = {
            .request_id = 991,
            .work_kind = VCS_ZCODE_WORK_BUILD,
            .target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3,
            .max_cpu_seconds = 60,
            .max_memory_bytes = UINT64_C(512) * 1024u * 1024u,
            .max_output_bytes = UINT64_C(64) * 1024u * 1024u,
            .deadline_unix = expires - 1,
        };
        ASSERT(zcl_hex_decode_lower(task_hex, remote_request.task_root, 32));
        ASSERT(zcl_hex_decode_lower(candidate_hex,
                                    remote_request.candidate_root, 32));
        ASSERT(zcl_hex_decode_lower(action_id,
                                    remote_request.action_root, 32));
        ASSERT(zcl_hex_decode_lower(action.input_root_sha3,
                                    remote_request.input_root, 32));
        zd_root(remote_request.context_root, 92);
        memcpy(remote_request.proof_policy_root, task.proof_policy_root, 32);
        memcpy(remote_request.toolchain_capsule_root,
               task.toolchain_capsule_root, 32);
        uint8_t requester_seed[32], requester_secret[32], requester_key[32];
        zd_root(requester_seed, 93);
        ed25519_keypair(requester_key, requester_secret, requester_seed);
        ASSERT(vcs_zcode_work_request_seal(
            &remote_request, requester_secret, requester_key));
        struct vcs_zcode_work_result_v1 remote_result;
        zd_swarm_result(&remote_result, &remote_request, 94, 95);
        memcpy(remote_result.output_root, compile_output_root, 32);
        memcpy(remote_result.receipt.output_root, compile_output_root, 32);
        ASSERT(zcl_hex_decode_lower(receipt.observation_sha3,
                                    remote_result.receipt.evidence_root, 32));
        remote_result.receipt.started_unix = zd_started_before(now);
        remote_result.receipt.finished_unix = now;
        uint8_t remote_seed[32], remote_secret[32], remote_key[32];
        zd_root(remote_seed, 95);
        ed25519_keypair(remote_key, remote_secret, remote_seed);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(
            &remote_result.receipt, remote_secret, remote_key),
            VCS_ZCODE_DEV_OK);
        struct vcs_zcode_work_result_v1 mismatched_remote = remote_result;
        mismatched_remote.receipt.evidence_root[0] ^= 1u;
        uint8_t mismatched_seed[32], mismatched_secret[32], mismatched_key[32];
        zd_root(mismatched_seed, 99);
        ed25519_keypair(mismatched_key, mismatched_secret, mismatched_seed);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(
            &mismatched_remote.receipt, mismatched_secret, mismatched_key),
            VCS_ZCODE_DEV_OK);
        char mismatched_observed_id[65];
        ASSERT(build_fabric_receipt_observe_remote(
            &ndb, workspace, &remote_request, &mismatched_remote, now,
            mismatched_observed_id).ok);
        struct db_build_receipt mismatched_observed;
        ASSERT(db_build_receipt_find(
            &ndb, mismatched_observed_id, &mismatched_observed));
        struct db_build_worker mismatched_worker;
        ASSERT(db_build_worker_find(
            &ndb, mismatched_observed.worker_id, &mismatched_worker));
        ASSERT(!mismatched_worker.approved);
        struct build_fabric_shadow_match mismatched_shadow = {0};
        ASSERT(!build_fabric_clean_shadow_compare(
            &ndb, workspace, receipt.receipt_id, mismatched_observed_id,
            &mismatched_shadow).ok);
        ASSERT_STR_EQ(mismatched_shadow.first_bad_invariant,
                      "physical-observation-root-mismatch");
        struct build_fabric_proof_evaluation mismatched_evaluation = {0};
        ASSERT(build_fabric_proof_evaluate(
            &ndb, workspace, action_id,
            (int64_t)platform_time_wall_unix(),
            &mismatched_evaluation).ok);
        ASSERT(!mismatched_evaluation.local_reproduced);
        ASSERT(build_fabric_worker_approve(&ndb, &mismatched_worker, now).ok);
        struct zcl_result approved_missing = build_fabric_proof_evaluate_readonly(
            &ndb, workspace, action_id, (int64_t)platform_time_wall_unix(),
            &mismatched_evaluation);
        bool bad_worker_revoked = build_fabric_worker_revoke(
            &ndb, mismatched_worker.worker_id, now).ok;
        ASSERT(bad_worker_revoked);
        ASSERT(!approved_missing.ok);
        ASSERT_STR_EQ(approved_missing.message, "physical observation is absent from CAS");
        struct vcs_zcode_work_request_v1 wrong_kind_request = remote_request;
        wrong_kind_request.work_kind = VCS_ZCODE_WORK_TEST;
        ASSERT(vcs_zcode_work_request_seal(
            &wrong_kind_request, requester_secret, requester_key));
        struct vcs_zcode_work_result_v1 wrong_kind_result;
        zd_swarm_result(&wrong_kind_result, &wrong_kind_request, 97, 98);
        char refused_id[65];
        ASSERT(!build_fabric_receipt_observe_remote(
            &ndb, workspace, &wrong_kind_request, &wrong_kind_result, now,
            refused_id).ok);
        char observed_id[65];
        ASSERT(build_fabric_receipt_observe_remote(
            &ndb, workspace, &remote_request, &remote_result, now,
            observed_id).ok);
        struct db_build_receipt observed;
        ASSERT(db_build_receipt_find(&ndb, observed_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "REMOTE_OBSERVED");
        ASSERT_STR_EQ(observed.work_receipt_sha3, observed_id);
        ASSERT(!build_fabric_receipt_accept(&ndb, &observed, now).ok);
        struct db_build_worker remote_worker;
        ASSERT(db_build_worker_find(&ndb, observed.worker_id,
                                    &remote_worker));
        ASSERT(!remote_worker.approved);
        ASSERT(build_fabric_worker_approve(&ndb, &remote_worker, now).ok);
        struct vcs_zcode_work_result_v1 second_remote = remote_result;
        uint8_t second_seed[32], second_secret[32], second_key[32];
        zd_root(second_seed, 96);
        ed25519_keypair(second_key, second_secret, second_seed);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(
            &second_remote.receipt, second_secret, second_key),
            VCS_ZCODE_DEV_OK);
        char second_observed_id[65];
        ASSERT(build_fabric_receipt_observe_remote(
            &ndb, workspace, &remote_request, &second_remote, now,
            second_observed_id).ok);
        struct db_build_receipt second_observed;
        ASSERT(db_build_receipt_find(&ndb, second_observed_id,
                                     &second_observed));
        struct db_build_worker second_worker;
        ASSERT(db_build_worker_find(&ndb, second_observed.worker_id,
                                    &second_worker));
        ASSERT(build_fabric_worker_approve(&ndb, &second_worker, now).ok);
        struct build_fabric_proof_evaluation evaluation;
        int64_t evaluation_now = (int64_t)platform_time_wall_unix();
        ASSERT(build_fabric_proof_evaluate_readonly(
            &ndb, workspace, action_id, evaluation_now, &evaluation).ok);
        ASSERT(evaluation.local_reproduced);
        ASSERT(evaluation.quorum_satisfied);
        ASSERT(strlen(evaluation.proof_set_root_sha3) == 64);
        ASSERT(db_build_receipt_find(&ndb, observed_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "REMOTE_OBSERVED");
        ASSERT(db_build_receipt_find(&ndb, second_observed_id,
                                     &second_observed));
        ASSERT_STR_EQ(second_observed.trust_state, "REMOTE_OBSERVED");
        ASSERT(build_fabric_proof_evaluate(
            &ndb, workspace, action_id, evaluation_now, &evaluation).ok);
        ASSERT(evaluation.local_reproduced);
        ASSERT(evaluation.quorum_satisfied);
        ASSERT(evaluation.approved_distinct_signers >= 2);
        ASSERT(evaluation.compile_satisfied);
        ASSERT(!evaluation.policy_satisfied);
        ASSERT(strlen(evaluation.proof_set_root_sha3) == 64);
        ASSERT(db_build_receipt_find(&ndb, observed_id, &observed));
        ASSERT_STR_EQ(observed.trust_state, "LOCAL_REPRODUCED");
        ASSERT(db_build_receipt_find(
            &ndb, mismatched_observed_id, &mismatched_observed));
        ASSERT_STR_EQ(mismatched_observed.trust_state, "REMOTE_OBSERVED");

        struct db_build_job job;
        ASSERT(db_build_job_find(&ndb, action.job_id, &job));
        struct db_build_action test_action, fuzz_action, review_action;
        ASSERT(zd_kind_action(
            &ndb, &job, &action, VCS_BUILD_ACTION_KIND_TEST_V1, 1,
            task.acceptance_tests_root, &test_action));
        uint8_t test_output[32]; zd_root(test_output, 120);
        char test_receipt_a[65], test_receipt_b[65];
        ASSERT(zd_observe_kind(
            &ndb, workspace, &task, &test_action, VCS_ZCODE_WORK_TEST,
            test_output, 121, now, test_receipt_a));
        ASSERT(zd_observe_kind(
            &ndb, workspace, &task, &test_action, VCS_ZCODE_WORK_TEST,
            test_output, 122, now, test_receipt_b));
        ASSERT(zd_kind_action(
            &ndb, &job, &action, VCS_BUILD_ACTION_KIND_FUZZ_V1, 2,
            task.acceptance_tests_root, &fuzz_action));
        uint8_t fuzz_output[32]; zd_root(fuzz_output, 123);
        char fuzz_receipt[65];
        ASSERT(zd_observe_kind(
            &ndb, workspace, &task, &fuzz_action, VCS_ZCODE_WORK_FUZZ,
            fuzz_output, 124, now, fuzz_receipt));
        struct build_fabric_proof_evaluation before_review;
        ASSERT(build_fabric_proof_evaluate(
            &ndb, workspace, action_id, evaluation_now,
            &before_review).ok);
        ASSERT(before_review.test_satisfied);
        ASSERT(before_review.fuzz_satisfied);
        ASSERT(!before_review.review_satisfied);
        ASSERT(!before_review.policy_satisfied);
        uint8_t review_seed[32], review_secret[32], review_key[32];
        zd_root(review_seed, 125);
        ed25519_keypair(review_key, review_secret, review_seed);
        struct vcs_zcode_review_v1 review = {
            .schema_version = VCS_ZCODE_DEV_VERSION,
            .verdict = VCS_ZCODE_REVIEW_APPROVE,
            .sequence = 1,
            .created_unix = now,
        };
        ASSERT(zcl_hex_decode_lower(task_hex, review.task_root, 32));
        ASSERT(zcl_hex_decode_lower(candidate_hex,
                                    review.candidate_root, 32));
        memcpy(review.proof_policy_root, task.proof_policy_root, 32);
        ASSERT(zcl_hex_decode_lower(before_review.proof_set_root_sha3,
                                    review.proof_set_root, 32));
        static const uint8_t findings[] = "reviewed: no findings";
        sha3_256(findings, sizeof(findings) - 1u, review.findings_root);
        ASSERT(vcs_object_put_addressed(
            workspace, review.findings_root, findings,
            sizeof(findings) - 1u));
        memcpy(review.reviewer_pubkey, review_key, 32);
        uint8_t review_wire[VCS_ZCODE_REVIEW_WIRE_BYTES], review_root[32];
        ASSERT_EQ(vcs_zcode_review_serialize(&review, review_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_review_root(&review, review_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(
            workspace, review_root, review_wire, sizeof(review_wire)));
        ASSERT(zd_kind_action(
            &ndb, &job, &action, VCS_BUILD_ACTION_KIND_REVIEW_V1, 3,
            candidate_root, &review_action));
        char review_receipt[65];
        ASSERT(zd_observe_kind(
            &ndb, workspace, &task, &review_action, VCS_ZCODE_WORK_REVIEW,
            review_root, 125, now, review_receipt));
        struct build_fabric_proof_evaluation complete;
        ASSERT(build_fabric_proof_evaluate(
            &ndb, workspace, action_id, evaluation_now, &complete).ok);
        zd_note_proof_counts(&complete);
        ASSERT_EQ(complete.compile_receipts, 3);
        ASSERT_EQ(complete.test_receipts, 3);
        ASSERT_EQ(complete.fuzz_receipts, 2);
        ASSERT_EQ(complete.review_receipts, 1);
        ASSERT(complete.compile_satisfied);
        ASSERT(complete.test_satisfied);
        ASSERT(complete.fuzz_satisfied);
        ASSERT(complete.review_satisfied);
        ASSERT(complete.release_identity_satisfied);
        ASSERT(complete.policy_satisfied);
        node_db_close(&ndb);

        struct json_value accept_input;
        json_init(&accept_input); json_set_object(&accept_input);
        (void)json_push_kv_str(&accept_input, "workspace", workspace);
        (void)json_push_kv_str(&accept_input, "datadir", workspace);
        (void)json_push_kv_str(&accept_input, "action_id", action_id);
        (void)json_push_kv_str(&accept_input, "lane", "CANDIDATE");
        struct zcl_command_request accept_request = { .input = &accept_input };
        struct zcl_command_reply accept_reply;
        zcl_command_reply_init(&accept_reply, "zcl.zcode_accept.v1");
        zcl_native_handle_zcode_accept(&accept_request, &accept_reply);
        ASSERT_EQ(accept_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&accept_reply.data, "lane")),
                      "CANDIDATE");
        ASSERT(strlen(json_get_str(json_get(
            &accept_reply.data, "lane_receipt_root"))) == 64);
        ASSERT(strlen(json_get_str(json_get(
            &accept_reply.data, "proof_set_root"))) == 64);

        struct json_value lane_input;
        json_init(&lane_input); json_set_object(&lane_input);
        (void)json_push_kv_str(&lane_input, "workspace", workspace);
        (void)json_push_kv_str(&lane_input, "datadir", workspace);
        (void)json_push_kv_str(&lane_input, "source_root",
                               candidate_source_saved);
        struct zcl_command_request lane_request = { .input = &lane_input };
        struct zcl_command_reply lane_reply;
        zcl_command_reply_init(&lane_reply, "zcl.zcode_lane.v1");
        zcl_native_handle_zcode_lane(&lane_request, &lane_reply);
        ASSERT_EQ(lane_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&lane_reply.data, "lane")),
                      "CANDIDATE");
        ASSERT_STR_EQ(json_get_str(json_get(&lane_reply.data, "authority")),
                      "SIGNED_CAS_RECEIPT");

        /* Accepted-lane publication is plan -> offline detached signature
         * -> seal -> commit. The planning surface never receives a secret
         * and does not create the package store. */
        uint8_t publish_secret[32] = {0};
        publish_secret[31] = 7;
        secp256k1_context *publish_ctx = secp256k1_context_create(
            SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        ASSERT(publish_ctx != NULL);
        uint8_t publish_pubkey[33];
        ASSERT(zd_secp_pubkey(publish_ctx, publish_secret,
                              publish_pubkey));
        char publish_pubkey_hex[67];
        zcl_hex_encode(publish_pubkey, sizeof(publish_pubkey),
                       publish_pubkey_hex);
        const char *accepted_receipt = json_get_str(json_get(
            &accept_reply.data, "lane_receipt_root"));
        ASSERT(zd_is_hex64(accepted_receipt));
        char accepted_receipt_saved[65];
        (void)snprintf(accepted_receipt_saved,
                       sizeof(accepted_receipt_saved), "%s",
                       accepted_receipt);
        uint8_t accepted_source_root[32], accepted_lane_root[32];
        ASSERT(zcl_hex_decode_lower(candidate_source_saved,
                                    accepted_source_root, 32));
        ASSERT(zd_seed_offline_vendor_inputs(workspace));
        ASSERT(zcl_hex_decode_lower(accepted_receipt_saved,
                                    accepted_lane_root, 32));
        struct vcs_package_mapping_metrics cold_mapping, warm_mapping;
        uint8_t package_mapping_root[32], warm_package_mapping_root[32];
        ASSERT(vcs_package_mapping_set_build(
            workspace, accepted_source_root, accepted_lane_root,
            &cold_mapping, package_mapping_root));
        ASSERT(cold_mapping.bytes_scanned > 0);
        ASSERT(cold_mapping.new_chunks > 0);
        ASSERT_EQ(cold_mapping.reused_chunks, 0u);
        ASSERT(vcs_package_mapping_set_build(
            workspace, accepted_source_root, accepted_lane_root,
            &warm_mapping, warm_package_mapping_root));
        ASSERT_EQ(warm_mapping.bytes_scanned, 0u);
        ASSERT_EQ(warm_mapping.new_chunks, 0u);
        ASSERT_EQ(warm_mapping.reused_chunks, cold_mapping.new_chunks);
        ASSERT(memcmp(package_mapping_root,
                      warm_package_mapping_root, 32) == 0);
        char package_mapping_hex[65];
        zcl_hex_encode(package_mapping_root, 32, package_mapping_hex);
        char publication_seed[256];
        zd_improve_tmpdir(publication_seed, sizeof(publication_seed),
                         "zcode_dev", "publication_seed");
        ASSERT_EQ(vcs_tree_materialize(
                      workspace, accepted_source_root, publication_seed,
                      VCS_PACKAGE_MAX_TOTAL_BYTES, 0), VCS_OK);
        struct vcs_devloop_verdict publication_verdict = {
            .verdict_status = 0,
            .phase = "verify",
            .elapsed_ms = 17,
            .proof_complete = true,
            .proof_scope = "source_wide_compile_tests_lint_fast",
            .source_identity_hex = sha256_saved,
            .source_cas_hex = candidate_source_saved,
        };
        struct vcs_devloop_anchor_result publication_anchor;
        vcs_devloop_anchor_cycle(publication_seed, &publication_verdict,
                                 &publication_anchor);
        ASSERT_EQ(publication_anchor.status, VCS_DEVLOOP_ANCHOR_OK);
        ASSERT_EQ(publication_anchor.publication_status,
                  VCS_DEVLOOP_PUBLICATION_QUEUED);
        struct vcs_devloop_publication_job publication_job;
        ASSERT(vcs_devloop_publication_job_load(
            publication_seed, publication_anchor.publication_job_root,
            &publication_job));
        ASSERT(memcmp(publication_job.source_tree_root,
                      accepted_source_root, 32) == 0);
        ASSERT(zd_copy_tagged_object(
            publication_seed, workspace, publication_anchor.commit_id,
            VCS_TAG_COMMIT));
        ASSERT(zd_copy_tagged_object(
            publication_seed, workspace,
            publication_anchor.proof_receipt_root, VCS_TAG_DEV_PROOF));
        ASSERT(zd_copy_tagged_object(
            publication_seed, workspace,
            publication_anchor.publication_job_root,
            VCS_TAG_PUBLICATION_JOB));
        bool publication_reused = true;
        ASSERT(vcs_devloop_publication_job_requeue(
            workspace, publication_anchor.publication_job_root,
            &publication_reused));
        ASSERT(!publication_reused);
        uint8_t publication_progress[32];
        ASSERT(vcs_devloop_publication_advance_waiting_acceptance(
            workspace, publication_anchor.publication_job_root,
            publication_progress, &publication_reused));
        ASSERT(!publication_reused);
        ASSERT(!vcs_devloop_publication_advance_proven_work(
            workspace, publication_anchor.publication_job_root,
            accepted_lane_root, (int64_t)platform_time_wall_unix(),
            publication_progress,
            &publication_reused));
        char publication_job_hex[65];
        zcl_hex_encode(publication_anchor.publication_job_root, 32,
                       publication_job_hex);
        char publication_store[512];
        zd_improve_tmpdir(publication_store, sizeof(publication_store),
                         "zcode_dev", "accepted-publication-store");
        char zcode_store_path[4352];
        (void)snprintf(zcode_store_path, sizeof(zcode_store_path),
                       "%s/zcode", publication_store);
        struct vcs_package_index *pre_publish_index =
            vcs_package_index_build(zcode_store_path);
        ASSERT(pre_publish_index != NULL);
        ASSERT_EQ(vcs_package_index_count(pre_publish_index), 0);
        vcs_package_index_free(pre_publish_index);

        struct json_value publish_plan_input;
        json_init(&publish_plan_input);
        json_set_object(&publish_plan_input);
        (void)json_push_kv_str(&publish_plan_input, "workspace", workspace);
        (void)json_push_kv_str(&publish_plan_input, "datadir",
                               publication_store);
        (void)json_push_kv_str(&publish_plan_input,
                               "acceptance_datadir", workspace);
        (void)json_push_kv_str(&publish_plan_input, "source_root",
                               candidate_source_saved);
        (void)json_push_kv_str(&publish_plan_input, "publisher_pubkey",
                               publish_pubkey_hex);
        (void)json_push_kv_str(&publish_plan_input, "task_root", task_hex);
        (void)json_push_kv_str(&publish_plan_input, "lane_receipt_root",
                               roots[9]);
        (void)json_push_kv_str(&publish_plan_input,
                               "package_mapping_root",
                               package_mapping_hex);
        (void)json_push_kv_str(&publish_plan_input,
                               "publication_job_root",
                               publication_job_hex);
        struct zcl_command_request publish_plan_request = {
            .input = &publish_plan_input,
        };
        struct zcl_command_reply stale_publish_plan;
        zcl_command_reply_init(&stale_publish_plan,
                               "zcl.zcode_publish_plan.v1");
        zcl_native_handle_zcode_publish_plan(&publish_plan_request,
                                             &stale_publish_plan);
        ASSERT_EQ(stale_publish_plan.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(stale_publish_plan.error.code,
                      "LANE_NOT_ACCEPTED");
        zcl_command_reply_free(&stale_publish_plan);

        ASSERT(node_db_open(&ndb, db_path));
        struct db_build_worker proven_worker;
        uint8_t proven_secret[32], proven_key[32];
        ASSERT(build_fabric_worker_identity_load(
            workspace, &proven_worker, proven_secret, proven_key).ok);
        struct zcode_lane_status proven_status;
        int64_t proven_now = (int64_t)platform_time_wall_unix();
        ASSERT(zd_lane_rollback(&ndb, workspace, candidate_source_saved, action_id,
            proven_now, proven_secret, proven_key));
#ifndef _WIN32
        ASSERT(zd_lane_commit_generation(&ndb, workspace, candidate_source_saved,
            action_id, proven_now, proven_secret, proven_key));
#endif
        ASSERT(zd_lane_replay_race(&ndb, db_path, workspace, action_id,
            proven_now, proven_secret, proven_key, &proven_status));
        struct zcode_lane_status replay = proven_status;
        ASSERT(!zcode_lane_advance(&ndb, workspace, action_id,
            VCS_ZCODE_LANE_PROVEN, proven_status.created_at - 1,
            proven_secret, proven_key, &replay).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&replay, sizeof(replay)));
        ASSERT(zd_projection_snapshot(&ndb, db_path, workspace, &proven_status));
        ASSERT(zd_lane_rebuild(&ndb, workspace, &proven_status));
        ASSERT(zd_publication_binding_readonly(&ndb, workspace, action_id, &proven_status,
                                      proven_secret, proven_key));
        uint8_t persisted_publication_root[32], persisted_attachment_root[32];
        ASSERT(zd_publication_binding_persist(&ndb, workspace, action_id,
            &proven_status, proven_secret, proven_key,
            persisted_publication_root));
        ASSERT(zd_publication_attachment_persist(&ndb, workspace, action_id,
            &proven_status, proven_secret, proven_key,
            persisted_publication_root, persisted_attachment_root));
        memset(proven_secret, 0, sizeof(proven_secret));
        node_db_close(&ndb);
        struct vcs_zcode_publication_v1 restarted_intent;
        uint8_t expected_candidate_root[32];
        ASSERT(vcs_zcode_publication_load_verified(workspace,
            persisted_publication_root, proven_key, &restarted_intent));
        struct vcs_zcode_publication_attachment_v1 restarted_attachment;
        ASSERT(vcs_zcode_publication_attachment_load_verified(workspace,
            persisted_attachment_root, proven_key, &restarted_attachment));
        ASSERT(memcmp(restarted_attachment.publication_root,
                      persisted_publication_root, 32) == 0);
        ASSERT(zcl_hex_decode_lower(proven_status.candidate_root_sha3,
                                    expected_candidate_root, 32));
        ASSERT(memcmp(restarted_intent.candidate_root,
                      expected_candidate_root, 32) == 0);
        (void)snprintf(accepted_receipt_saved,
                       sizeof(accepted_receipt_saved), "%s",
                       proven_status.receipt_root_sha3);
        ASSERT(zcl_hex_decode_lower(accepted_receipt_saved,
                                    accepted_lane_root, 32));
        ASSERT(vcs_package_mapping_set_build(
            workspace, accepted_source_root, accepted_lane_root,
            &cold_mapping, package_mapping_root));
        zcl_hex_encode(package_mapping_root, 32, package_mapping_hex);
        publication_reused = true;
        ASSERT(vcs_devloop_publication_advance_proven_work(
            workspace, publication_anchor.publication_job_root,
            accepted_lane_root, (int64_t)platform_time_wall_unix(),
            publication_progress, &publication_reused));
        ASSERT(!publication_reused);
        ASSERT(vcs_devloop_publication_advance_package_mapping(
            workspace, publication_anchor.publication_job_root,
            package_mapping_root, cold_mapping.bytes_scanned,
            cold_mapping.new_chunks, cold_mapping.reused_chunks,
            publication_progress, &publication_reused));
        json_set_str((struct json_value *)json_get(
                         &publish_plan_input, "package_mapping_root"),
                     package_mapping_hex);
        struct zcl_command_reply stale_binding_plan;
        zcl_command_reply_init(&stale_binding_plan,
                               "zcl.zcode_publish_plan.v1");
        zcl_native_handle_zcode_publish_plan(&publish_plan_request,
                                             &stale_binding_plan);
        ASSERT_EQ(stale_binding_plan.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(stale_binding_plan.error.code,
                      "CLAIMED_BINDING_MISMATCH");
        zcl_command_reply_free(&stale_binding_plan);
        json_set_str((struct json_value *)json_get(
                         &publish_plan_input, "lane_receipt_root"),
                     accepted_receipt_saved);

        struct zcl_command_reply publish_plan_reply;
        zcl_command_reply_init(&publish_plan_reply,
                               "zcl.zcode_publish_plan.v1");
        zcl_native_handle_zcode_publish_plan(&publish_plan_request,
                                             &publish_plan_reply);
        ASSERT_EQ(publish_plan_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&publish_plan_reply.data,
                                      "read_only")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "signature_status")),
                      "unsigned");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "package_name")),
                      "fixture/accepted");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "package_version")),
                      "1.0.0");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "package_license")),
                      "Apache-2.0");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "package_facts")),
                      "exact_accepted_source");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "lane")),
                      "PROVEN");
        ASSERT_EQ(json_get_int(json_get(
                      &publish_plan_reply.data, "bytes_scanned")), 0);
        ASSERT_EQ(json_get_int(json_get(
                      &publish_plan_reply.data, "new_chunks")), 0);
        ASSERT_EQ((uint32_t)json_get_int(json_get(
                      &publish_plan_reply.data, "reused_chunks")),
                  cold_mapping.reused_chunks);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data,
                          "package_mapping_root")),
                      package_mapping_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data,
                          "publication_job_root")),
                      publication_job_hex);
        (void)json_push_kv_str(&publish_plan_input, "license", "MIT");
        struct zcl_command_reply conflicting_facts_reply;
        zcl_command_reply_init(&conflicting_facts_reply,
                               "zcl.zcode_publish_plan.v1");
        zcl_native_handle_zcode_publish_plan(&publish_plan_request,
                                             &conflicting_facts_reply);
        ASSERT_EQ(conflicting_facts_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(conflicting_facts_reply.error.code,
                      "PACKAGE_FACTS_MISMATCH");
        zcl_command_reply_free(&conflicting_facts_reply);
        json_set_str((struct json_value *)json_get(
                         &publish_plan_input, "license"), "");
        pre_publish_index = vcs_package_index_build(zcode_store_path);
        ASSERT(pre_publish_index != NULL);
        ASSERT_EQ(vcs_package_index_count(pre_publish_index), 0);
        vcs_package_index_free(pre_publish_index);
        const char *release_body_hex = json_get_str(json_get(
            &publish_plan_reply.data, "release_body_hex"));
        const char *signing_digest_hex = json_get_str(json_get(
            &publish_plan_reply.data, "release_signing_digest"));
        const char *planned_package_hex = json_get_str(json_get(
            &publish_plan_reply.data, "package_root"));
        const char *planned_recipe_hex = json_get_str(json_get(
            &publish_plan_reply.data, "recipe_root"));
        ASSERT(release_body_hex);
        ASSERT(signing_digest_hex);
        ASSERT(planned_package_hex);
        ASSERT(planned_recipe_hex);
        ASSERT(zd_is_hex64(signing_digest_hex));
        ASSERT(zd_is_hex64(planned_package_hex));
        char release_body_saved[2 * VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES + 1u];
        char planned_package_saved[65], planned_recipe_saved[65];
        ASSERT(strlen(release_body_hex) < sizeof(release_body_saved));
        (void)snprintf(release_body_saved, sizeof(release_body_saved), "%s",
                       release_body_hex);
        (void)snprintf(planned_package_saved,
                       sizeof(planned_package_saved), "%s",
                       planned_package_hex);
        (void)snprintf(planned_recipe_saved,
                       sizeof(planned_recipe_saved), "%s",
                       planned_recipe_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_plan_reply.data, "source_transport")),
                      "vcs_source_bundle.v2");
        ASSERT_EQ(json_get_int(json_get(
                      &publish_plan_reply.data, "source_files")), 6);
        ASSERT(json_get_int(json_get(
                   &publish_plan_reply.data, "source_bundle_bytes")) > 0);
        ASSERT(json_get_int(json_get(
                   &publish_plan_reply.data, "source_shards")) > 0);
        ASSERT_EQ(json_get_int(json_get(
                      &publish_plan_reply.data, "offline_input_files")), 5);
        int64_t planned_carrier_files = json_get_int(json_get(
            &publish_plan_reply.data, "carrier_files"));
        ASSERT(planned_carrier_files > 9);
        uint8_t signing_digest[32], publish_signature[64];
        ASSERT(zcl_hex_decode_lower(signing_digest_hex,
                                    signing_digest, 32));
        ASSERT(zd_secp_signature(publish_ctx, publish_secret,
                                 signing_digest, publish_signature));
        memset(publish_secret, 0, sizeof(publish_secret));
        char publish_signature_hex[129];
        zcl_hex_encode(publish_signature, sizeof(publish_signature),
                       publish_signature_hex);

        struct json_value seal_input;
        json_init(&seal_input);
        json_set_object(&seal_input);
        (void)json_push_kv_str(&seal_input, "release_body_hex",
                               release_body_saved);
        (void)json_push_kv_str(&seal_input, "signature_hex",
                               publish_signature_hex);
        struct zcl_command_request seal_request = { .input = &seal_input };
        struct zcl_command_reply seal_reply;
        zcl_command_reply_init(&seal_reply,
                               "zcl.zcode_package_dev_seal.v1");
        zcl_native_handle_zcode_package_dev_seal(&seal_request,
                                                 &seal_reply);
        ASSERT_EQ(seal_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const char *sealed_release = json_get_str(json_get(
            &seal_reply.data, "release_hex"));
        ASSERT(sealed_release != NULL);
        char sealed_release_saved[
            2 * VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES + 1u];
        ASSERT(strlen(sealed_release) < sizeof(sealed_release_saved));
        (void)snprintf(sealed_release_saved,
                       sizeof(sealed_release_saved), "%s", sealed_release);

        struct json_value publish_commit_input;
        json_init(&publish_commit_input);
        json_set_object(&publish_commit_input);
        (void)json_push_kv_str(&publish_commit_input, "workspace", workspace);
        (void)json_push_kv_str(&publish_commit_input, "datadir",
                               publication_store);
        (void)json_push_kv_str(&publish_commit_input,
                               "acceptance_datadir", workspace);
        (void)json_push_kv_str(&publish_commit_input, "source_root",
                               candidate_source_saved);
        (void)json_push_kv_str(&publish_commit_input, "release_hex",
                               sealed_release_saved);
        (void)json_push_kv_str(&publish_commit_input, "task_root", task_hex);
        (void)json_push_kv_str(&publish_commit_input,
                               "lane_receipt_root",
                               accepted_receipt_saved);
        (void)json_push_kv_str(&publish_commit_input,
                               "package_mapping_root",
                               package_mapping_hex);
        (void)json_push_kv_str(&publish_commit_input,
                               "publication_job_root",
                               publication_job_hex);
        (void)json_push_kv_int(&publish_commit_input, "day", 20000);
        struct zcl_command_request publish_commit_request = {
            .input = &publish_commit_input,
        };
        struct json_value *release_value = (struct json_value *)json_get(
            &publish_commit_input, "release_hex");
        size_t sealed_len = strlen(sealed_release_saved);
        char last = sealed_release_saved[sealed_len - 1u];
        sealed_release_saved[sealed_len - 1u] = zd_flip_digit(last);
        json_set_str(release_value, sealed_release_saved);
        struct zcl_command_reply bad_publish_reply;
        zcl_command_reply_init(&bad_publish_reply,
                               "zcl.zcode_publish_commit.v1");
        zcl_native_handle_zcode_publish_commit(&publish_commit_request,
                                               &bad_publish_reply);
        ASSERT_EQ(bad_publish_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(bad_publish_reply.error.code,
                      "SIGNED_RELEASE_INVALID");
        ASSERT(zd_no_accept_publish_stage(publication_store));
        zcl_command_reply_free(&bad_publish_reply);
        sealed_release_saved[sealed_len - 1u] = last;
        json_set_str(release_value, sealed_release_saved);

        struct zcl_command_reply publish_commit_reply;
        zcl_command_reply_init(&publish_commit_reply,
                               "zcl.zcode_publish_commit.v1");
        zcl_native_handle_zcode_publish_commit(&publish_commit_request,
                                               &publish_commit_reply);
        ASSERT_EQ(publish_commit_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_commit_reply.data, "result")),
                      "committed");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_commit_reply.data, "package_root")),
                      planned_package_saved);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_commit_reply.data, "authority")),
                      "SIGNED_LANE_RECEIPT_AND_RELEASE_ENVELOPE");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_commit_reply.data,
                          "publication_status")),
                      "RELEASE_PUBLISHED");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &publish_commit_reply.data,
                          "publication_job_root")),
                      publication_job_hex);
        ASSERT(!json_get_bool(json_get(
            &publish_commit_reply.data, "progress_reused")));
        struct vcs_devloop_publication_receipt release_progress;
        uint8_t release_progress_root[32];
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &release_progress, release_progress_root));
        ASSERT_EQ(release_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_RELEASE_PUBLISHED);
        const char *published_release_root = json_get_str(json_get(
            &publish_commit_reply.data, "release_root"));
        ASSERT(published_release_root != NULL);
        uint8_t published_release[32];
        ASSERT(zcl_hex_decode_lower(published_release_root,
                                    published_release, 32));
        ASSERT(memcmp(release_progress.artifact_root,
                      published_release, 32) == 0);
        ASSERT(zd_no_accept_publish_stage(publication_store));
        struct vcs_package_index *published_index =
            vcs_package_index_build(zcode_store_path);
        ASSERT(published_index != NULL);
        ASSERT_EQ(vcs_package_index_count(published_index), 1);
        const struct vcs_package_index_entry *published_entry =
            vcs_package_index_at(published_index, 0);
        ASSERT(published_entry != NULL);
        ASSERT_STR_EQ(published_entry->package_root_hex,
                      planned_package_saved);
        ASSERT_STR_EQ(published_entry->name, "fixture/accepted");
        ASSERT(published_entry->manifest_present);
        ASSERT(published_entry->license_present);
        ASSERT_EQ(published_entry->file_count,
                  (uint32_t)planned_carrier_files);
        vcs_package_index_free(published_index);

        uint8_t published_package_root[32];
        ASSERT(zcl_hex_decode_lower(
            planned_package_saved, published_package_root, 32));
        struct vcs_package_store *published_store = vcs_package_store_open(
            publication_store, UINT64_C(256) * 1024u * 1024u);
        ASSERT(published_store != NULL);
        uint8_t *published_manifest_wire = NULL;
        size_t published_manifest_wire_len = 0;
        struct vcs_package_manifest published_manifest;
        ASSERT_EQ(vcs_package_store_get_manifest_wire(
                      published_store, published_package_root,
                      &published_manifest_wire,
                      &published_manifest_wire_len),
                  VCS_PACKAGE_STORE_OK);
        ASSERT(vcs_package_manifest_parse(
            published_manifest_wire, published_manifest_wire_len,
            &published_manifest));
        bool authority_carried = zd_package_manifest_has_path(
            &published_manifest, VCS_SOURCE_PACKAGE_AUTHORITY_PATH);
        ASSERT(authority_carried);
        vcs_package_manifest_free(&published_manifest);
        free(published_manifest_wire);
        char carrier_workspace[512], carrier_destination[512];
        zd_improve_tmpdir(carrier_workspace, sizeof(carrier_workspace),
                         "zcode_dev", "published-carrier-workspace");
        zd_improve_tmpdir(carrier_destination, sizeof(carrier_destination),
                         "zcode_dev", "published-carrier-destination");
        struct vcs_source_package_checkout_metrics carrier_metrics;
        uint8_t candidate_source_root[32];
        ASSERT(zcl_hex_decode_lower(
            candidate_source_saved, candidate_source_root, 32));
        ASSERT_EQ(vcs_source_package_checkout_accepted(
                      published_store, published_package_root,
                      candidate_source_root, accepted_lane_root,
                      carrier_workspace, carrier_destination,
                      &carrier_metrics),
                  VCS_SOURCE_PACKAGE_CHECKOUT_OK);
        ASSERT(carrier_metrics.authority_objects >= 9);
        ASSERT(carrier_metrics.work_receipts >= 2);
        ASSERT(memcmp(carrier_metrics.accepted_signer,
                      admission_key, 32) == 0);
        uint8_t reconstructed_source_root[32];
        uint8_t reconstructed_work_root[32];
        struct vcs_source_package_checkout_metrics reconstruction_metrics;
        enum vcs_source_package_checkout_result reconstruction_result =
            vcs_source_package_reconstruct_verify(
                published_store, published_package_root,
                reconstructed_source_root, reconstructed_work_root,
                &reconstruction_metrics);
        zd_note_reconstruction(reconstruction_result);
        ASSERT_EQ(reconstruction_result, VCS_SOURCE_PACKAGE_CHECKOUT_OK);
        ASSERT(memcmp(reconstructed_source_root,
                      candidate_source_root, 32) == 0);
        ASSERT(memcmp(reconstructed_work_root,
                      accepted_lane_root, 32) == 0);
        ASSERT(reconstruction_metrics.source.file_count > 0);
        ASSERT(reconstruction_metrics.authority_objects >= 9);
        ASSERT(reconstruction_metrics.work_receipts >= 2);
        /* Work-solution admission: the same reconstruction, keyed by the
         * task the package's own chain proves. expect == the derived task
         * root verifies; a flipped root is refused task-mismatch — a
         * hostile pointer binding this package to a different task can
         * never survive the receiver-side check. */
        uint8_t admit_task_root[32], admit_source_root[32];
        uint8_t admit_work_root[32];
        ASSERT_EQ(vcs_zcode_work_solution_admit(
                      published_store, published_package_root, NULL,
                      admit_task_root, admit_source_root,
                      admit_work_root),
                  VCS_ZCODE_WORK_ADMIT_OK);
        ASSERT(memcmp(admit_task_root,
                      reconstruction_metrics.task_root, 32) == 0);
        ASSERT(memcmp(admit_source_root, candidate_source_root, 32) == 0);
        ASSERT(memcmp(admit_work_root, accepted_lane_root, 32) == 0);
        ASSERT_EQ(vcs_zcode_work_solution_admit(
                      published_store, published_package_root,
                      reconstruction_metrics.task_root, NULL, NULL, NULL),
                  VCS_ZCODE_WORK_ADMIT_OK);
        uint8_t flipped_task[32];
        memcpy(flipped_task, reconstruction_metrics.task_root, 32);
        flipped_task[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_work_solution_admit(
                      published_store, published_package_root, flipped_task,
                      NULL, NULL, NULL),
                  VCS_ZCODE_WORK_ADMIT_TASK_MISMATCH);
        uint8_t bogus_package[32];
        memset(bogus_package, 0xb0, sizeof(bogus_package));
        ASSERT_EQ(vcs_zcode_work_solution_admit(
                      published_store, bogus_package,
                      reconstruction_metrics.task_root, NULL, NULL, NULL),
                  VCS_ZCODE_WORK_ADMIT_NOT_RECONSTRUCTIBLE);
        vcs_package_store_close(published_store);

        struct zcl_command_reply duplicate_publish_reply;
        zcl_command_reply_init(&duplicate_publish_reply,
                               "zcl.zcode_publish_commit.v1");
        zcl_native_handle_zcode_publish_commit(&publish_commit_request,
                                               &duplicate_publish_reply);
        ASSERT_EQ(duplicate_publish_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &duplicate_publish_reply.data, "result")),
                      "duplicate");
        ASSERT(json_get_bool(json_get(
            &duplicate_publish_reply.data, "progress_reused")));
        ASSERT(zd_no_accept_publish_stage(publication_store));
        zcl_command_reply_free(&duplicate_publish_reply);

        struct vcs_zcode_module_passport_v1 publication_passport = {
            .schema_version = 1,
            .flags = VCS_ZCODE_COMMONS_REQUIRED_FLAGS,
        };
        uint8_t *accepted_lane_wire = NULL;
        size_t accepted_lane_wire_len = 0;
        struct vcs_zcode_lane_receipt_v1 accepted_lane;
        ASSERT_EQ(vcs_object_load_raw_bounded(
                      workspace, accepted_lane_root,
                      VCS_ZCODE_LANE_WIRE_BYTES,
                      &accepted_lane_wire, &accepted_lane_wire_len), 0);
        ASSERT_EQ(vcs_zcode_lane_receipt_parse(
                      accepted_lane_wire, accepted_lane_wire_len,
                      &accepted_lane), VCS_ZCODE_DEV_OK);
        free(accepted_lane_wire);
        /* The task root surfaced by reconstruction is the one the lane
         * receipt itself carries — the metrics field is filled from the
         * verified chain, not from a neighboring field. */
        ASSERT(memcmp(reconstruction_metrics.task_root,
                      accepted_lane.task_root, 32) == 0);
        zd_root(publication_passport.stable_api_root, 0x81);
        ASSERT(zcl_hex_decode_lower(planned_recipe_saved,
                                    publication_passport.recipe_root, 32));
        zd_root(publication_passport.toolchain_root, 0x83);
        memcpy(publication_passport.tests_root,
               accepted_lane.proof_set_root, 32);
        zd_root(publication_passport.license_root, 0x85);
        zd_root(publication_passport.semantic_fingerprint_root, 0x86);
        memcpy(publication_passport.workspace_lineage_root,
               publication_job.vcs_commit_root, 32);
        zd_root(publication_passport.source_assignment_root, 0x88);
        zd_root(publication_passport.quality_profiles_root, 0x89);
        uint8_t passport_seed[32], passport_secret[32];
        zd_root(passport_seed, 0x8a);
        ed25519_keypair(publication_passport.signer_root,
                        passport_secret, passport_seed);
        static const char *passport_keys[] = {
            "stable_api_root", "recipe_root", "toolchain_root",
            "tests_root", "license_root", "semantic_fingerprint_root",
            "workspace_lineage_root", "source_assignment_root",
            "quality_profiles_root", "signer_pubkey",
        };
        uint8_t *passport_roots[] = {
            publication_passport.stable_api_root,
            publication_passport.recipe_root,
            publication_passport.toolchain_root,
            publication_passport.tests_root,
            publication_passport.license_root,
            publication_passport.semantic_fingerprint_root,
            publication_passport.workspace_lineage_root,
            publication_passport.source_assignment_root,
            publication_passport.quality_profiles_root,
            publication_passport.signer_root,
        };
        struct json_value passport_plan_input;
        json_init(&passport_plan_input);
        json_set_object(&passport_plan_input);
        for (size_t i = 0; i < 10; i++) {
            char root_hex[65];
            zcl_hex_encode(passport_roots[i], 32, root_hex);
            ASSERT(json_push_kv_str(&passport_plan_input,
                                    passport_keys[i], root_hex));
        }
        ASSERT(json_push_kv_str(&passport_plan_input, "workspace",
                                workspace));
        ASSERT(json_push_kv_str(&passport_plan_input,
                                "publication_job_root",
                                publication_job_hex));
        struct zcl_command_request passport_plan_request = {
            .input = &passport_plan_input,
        };
        struct json_value *passport_recipe_value =
            (struct json_value *)json_get(&passport_plan_input,
                                           "recipe_root");
        char correct_passport_recipe[65], wrong_passport_recipe[65];
        (void)snprintf(correct_passport_recipe,
                       sizeof(correct_passport_recipe), "%s",
                       json_get_str(passport_recipe_value));
        (void)snprintf(wrong_passport_recipe,
                       sizeof(wrong_passport_recipe), "%s",
                       correct_passport_recipe);
        wrong_passport_recipe[0] = zd_flip_digit(wrong_passport_recipe[0]);
        json_set_str(passport_recipe_value, wrong_passport_recipe);
        struct zcl_command_reply wrong_recipe_passport_reply;
        zcl_command_reply_init(&wrong_recipe_passport_reply,
                               "zcl.zcode_passport_plan.v1");
        zcl_native_handle_zcode_passport_plan(
            &passport_plan_request, &wrong_recipe_passport_reply);
        ASSERT_EQ(wrong_recipe_passport_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(wrong_recipe_passport_reply.error.code,
                      "MODULE_PASSPORT_JOB_BINDING_INVALID");
        zcl_command_reply_free(&wrong_recipe_passport_reply);
        json_set_str(passport_recipe_value, correct_passport_recipe);
        struct json_value *passport_tests_value =
            (struct json_value *)json_get(&passport_plan_input,
                                           "tests_root");
        char correct_passport_tests[65], wrong_passport_tests[65];
        (void)snprintf(correct_passport_tests,
                       sizeof(correct_passport_tests), "%s",
                       json_get_str(passport_tests_value));
        (void)snprintf(wrong_passport_tests,
                       sizeof(wrong_passport_tests), "%s",
                       correct_passport_tests);
        wrong_passport_tests[0] = zd_flip_digit(wrong_passport_tests[0]);
        json_set_str(passport_tests_value, wrong_passport_tests);
        struct zcl_command_reply wrong_passport_plan_reply;
        zcl_command_reply_init(&wrong_passport_plan_reply,
                               "zcl.zcode_passport_plan.v1");
        zcl_native_handle_zcode_passport_plan(
            &passport_plan_request, &wrong_passport_plan_reply);
        ASSERT_EQ(wrong_passport_plan_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(wrong_passport_plan_reply.error.code,
                      "MODULE_PASSPORT_JOB_BINDING_INVALID");
        zcl_command_reply_free(&wrong_passport_plan_reply);
        json_set_str(passport_tests_value, correct_passport_tests);
        struct zcl_command_reply passport_plan_reply;
        zcl_command_reply_init(&passport_plan_reply,
                               "zcl.zcode_passport_plan.v1");
        zcl_native_handle_zcode_passport_plan(&passport_plan_request,
                                              &passport_plan_reply);
        ASSERT_EQ(passport_plan_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&passport_plan_reply.data,
                                      "will_persist_on_commit")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &passport_plan_reply.data,
                          "publication_job_root")),
                      publication_job_hex);
        const char *passport_payload_hex = json_get_str(json_get(
            &passport_plan_reply.data, "signing_payload"));
        ASSERT(passport_payload_hex != NULL);
        uint8_t passport_payload[
            VCS_ZCODE_MODULE_PASSPORT_V1_SIGNING_PAYLOAD_BYTES];
        ASSERT(zcl_hex_decode_lower(passport_payload_hex,
                                    passport_payload,
                                    sizeof(passport_payload)));
        ed25519_sign(publication_passport.signature, passport_payload,
                     sizeof(passport_payload), passport_secret,
                     publication_passport.signer_root);
        memset(passport_secret, 0, sizeof(passport_secret));
        zcl_command_reply_free(&passport_plan_reply);
        char passport_signature_hex[129];
        zcl_hex_encode(publication_passport.signature,
                       sizeof(publication_passport.signature),
                       passport_signature_hex);
        ASSERT(json_push_kv_str(&passport_plan_input, "signature",
                                passport_signature_hex));
        struct zcl_command_reply passport_commit_reply;
        zcl_command_reply_init(&passport_commit_reply,
                               "zcl.zcode_passport_commit.v1");
        zcl_native_handle_zcode_passport_commit(&passport_plan_request,
                                                &passport_commit_reply);
        ASSERT_EQ(passport_commit_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&passport_commit_reply.data,
                                      "persisted")));
        ASSERT(!json_get_bool(json_get(&passport_commit_reply.data,
                                       "published")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &passport_commit_reply.data,
                          "publication_status")),
                      "PASSPORT_PUBLISHED");
        ASSERT(!json_get_bool(json_get(&passport_commit_reply.data,
                                       "progress_reused")));
        const char *published_passport_root = json_get_str(json_get(
            &passport_commit_reply.data, "passport_root"));
        const char *published_passport_wire = json_get_str(json_get(
            &passport_commit_reply.data, "passport"));
        ASSERT(published_passport_root);
        ASSERT(published_passport_wire);
        char published_passport_root_saved[65];
        char published_passport_wire_saved[
            VCS_ZCODE_MODULE_PASSPORT_V1_WIRE_BYTES * 2u + 1u];
        (void)snprintf(published_passport_root_saved,
                       sizeof(published_passport_root_saved), "%s",
                       published_passport_root);
        (void)snprintf(published_passport_wire_saved,
                       sizeof(published_passport_wire_saved), "%s",
                       published_passport_wire);
        uint8_t passport_root[32], *stored_passport = NULL;
        size_t stored_passport_len = 0;
        ASSERT(zcl_hex_decode_lower(published_passport_root,
                                    passport_root, 32));
        ASSERT_EQ(vcs_object_load_raw_bounded(
                      workspace, passport_root,
                      VCS_ZCODE_MODULE_PASSPORT_V1_WIRE_BYTES,
                      &stored_passport, &stored_passport_len), 0);
        ASSERT_EQ(stored_passport_len,
                  VCS_ZCODE_MODULE_PASSPORT_V1_WIRE_BYTES);
        struct vcs_zcode_module_passport_v1 stored_passport_object;
        ASSERT_EQ(vcs_zcode_module_passport_v1_decode(
                      &stored_passport_object, stored_passport,
                      stored_passport_len), VCS_ZCODE_COMMONS_OK);
        free(stored_passport);
        struct vcs_devloop_publication_receipt passport_progress;
        uint8_t passport_progress_root[32];
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &passport_progress, passport_progress_root));
        ASSERT_EQ(passport_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_PASSPORT_PUBLISHED);
        ASSERT(memcmp(passport_progress.artifact_root,
                      passport_root, 32) == 0);
        zcl_command_reply_free(&passport_commit_reply);
        zcl_command_reply_init(&passport_commit_reply,
                               "zcl.zcode_passport_commit.v1");
        zcl_native_handle_zcode_passport_commit(&passport_plan_request,
                                                &passport_commit_reply);
        ASSERT_EQ(passport_commit_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&passport_commit_reply.data,
                                      "progress_reused")));
        zcl_command_reply_free(&passport_commit_reply);

        uint8_t workspace_manifest_seed[32], workspace_manifest_secret[32];
        uint8_t workspace_manifest_pubkey[32];
        zd_root(workspace_manifest_seed, 0x91);
        ed25519_keypair(workspace_manifest_pubkey,
                        workspace_manifest_secret,
                        workspace_manifest_seed);
        char workspace_manifest_pubkey_hex[65];
        zcl_hex_encode(workspace_manifest_pubkey, 32,
                       workspace_manifest_pubkey_hex);
        struct json_value workspace_manifest_input;
        json_init(&workspace_manifest_input);
        json_set_object(&workspace_manifest_input);
        ASSERT(json_push_kv_str(&workspace_manifest_input, "passport",
                                published_passport_wire_saved));
        ASSERT(json_push_kv_str(&workspace_manifest_input,
                                "module_release_root",
                                published_release_root));
        ASSERT(json_push_kv_int(&workspace_manifest_input, "sequence", 1));
        ASSERT(json_push_kv_int(&workspace_manifest_input,
                                "workspace_sequence", 1));
        ASSERT(json_push_kv_str(&workspace_manifest_input, "signer_root",
                                workspace_manifest_pubkey_hex));
        ASSERT(json_push_kv_str(&workspace_manifest_input, "workspace",
                                workspace));
        ASSERT(json_push_kv_str(&workspace_manifest_input,
                                "publication_job_root",
                                publication_job_hex));
        struct zcl_command_request workspace_manifest_request = {
            .input = &workspace_manifest_input,
        };
        struct json_value *workspace_release_value =
            (struct json_value *)json_get(&workspace_manifest_input,
                                           "module_release_root");
        char correct_workspace_release[65], wrong_workspace_release[65];
        (void)snprintf(correct_workspace_release,
                       sizeof(correct_workspace_release), "%s",
                       published_release_root);
        (void)snprintf(wrong_workspace_release,
                       sizeof(wrong_workspace_release), "%s",
                       correct_workspace_release);
        wrong_workspace_release[0] = zd_flip_digit(wrong_workspace_release[0]);
        json_set_str(workspace_release_value, wrong_workspace_release);
        struct zcl_command_reply wrong_workspace_manifest_reply;
        zcl_command_reply_init(
            &wrong_workspace_manifest_reply,
            "zcl.zcode_workspace_manifest_plan.v1");
        zcl_native_handle_zcode_workspace_manifest_plan(
            &workspace_manifest_request, &wrong_workspace_manifest_reply);
        ASSERT_EQ(wrong_workspace_manifest_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(wrong_workspace_manifest_reply.error.code,
                      "WORKSPACE_MANIFEST_JOB_BINDING_INVALID");
        zcl_command_reply_free(&wrong_workspace_manifest_reply);
        json_set_str(workspace_release_value, correct_workspace_release);
        struct zcl_command_reply workspace_manifest_plan_reply;
        zcl_command_reply_init(
            &workspace_manifest_plan_reply,
            "zcl.zcode_workspace_manifest_plan.v1");
        zcl_native_handle_zcode_workspace_manifest_plan(
            &workspace_manifest_request, &workspace_manifest_plan_reply);
        ASSERT_EQ(workspace_manifest_plan_reply.exit_code,
                  ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&workspace_manifest_plan_reply.data,
                                      "will_persist_on_commit")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &workspace_manifest_plan_reply.data,
                          "passport_root")),
                      published_passport_root_saved);
        const char *workspace_signing_payload_hex = json_get_str(json_get(
            &workspace_manifest_plan_reply.data, "signing_payload"));
        ASSERT(workspace_signing_payload_hex != NULL);
        uint8_t workspace_signing_payload[
            VCS_ZCODE_WORKSPACE_MANIFEST_V1_SIGNING_PAYLOAD_BYTES];
        ASSERT(zcl_hex_decode_lower(
            workspace_signing_payload_hex, workspace_signing_payload,
            sizeof(workspace_signing_payload)));
        uint8_t workspace_manifest_signature[64];
        ed25519_sign(workspace_manifest_signature,
                     workspace_signing_payload,
                     sizeof(workspace_signing_payload),
                     workspace_manifest_secret,
                     workspace_manifest_pubkey);
        memset(workspace_manifest_secret, 0,
               sizeof(workspace_manifest_secret));
        zcl_command_reply_free(&workspace_manifest_plan_reply);
        char workspace_manifest_signature_hex[129];
        zcl_hex_encode(workspace_manifest_signature,
                       sizeof(workspace_manifest_signature),
                       workspace_manifest_signature_hex);
        ASSERT(json_push_kv_str(&workspace_manifest_input, "signature",
                                workspace_manifest_signature_hex));
        struct zcl_command_reply workspace_manifest_commit_reply;
        zcl_command_reply_init(
            &workspace_manifest_commit_reply,
            "zcl.zcode_workspace_manifest_commit.v1");
        zcl_native_handle_zcode_workspace_manifest_commit(
            &workspace_manifest_request, &workspace_manifest_commit_reply);
        ASSERT_EQ(workspace_manifest_commit_reply.exit_code,
                  ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&workspace_manifest_commit_reply.data,
                                      "persisted")));
        ASSERT(!json_get_bool(json_get(
            &workspace_manifest_commit_reply.data, "published")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &workspace_manifest_commit_reply.data,
                          "publication_status")),
                      "WORKSPACE_PUBLISHED");
        ASSERT(!json_get_bool(json_get(
            &workspace_manifest_commit_reply.data, "progress_reused")));
        const char *published_workspace_root = json_get_str(json_get(
            &workspace_manifest_commit_reply.data, "manifest_root"));
        const char *published_workspace_wire = json_get_str(json_get(
            &workspace_manifest_commit_reply.data, "manifest"));
        ASSERT(published_workspace_root);
        ASSERT(published_workspace_wire);
        uint8_t workspace_root[32], *stored_workspace = NULL;
        size_t stored_workspace_len = 0;
        ASSERT(zcl_hex_decode_lower(published_workspace_root,
                                    workspace_root, 32));
        ASSERT_EQ(vcs_object_load_raw_bounded(
                      workspace, workspace_root,
                      VCS_ZCODE_WORKSPACE_MANIFEST_V1_WIRE_BASE_BYTES +
                          VCS_ZCODE_WORKSPACE_MANIFEST_V1_ENTRY_WIRE_BYTES,
                      &stored_workspace, &stored_workspace_len), 0);
        struct vcs_zcode_workspace_manifest_v1_decoded stored_manifest = {0};
        ASSERT_EQ(vcs_zcode_workspace_manifest_v1_decode(
                      &stored_manifest, stored_workspace,
                      stored_workspace_len), VCS_ZCODE_COMMONS_OK);
        ASSERT(memcmp(stored_manifest.manifest.entries[0].module_passport_root,
                      passport_root, 32) == 0);
        vcs_zcode_workspace_manifest_v1_decoded_free(&stored_manifest);
        free(stored_workspace);
        struct vcs_devloop_publication_receipt workspace_progress;
        uint8_t workspace_progress_root[32];
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &workspace_progress, workspace_progress_root));
        ASSERT_EQ(workspace_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_WORKSPACE_PUBLISHED);
        ASSERT(memcmp(workspace_progress.artifact_root,
                      workspace_root, 32) == 0);
        zcl_command_reply_free(&workspace_manifest_commit_reply);
        zcl_command_reply_init(
            &workspace_manifest_commit_reply,
            "zcl.zcode_workspace_manifest_commit.v1");
        zcl_native_handle_zcode_workspace_manifest_commit(
            &workspace_manifest_request, &workspace_manifest_commit_reply);
        ASSERT_EQ(workspace_manifest_commit_reply.exit_code,
                  ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(
            &workspace_manifest_commit_reply.data, "progress_reused")));
        zcl_command_reply_free(&workspace_manifest_commit_reply);
        zcl_command_reply_init(&passport_commit_reply,
                               "zcl.zcode_passport_commit.v1");
        zcl_native_handle_zcode_passport_commit(&passport_plan_request,
                                                &passport_commit_reply);
        ASSERT_EQ(passport_commit_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(&passport_commit_reply.data,
                                      "progress_reused")));
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &workspace_progress, workspace_progress_root));
        ASSERT_EQ(workspace_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_WORKSPACE_PUBLISHED);
        zcl_command_reply_free(&passport_commit_reply);

        uint8_t provider_transport_root[32];
        ASSERT(zcl_hex_decode_lower(planned_package_saved,
                                    provider_transport_root, 32));
        struct vcs_zcode_dht_record_verify_context provider_verify;
        struct vcs_zcode_dht_record provider_record;
        uint8_t provider_wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        unsigned provider_chain_calls = 0;
        ASSERT(zd_provider_record(
            provider_transport_root, &provider_verify, &provider_record,
            provider_wire, &provider_chain_calls));
        uint8_t wrong_provider_transport[32];
        memcpy(wrong_provider_transport, provider_transport_root, 32);
        wrong_provider_transport[0] ^= 0x80u;
        struct vcs_zcode_dht_record_verify_context wrong_provider_verify;
        struct vcs_zcode_dht_record wrong_provider_record;
        uint8_t wrong_provider_wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        unsigned wrong_provider_chain_calls = 0;
        ASSERT(zd_provider_record(
            wrong_provider_transport, &wrong_provider_verify,
            &wrong_provider_record, wrong_provider_wire,
            &wrong_provider_chain_calls));
        uint8_t refused_provider_root[32];
        bool refused_provider_reused = true;
        ASSERT(!vcs_devloop_publication_advance_provider(
            workspace, publication_anchor.publication_job_root,
            wrong_provider_wire, sizeof(wrong_provider_wire),
            &wrong_provider_verify, refused_provider_root,
            &refused_provider_reused));
        ASSERT(!refused_provider_reused);
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &workspace_progress, workspace_progress_root));
        ASSERT_EQ(workspace_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_WORKSPACE_PUBLISHED);
        uint8_t provider_progress_root[32];
        bool provider_reused = true;
        ASSERT(vcs_devloop_publication_advance_provider(
            workspace, publication_anchor.publication_job_root,
            provider_wire, sizeof(provider_wire), &provider_verify,
            provider_progress_root, &provider_reused));
        ASSERT(!provider_reused);
        ASSERT(provider_chain_calls > 0);
        struct vcs_devloop_publication_receipt provider_progress;
        uint8_t loaded_provider_progress_root[32];
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &provider_progress, loaded_provider_progress_root));
        ASSERT_EQ(provider_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_PROVIDER_ANNOUNCED);
        ASSERT_EQ(provider_progress.providers, 1u);
        ASSERT_EQ(provider_progress.storage_acks, 0u);
        ASSERT(memcmp(provider_progress.predecessor_receipt_root,
                      workspace_progress_root, 32) == 0);
        uint8_t provider_record_root[32];
        ASSERT_EQ(vcs_zcode_dht_record_id(
                      &provider_record, provider_record_root),
                  VCS_ZCODE_DHT_RECORD_OK);
        ASSERT(memcmp(provider_progress.artifact_root,
                      provider_record_root, 32) == 0);
        uint8_t *stored_provider_wire = NULL;
        size_t stored_provider_wire_len = 0;
        ASSERT_EQ(vcs_object_load_raw_bounded(
                      workspace, provider_record_root,
                      VCS_ZCODE_DHT_RECORD_WIRE_BYTES,
                      &stored_provider_wire, &stored_provider_wire_len), 0);
        ASSERT_EQ(stored_provider_wire_len,
                  VCS_ZCODE_DHT_RECORD_WIRE_BYTES);
        ASSERT(memcmp(stored_provider_wire, provider_wire,
                      sizeof(provider_wire)) == 0);
        free(stored_provider_wire);
        provider_reused = false;
        uint8_t provider_retry_root[32];
        ASSERT(vcs_devloop_publication_advance_provider(
            workspace, publication_anchor.publication_job_root,
            provider_wire, sizeof(provider_wire), &provider_verify,
            provider_retry_root, &provider_reused));
        ASSERT(provider_reused);
        ASSERT(memcmp(provider_retry_root,
                      provider_progress_root, 32) == 0);
        struct vcs_devloop_publication_ack_target ack_target;
        ASSERT(vcs_devloop_publication_storage_ack_target(
            workspace, publication_anchor.publication_job_root,
            &provider_verify, &ack_target));
        ASSERT_STR_EQ(ack_target.namespace_name, "zclassic23.source");
        ASSERT(memcmp(ack_target.transport_root,
                      provider_transport_root, 32) == 0);
        ASSERT_EQ(ack_target.existing_acks, 0u);
        ASSERT(!ack_target.already_acknowledged);
        struct json_value provider_status_input;
        json_init(&provider_status_input);
        json_set_object(&provider_status_input);
        ASSERT(json_push_kv_str(&provider_status_input, "job_root",
                                publication_job_hex));
        struct zcl_command_context provider_status_context = {
            .source_root = workspace,
            .authority_ceiling = ZCL_COMMAND_AUTH_OPERATOR,
            .dev_build = true,
        };
        struct zcl_command_request provider_status_request = {
            .context = &provider_status_context,
            .input = &provider_status_input,
        };
        struct zcl_command_reply provider_status_reply;
        zcl_command_reply_init(&provider_status_reply,
                               "zcl.dev_publication_status.v1");
        zcl_native_handle_dev_publication_status(
            &provider_status_request, &provider_status_reply);
        ASSERT_EQ(provider_status_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "status")),
                      "PROVIDER_ANNOUNCED");
        char provider_record_hex[65];
        zcl_hex_encode(provider_record_root, 32, provider_record_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data,
                          "provider_record_root")),
                      provider_record_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "p2p")),
                      "announced");
        ASSERT_EQ(json_get_int(json_get(
                      &provider_status_reply.data, "providers")), 1);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "blocker")),
                      "storage_ack_required");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "github_mirror")),
                      "mirror_pending");
        zcl_command_reply_free(&provider_status_reply);

        uint8_t mirror_git_oid[20];
        zd_fill_mirror_oid(mirror_git_oid, sizeof(mirror_git_oid));
        char mirror_git_hex[41];
        zcl_hex_encode(mirror_git_oid, sizeof(mirror_git_oid),
                       mirror_git_hex);
        struct json_value mirror_input;
        json_init(&mirror_input);
        json_set_object(&mirror_input);
        ASSERT(json_push_kv_str(&mirror_input, "job_root",
                                publication_job_hex));
        ASSERT(json_push_kv_str(&mirror_input, "git_oid", mirror_git_hex));
        struct zcl_command_request mirror_request = {
            .context = &provider_status_context,
            .input = &mirror_input,
        };
        struct zcl_command_reply mirror_reply;
        zcl_command_reply_init(
            &mirror_reply, "zcl.dev_publication_mirror_record.v1");
        zcl_native_handle_dev_publication_mirror_record(
            &mirror_request, &mirror_reply);
        ASSERT_EQ(mirror_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &mirror_reply.data, "status")),
                      "RECORDED_DECLARED");
        ASSERT(!json_get_bool(json_get(
            &mirror_reply.data, "receipt_reused")));
        ASSERT(!json_get_bool(json_get(&mirror_reply.data, "git_called")));
        ASSERT(!json_get_bool(json_get(
            &mirror_reply.data, "network_called")));
        const char *mirror_receipt_hex = json_get_str(json_get(
            &mirror_reply.data, "mirror_receipt_root"));
        ASSERT(mirror_receipt_hex);
        char mirror_receipt_saved[65];
        ASSERT(snprintf(mirror_receipt_saved, sizeof(mirror_receipt_saved),
                        "%s", mirror_receipt_hex) == 64);
        uint8_t mirror_receipt_root[32], loaded_mirror_root[32];
        ASSERT(zcl_hex_decode_lower(mirror_receipt_saved,
                                    mirror_receipt_root, 32));
        struct vcs_devloop_mirror_receipt mirror_receipt;
        ASSERT_EQ(vcs_devloop_mirror_load_for_job(
                      workspace, publication_anchor.publication_job_root,
                      &mirror_receipt, loaded_mirror_root),
                  VCS_DEVLOOP_MIRROR_FOUND);
        ASSERT(memcmp(loaded_mirror_root, mirror_receipt_root, 32) == 0);
        ASSERT(memcmp(mirror_receipt.vcs_commit_root,
                      publication_anchor.commit_id, 32) == 0);
        ASSERT(memcmp(mirror_receipt.proof_receipt_root,
                      publication_anchor.proof_receipt_root, 32) == 0);
        ASSERT(memcmp(mirror_receipt.release_root,
                      published_release, 32) == 0);
        ASSERT(memcmp(mirror_receipt.workspace_root,
                      workspace_root, 32) == 0);
        ASSERT(memcmp(mirror_receipt.provider_record_root,
                      provider_record_root, 32) == 0);
        ASSERT_EQ(mirror_receipt.git_oid_len, sizeof(mirror_git_oid));
        ASSERT(memcmp(mirror_receipt.git_oid, mirror_git_oid,
                      sizeof(mirror_git_oid)) == 0);
        uint8_t *canonical_mirror = NULL;
        size_t canonical_mirror_len = 0;
        ASSERT_EQ(vcs_object_get(
                      workspace, mirror_receipt_root,
                      VCS_TAG_DEV_MIRROR_RECEIPT,
                      &canonical_mirror, &canonical_mirror_len), 0);
        ASSERT(zd_index_drop_object(workspace, mirror_receipt_root));
        const uint8_t corrupt_mirror[] = "interrupted-mirror-receipt";
        ASSERT(vcs_object_put_addressed(
            workspace, mirror_receipt_root,
            corrupt_mirror, sizeof(corrupt_mirror)));
        ASSERT_EQ(vcs_devloop_mirror_load_for_job(
                      workspace, publication_anchor.publication_job_root,
                      &mirror_receipt, loaded_mirror_root),
                  VCS_DEVLOOP_MIRROR_INVALID);
        bool repaired_mirror_reused = false;
        uint8_t repaired_mirror_root[32];
        ASSERT(vcs_devloop_mirror_record(
            workspace, publication_anchor.publication_job_root,
            mirror_git_oid, sizeof(mirror_git_oid),
            repaired_mirror_root, &repaired_mirror_reused));
        ASSERT(repaired_mirror_reused);
        ASSERT(memcmp(repaired_mirror_root, mirror_receipt_root, 32) == 0);
        ASSERT(zd_object_equals_bytes(
            workspace, mirror_receipt_root,
            canonical_mirror, canonical_mirror_len));
        free(canonical_mirror);
        zcl_command_reply_free(&mirror_reply);
        zcl_command_reply_init(
            &mirror_reply, "zcl.dev_publication_mirror_record.v1");
        zcl_native_handle_dev_publication_mirror_record(
            &mirror_request, &mirror_reply);
        ASSERT_EQ(mirror_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT(json_get_bool(json_get(
            &mirror_reply.data, "receipt_reused")));
        zcl_command_reply_free(&mirror_reply);
        uint8_t different_git_oid[20], refused_mirror_root[32];
        memcpy(different_git_oid, mirror_git_oid, sizeof(different_git_oid));
        different_git_oid[0] ^= 1u;
        bool refused_mirror_reused = true;
        ASSERT(!vcs_devloop_mirror_record(
            workspace, publication_anchor.publication_job_root,
            different_git_oid, sizeof(different_git_oid),
            refused_mirror_root, &refused_mirror_reused));
        ASSERT(!refused_mirror_reused);

        zcl_command_reply_init(&provider_status_reply,
                               "zcl.dev_publication_status.v1");
        zcl_native_handle_dev_publication_status(
            &provider_status_request, &provider_status_reply);
        ASSERT_EQ(provider_status_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "github_mirror")),
                      "recorded_declared");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data,
                          "mirror_receipt_root")),
                      mirror_receipt_saved);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "mirror_git_oid")),
                      mirror_git_hex);
        zcl_command_reply_free(&provider_status_reply);

        struct vcs_zcode_dht_record ack_records[2];
        uint8_t ack_wires[2][VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        uint64_t ack_now = (uint64_t)platform_time_wall_time_t();
        ASSERT(zd_storage_ack_record(
            provider_transport_root, 0x31, 0x41, ack_now,
            &ack_records[0], ack_wires[0]));
        ASSERT(zd_storage_ack_record(
            provider_transport_root, 0x32, 0x42, ack_now,
            &ack_records[1], ack_wires[1]));
        const uint8_t *ack_wire_ptrs[2] = {ack_wires[0], ack_wires[1]};
        size_t ack_wire_lengths[2] = {
            VCS_ZCODE_DHT_RECORD_WIRE_BYTES,
            VCS_ZCODE_DHT_RECORD_WIRE_BYTES,
        };
        uint8_t ack_progress_root[32];
        bool ack_reused = true;
        struct vcs_zcode_dht_record_verify_context ack_verify = {
            .now_unix = ack_now,
        };
        memset(ack_verify.network_genesis, 0x01,
               sizeof(ack_verify.network_genesis));
        ASSERT(!vcs_devloop_publication_advance_storage_acks(
            workspace, publication_anchor.publication_job_root,
            ack_wire_ptrs, ack_wire_lengths, 1, &ack_verify,
            ack_progress_root, &ack_reused));
        ASSERT(!ack_reused);

        struct vcs_zcode_dht_record same_group_record;
        uint8_t same_group_wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        ASSERT(zd_storage_ack_record(
            provider_transport_root, 0x33, 0x41, ack_now,
            &same_group_record, same_group_wire));
        const uint8_t *same_group_ptrs[2] = {
            ack_wires[0], same_group_wire,
        };
        ASSERT(!vcs_devloop_publication_advance_storage_acks(
            workspace, publication_anchor.publication_job_root,
            same_group_ptrs, ack_wire_lengths, 2, &ack_verify,
            ack_progress_root, &ack_reused));

        uint8_t wrong_ack_transport[32];
        memcpy(wrong_ack_transport, provider_transport_root, 32);
        wrong_ack_transport[0] ^= 0x80u;
        struct vcs_zcode_dht_record wrong_package_record;
        uint8_t wrong_package_wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        ASSERT(zd_storage_ack_record(
            wrong_ack_transport, 0x34, 0x44, ack_now,
            &wrong_package_record, wrong_package_wire));
        const uint8_t *wrong_package_ptrs[2] = {
            ack_wires[0], wrong_package_wire,
        };
        ASSERT(!vcs_devloop_publication_advance_storage_acks(
            workspace, publication_anchor.publication_job_root,
            wrong_package_ptrs, ack_wire_lengths, 2, &ack_verify,
            ack_progress_root, &ack_reused));

        struct vcs_zcode_dht_record_verify_context wrong_network_verify =
            ack_verify;
        memset(wrong_network_verify.network_genesis, 0x02,
               sizeof(wrong_network_verify.network_genesis));
        ASSERT(!vcs_devloop_publication_advance_storage_acks(
            workspace, publication_anchor.publication_job_root,
            ack_wire_ptrs, ack_wire_lengths, 2, &wrong_network_verify,
            ack_progress_root, &ack_reused));
        struct vcs_zcode_dht_record_verify_context expired_ack_verify =
            ack_verify;
        expired_ack_verify.now_unix = ack_now + 3601u;
        ASSERT(!vcs_devloop_publication_advance_storage_acks(
            workspace, publication_anchor.publication_job_root,
            ack_wire_ptrs, ack_wire_lengths, 2, &expired_ack_verify,
            ack_progress_root, &ack_reused));
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &workspace_progress, workspace_progress_root));
        ASSERT_EQ(workspace_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_PROVIDER_ANNOUNCED);

        zcl_hex_encode(ack_wires[0], sizeof(ack_wires[0]),
                       zd_collect_ack_wires[0]);
        zcl_hex_encode(ack_wires[1], sizeof(ack_wires[1]),
                       zd_collect_ack_wires[1]);
        zcl_hex_encode(provider_transport_root, 32,
                       zd_collect_transport_hex);
        zd_collect_ack_wire_count = 1;
        zd_collect_genesis_calls = 0;
        zd_collect_begin_calls = 0;
        zd_collect_poll_calls = 0;
        zd_collect_cancel_calls = 0;
        zd_collect_selector_exact = false;
        node_rpc_client_set_test_hook(zd_collect_rpc_hook);
        struct zcl_command_reply collect_reply;
        zcl_command_reply_init(&collect_reply,
                               "zcl.dev_publication_collect.v1");
        zcl_native_handle_dev_publication_collect(
            &provider_status_request, &collect_reply);
        ASSERT_EQ(collect_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&collect_reply.data, "status")),
                      "ACKS_PENDING");
        ASSERT_EQ(json_get_int(json_get(
                      &collect_reply.data, "records_seen")), 1);
        ASSERT_EQ(json_get_int(json_get(
                      &collect_reply.data, "evidence_wires")), 1);
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_written")));
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_reused")));
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "network_called")));
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "discovery_called")));
        ASSERT_EQ(zd_collect_genesis_calls, 1u);
        ASSERT_EQ(zd_collect_begin_calls, 1u);
        ASSERT_EQ(zd_collect_poll_calls, 1u);
        /* One terminal poll, one release. The bounded lookup capability
         * goes back to the node as soon as the answer is in hand; holding
         * it through the retention window would refuse the next honest
         * discovery for a reason that has nothing to do with the network.
         * This used to assert 0 — the old wrapper cancelled only when the
         * poll had NOT passed. */
        ASSERT_EQ(zd_collect_cancel_calls, 1u);
        ASSERT(zd_collect_selector_exact);
        zcl_command_reply_free(&collect_reply);
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &workspace_progress, workspace_progress_root));
        ASSERT_EQ(workspace_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_PROVIDER_ANNOUNCED);

        zd_collect_ack_wire_count = 2;
        zcl_command_reply_init(&collect_reply,
                               "zcl.dev_publication_collect.v1");
        zcl_native_handle_dev_publication_collect(
            &provider_status_request, &collect_reply);
        ASSERT_EQ(collect_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&collect_reply.data, "status")),
                      "STORAGE_ACKNOWLEDGED");
        ASSERT_EQ(json_get_int(json_get(
                      &collect_reply.data, "records_seen")), 2);
        ASSERT_EQ(json_get_int(json_get(
                      &collect_reply.data, "evidence_wires")), 2);
        ASSERT_EQ(json_get_int(json_get(
                      &collect_reply.data, "storage_acks")), 2);
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "receipt_written")));
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_reused")));
        const char *ack_progress_hex = json_get_str(json_get(
            &collect_reply.data, "progress_receipt_root"));
        ASSERT(ack_progress_hex != NULL);
        ASSERT(zcl_hex_decode_lower(ack_progress_hex,
                                    ack_progress_root, 32));
        zcl_command_reply_free(&collect_reply);
        struct vcs_devloop_publication_receipt ack_progress;
        uint8_t loaded_ack_progress_root[32];
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &ack_progress, loaded_ack_progress_root));
        ASSERT_EQ(ack_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_STORAGE_ACKNOWLEDGED);
        ASSERT_EQ(ack_progress.providers, 2u);
        ASSERT_EQ(ack_progress.storage_acks, 2u);
        ASSERT(memcmp(ack_progress.predecessor_receipt_root,
                      provider_progress_root, 32) == 0);
        ASSERT(memcmp(ack_progress_root,
                      loaded_ack_progress_root, 32) == 0);
        uint8_t *canonical_ack_set = NULL;
        size_t canonical_ack_set_len = 0;
        ASSERT_EQ(vcs_object_get(
                      workspace, ack_progress.artifact_root,
                      VCS_TAG_PUBLICATION_ACK_SET,
                      &canonical_ack_set, &canonical_ack_set_len), 0);
        ASSERT(zd_index_drop_object(
            workspace, ack_progress.artifact_root));
        const uint8_t corrupt_ack_set[] = "interrupted-storage-ack-set";
        ASSERT(vcs_object_put_addressed(
            workspace, ack_progress.artifact_root,
            corrupt_ack_set, sizeof(corrupt_ack_set)));
        uint8_t repaired_ack_progress_root[32];
        ack_reused = false;
        ASSERT(vcs_devloop_publication_advance_storage_acks(
            workspace, publication_anchor.publication_job_root,
            ack_wire_ptrs, ack_wire_lengths, 2, &ack_verify,
            repaired_ack_progress_root, &ack_reused));
        ASSERT(ack_reused);
        ASSERT(memcmp(repaired_ack_progress_root,
                      ack_progress_root, 32) == 0);
        ASSERT(zd_object_equals_bytes(
            workspace, ack_progress.artifact_root,
            canonical_ack_set, canonical_ack_set_len));
        free(canonical_ack_set);
        ASSERT(vcs_devloop_publication_storage_ack_target(
            workspace, publication_anchor.publication_job_root,
            &provider_verify, &ack_target));
        ASSERT_EQ(ack_target.existing_acks, 2u);
        ASSERT(ack_target.already_acknowledged);

        struct vcs_devloop_publication_ack_target reproduction_target;
        ASSERT(vcs_devloop_publication_source_reproduction_target(
            workspace, publication_anchor.publication_job_root,
            &provider_verify, &reproduction_target));
        ASSERT_STR_EQ(reproduction_target.namespace_name,
                      "zclassic23.source");
        ASSERT(memcmp(reproduction_target.transport_root,
                      provider_transport_root, 32) == 0);
        ASSERT(memcmp(reproduction_target.source_root,
                      candidate_source_root, 32) == 0);
        ASSERT_EQ(reproduction_target.existing_acks, 2u);
        ASSERT(reproduction_target.already_acknowledged);
        ASSERT(!reproduction_target.already_reproduced);

        struct vcs_zcode_dht_record reproduction_record;
        uint8_t reproduction_wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        ASSERT(zd_source_reproduction_record(
            provider_transport_root, candidate_source_root,
            0x51, 0x53, 0x61, "zclassic23.source", ack_now,
            &reproduction_record, reproduction_wire));
        struct vcs_zcode_dht_record conflicting_reproduction;
        uint8_t conflicting_wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES];
        uint8_t reproduction_progress_root[32];
        bool reproduction_reused = true;

        ASSERT(zd_source_reproduction_record(
            provider_transport_root, candidate_source_root,
            0x31, 0x33, 0x62, "zclassic23.source", ack_now,
            &conflicting_reproduction, conflicting_wire));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            conflicting_wire, sizeof(conflicting_wire), &ack_verify,
            reproduction_progress_root, &reproduction_reused));
        ASSERT(!reproduction_reused);

        ASSERT(zd_source_reproduction_record(
            provider_transport_root, candidate_source_root,
            0x52, 0x54, 0x41, "zclassic23.source", ack_now,
            &conflicting_reproduction, conflicting_wire));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            conflicting_wire, sizeof(conflicting_wire), &ack_verify,
            reproduction_progress_root, &reproduction_reused));

        ASSERT(zd_source_reproduction_record(
            provider_transport_root, candidate_source_root,
            0x52, 0x55, 0x62, "zclassic23.source", ack_now,
            &conflicting_reproduction, conflicting_wire));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            conflicting_wire, sizeof(conflicting_wire), &ack_verify,
            reproduction_progress_root, &reproduction_reused));

        uint8_t wrong_reproduction_source[32];
        memcpy(wrong_reproduction_source, candidate_source_root, 32);
        wrong_reproduction_source[0] ^= 0x40u;
        ASSERT(zd_source_reproduction_record(
            provider_transport_root, wrong_reproduction_source,
            0x52, 0x54, 0x62, "zclassic23.source", ack_now,
            &conflicting_reproduction, conflicting_wire));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            conflicting_wire, sizeof(conflicting_wire), &ack_verify,
            reproduction_progress_root, &reproduction_reused));

        ASSERT(zd_source_reproduction_record(
            wrong_ack_transport, candidate_source_root,
            0x52, 0x54, 0x62, "zclassic23.source", ack_now,
            &conflicting_reproduction, conflicting_wire));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            conflicting_wire, sizeof(conflicting_wire), &ack_verify,
            reproduction_progress_root, &reproduction_reused));

        ASSERT(zd_source_reproduction_record(
            provider_transport_root, candidate_source_root,
            0x52, 0x54, 0x62, "zclassic23.other", ack_now,
            &conflicting_reproduction, conflicting_wire));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            conflicting_wire, sizeof(conflicting_wire), &ack_verify,
            reproduction_progress_root, &reproduction_reused));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            reproduction_wire, sizeof(reproduction_wire),
            &wrong_network_verify, reproduction_progress_root,
            &reproduction_reused));
        ASSERT(!vcs_devloop_publication_advance_source_reproduction_ack(
            workspace, publication_anchor.publication_job_root,
            reproduction_wire, sizeof(reproduction_wire),
            &expired_ack_verify, reproduction_progress_root,
            &reproduction_reused));
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &workspace_progress, workspace_progress_root));
        ASSERT_EQ(workspace_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_STORAGE_ACKNOWLEDGED);

        zd_collect_kind = "source_reproduction_ack";
        zd_collect_ack_wire_count = 0;
        zd_collect_genesis_calls = 0;
        zd_collect_begin_calls = 0;
        zd_collect_poll_calls = 0;
        zd_collect_selector_exact = false;
        zcl_command_reply_init(&collect_reply,
                               "zcl.dev_publication_collect.v1");
        zcl_native_handle_dev_publication_collect(
            &provider_status_request, &collect_reply);
        ASSERT_EQ(collect_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&collect_reply.data, "status")),
                      "SOURCE_REPRODUCTION_PENDING");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &collect_reply.data, "blocker")),
                      "distinct_signed_source_reconstruction_required");
        ASSERT(strstr(json_get_str(json_get(
                          &collect_reply.data, "next_command")),
                      "zcode package source reproduce") != NULL);
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_reused")));
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_written")));
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "network_called")));
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "discovery_called")));
        ASSERT_EQ(zd_collect_genesis_calls, 1u);
        ASSERT_EQ(zd_collect_begin_calls, 1u);
        ASSERT_EQ(zd_collect_poll_calls, 1u);
        ASSERT(zd_collect_selector_exact);
        zcl_command_reply_free(&collect_reply);

        zcl_hex_encode(conflicting_wire, sizeof(conflicting_wire),
                       zd_collect_ack_wires[0]);
        zcl_hex_encode(reproduction_wire, sizeof(reproduction_wire),
                       zd_collect_ack_wires[1]);
        zd_collect_ack_wire_count = 2;
        zcl_command_reply_init(&collect_reply,
                               "zcl.dev_publication_collect.v1");
        zcl_native_handle_dev_publication_collect(
            &provider_status_request, &collect_reply);
        ASSERT_EQ(collect_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&collect_reply.data, "status")),
                      "SOURCE_REPRODUCED");
        ASSERT_EQ(json_get_int(json_get(
                      &collect_reply.data, "storage_acks")), 2);
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "receipt_written")));
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_reused")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &collect_reply.data, "reproduced")),
                      "signed_distinct_source_reconstruction");
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "physical_independence_attested")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &collect_reply.data, "blocker")),
                      "physical_off_host_attestation_not_represented");
        const char *reproduction_progress_hex = json_get_str(json_get(
            &collect_reply.data, "progress_receipt_root"));
        ASSERT(reproduction_progress_hex != NULL);
        ASSERT(zcl_hex_decode_lower(reproduction_progress_hex,
                                    reproduction_progress_root, 32));
        zcl_command_reply_free(&collect_reply);

        struct vcs_devloop_publication_receipt reproduction_progress;
        uint8_t loaded_reproduction_progress_root[32];
        ASSERT(vcs_devloop_publication_progress_load(
            workspace, publication_anchor.publication_job_root,
            &reproduction_progress, loaded_reproduction_progress_root));
        ASSERT_EQ(reproduction_progress.phase,
                  VCS_DEVLOOP_PUBLICATION_PHASE_SOURCE_REPRODUCED);
        ASSERT_EQ(reproduction_progress.storage_acks, 2u);
        ASSERT(memcmp(reproduction_progress.predecessor_receipt_root,
                      ack_progress_root, 32) == 0);
        ASSERT(memcmp(reproduction_progress_root,
                      loaded_reproduction_progress_root, 32) == 0);
        uint8_t reproduction_record_root[32];
        ASSERT_EQ(vcs_zcode_dht_record_id(
                      &reproduction_record, reproduction_record_root),
                  VCS_ZCODE_DHT_RECORD_OK);
        ASSERT(memcmp(reproduction_progress.artifact_root,
                      reproduction_record_root, 32) == 0);
        uint8_t *saved_reproduction_wire = NULL;
        size_t saved_reproduction_wire_len = 0;
        ASSERT_EQ(vcs_object_load_raw_bounded(
                      workspace, reproduction_record_root,
                      VCS_ZCODE_DHT_RECORD_WIRE_BYTES,
                      &saved_reproduction_wire,
                      &saved_reproduction_wire_len), 0);
        ASSERT_EQ(saved_reproduction_wire_len,
                  VCS_ZCODE_DHT_RECORD_WIRE_BYTES);
        ASSERT(memcmp(saved_reproduction_wire, reproduction_wire,
                      sizeof(reproduction_wire)) == 0);
        free(saved_reproduction_wire);

        zd_collect_ack_wire_count = 0;
        zd_collect_genesis_calls = 0;
        zd_collect_begin_calls = 0;
        zd_collect_poll_calls = 0;
        zcl_command_reply_init(&collect_reply,
                               "zcl.dev_publication_collect.v1");
        zcl_native_handle_dev_publication_collect(
            &provider_status_request, &collect_reply);
        ASSERT_EQ(collect_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&collect_reply.data, "status")),
                      "SOURCE_REPRODUCED");
        ASSERT(json_get_bool(json_get(
            &collect_reply.data, "receipt_reused")));
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "receipt_written")));
        ASSERT(!json_get_bool(json_get(
            &collect_reply.data, "discovery_called")));
        ASSERT_EQ(zd_collect_genesis_calls, 1u);
        ASSERT_EQ(zd_collect_begin_calls, 0u);
        ASSERT_EQ(zd_collect_poll_calls, 0u);
        zcl_command_reply_free(&collect_reply);
        node_rpc_client_set_test_hook(NULL);
        zcl_command_reply_init(&provider_status_reply,
                               "zcl.dev_publication_status.v1");
        zcl_native_handle_dev_publication_status(
            &provider_status_request, &provider_status_reply);
        ASSERT_EQ(provider_status_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "status")),
                      "SOURCE_REPRODUCED");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "storage_ack")),
                      "2/2");
        ASSERT_EQ(json_get_int(json_get(
                      &provider_status_reply.data, "providers")), 2);
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "blocker")),
                      "physical_off_host_attestation_not_represented");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "reproduced")),
                      "signed_distinct_source_reconstruction");
        ASSERT(!json_get_bool(json_get(
            &provider_status_reply.data,
            "physical_independence_attested")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data, "github_mirror")),
                      "recorded_declared");
        ASSERT_STR_EQ(json_get_str(json_get(
                          &provider_status_reply.data,
                          "provider_record_root")),
                      provider_record_hex);
        zcl_command_reply_free(&provider_status_reply);
        json_free(&mirror_input);
        json_free(&provider_status_input);

        json_free(&workspace_manifest_input);
        json_free(&passport_plan_input);
        zcl_command_reply_free(&publish_commit_reply);
        json_free(&publish_commit_input);
        zcl_command_reply_free(&seal_reply);
        json_free(&seal_input);
        zcl_command_reply_free(&publish_plan_reply);
        json_free(&publish_plan_input);
        secp256k1_context_destroy(publish_ctx);
        test_rm_rf(publication_seed);

        json_set_str((struct json_value *)json_get(&accept_input, "lane"),
                     "PROVEN");
        struct zcl_command_reply proven_reply;
        zcl_command_reply_init(&proven_reply, "zcl.zcode_accept.v1");
        zcl_native_handle_zcode_accept(&accept_request, &proven_reply);
        ASSERT_EQ(proven_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(proven_reply.error.code, "BAD_ACCEPT_INPUT");
        zcl_command_reply_free(&proven_reply);
        zcl_command_reply_free(&lane_reply);
        json_free(&lane_input);
        zcl_command_reply_free(&accept_reply);
        json_free(&accept_input);

        struct json_value evidence_input;
        json_init(&evidence_input); json_set_object(&evidence_input);
        (void)json_push_kv_str(&evidence_input, "workspace", workspace);
        (void)json_push_kv_str(&evidence_input, "datadir", workspace);
        (void)json_push_kv_str(&evidence_input, "action_id", action_id);
        struct zcl_command_request evidence_request = {
            .input = &evidence_input,
        };
        struct zcl_command_reply evidence_reply;
        zcl_command_reply_init(&evidence_reply, "zcl.zcode_evidence.v1");
        zcl_native_handle_zcode_evidence(&evidence_request, &evidence_reply);
        ASSERT_EQ(evidence_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&evidence_reply.data, "authority")),
                      "LOCAL_REPRODUCTION");
        ASSERT_EQ(json_get_int(json_get(&evidence_reply.data,
                                        "test_receipts")), 3);
        ASSERT_EQ(json_get_int(json_get(&evidence_reply.data,
                                        "fuzz_receipts")), 2);
        ASSERT_EQ(json_get_int(json_get(&evidence_reply.data,
                                        "review_receipts")), 1);
        ASSERT(json_get_bool(json_get(&evidence_reply.data,
                                      "test_satisfied")));
        ASSERT(json_get_bool(json_get(&evidence_reply.data,
                                      "fuzz_satisfied")));
        ASSERT(json_get_bool(json_get(&evidence_reply.data,
                                      "review_satisfied")));
        ASSERT(json_get_bool(json_get(&evidence_reply.data,
                                      "release_identity_satisfied")));
        ASSERT(json_get_bool(json_get(&evidence_reply.data,
                                      "policy_satisfied")));
        ASSERT(json_get_bool(json_get(&evidence_reply.data,
                                      "async_timings_available")));
        const struct json_value *latency = json_get(
            &evidence_reply.data, "latency");
        ASSERT(latency != NULL);
        /* Aggregate objects are additive: keep the original scalar key and
         * distinguish an absent remote stage from a measured local submit. */
        ASSERT(json_get(latency, "local_submit_us") != NULL);
        ASSERT_EQ(json_get_int(json_get(latency, "local_submit_us")),
                  timing_requested.elapsed_us);
        const struct json_value *submit_metric = json_get(latency, "local_submit");
        const struct json_value *remote_metric = json_get(latency, "remote_execution");
        ASSERT(submit_metric != NULL);
        ASSERT(remote_metric != NULL);
        ASSERT_EQ(json_get_int(json_get(submit_metric, "measured_count")), 1);
        ASSERT(json_get(submit_metric, "missing_count") != NULL);
        ASSERT_EQ(json_get_int(json_get(submit_metric, "missing_count")), 0);
        ASSERT_EQ(json_get_int(json_get(submit_metric, "p95_us")),
                  timing_requested.elapsed_us);
        ASSERT(json_get(remote_metric, "measured_count") != NULL);
        ASSERT_EQ(json_get_int(json_get(remote_metric, "measured_count")), 0);
        ASSERT_EQ(json_get_int(json_get(remote_metric, "missing_count")), 1);
        ASSERT(json_get_int(json_get(latency, "total_events")) >= 1);
        ASSERT(json_get(latency, "failure_events") != NULL);
        ASSERT_EQ(json_get_int(json_get(latency, "failure_events")), 0);
        ASSERT(json_get(latency, "retry_events") != NULL);
        ASSERT_EQ(json_get_int(json_get(latency, "retry_events")), 0);
        zcl_command_reply_free(&evidence_reply);
        json_free(&evidence_input);
        free(task_recipe_hex); free(task_recipe_wire);
        free(task_lock_hex); free(task_lock_wire);
        zcl_command_reply_free(&reply);
        json_free(&input);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    test_shm_reap_own("z23zd");
    node_rpc_client_set_test_hook(NULL);
    return failures;
}

static bool zd_index_store_task(const char *workspace,
                                struct vcs_zcode_task_v1 *task,
                                uint8_t out_root[32])
{
    uint8_t wire[VCS_ZCODE_TASK_WIRE_BYTES];
    return vcs_zcode_task_serialize(task, wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_task_root(task, out_root) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(workspace, out_root, wire, sizeof(wire));
}

static bool zd_index_store_scope(
    const char *workspace, const char *path, uint8_t out_root[32])
{
    struct vcs_zcode_write_scope_v1 scope;
    vcs_zcode_write_scope_init(&scope);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = vcs_zcode_write_scope_add(&scope, path) ==
            VCS_ZCODE_WRITE_SCOPE_OK &&
        vcs_zcode_write_scope_serialize(&scope, &wire, &wire_len) ==
            VCS_ZCODE_WRITE_SCOPE_OK &&
        vcs_zcode_write_scope_root(&scope, out_root) ==
            VCS_ZCODE_WRITE_SCOPE_OK &&
        vcs_object_put_addressed(workspace, out_root, wire, wire_len);
    free(wire);
    return ok;
}

static void zd_index_max_scope_path(size_t index, char path[256])
{
    if (index == 0) {
        (void)snprintf(path, 256, "src");
        return;
    }
    int prefix = snprintf(path, 256, "zz%02zu/", index);
    if (prefix <= 0 || prefix >= 255) {
        path[0] = '\0';
        return;
    }
    memset(path + prefix, 'a', 255u - (size_t)prefix);
    path[255] = '\0';
}

static bool zd_index_store_max_scope(
    const char *workspace, uint8_t out_root[32])
{
    struct vcs_zcode_write_scope_v1 scope;
    vcs_zcode_write_scope_init(&scope);
    char path[256];
    for (size_t i = 0; i < VCS_ZCODE_WRITE_SCOPE_MAX_PATHS; i++) {
        zd_index_max_scope_path(i, path);
        if (vcs_zcode_write_scope_add(&scope, path) !=
                VCS_ZCODE_WRITE_SCOPE_OK)
            return false;
    }
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = vcs_zcode_write_scope_serialize(&scope, &wire, &wire_len) ==
            VCS_ZCODE_WRITE_SCOPE_OK &&
        vcs_zcode_write_scope_root(&scope, out_root) ==
            VCS_ZCODE_WRITE_SCOPE_OK &&
        vcs_object_put_addressed(workspace, out_root, wire, wire_len);
    free(wire);
    return ok;
}

static bool zd_index_store_candidate(const char *workspace,
                                     struct vcs_zcode_candidate_v1 *candidate,
                                     uint8_t out_root[32])
{
    uint8_t wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    return vcs_zcode_candidate_serialize(candidate, wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_candidate_root(candidate, out_root) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(workspace, out_root, wire, sizeof(wire));
}

static bool zd_index_store_receipt(
    const char *workspace, struct vcs_zcode_work_receipt_v1 *receipt,
    uint8_t seed_value, uint8_t out_root[32])
{
    uint8_t seed[32], secret[32], pubkey[32];
    zd_root(seed, seed_value);
    ed25519_keypair(pubkey, secret, seed);
    bool ok = vcs_zcode_work_receipt_seal(receipt, secret, pubkey) ==
            VCS_ZCODE_DEV_OK;
    memset(secret, 0, sizeof(secret));
    uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    return ok && vcs_zcode_work_receipt_serialize(receipt, wire) ==
                     VCS_ZCODE_DEV_OK &&
        vcs_zcode_work_receipt_id(receipt, out_root) == VCS_ZCODE_DEV_OK &&
        vcs_object_put_addressed(workspace, out_root, wire, sizeof(wire));
}

static bool zd_index_drop_object(const char *workspace, const uint8_t root[32])
{
    char hex[65], path[4608];
    zcl_hex_encode(root, 32, hex);
    int n = snprintf(path, sizeof(path), "%s/.zvcs/objects/%c%c/%s",
                     workspace, hex[0], hex[1], hex + 2);
    return n > 0 && (size_t)n < sizeof(path) && unlink(path) == 0;
}

static bool zd_index_str_is(const char *value, const char *want)
{
    return value && strcmp(value, want) == 0;
}

static int test_zd_task_index(void)
{
    int failures = 0;
    TEST("zcode_dev: task index is a rebuildable projection over CAS wires") {
        char dir[256], workspace[4096];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "task_index");
        ASSERT(platform_directory_canonical_real(dir, workspace,
                                                 sizeof(workspace)));
        ASSERT(vcs_object_store_init(workspace));
        struct vcs_zcode_proof_policy_v1 policy;
        zd_policy(&policy);
        uint8_t policy_root[32];
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, policy_root),
                  VCS_ZCODE_DEV_OK);

        uint8_t scope_src[32], scope_docs[32], scope_child[32], scope_old[32];
        ASSERT(zd_index_store_max_scope(workspace, scope_src));
        ASSERT(zd_index_store_scope(workspace, "docs", scope_docs));
        ASSERT(zd_index_store_scope(workspace, "src/widget.c", scope_child));
        ASSERT(zd_index_store_scope(workspace, "src-old", scope_old));

        /* Two live tasks with the same exact source/goal and one expired
         * overlapping task, each a distinct canonical CAS wire. */
        struct vcs_zcode_task_v1 task_a, task_b, task_expired;
        zd_task(&task_a, policy_root);
        memcpy(task_a.write_scope_root, scope_src, 32);
        zd_task(&task_b, policy_root);
        zd_root(task_b.model_policy_root, 0x17);
        memcpy(task_b.write_scope_root, scope_docs, 32);
        zd_task(&task_expired, policy_root);
        zd_root(task_expired.model_policy_root, 0x27);
        zd_root(task_expired.goal_root, 0x28);
        memcpy(task_expired.write_scope_root, scope_child, 32);
        task_expired.expires_unix = 1000;
        uint8_t root_a[32], root_b[32], root_expired[32];
        ASSERT(zd_index_store_task(workspace, &task_a, root_a));
        ASSERT(zd_index_store_task(workspace, &task_b, root_b));
        ASSERT(zd_index_store_task(workspace, &task_expired, root_expired));

        /* Decoys: a same-size blob without task magic, and a valid task
         * wire stored under a false address. Neither may be projected. */
        uint8_t blob[VCS_ZCODE_TASK_WIRE_BYTES];
        memset(blob, 0x5a, sizeof(blob));
        uint8_t blob_hash[32];
        ASSERT(vcs_object_put(workspace, blob, sizeof(blob), VCS_TAG_BLOB,
                              blob_hash));
        uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_task_serialize(&task_b, task_wire),
                  VCS_ZCODE_DEV_OK);
        uint8_t false_address[32];
        zd_root(false_address, 0x66);
        ASSERT(vcs_object_put_addressed(workspace, false_address, task_wire,
                                        sizeof(task_wire)));

        const int64_t now = 1500;
        struct vcs_zcode_task_index *index =
            vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        ASSERT_EQ(vcs_zcode_task_index_task_count(index), 3);
        ASSERT_EQ(vcs_zcode_task_index_candidate_count(index), 0);
        char root_a_hex[65], root_b_hex[65], root_expired_hex[65];
        zcl_hex_encode(root_a, 32, root_a_hex);
        zcl_hex_encode(root_b, 32, root_b_hex);
        zcl_hex_encode(root_expired, 32, root_expired_hex);
        for (size_t i = 1; i < vcs_zcode_task_index_task_count(index); i++)
            ASSERT(strcmp(
                vcs_zcode_task_index_task_at(index, i - 1u)->task_root_hex,
                vcs_zcode_task_index_task_at(index, i)->task_root_hex) < 0);
        const struct vcs_zcode_task_index_entry *entry_a =
            vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_STR_EQ(entry_a->state, "AWAITING_CANDIDATE");
        ASSERT(!entry_a->expired);
        ASSERT_EQ(entry_a->expires_unix, 2000);
        const struct vcs_zcode_task_index_entry *entry_expired =
            vcs_zcode_task_index_find(index, root_expired);
        ASSERT(entry_expired != NULL);
        ASSERT(entry_expired->expired);
        ASSERT_STR_EQ(entry_expired->state, "EXPIRED");

        /* Recognized but invalid coordination evidence makes the whole scan
         * incomplete. Silently skipping it could hide an active conflicting
         * task and produce a false CLEAR verdict. */
        struct vcs_zcode_task_conflict conflict;
        ASSERT(!vcs_zcode_task_index_complete(index));
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &task_a, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_INCOMPLETE);
        ASSERT(zd_index_drop_object(workspace, false_address));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);

        /* Coordination is a deterministic observation over exact task and
         * scope roots. It neither assigns an owner nor claims execution. */
        ASSERT(vcs_zcode_task_index_complete(index));
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &task_a, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_DUPLICATE_ACTIVE_WORK);
        ASSERT_STR_EQ(conflict.task_root_hex, root_b_hex);
        struct vcs_zcode_task_v1 duplicate = task_a;
        zd_root(duplicate.model_policy_root, 0x31);
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &duplicate, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_DUPLICATE_ACTIVE_WORK);
        const char *smallest_duplicate = strcmp(root_a_hex, root_b_hex) < 0
            ? root_a_hex : root_b_hex;
        ASSERT_STR_EQ(conflict.task_root_hex, smallest_duplicate);
        ASSERT_STR_EQ(vcs_zcode_task_conflict_kind_string(conflict.kind),
                      "DUPLICATE_ACTIVE_WORK");

        struct vcs_zcode_task_v1 overlap = task_a;
        zd_root(overlap.model_policy_root, 0x32);
        zd_root(overlap.goal_root, 0x33);
        memcpy(overlap.write_scope_root, scope_child, 32);
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &overlap, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_WRITE_SCOPE_OVERLAP);
        ASSERT_STR_EQ(conflict.task_root_hex, root_a_hex);

        struct vcs_zcode_task_v1 clear = overlap;
        zd_root(clear.model_policy_root, 0x34);
        zd_root(clear.goal_root, 0x35);
        memcpy(clear.write_scope_root, scope_old, 32);
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &clear, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_CLEAR);

        struct vcs_zcode_task_v1 other_source = duplicate;
        zd_root(other_source.source_root, 0x36);
        zd_root(other_source.model_policy_root, 0x37);
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &other_source, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_CLEAR);

        struct vcs_zcode_task_v1 missing_scope = overlap;
        zd_root(missing_scope.model_policy_root, 0x38);
        zd_root(missing_scope.goal_root, 0x39);
        zd_root(missing_scope.write_scope_root, 0x3a);
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      index, workspace, &missing_scope, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_INCOMPLETE);
        ASSERT_STR_EQ(vcs_zcode_task_conflict_kind_string(conflict.kind),
                      "INCOMPLETE");

        struct vcs_zcode_task_index *timeless =
            vcs_zcode_task_index_build(workspace, 0);
        ASSERT(timeless != NULL);
        ASSERT(!vcs_zcode_task_index_complete(timeless));
        ASSERT(!vcs_zcode_task_index_complete(NULL));
        ASSERT_EQ(vcs_zcode_task_index_conflict(
                      timeless, workspace, &clear, &conflict),
                  VCS_ZCODE_TASK_CONFLICT_INCOMPLETE);
        vcs_zcode_task_index_free(timeless);

        /* A fresh build is the restart proof: nothing is cached, so the
         * projection agrees field-for-field with the previous one. */
        struct vcs_zcode_task_index *restarted =
            vcs_zcode_task_index_build(workspace, now);
        ASSERT(restarted != NULL);
        ASSERT(vcs_zcode_task_index_complete(restarted));
        ASSERT_EQ(vcs_zcode_task_index_task_count(restarted),
                  vcs_zcode_task_index_task_count(index));
        for (size_t i = 0; i < vcs_zcode_task_index_task_count(index); i++) {
            const struct vcs_zcode_task_index_entry *before =
                vcs_zcode_task_index_task_at(index, i);
            const struct vcs_zcode_task_index_entry *after =
                vcs_zcode_task_index_task_at(restarted, i);
            ASSERT_STR_EQ(before->task_root_hex, after->task_root_hex);
            ASSERT_STR_EQ(before->source_root_hex, after->source_root_hex);
            ASSERT_STR_EQ(before->state, after->state);
        }
        vcs_zcode_task_index_free(restarted);

        /* A persisted candidate moves its task to CANDIDATE_ADMITTED. */
        struct vcs_zcode_candidate_v1 candidate;
        zd_candidate(&candidate, &task_a, root_a);
        uint8_t candidate_root[32];
        ASSERT(zd_index_store_candidate(workspace, &candidate, candidate_root));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        ASSERT_EQ(vcs_zcode_task_index_candidate_count(index), 1);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_EQ(entry_a->candidate_count, 1u);
        ASSERT_STR_EQ(entry_a->state, "CANDIDATE_ADMITTED");
        const struct vcs_zcode_task_candidate_entry *candidate_entry =
            vcs_zcode_task_index_candidate_at(index, 0);
        ASSERT_STR_EQ(candidate_entry->task_root_hex, root_a_hex);
        uint8_t author[32];
        zd_root(author, 12);
        char author_hex[65];
        zcl_hex_encode(author, 32, author_hex);
        ASSERT_STR_EQ(candidate_entry->author_pubkey_hex, author_hex);

        /* app_runs is evidence over the same CAS, not task state. A signed
         * APP_RUN receipt whose nested observation is absent is visible but
         * incomplete. Once the exact observation arrives, it is accepted as
         * display evidence only when it joins an earlier passing BUILD under
         * the same task/candidate/policy/toolchain. */
        struct vcs_zcode_work_receipt_v1 build_receipt = {
            .schema_version = VCS_ZCODE_DEV_VERSION,
            .work_kind = VCS_ZCODE_WORK_BUILD,
            .status = VCS_ZCODE_WORK_PASS,
            .exit_status = 0,
            .started_unix = 1200,
            .finished_unix = 1210,
        };
        memcpy(build_receipt.task_root, root_a, 32);
        memcpy(build_receipt.candidate_root, candidate_root, 32);
        memcpy(build_receipt.proof_policy_root, policy_root, 32);
        memcpy(build_receipt.toolchain_capsule_root,
               task_a.toolchain_capsule_root, 32);
        zd_root(build_receipt.action_root, 0x90);
        zd_root(build_receipt.input_root, 0x91);
        static const uint8_t built_app[] = "exact-fixture-app-bytes";
        ASSERT(vcs_object_put(workspace, built_app, sizeof(built_app) - 1u,
                              VCS_TAG_BLOB, build_receipt.output_root));
        zd_root(build_receipt.lease_id, 0x93);
        zd_root(build_receipt.evidence_root, 0x94);
        zd_root(build_receipt.confinement_root, 0x95);
        uint8_t build_receipt_root[32];
        ASSERT(zd_index_store_receipt(workspace, &build_receipt, 0xa0,
                                      build_receipt_root));

        struct vcs_zcode_app_run_observation_v1 app_observation = {
            .schema_version = VCS_ZCODE_APP_RUN_OBSERVATION_VERSION,
            .flags = VCS_ZCODE_APP_RUN_PROVED_FLAGS,
            .exit_status = 0,
            .started_unix = 1220,
            .finished_unix = 1230,
        };
        memcpy(app_observation.task_root, root_a, 32);
        memcpy(app_observation.candidate_root, candidate_root, 32);
        memcpy(app_observation.build_receipt_root,
               build_receipt_root, 32);
        zd_root(app_observation.artifact_root, 0x96);
        zd_root(app_observation.invocation_root, 0x97);
        zd_root(app_observation.stdout_root, 0x98);
        zd_root(app_observation.stderr_root, 0x99);
        zd_root(app_observation.confinement_root, 0x9a);
        uint8_t app_wire[VCS_ZCODE_APP_RUN_OBSERVATION_WIRE_BYTES];
        uint8_t app_observation_root[32];
        ASSERT_EQ(vcs_zcode_app_run_observation_v1_serialize(
                      &app_observation, app_wire), VCS_ZCODE_APP_RUN_OK);
        ASSERT_EQ(vcs_zcode_app_run_observation_v1_root(
                      &app_observation, app_observation_root),
                  VCS_ZCODE_APP_RUN_OK);
        struct vcs_zcode_work_receipt_v1 app_receipt = {
            .schema_version = VCS_ZCODE_DEV_VERSION,
            .work_kind = VCS_ZCODE_WORK_APP_RUN,
            .status = VCS_ZCODE_WORK_PASS,
            .exit_status = 0,
            .started_unix = 1220,
            .finished_unix = 1230,
        };
        memcpy(app_receipt.task_root, root_a, 32);
        memcpy(app_receipt.candidate_root, candidate_root, 32);
        memcpy(app_receipt.proof_policy_root, policy_root, 32);
        memcpy(app_receipt.toolchain_capsule_root,
               task_a.toolchain_capsule_root, 32);
        memcpy(app_receipt.input_root, app_observation.invocation_root, 32);
        memcpy(app_receipt.output_root, app_observation_root, 32);
        memcpy(app_receipt.evidence_root, app_observation_root, 32);
        memcpy(app_receipt.confinement_root,
               app_observation.confinement_root, 32);
        zd_root(app_receipt.action_root, 0x9b);
        zd_root(app_receipt.lease_id, 0x9c);
        uint8_t app_receipt_root[32];
        ASSERT(zd_index_store_receipt(workspace, &app_receipt, 0xa1,
                                      app_receipt_root));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_EQ(entry_a->app_run_receipt_count, 1u);
        ASSERT_EQ(entry_a->valid_app_run_receipt_count, 0u);
        ASSERT_STR_EQ(entry_a->state, "EVIDENCE_READY");
        ASSERT(vcs_object_put_addressed(
            workspace, app_observation_root, app_wire, sizeof(app_wire)));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_EQ(entry_a->app_run_receipt_count, 1u);
        /* The observation names an arbitrary artifact rather than the exact
         * output committed by its build receipt.  A matching task/candidate
         * is not enough to establish the built-artifact -> executed-artifact
         * relation. */
        ASSERT_EQ(entry_a->valid_app_run_receipt_count, 0u);

        /* Bind a second observation to the exact, present object committed
         * by the referenced build receipt. Only this relation is valid. */
        memcpy(app_observation.artifact_root,
               build_receipt.output_root, 32);
        ASSERT_EQ(vcs_zcode_app_run_observation_v1_serialize(
                      &app_observation, app_wire), VCS_ZCODE_APP_RUN_OK);
        ASSERT_EQ(vcs_zcode_app_run_observation_v1_root(
                      &app_observation, app_observation_root),
                  VCS_ZCODE_APP_RUN_OK);
        ASSERT(vcs_object_put_addressed(
            workspace, app_observation_root, app_wire, sizeof(app_wire)));
        memcpy(app_receipt.output_root, app_observation_root, 32);
        memcpy(app_receipt.evidence_root, app_observation_root, 32);
        zd_root(app_receipt.action_root, 0x9d);
        zd_root(app_receipt.lease_id, 0x9e);
        memset(app_receipt.signer_pubkey, 0,
               sizeof(app_receipt.signer_pubkey));
        memset(app_receipt.signature, 0, sizeof(app_receipt.signature));
        ASSERT(zd_index_store_receipt(workspace, &app_receipt, 0xa2,
                                      app_receipt_root));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_EQ(entry_a->app_run_receipt_count, 2u);
        ASSERT_EQ(entry_a->valid_app_run_receipt_count, 1u);
        char app_receipt_hex[65], app_observation_hex[65];
        zcl_hex_encode(app_receipt_root, 32, app_receipt_hex);
        zcl_hex_encode(app_observation_root, 32, app_observation_hex);
        ASSERT_STR_EQ(entry_a->latest_app_run_receipt_hex,
                      app_receipt_hex);
        ASSERT_STR_EQ(entry_a->latest_app_run_observation_hex,
                      app_observation_hex);
        ASSERT_EQ(entry_a->latest_app_run_flags,
                  VCS_ZCODE_APP_RUN_PROVED_FLAGS);
        ASSERT_EQ(entry_a->latest_app_run_status, VCS_ZCODE_WORK_PASS);
        ASSERT_EQ(entry_a->latest_app_run_exit_status, 0);
        ASSERT_EQ(entry_a->latest_app_run_finished_unix, 1230);
        ASSERT_STR_EQ(entry_a->state, "EVIDENCE_READY");

        /* Search filters compose and report totals. */
        struct vcs_zcode_task_search search = {0};
        const struct vcs_zcode_task_index_entry *rows[8];
        ASSERT_EQ(vcs_zcode_task_index_search(index, &search, rows, 8), 3);
        search.state = "AWAITING_CANDIDATE";
        ASSERT_EQ(vcs_zcode_task_index_search(index, &search, rows, 8), 1);
        ASSERT_STR_EQ(rows[0]->task_root_hex, root_b_hex);
        search.state = NULL;
        search.author = author_hex;
        ASSERT_EQ(vcs_zcode_task_index_search(index, &search, rows, 8), 1);
        ASSERT_STR_EQ(rows[0]->task_root_hex, root_a_hex);
        search.author = NULL;
        char task_prefix[9];
        memcpy(task_prefix, root_b_hex, 8);
        task_prefix[8] = '\0';
        search.task_root = task_prefix;
        ASSERT_EQ(vcs_zcode_task_index_search(index, &search, rows, 8), 1);
        search.task_root = NULL;
        search.state = "EXPIRED";
        ASSERT_EQ(vcs_zcode_task_index_search(index, &search, rows, 8), 1);
        ASSERT_STR_EQ(rows[0]->task_root_hex, root_expired_hex);
        search.state = NULL;

        /* A newer candidate must not inherit an older signed objection. */
        uint8_t stale_proof_wire[VCS_ZCODE_PROOF_SET_WIRE_MAX], stale_proof[32];
        size_t stale_proof_len = 0;
        ASSERT_EQ(vcs_zcode_proof_set_serialize(
            (const uint8_t (*)[32])&build_receipt_root, 1,
            stale_proof_wire, sizeof(stale_proof_wire), &stale_proof_len),
            VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_proof_set_root(
            (const uint8_t (*)[32])&build_receipt_root, 1, stale_proof),
            VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(workspace, stale_proof,
                                         stale_proof_wire, stale_proof_len));
        uint8_t reviewer_seed[32], reviewer_key[32], reviewer_secret[32];
        zd_root(reviewer_seed, 0xa3);
        ed25519_keypair(reviewer_key, reviewer_secret, reviewer_seed);
        struct vcs_zcode_review_v1 stale_review = {
            .schema_version = VCS_ZCODE_DEV_VERSION,
            .verdict = VCS_ZCODE_REVIEW_REQUEST_CHANGES,
            .sequence = 1, .created_unix = 1240,
        };
        memcpy(stale_review.task_root, root_a, 32);
        memcpy(stale_review.candidate_root, candidate_root, 32);
        memcpy(stale_review.proof_policy_root, policy_root, 32);
        memcpy(stale_review.proof_set_root, stale_proof, 32);
        memcpy(stale_review.reviewer_pubkey, reviewer_key, 32);
        zd_root(stale_review.findings_root, 0xd0);
        uint8_t stale_review_wire[VCS_ZCODE_REVIEW_WIRE_BYTES], stale_review_root[32];
        ASSERT_EQ(vcs_zcode_review_serialize(&stale_review, stale_review_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_review_root(&stale_review, stale_review_root), VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(workspace, stale_review_root,
                                         stale_review_wire, sizeof(stale_review_wire)));
        struct vcs_zcode_work_receipt_v1 stale_receipt = build_receipt;
        stale_receipt.work_kind = VCS_ZCODE_WORK_REVIEW;
        stale_receipt.started_unix = 1235; stale_receipt.finished_unix = 1245;
        memcpy(stale_receipt.output_root, stale_review_root, 32);
        memcpy(stale_receipt.evidence_root, stale_proof, 32);
        uint8_t stale_receipt_root[32];
        ASSERT(zd_index_store_receipt(workspace, &stale_receipt, 0xa3,
                                      stale_receipt_root));
        memset(reviewer_secret, 0, sizeof(reviewer_secret));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_EQ(entry_a->latest_review_verdict, VCS_ZCODE_REVIEW_REQUEST_CHANGES);
        ASSERT_EQ(entry_a->review_count, 1u);
        struct vcs_zcode_candidate_v1 newer_candidate = candidate;
        newer_candidate.sequence = 2;
        newer_candidate.created_unix = 1250;
        zd_root(newer_candidate.patch_root, 0xd1);
        zd_root(newer_candidate.candidate_source_root, 0xd2);
        uint8_t newer_root[32];
        ASSERT(zd_index_store_candidate(workspace, &newer_candidate, newer_root));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        char newer_hex[65]; zcl_hex_encode(newer_root, 32, newer_hex);
        ASSERT_STR_EQ(entry_a->latest_candidate_root_hex, newer_hex);
        ASSERT_EQ(entry_a->latest_review_verdict, 0);
        ASSERT_EQ(entry_a->review_count, 0u);
        ASSERT(zd_index_drop_object(workspace, newer_root));
        ASSERT(zd_index_drop_object(workspace, stale_receipt_root));
        ASSERT(zd_index_drop_object(workspace, stale_review_root));
        ASSERT(zd_index_drop_object(workspace, stale_proof));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);

        /* The CAS object is the only truth: deleting the candidate wire
         * drops it from the projection; deleting a task wire drops the
         * task. */
        ASSERT(zd_index_drop_object(workspace, candidate_root));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        ASSERT_EQ(vcs_zcode_task_index_candidate_count(index), 0);
        entry_a = vcs_zcode_task_index_find(index, root_a);
        ASSERT(entry_a != NULL);
        ASSERT_STR_EQ(entry_a->state, "AWAITING_CANDIDATE");
        ASSERT(zd_index_drop_object(workspace, root_b));
        vcs_zcode_task_index_free(index);
        index = vcs_zcode_task_index_build(workspace, now);
        ASSERT(index != NULL);
        ASSERT_EQ(vcs_zcode_task_index_task_count(index), 2);
        ASSERT(vcs_zcode_task_index_find(index, root_b) == NULL);
        vcs_zcode_task_index_free(index);

        /* The typed surface lists the same projection. It judges expiry at
         * the real wall clock, so add one task that is still live. */
        struct vcs_zcode_task_v1 task_live;
        zd_task(&task_live, policy_root);
        zd_root(task_live.model_policy_root, 0x37);
        zd_root(task_live.goal_root, 0x38);
        task_live.expires_unix = (int64_t)platform_time_wall_unix() + 3600;
        uint8_t root_live[32];
        ASSERT(zd_index_store_task(workspace, &task_live, root_live));
        /* Restore the exact earlier candidate so the typed projection must
         * expose its generation and the already-present receipt evidence. */
        ASSERT(zd_index_store_candidate(
            workspace, &candidate, candidate_root));
        char root_live_hex[65];
        zcl_hex_encode(root_live, 32, root_live_hex);
        char scope_src_hex[65];
        zcl_hex_encode(scope_src, 32, scope_src_hex);
        char candidate_root_hex[65], candidate_source_hex[65];
        char patch_hex[65], receipt_action_hex[65], work_receipt_hex[65];
        zcl_hex_encode(candidate_root, 32, candidate_root_hex);
        zcl_hex_encode(candidate.candidate_source_root, 32,
                       candidate_source_hex);
        zcl_hex_encode(candidate.patch_root, 32, patch_hex);
        zcl_hex_encode(build_receipt.action_root, 32, receipt_action_hex);
        zcl_hex_encode(build_receipt_root, 32, work_receipt_hex);
        struct json_value tasks_input;
        json_init(&tasks_input);
        json_set_object(&tasks_input);
        (void)json_push_kv_str(&tasks_input, "workspace", workspace);
        struct zcl_command_request tasks_request = { .input = &tasks_input };
        struct zcl_command_reply tasks_reply;
        zcl_command_reply_init(&tasks_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&tasks_request, &tasks_reply);
        ASSERT_EQ(tasks_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&tasks_reply.data, "tasks_scanned")),
                  3);
        ASSERT_STR_EQ(json_get_str(json_get(&tasks_reply.data, "authority")),
                      "REBUILT_CAS_TASK_PROJECTION");
        const struct json_value *tasks = json_get(&tasks_reply.data, "tasks");
        ASSERT(tasks != NULL);
        ASSERT_EQ(json_size(tasks), 3u);
        bool saw_awaiting = false, saw_expired = false;
        const struct json_value *task_a_row = NULL;
        for (size_t i = 0; i < 3; i++) {
            const struct json_value *task_row = json_at(tasks, i);
            saw_awaiting |= zd_index_str_is(
                json_get_str(json_get(task_row, "state")),
                "AWAITING_CANDIDATE");
            saw_expired |= zd_index_str_is(
                json_get_str(json_get(task_row, "state")), "EXPIRED");
            if (zd_index_str_is(
                    json_get_str(json_get(task_row, "task_root")),
                    root_a_hex))
                task_a_row = task_row;
        }
        ASSERT(saw_awaiting && saw_expired);
        ASSERT(task_a_row != NULL);
        char work_id[32];
        (void)snprintf(work_id, sizeof(work_id), "work-%.12s", root_a_hex);
        ASSERT_STR_EQ(json_get_str(json_get(task_a_row, "work_id")), work_id);
        ASSERT_STR_EQ(json_get_str(json_get(
                          task_a_row, "write_scope_root")), scope_src_hex);
        ASSERT(json_get(task_a_row, "claimed_write_paths") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(
                          task_a_row, "latest_candidate_source_root")),
                      candidate_source_hex);
        ASSERT_STR_EQ(json_get_str(json_get(task_a_row, "latest_patch_root")),
                      patch_hex);
        ASSERT(json_get(task_a_row, "latest_candidate_root") == NULL);
        ASSERT_STR_EQ(json_get_str(json_get(
                          task_a_row, "assignment_status")), "UNOBSERVED");
        ASSERT_STR_EQ(json_get_str(json_get(
                          task_a_row, "active_execution")), "UNOBSERVED");
        ASSERT_STR_EQ(json_get_str(json_get(
                          task_a_row, "blocker_class")), "expired");
        const struct json_value *safe_next =
            json_get(task_a_row, "safe_next");
        ASSERT(safe_next != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(safe_next, "command")),
                      "zcode.work.status");
        const struct json_value *safe_input = json_get(safe_next, "input");
        ASSERT(safe_input != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(safe_input, "workspace")),
                      workspace);
        ASSERT_STR_EQ(json_get_str(json_get(safe_input, "work")),
                      root_a_hex);
        ASSERT_EQ(json_get_int(json_get(task_a_row, "receipt_count")), 1);
        ASSERT_EQ(json_get_int(json_get(
                      task_a_row, "passing_receipt_count")), 1);
        ASSERT(json_get(task_a_row, "agent_context_root") == NULL);

        /* Exercise the real registry serializer so the compact projection is
         * proven inside the leaf's declared response budget, not only as an
         * unbounded direct-handler object. */
        const struct zcl_command_registry *registry = zcl_command_catalog();
        const struct zcl_command_spec *tasks_spec =
            zcl_command_registry_find(registry, "zcode.tasks", NULL);
        ASSERT(tasks_spec != NULL);
        ASSERT_EQ(tasks_spec->budget_bytes, ZCL_COMMAND_LIST_BUDGET);
        struct zcl_command_context tasks_context = {
            .registry = registry,
            .granted_capabilities = ~(uint64_t)0,
            .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
        };
        char serialized[ZCL_COMMAND_LIST_BUDGET + 1u];
        enum zcl_command_exit serialized_exit = ZCL_COMMAND_EXIT_INTERNAL;
        size_t serialized_len = zcl_command_registry_execute_json(
            registry, tasks_spec, &tasks_context, &tasks_input, true,
            "zcode.tasks", "normal", 0, 0, NULL,
            serialized, sizeof(serialized), &serialized_exit);
        ASSERT(serialized_len > 0);
        ASSERT(serialized_len <= ZCL_COMMAND_LIST_BUDGET);
        ASSERT_EQ(serialized_exit, ZCL_COMMAND_EXIT_OK);
        ASSERT(strstr(serialized, "REBUILT_CAS_TASK_PROJECTION") != NULL);

        /* JSON escaping, not raw path length, owns the response bound. A
         * quote-heavy canonical workspace fails as a serialized typed error
         * before any CAS scan rather than disappearing at envelope encoding. */
        char quote_segment[252];
        memset(quote_segment, '"', sizeof(quote_segment) - 1u);
        quote_segment[sizeof(quote_segment) - 1u] = '\0';
        char quote_dir_a[1024], quote_dir_b[1536];
        ASSERT(snprintf(quote_dir_a, sizeof(quote_dir_a), "%s/%s",
                        dir, quote_segment) > 0);
        ASSERT_EQ(mkdir(quote_dir_a, 0700), 0);
        ASSERT(snprintf(quote_dir_b, sizeof(quote_dir_b), "%s/%s",
                        quote_dir_a, quote_segment) > 0);
        ASSERT_EQ(mkdir(quote_dir_b, 0700), 0);
        struct json_value bounded_input;
        json_init(&bounded_input);
        json_set_object(&bounded_input);
        (void)json_push_kv_str(&bounded_input, "workspace", quote_dir_b);
        (void)json_push_kv_bool(&bounded_input, "details", true);
        enum zcl_command_exit bounded_exit = ZCL_COMMAND_EXIT_INTERNAL;
        size_t bounded_len = zcl_command_registry_execute_json(
            registry, tasks_spec, &tasks_context, &bounded_input, true,
            "zcode.tasks", "normal", 0, 0, NULL,
            serialized, sizeof(serialized), &bounded_exit);
        ASSERT(bounded_len > 0);
        ASSERT(bounded_len <= ZCL_COMMAND_LIST_BUDGET);
        ASSERT_EQ(bounded_exit, ZCL_COMMAND_EXIT_INVALID);
        ASSERT(strstr(serialized, "WORKSPACE_RESPONSE_BOUND") != NULL);
        json_free(&bounded_input);

        /* Detailed mode is deliberately one-row and binds receipt-selected
         * evidence to its precise provenance without inflating the compact
         * coordination board. */
        struct json_value detail_input;
        json_init(&detail_input);
        json_set_object(&detail_input);
        (void)json_push_kv_str(&detail_input, "workspace", workspace);
        (void)json_push_kv_str(&detail_input, "task_root", root_a_hex);
        (void)json_push_kv_bool(&detail_input, "details", true);
        struct zcl_command_request detail_request = { .input = &detail_input };
        struct zcl_command_reply detail_reply;
        zcl_command_reply_init(&detail_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&detail_request, &detail_reply);
        ASSERT_EQ(detail_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&detail_reply.data, "rendered")), 1);
        ASSERT_EQ(json_get_int(json_get(&detail_reply.data, "limit")), 1);
        const struct json_value *detail_tasks =
            json_get(&detail_reply.data, "tasks");
        ASSERT(detail_tasks != NULL);
        const struct json_value *detail_row = json_at(detail_tasks, 0);
        char acceptance_hex[65];
        zcl_hex_encode(task_a.acceptance_tests_root, 32, acceptance_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "acceptance_tests_root")), acceptance_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "latest_review_root")), "");
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "latest_candidate_root")),
                      candidate_root_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "latest_receipt_action_root")),
                      receipt_action_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "latest_work_receipt_root")),
                      work_receipt_hex);
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "latest_lane_proof_set_root")), "");
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "latest_lane_receipt_root")), "");
        ASSERT(!json_get_bool(json_get(
            detail_row, "agent_context_ambiguous")));
        ASSERT_STR_EQ(json_get_str(json_get(
                          detail_row, "agent_context_root")), "");
        const struct json_value *claimed_paths =
            json_get(detail_row, "claimed_write_paths");
        ASSERT(claimed_paths != NULL);
        size_t first_scope_page = json_size(claimed_paths);
        ASSERT(first_scope_page > 1u);
        ASSERT(first_scope_page <= 16u);
        ASSERT_STR_EQ(json_get_str(json_at(claimed_paths, 0)), "src");
        ASSERT_EQ(json_get_int(json_get(
                      detail_row, "claimed_write_paths_total")), 64);
        ASSERT_EQ(json_get_int(json_get(
                      detail_row, "claimed_write_paths_rendered")),
                  (int64_t)first_scope_page);
        ASSERT_EQ(json_get_int(json_get(
                      detail_row, "claimed_write_paths_offset")), 0);
        ASSERT_EQ(json_get_int(json_get(
                      detail_row, "claimed_write_paths_next_offset")),
                  (int64_t)first_scope_page);
        ASSERT(json_get_bool(json_get(
            detail_row, "claimed_write_paths_truncated")));
        const struct json_value *scope_next =
            json_get(detail_row, "claimed_write_paths_next");
        ASSERT(scope_next != NULL);
        ASSERT_STR_EQ(json_get_str(json_get(scope_next, "command")),
                      "zcode.tasks");
        const struct json_value *scope_next_input =
            json_get(scope_next, "input");
        ASSERT(scope_next_input != NULL);
        ASSERT_EQ(json_get_int(json_get(scope_next_input, "scope_offset")),
                  (int64_t)first_scope_page);
        const struct json_value *detail_candidates =
            json_get(detail_row, "candidates");
        ASSERT(detail_candidates != NULL);
        ASSERT_EQ(json_size(detail_candidates), 1u);
        ASSERT_STR_EQ(json_get_str(json_get(
                          json_at(detail_candidates, 0), "candidate_root")),
                      candidate_root_hex);

        /* The maximum canonical scope remains inside the real command budget,
         * and its typed next page starts at the next exact sorted prefix. */
        enum zcl_command_exit detail_exit = ZCL_COMMAND_EXIT_INTERNAL;
        size_t detail_len = zcl_command_registry_execute_json(
            registry, tasks_spec, &tasks_context, &detail_input, true,
            "zcode.tasks", "normal", 0, 0, NULL,
            serialized, sizeof(serialized), &detail_exit);
        ASSERT(detail_len > 0);
        ASSERT(detail_len <= ZCL_COMMAND_LIST_BUDGET);
        ASSERT_EQ(detail_exit, ZCL_COMMAND_EXIT_OK);

        size_t scope_seen = 0;
        while (scope_seen < VCS_ZCODE_WRITE_SCOPE_MAX_PATHS) {
            struct json_value page_input;
            json_init(&page_input); json_set_object(&page_input);
            (void)json_push_kv_str(&page_input, "workspace", workspace);
            (void)json_push_kv_str(&page_input, "task_root", root_a_hex);
            (void)json_push_kv_bool(&page_input, "details", true);
            (void)json_push_kv_int(&page_input, "scope_offset",
                                   (int64_t)scope_seen);
            struct zcl_command_request page_request = { .input = &page_input };
            struct zcl_command_reply page_reply;
            zcl_command_reply_init(&page_reply, "zcl.zcode_tasks.v1");
            zcl_native_handle_zcode_tasks(&page_request, &page_reply);
            ASSERT_EQ(page_reply.exit_code, ZCL_COMMAND_EXIT_OK);
            const struct json_value *page_row = json_at(
                json_get(&page_reply.data, "tasks"), 0);
            const struct json_value *page_paths =
                page_row ? json_get(page_row, "claimed_write_paths") : NULL;
            size_t page_count = page_paths ? json_size(page_paths) : 0;
            ASSERT(page_count > 0);
            for (size_t i = 0; i < page_count; i++) {
                char expected[256];
                zd_index_max_scope_path(scope_seen + i, expected);
                ASSERT_STR_EQ(json_get_str(json_at(page_paths, i)), expected);
            }
            scope_seen += page_count;
            ASSERT_EQ(json_get_int(json_get(
                          page_row, "claimed_write_paths_next_offset")),
                      scope_seen < VCS_ZCODE_WRITE_SCOPE_MAX_PATHS
                          ? (int64_t)scope_seen : -1);
            zcl_command_reply_free(&page_reply);
            json_free(&page_input);
        }
        ASSERT_EQ(scope_seen, VCS_ZCODE_WRITE_SCOPE_MAX_PATHS);

        (void)json_push_kv_int(&detail_input, "scope_offset",
                               (int64_t)first_scope_page);
        struct zcl_command_reply next_scope_reply;
        zcl_command_reply_init(&next_scope_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&detail_request, &next_scope_reply);
        ASSERT_EQ(next_scope_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *next_scope_row = json_at(
            json_get(&next_scope_reply.data, "tasks"), 0);
        ASSERT(next_scope_row != NULL);
        ASSERT_EQ(json_get_int(json_get(
                      next_scope_row, "claimed_write_paths_offset")),
                  (int64_t)first_scope_page);
        char expected_scope_path[256];
        zd_index_max_scope_path(first_scope_page, expected_scope_path);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(
                          next_scope_row, "claimed_write_paths"), 0)),
                      expected_scope_path);
        zcl_command_reply_free(&next_scope_reply);

        json_set_int((struct json_value *)json_get(
                         &detail_input, "scope_offset"),
                     VCS_ZCODE_WRITE_SCOPE_MAX_PATHS);
        struct zcl_command_reply bad_scope_offset_reply;
        zcl_command_reply_init(&bad_scope_offset_reply,
                               "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&detail_request,
                                      &bad_scope_offset_reply);
        ASSERT_EQ(bad_scope_offset_reply.exit_code,
                  ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(bad_scope_offset_reply.error.code,
                      "BAD_SCOPE_OFFSET");
        zcl_command_reply_free(&bad_scope_offset_reply);

        struct json_value wrong_mode_input;
        json_init(&wrong_mode_input); json_set_object(&wrong_mode_input);
        (void)json_push_kv_str(&wrong_mode_input, "workspace", workspace);
        (void)json_push_kv_int(&wrong_mode_input, "scope_offset", 0);
        struct zcl_command_request wrong_mode_request = {
            .input = &wrong_mode_input,
        };
        struct zcl_command_reply wrong_mode_reply;
        zcl_command_reply_init(&wrong_mode_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&wrong_mode_request,
                                      &wrong_mode_reply);
        ASSERT_EQ(wrong_mode_reply.exit_code, ZCL_COMMAND_EXIT_INVALID);
        ASSERT_STR_EQ(wrong_mode_reply.error.code, "BAD_SCOPE_OFFSET");
        zcl_command_reply_free(&wrong_mode_reply);
        json_free(&wrong_mode_input);
        zcl_command_reply_free(&detail_reply);
        json_free(&detail_input);
        zcl_command_reply_free(&tasks_reply);
        (void)json_push_kv_str(&tasks_input, "state", "AWAITING_CANDIDATE");
        struct zcl_command_reply live_reply;
        zcl_command_reply_init(&live_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&tasks_request, &live_reply);
        ASSERT_EQ(live_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&live_reply.data,
                                        "total_matches")), 1);
        const struct json_value *live_tasks =
            json_get(&live_reply.data, "tasks");
        ASSERT(live_tasks != NULL);
        ASSERT_STR_EQ(
            json_get_str(json_get(json_at(live_tasks, 0), "task_root")),
            root_live_hex);
        zcl_command_reply_free(&live_reply);
        json_set_str((struct json_value *)json_get(&tasks_input, "state"),
                     "EXPIRED");
        struct zcl_command_reply expired_reply;
        zcl_command_reply_init(&expired_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&tasks_request, &expired_reply);
        ASSERT_EQ(expired_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&expired_reply.data,
                                        "total_matches")), 2);
        const struct json_value *expired_tasks =
            json_get(&expired_reply.data, "tasks");
        ASSERT(expired_tasks != NULL);
        bool saw_expired_root = false;
        for (size_t i = 0; i < 2; i++) {
            const char *root =
                json_get_str(json_get(json_at(expired_tasks, i), "task_root"));
            saw_expired_root |= zd_index_str_is(root, root_expired_hex);
        }
        ASSERT(saw_expired_root);
        zcl_command_reply_free(&expired_reply);
        json_set_str((struct json_value *)json_get(&tasks_input, "state"),
                     "NO_SUCH_STATE");
        struct zcl_command_reply empty_reply;
        zcl_command_reply_init(&empty_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&tasks_request, &empty_reply);
        ASSERT_EQ(empty_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_EQ(json_get_int(json_get(&empty_reply.data,
                                        "total_matches")), 0);
        ASSERT_EQ(empty_reply.next_count, 1u);
        ASSERT_STR_EQ(empty_reply.next[0].command, "discover.describe");
        ASSERT_STR_EQ(empty_reply.next[0].input_json,
                      "{\"path\":\"zcode.work.start\"}");
        zcl_command_reply_free(&empty_reply);

        /* A task root without its exact scope bytes cannot answer what paths
         * it claims. The detailed coordination view refuses instead of
         * presenting an empty or implicitly clear scope. */
        ASSERT(zd_index_drop_object(workspace, scope_src));
        struct json_value missing_scope_input;
        json_init(&missing_scope_input);
        json_set_object(&missing_scope_input);
        (void)json_push_kv_str(&missing_scope_input, "workspace", workspace);
        (void)json_push_kv_str(&missing_scope_input, "task_root", root_a_hex);
        (void)json_push_kv_bool(&missing_scope_input, "details", true);
        struct zcl_command_request missing_scope_request = {
            .input = &missing_scope_input,
        };
        struct zcl_command_reply missing_scope_reply;
        zcl_command_reply_init(&missing_scope_reply, "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&missing_scope_request,
                                      &missing_scope_reply);
        ASSERT_EQ(missing_scope_reply.exit_code, ZCL_COMMAND_EXIT_BLOCKED);
        ASSERT_STR_EQ(missing_scope_reply.error.code,
                      "TASK_SCOPE_INCOMPLETE");
        ASSERT_STR_EQ(missing_scope_reply.error.evidence, scope_src_hex);
        zcl_command_reply_free(&missing_scope_reply);
        json_set_bool((struct json_value *)json_get(
                          &missing_scope_input, "details"), false);
        struct zcl_command_reply compact_missing_scope_reply;
        zcl_command_reply_init(&compact_missing_scope_reply,
                               "zcl.zcode_tasks.v1");
        zcl_native_handle_zcode_tasks(&missing_scope_request,
                                      &compact_missing_scope_reply);
        ASSERT_EQ(compact_missing_scope_reply.exit_code, ZCL_COMMAND_EXIT_OK);
        const struct json_value *compact_missing_row = json_at(
            json_get(&compact_missing_scope_reply.data, "tasks"), 0);
        ASSERT(compact_missing_row != NULL);
        ASSERT(json_get(compact_missing_row, "claimed_write_paths") == NULL);
        zcl_command_reply_free(&compact_missing_scope_reply);
        json_free(&missing_scope_input);
        json_free(&tasks_input);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_async_no_peer_next(void)
{
    int failures = 0;
    TEST("zcode_dev: empty-worker async refusal names z23 join") {
        /* NULL work is the start state: capable_peers returns 0. */
        const char *next = boot_zcode_async_log_no_peer(NULL, NULL, "act", 0);
        ASSERT(next != NULL);
        ASSERT(strstr(next, "z23 join") != NULL);
        ASSERT(strstr(next, "-packagehost") == NULL);
        ASSERT(strstr(next, "-buildworker") == NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* The task-context carrier: the same three wires (task, goal preimage,
 * proof policy) verify at export, persist as one ordinary content.v2
 * package, and re-verify from stored bytes at admit — with the goal text
 * round-tripping and every named refusal actually refusing. */
static int test_zd_task_context(void)
{
    int failures = 0;
    TEST("zcode_dev: task-context carrier binds goal and policy to the task") {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "task-context");
        struct vcs_package_store *store = vcs_package_store_open(
            dir, UINT64_C(256) * 1024u * 1024u);
        ASSERT(store != NULL);

        struct vcs_zcode_proof_policy_v1 policy;
        zd_policy(&policy);
        uint8_t policy_root[32];
        ASSERT_EQ(vcs_zcode_proof_policy_root(&policy, policy_root),
                  VCS_ZCODE_DEV_OK);
        uint8_t policy_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_proof_policy_serialize(&policy, policy_wire),
                  VCS_ZCODE_DEV_OK);
        struct vcs_zcode_task_v1 task;
        zd_task(&task, policy_root);
        static const char goal_text[] =
            "Cut the stage-3 fold cost without weakening a single proof "
            "rule; the deterministic suite stays green or the work is "
            "worth nothing.";
        sha3_256((const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                 task.goal_root);
        uint8_t task_wire[VCS_ZCODE_TASK_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_task_serialize(&task, task_wire),
                  VCS_ZCODE_DEV_OK);
        uint8_t task_root[32];
        ASSERT_EQ(vcs_zcode_task_root(&task, task_root), VCS_ZCODE_DEV_OK);

        /* verify_wires: the happy arm, then every named refusal. The task
         * from zd_task expires at 2000, so 1500 is live and 2500 is not. */
        struct vcs_zcode_task_v1 parsed;
        uint8_t derived[32];
        ASSERT_EQ(vcs_zcode_task_context_verify_wires(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      policy_wire, sizeof(policy_wire), 1500, &parsed, NULL,
                      derived),
                  VCS_ZCODE_TASK_CONTEXT_OK);
        ASSERT(memcmp(derived, task_root, 32) == 0);
        ASSERT(parsed.expires_unix == task.expires_unix);
        ASSERT_EQ(vcs_zcode_task_context_verify_wires(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      policy_wire, sizeof(policy_wire), 2500, NULL, NULL,
                      NULL),
                  VCS_ZCODE_TASK_CONTEXT_TASK_EXPIRED);
        static const char wrong_goal[] = "ship whatever, tests are for cowards";
        ASSERT_EQ(vcs_zcode_task_context_verify_wires(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)wrong_goal, sizeof(wrong_goal) - 1u,
                      policy_wire, sizeof(policy_wire), 1500, NULL, NULL,
                      NULL),
                  VCS_ZCODE_TASK_CONTEXT_GOAL);
        static const char nul_goal[] = "a\0b";
        ASSERT_EQ(vcs_zcode_task_context_verify_wires(
                      task_wire, sizeof(task_wire), (const uint8_t *)nul_goal,
                      sizeof(nul_goal) - 1u, policy_wire, sizeof(policy_wire),
                      1500, NULL, NULL, NULL),
                  VCS_ZCODE_TASK_CONTEXT_GOAL);
        /* A valid but DIFFERENT policy roots to a mismatch, not a wire
         * error: minimum_matching_receipts moves without breaking
         * validate. */
        struct vcs_zcode_proof_policy_v1 other_policy;
        zd_policy(&other_policy);
        other_policy.minimum_matching_receipts = 3;
        uint8_t other_wire[VCS_ZCODE_PROOF_POLICY_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_proof_policy_serialize(&other_policy,
                                                   other_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_task_context_verify_wires(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      other_wire, sizeof(other_wire), 1500, NULL, NULL,
                      NULL),
                  VCS_ZCODE_TASK_CONTEXT_POLICY_MISMATCH);
        uint8_t garbage_wire[VCS_ZCODE_TASK_WIRE_BYTES];
        memset(garbage_wire, 0xa5, sizeof(garbage_wire));
        ASSERT_EQ(vcs_zcode_task_context_verify_wires(
                      garbage_wire, sizeof(garbage_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      policy_wire, sizeof(policy_wire), 1500, NULL, NULL,
                      NULL),
                  VCS_ZCODE_TASK_CONTEXT_TASK_WIRE);

        /* export: deterministic root, refusal of the expired arm. */
        uint8_t context_root[32], context_root_again[32];
        ASSERT_EQ(vcs_zcode_task_context_export(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      policy_wire, sizeof(policy_wire), store, 1500,
                      context_root),
                  VCS_ZCODE_TASK_CONTEXT_OK);
        ASSERT_EQ(vcs_zcode_task_context_export(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      policy_wire, sizeof(policy_wire), store, 1500,
                      context_root_again),
                  VCS_ZCODE_TASK_CONTEXT_OK);
        ASSERT(memcmp(context_root, context_root_again, 32) == 0);
        ASSERT_EQ(vcs_zcode_task_context_export(
                      task_wire, sizeof(task_wire),
                      (const uint8_t *)goal_text, sizeof(goal_text) - 1u,
                      policy_wire, sizeof(policy_wire), store, 2500,
                      context_root_again),
                  VCS_ZCODE_TASK_CONTEXT_TASK_EXPIRED);

        /* admit from stored bytes: goal round-trips, the derived root is
         * the task's own, a short goal cap truncates but still reports
         * the full length, and both the flipped expectation and the
         * expired clock refuse. */
        struct vcs_zcode_task_v1 admitted;
        struct vcs_zcode_proof_policy_v1 admitted_policy = {0};
        char goal_back[VCS_ZCODE_TASK_CONTEXT_GOAL_MAX + 1u];
        size_t goal_back_len = 0;
        uint8_t admit_root[32];
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, context_root, task_root, 1500, &admitted,
                      &admitted_policy,
                      (uint8_t *)goal_back, sizeof(goal_back), &goal_back_len,
                      admit_root),
                  VCS_ZCODE_TASK_CONTEXT_OK);
        ASSERT(goal_back_len == sizeof(goal_text) - 1u);
        ASSERT(memcmp(goal_back, goal_text, goal_back_len) == 0);
        ASSERT(memcmp(admit_root, task_root, 32) == 0);
        ASSERT(admitted.max_cpu_seconds == task.max_cpu_seconds);
        ASSERT_EQ(admitted_policy.schema_version, policy.schema_version);
        ASSERT_EQ(admitted_policy.required_proofs, policy.required_proofs);
        char tiny_goal[8];
        size_t tiny_len = 0;
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, context_root, NULL, 1500, NULL, NULL,
                      (uint8_t *)tiny_goal, sizeof(tiny_goal), &tiny_len,
                      NULL),
                  VCS_ZCODE_TASK_CONTEXT_OK);
        ASSERT(tiny_len == sizeof(goal_text) - 1u);
        ASSERT(memcmp(tiny_goal, goal_text, sizeof(tiny_goal)) == 0);
        uint8_t flipped[32];
        memcpy(flipped, task_root, 32);
        flipped[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, context_root, flipped, 1500, NULL,
                      &admitted_policy, NULL, 0,
                      NULL, NULL),
                  VCS_ZCODE_TASK_CONTEXT_TASK_MISMATCH);
        ASSERT_EQ(admitted_policy.schema_version, 0);
        ASSERT_EQ(admitted_policy.required_proofs, 0);
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, context_root, task_root, 2500, NULL, NULL, NULL,
                      0, NULL, NULL),
                  VCS_ZCODE_TASK_CONTEXT_TASK_EXPIRED);

        /* admit re-derives from PERSISTED bytes: a reopened store with no
         * in-memory state from export verifies the same context. */
        vcs_package_store_close(store);
        store = vcs_package_store_open(dir, UINT64_C(256) * 1024u * 1024u);
        ASSERT(store != NULL);
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, context_root, task_root, 1500, NULL, NULL,
                      (uint8_t *)goal_back, sizeof(goal_back) - 1u,
                      &goal_back_len, NULL),
                  VCS_ZCODE_TASK_CONTEXT_OK);
        ASSERT(goal_back_len == sizeof(goal_text) - 1u);

        /* A package that is not the fixed three-file carrier refuses on
         * shape, and an absent root refuses on the store rule — the two
         * confusions an operator can actually hit. */
        struct vcs_package_manifest stray;
        vcs_package_manifest_init(&stray);
        ASSERT(vcs_package_content_add_file(
            &stray, VCS_ZCODE_TASK_CONTEXT_TASK_PATH, VCS_PACKAGE_MODE_FILE,
            task_wire, sizeof(task_wire)));
        uint8_t *stray_wire = NULL;
        size_t stray_wire_len = 0;
        ASSERT(vcs_package_manifest_serialize(&stray, &stray_wire,
                                              &stray_wire_len));
        uint8_t stray_root[32];
        ASSERT(vcs_package_manifest_root(&stray, stray_root));
        uint8_t stored_stray[32];
        ASSERT_EQ(vcs_package_store_put_manifest(store, stray_wire,
                                                 stray_wire_len,
                                                 stored_stray),
                  VCS_PACKAGE_STORE_OK);
        ASSERT(memcmp(stored_stray, stray_root, 32) == 0);
        ASSERT_EQ(vcs_package_content_put_file(
                      store, stray_root, VCS_ZCODE_TASK_CONTEXT_TASK_PATH,
                      task_wire, sizeof(task_wire)),
                  VCS_PACKAGE_STORE_OK);
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, stray_root, NULL, 1500, NULL, NULL, NULL, 0,
                      NULL, NULL),
                  VCS_ZCODE_TASK_CONTEXT_MANIFEST);
        uint8_t bogus_root[32];
        memset(bogus_root, 0xb0, sizeof(bogus_root));
        ASSERT_EQ(vcs_zcode_task_context_admit(
                      store, bogus_root, NULL, 1500, NULL, NULL, NULL, 0,
                      NULL, NULL),
                  VCS_ZCODE_TASK_CONTEXT_STORE);
        vcs_package_manifest_free(&stray);
        free(stray_wire);

        vcs_package_store_close(store);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

static bool zd_publication_wire_refused(const uint8_t *wire, size_t length)
{
    struct vcs_zcode_publication_v1 out;
    uint8_t zero[sizeof(out)] = {0};
    memset(&out, 0xa5, sizeof(out));
    return vcs_zcode_publication_parse(wire, length, &out) != VCS_ZCODE_DEV_OK &&
           memcmp(&out, zero, sizeof(out)) == 0;
}

static bool zd_publication_bad_wires(const uint8_t golden[440])
{
    for (size_t length = 0; length < 440; length++)
        if (!zd_publication_wire_refused(golden, length)) return false;
    uint8_t wire[441];
    memcpy(wire, golden, 440);
    wire[440] = 0;
    if (!zd_publication_wire_refused(wire, sizeof(wire))) return false;
    const size_t bad_offsets[] = {0, 8, 10, 11, 12, 13, 14, 15, 160, 292, 324};
    for (size_t i = 0; i < sizeof(bad_offsets) / sizeof(bad_offsets[0]); i++) {
        memcpy(wire, golden, 440);
        wire[bad_offsets[i]] = 0x7f;
        if (!zd_publication_wire_refused(wire, 440)) return false;
    }
    const size_t zero_offsets[] = {16, 48, 80, 112, 272, 304, 344, 376};
    for (size_t i = 0; i < sizeof(zero_offsets) / sizeof(zero_offsets[0]); i++) {
        memcpy(wire, golden, 440);
        memset(wire + zero_offsets[i], 0, zero_offsets[i] == 376 ? 64 : 32);
        if (!zd_publication_wire_refused(wire, 440)) return false;
    }
    memcpy(wire, golden, 440);
    memset(wire + 336, 0, 8);
    if (!zd_publication_wire_refused(wire, 440)) return false;
    memcpy(wire, golden, 440);
    memset(wire + 144, 'a', 128);
    return zd_publication_wire_refused(wire, 440);
}

static bool zd_publication_bad_refs(const uint8_t golden[440])
{
    static const char *const refs[] = {"", "HEAD", "refs/", "refs//main",
        "refs/heads/", "refs/heads/.hidden", "refs/heads/a..b",
        "refs/heads/a.lock", "refs/heads/a.", "refs/heads/a b",
        "refs/heads/a@{b", "refs/heads/a~1", "refs/heads/a\\b"};
    uint8_t wire[440];
    for (size_t i = 0; i < sizeof(refs) / sizeof(refs[0]); i++) {
        memcpy(wire, golden, sizeof(wire));
        memset(wire + 144, 0, 128);
        memcpy(wire + 144, refs[i], strlen(refs[i]));
        if (!zd_publication_wire_refused(wire, sizeof(wire))) return false;
    }
    return true;
}

static bool zd_publication_binding_mutations(const uint8_t golden[440],
    const uint8_t pubkey[32], const uint8_t expected_root[32])
{
    const size_t offsets[] = {10, 16, 48, 80, 112, 155, 272, 304, 336, 344, 376};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
        uint8_t wire[440], root[32];
        struct vcs_zcode_publication_v1 changed;
        memcpy(wire, golden, sizeof(wire));
        if (offsets[i] == 10) wire[10] = VCS_ZCODE_PUBLICATION_GIT_OID_32;
        else wire[offsets[i]] ^= 1;
        if (vcs_zcode_publication_parse(wire, sizeof(wire), &changed) != VCS_ZCODE_DEV_OK ||
            vcs_zcode_publication_root(&changed, root) != VCS_ZCODE_DEV_OK ||
            memcmp(root, expected_root, 32) == 0 ||
            vcs_zcode_publication_verify(&changed, pubkey) != VCS_ZCODE_DEV_ERR_SIGNATURE)
            return false;
    }
    return true;
}

static bool zd_publication_extended_roundtrip(
    const struct vcs_zcode_publication_v1 *original,
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    struct vcs_zcode_publication_v1 intent = *original, parsed;
    intent.git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_32;
    memset(intent.expected_base, 0x51, 32);
    memset(intent.head_commit, 0x62, 32);
    memset(intent.target_ref, 'a', 127);
    memcpy(intent.target_ref, "refs/heads/", 11);
    intent.target_ref[127] = 0;
    uint8_t wire[440], wrong_signer[32];
    memcpy(wrong_signer, pubkey, 32);
    wrong_signer[0] ^= 1;
    return vcs_zcode_publication_seal(&intent, secret, pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_serialize(&intent, wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_parse(wire, sizeof(wire), &parsed) == VCS_ZCODE_DEV_OK &&
        parsed.git_object_format == VCS_ZCODE_PUBLICATION_GIT_OID_32 &&
        parsed.expected_base[31] == 0x51 && parsed.head_commit[31] == 0x62 &&
        strlen(parsed.target_ref) == 127 &&
        vcs_zcode_publication_verify(&parsed, pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_verify(&parsed, wrong_signer) == VCS_ZCODE_DEV_ERR_SIGNATURE;
}

static bool zd_publication_load_refused(const char *dir, const uint8_t root[32],
                                       const uint8_t signer[32])
{
    struct vcs_zcode_publication_v1 out;
    uint8_t zero[sizeof(out)] = {0};
    memset(&out, 0xa5, sizeof(out));
    return !vcs_zcode_publication_load_verified(dir, root, signer, &out) &&
        memcmp(&out, zero, sizeof(out)) == 0;
}

static bool zd_publication_cas(const uint8_t wire[440], const uint8_t root[32],
                                const uint8_t signer[32])
{
    char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "publication_intent");
    struct vcs_repo *repo = vcs_open(dir);
    if (!repo) { test_rm_rf(dir); return false; }
    vcs_close(repo);
    uint8_t wrong_root[32], missing[32], oversized_root[32], wrong_signer[32];
    memcpy(wrong_root, root, 32); wrong_root[0] ^= 1;
    memcpy(missing, root, 32); missing[0] ^= 2;
    memcpy(oversized_root, root, 32); oversized_root[0] ^= 3;
    memcpy(wrong_signer, signer, 32); wrong_signer[0] ^= 1;
    uint8_t oversized[441], loaded_wire[440];
    memcpy(oversized, wire, 440); oversized[440] = 0;
    struct vcs_zcode_publication_v1 out;
    bool ok = vcs_object_put_addressed(dir, root, wire, 440) &&
        vcs_zcode_publication_load_verified(dir, root, signer, &out) &&
        vcs_zcode_publication_serialize(&out, loaded_wire) == VCS_ZCODE_DEV_OK &&
        memcmp(loaded_wire, wire, 440) == 0 &&
        vcs_object_put_addressed(dir, wrong_root, wire, 440) &&
        zd_publication_load_refused(dir, wrong_root, signer) &&
        zd_publication_load_refused(dir, missing, signer) &&
        zd_publication_load_refused(dir, root, wrong_signer) &&
        vcs_object_put_addressed(dir, oversized_root, oversized, sizeof(oversized)) &&
        zd_publication_load_refused(dir, oversized_root, signer);
    test_rm_rf(dir);
    return ok;
}

static bool zd_publication_store_refused(const char *dir,
    const struct vcs_zcode_publication_v1 *intent, const uint8_t signer[32])
{
    uint8_t out[32];
    memset(out, 0xa5, sizeof(out));
    return !vcs_zcode_publication_store_verified(dir, intent, signer, out) &&
        !zcl_bytes_any_set(out, sizeof(out));
}

static bool zd_publication_store_invalid(const char *dir,
    const struct vcs_zcode_publication_v1 *intent,
    const uint8_t signer[32], const uint8_t root[32])
{
    uint8_t wrong_signer[32], invalid_root[32];
    struct vcs_zcode_publication_v1 invalid = *intent;
    memcpy(wrong_signer, signer, 32); wrong_signer[0] ^= 1;
    invalid.signature[0] ^= 1;
    bool ok = vcs_zcode_publication_root(&invalid, invalid_root) == VCS_ZCODE_DEV_OK &&
        zd_publication_store_refused(dir, &invalid, signer) &&
        !vcs_object_has(dir, invalid_root) &&
        zd_publication_store_refused(dir, NULL, signer) &&
        zd_publication_store_refused(dir, intent, NULL) &&
        zd_publication_store_refused(NULL, intent, signer) &&
        zd_publication_store_refused(dir, intent, wrong_signer) &&
        !vcs_object_has(dir, root);
    invalid = *intent;
    invalid.schema_version = 0;
    return ok && zd_publication_store_refused(dir, &invalid, signer) &&
        !vcs_object_has(dir, root);
}

static bool zd_publication_store_collision(
    const struct vcs_zcode_publication_v1 *intent,
    const uint8_t signer[32], const uint8_t root[32])
{
    char dir[512];
    /* A successful generic dedup put does not verify occupied CAS bytes. */
    test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "publication_collision");
    uint8_t corrupt[1] = {0x71}, *raw = NULL;
    size_t length = 0;
    bool ok = vcs_object_store_init(dir) &&
        vcs_object_put_addressed(dir, root, corrupt, sizeof(corrupt));
    if (ok) ok = zd_publication_store_refused(dir, intent, signer) &&
        vcs_object_load_raw_bounded(dir, root, 1, &raw, &length) == 0 &&
        length == 1 && raw[0] == corrupt[0];
    free(raw);
    test_rm_rf(dir);
    return ok;
}

#if !defined(_WIN32)
static bool zd_publication_store_parent(const char *dir,
    const struct vcs_zcode_publication_v1 *intent, const uint8_t signer[32])
{
    uint8_t root[32];
    memset(root, 0xa5, sizeof(root));
    bool restricted = chmod(dir, 0300) == 0;
    bool initialized = restricted && vcs_object_store_init(dir);
    bool stored = restricted && vcs_zcode_publication_store_verified(dir, intent, signer, root);
    bool restored = chmod(dir, 0700) == 0;
    return restricted && restored && !initialized && !stored &&
        !zcl_bytes_any_set(root, sizeof(root));
}
#endif

static bool zd_publication_store(const struct vcs_zcode_publication_v1 *intent,
                                 const uint8_t signer[32], const uint8_t root[32])
{
    char dir[512];
    test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "publication_store");
    uint8_t stored[32];
    struct vcs_zcode_publication_v1 loaded;
    bool ok = zd_publication_store_refused(dir, intent, signer) &&
        !vcs_object_store_initialized(dir) && vcs_object_store_init(dir) &&
        zd_publication_store_invalid(dir, intent, signer, root);
#if !defined(_WIN32)
    if (ok) ok = zd_publication_store_parent(dir, intent, signer);
#endif
    if (ok) ok = vcs_zcode_publication_store_verified(dir, intent, signer, stored) &&
        memcmp(stored, root, 32) == 0 &&
        vcs_zcode_publication_load_verified(dir, stored, signer, &loaded) &&
        vcs_zcode_publication_store_verified(dir, intent, signer, stored) &&
        memcmp(stored, root, 32) == 0;
    test_rm_rf(dir);
    return ok && zd_publication_store_collision(intent, signer, root);
}

static int test_zd_publication_intent(void)
{
    int failures = 0;
    TEST("publication intent: canonical signed bytes bind every publication field") {
        uint8_t seed[32] = {71}, secret[32], pubkey[32];
        ed25519_keypair(pubkey, secret, seed);
        struct vcs_zcode_publication_v1 intent = {
            .schema_version = 1,
            .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
            .target_ref = "refs/heads/main",
            .created_unix = 1234,
        };
        memset(intent.candidate_root, 1, 32);
        memset(intent.proof_set_root, 2, 32);
        memset(intent.target_identity_root, 3, 32);
        memset(intent.authority_root, 4, 32);
        memset(intent.expected_base, 5, 20);
        memset(intent.head_commit, 6, 20);
        ASSERT_EQ(vcs_zcode_publication_seal(&intent, secret, pubkey), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_publication_verify(&intent, pubkey), VCS_ZCODE_DEV_OK);
        uint8_t wire[VCS_ZCODE_PUBLICATION_WIRE_BYTES], golden[440] = {0};
        ASSERT_EQ(vcs_zcode_publication_serialize(&intent, wire), VCS_ZCODE_DEV_OK);
        memcpy(golden, "ZCPUBI\r\n", 8);
        golden[8] = 1;
        golden[10] = 1;
        memset(golden + 16, 1, 32);
        memset(golden + 48, 2, 32);
        memset(golden + 80, 3, 32);
        memset(golden + 112, 4, 32);
        memcpy(golden + 144, "refs/heads/main", 15);
        memset(golden + 272, 5, 20);
        memset(golden + 304, 6, 20);
        golden[336] = 0xd2;
        golden[337] = 0x04;
        memcpy(golden + 344, pubkey, 32);
        struct sha3_256_ctx sha;
        uint8_t signing_root[32], expected_root[32], root[32];
        static const char signing_domain[] = "zcl.zcode.publication.signing.v1";
        sha3_256_init(&sha);
        sha3_256_write(&sha, (const uint8_t *)signing_domain, sizeof(signing_domain));
        sha3_256_write(&sha, golden, 376);
        sha3_256_finalize(&sha, signing_root);
        ed25519_sign(golden + 376, signing_root, 32, secret, pubkey);
        ASSERT(memcmp(wire, golden, sizeof(golden)) == 0);
        static const char domain[] = "zcl.zcode.publication.v1";
        sha3_256_init(&sha);
        sha3_256_write(&sha, (const uint8_t *)domain, sizeof(domain));
        sha3_256_write(&sha, golden, sizeof(golden));
        sha3_256_finalize(&sha, expected_root);
        ASSERT_EQ(vcs_zcode_publication_root(&intent, root), VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(root, expected_root, 32) == 0);
        ASSERT(zd_publication_bad_wires(golden));
        ASSERT(zd_publication_bad_refs(golden));
        ASSERT(zd_publication_binding_mutations(golden, pubkey, root));
        ASSERT(zd_publication_extended_roundtrip(&intent, secret, pubkey));
        ASSERT(zd_publication_cas(golden, root, pubkey));
        ASSERT(zd_publication_store(&intent, pubkey, root));
        struct vcs_zcode_publication_v1 parsed;
        ASSERT_EQ(vcs_zcode_publication_parse(wire, sizeof(wire), &parsed), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_publication_verify(&parsed, pubkey), VCS_ZCODE_DEV_OK);
        parsed.signature[0] ^= 1;
        ASSERT_EQ(vcs_zcode_publication_root(&parsed, expected_root), VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(root, expected_root, 32) != 0);
        ASSERT_EQ(vcs_zcode_publication_verify(&parsed, pubkey), VCS_ZCODE_DEV_ERR_SIGNATURE);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_publication_attachment(void)
{
    int failures = 0;
    TEST("publication attachment: signed bundle and exact pair survive restart") {
        uint8_t seed[32] = {91}, secret[32], signer[32];
        ed25519_keypair(signer, secret, seed);
        struct vcs_zcode_publication_v1 intent = {
            .schema_version = 1,
            .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
            .target_ref = "refs/heads/main",
            .created_unix = 1000,
        };
        memset(intent.candidate_root, 1, 32);
        memset(intent.proof_set_root, 2, 32);
        memset(intent.target_identity_root, 3, 32);
        memset(intent.authority_root, 4, 32);
        memset(intent.expected_base, 5, 20);
        memset(intent.head_commit, 6, 20);
        ASSERT_EQ(vcs_zcode_publication_seal(&intent, secret, signer),
                  VCS_ZCODE_DEV_OK);
        struct vcs_zcode_publication_attachment_v1 attachment = {
            .schema_version = 1,
            .created_unix = 1001,
        };
        ASSERT_EQ(vcs_zcode_publication_root(&intent, attachment.publication_root),
                  VCS_ZCODE_DEV_OK);
        memset(attachment.bundle_sha256, 7, 32);
        memcpy(attachment.expected_base, intent.expected_base, 32);
        memcpy(attachment.head_commit, intent.head_commit, 32);
        ASSERT_EQ(vcs_zcode_publication_attachment_seal(&attachment, secret, signer),
                  VCS_ZCODE_DEV_OK);
        uint8_t root[32], stored[32];
        ASSERT_EQ(vcs_zcode_publication_attachment_root(&attachment, root),
                  VCS_ZCODE_DEV_OK);
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "publication_attachment");
        ASSERT(vcs_object_store_init(dir));
        ASSERT(!vcs_zcode_publication_attachment_store_verified(
            dir, &attachment, signer, stored));
        ASSERT(!vcs_object_has(dir, root));
        ASSERT(vcs_zcode_publication_store_verified(dir, &intent, signer, stored));
        ASSERT(vcs_zcode_publication_attachment_store_verified(
            dir, &attachment, signer, stored));
        ASSERT(memcmp(stored, root, 32) == 0);
        struct vcs_zcode_publication_attachment_v1 loaded;
        ASSERT(vcs_zcode_publication_attachment_load_verified(
            dir, root, signer, &loaded));
        ASSERT(memcmp(&loaded, &attachment, sizeof(loaded)) == 0);
        uint8_t wire[VCS_ZCODE_PUBLICATION_ATTACHMENT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_publication_attachment_serialize(&attachment, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_publication_attachment_parse(wire, sizeof(wire), &loaded),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(&loaded, &attachment, sizeof(loaded)) == 0);
        wire[10] = 1;
        ASSERT(vcs_zcode_publication_attachment_parse(wire, sizeof(wire), &loaded)
               != VCS_ZCODE_DEV_OK);
        struct vcs_zcode_publication_attachment_v1 wrong = attachment;
        wrong.bundle_sha256[0] ^= 1;
        ASSERT(!vcs_zcode_publication_attachment_store_verified(
            dir, &wrong, signer, stored));
        wrong = attachment;
        wrong.expected_base[0] ^= 1;
        ASSERT_EQ(vcs_zcode_publication_attachment_seal(&wrong, secret, signer),
                  VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_publication_attachment_store_verified(
            dir, &wrong, signer, stored));
        wrong = attachment;
        wrong.head_commit[0] ^= 1;
        ASSERT_EQ(vcs_zcode_publication_attachment_seal(&wrong, secret, signer),
                  VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_publication_attachment_store_verified(
            dir, &wrong, signer, stored));
        ASSERT(vcs_zcode_publication_attachment_store_verified(
            dir, &attachment, signer, stored));
        ASSERT(memcmp(stored, root, 32) == 0);
        ASSERT(vcs_zcode_publication_attachment_load_verified(
            dir, root, signer, &loaded));
        ASSERT(memcmp(&loaded, &attachment, sizeof(loaded)) == 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_zd_publication_result(void)
{
    int failures = 0;
    TEST("publication result: durable intent precedes each signed attempt") {
        uint8_t publisher_seed[32] = {83}, producer_seed[32] = {84};
        uint8_t publisher_secret[32], publisher[32], producer_secret[32], producer[32];
        ed25519_keypair(publisher, publisher_secret, publisher_seed);
        ed25519_keypair(producer, producer_secret, producer_seed);
        struct vcs_zcode_publication_v1 intent = {
            .schema_version = 1,
            .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
            .target_ref = "refs/heads/main",
            .created_unix = 1000,
        };
        memset(intent.candidate_root, 1, 32);
        memset(intent.proof_set_root, 2, 32);
        memset(intent.target_identity_root, 3, 32);
        memset(intent.authority_root, 4, 32);
        memset(intent.expected_base, 5, 20);
        memset(intent.head_commit, 6, 20);
        ASSERT_EQ(vcs_zcode_publication_seal(&intent, publisher_secret, publisher),
                  VCS_ZCODE_DEV_OK);
        uint8_t intent_root[32], result_root[32], stored[32];
        ASSERT_EQ(vcs_zcode_publication_root(&intent, intent_root), VCS_ZCODE_DEV_OK);
        struct vcs_zcode_publication_result_v1 result = {
            .schema_version = 1,
            .outcome = VCS_ZCODE_PUBLICATION_UNKNOWN,
            .attempted_unix = 1001,
        };
        memcpy(result.publication_root, intent_root, 32);
        memset(result.attempt_root, 7, 32);
        memset(result.evidence_root, 8, 32);
        ASSERT_EQ(vcs_zcode_publication_result_seal(&result, producer_secret, producer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_publication_result_root(&result, result_root),
                  VCS_ZCODE_DEV_OK);
        struct vcs_zcode_publication_result_v1 invalid = result;
        memset(invalid.evidence_root, 0, 32);
        ASSERT_EQ(vcs_zcode_publication_result_validate(&invalid),
                  VCS_ZCODE_DEV_ERR_ROOT_ZERO);
        invalid = result;
        invalid.signature[0] ^= 1;
        ASSERT(vcs_zcode_publication_result_verify(&invalid, producer)
               != VCS_ZCODE_DEV_OK);
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "publication_result");
        ASSERT(vcs_object_store_init(dir));
        ASSERT(!vcs_zcode_publication_result_store_verified(
            dir, &result, publisher, producer, stored));
        ASSERT(!zcl_bytes_any_set(stored, sizeof(stored)));
        ASSERT(!vcs_object_has(dir, result_root));
        ASSERT(vcs_zcode_publication_store_verified(dir, &intent, publisher, stored));
        ASSERT(memcmp(stored, intent_root, 32) == 0);
        ASSERT(!vcs_zcode_publication_result_store_verified(
            dir, &result, producer, producer, stored));
        ASSERT(!vcs_zcode_publication_result_store_verified(
            dir, &result, publisher, publisher, stored));
        ASSERT(vcs_zcode_publication_result_store_verified(
            dir, &result, publisher, producer, stored));
        ASSERT(memcmp(stored, result_root, 32) == 0);
        struct vcs_zcode_publication_result_v1 loaded;
        ASSERT(vcs_zcode_publication_result_load_verified(
            dir, result_root, publisher, producer, &loaded));
        ASSERT(memcmp(&loaded, &result, sizeof(result)) == 0);
        uint8_t wire[VCS_ZCODE_PUBLICATION_RESULT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_publication_result_serialize(&result, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_publication_result_parse(wire, sizeof(wire), &loaded),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(&loaded, &result, sizeof(result)) == 0);
        wire[11] = 1;
        ASSERT(vcs_zcode_publication_result_parse(wire, sizeof(wire), &loaded)
               != VCS_ZCODE_DEV_OK);
        wire[11] = 0;
        wire[10] = 0;
        ASSERT(vcs_zcode_publication_result_parse(wire, sizeof(wire), &loaded)
               != VCS_ZCODE_DEV_OK);
        ASSERT(zd_index_drop_object(dir, result_root));
        const uint8_t corrupt_result[] = "interrupted-publication-result";
        ASSERT(vcs_object_put_addressed(
            dir, result_root, corrupt_result, sizeof(corrupt_result)));
        ASSERT(vcs_zcode_publication_result_store_verified(
            dir, &result, publisher, producer, stored));
        ASSERT(memcmp(stored, result_root, 32) == 0);
        ASSERT(vcs_zcode_publication_result_load_verified(
            dir, result_root, publisher, producer, &loaded));
        ASSERT(memcmp(&loaded, &result, sizeof(result)) == 0);
        for (uint8_t outcome = VCS_ZCODE_PUBLICATION_ACCEPTED;
             outcome <= VCS_ZCODE_PUBLICATION_REJECTED; outcome++) {
            struct vcs_zcode_publication_result_v1 another = result;
            another.outcome = outcome;
            memset(another.attempt_root, outcome + 10, 32);
            another.attempted_unix += outcome;
            ASSERT_EQ(vcs_zcode_publication_result_seal(
                &another, producer_secret, producer), VCS_ZCODE_DEV_OK);
            ASSERT(vcs_zcode_publication_result_store_verified(
                dir, &another, publisher, producer, stored));
            ASSERT(memcmp(stored, result_root, 32) != 0);
            ASSERT(vcs_zcode_publication_result_load_verified(
                dir, stored, publisher, producer, &loaded));
            ASSERT(memcmp(&loaded, &another, sizeof(another)) == 0);
        }
        struct vcs_zcode_publication_index *projection =
            vcs_zcode_publication_index_build(dir);
        ASSERT(projection != NULL);
        ASSERT(vcs_zcode_publication_index_complete(projection));
        ASSERT_EQ(vcs_zcode_publication_index_count(projection), 3);
        char intent_hex[65];
        zcl_hex_encode(intent_root, 32, intent_hex);
        bool saw_unknown = false, saw_accepted = false, saw_rejected = false;
        for (size_t i = 0; i < 3; i++) {
            const struct vcs_zcode_publication_observation_entry *entry =
                vcs_zcode_publication_index_at(projection, i);
            ASSERT(entry != NULL);
            ASSERT_STR_EQ(entry->publication_root_hex, intent_hex);
            ASSERT_EQ(entry->kind, VCS_ZCODE_OBSERVATION_ATTEMPT_RESULT);
            saw_unknown |= entry->outcome == VCS_ZCODE_PUBLICATION_UNKNOWN;
            saw_accepted |= entry->outcome == VCS_ZCODE_PUBLICATION_ACCEPTED;
            saw_rejected |= entry->outcome == VCS_ZCODE_PUBLICATION_REJECTED;
        }
        ASSERT(saw_unknown && saw_accepted && saw_rejected);
        struct vcs_zcode_publication_recovery_view recovery;
        ASSERT(vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, VCS_ZCODE_RECOVERY_RECONCILE_REMOTE);
        ASSERT_EQ(recovery.attempt_results, 3);
        ASSERT_EQ(recovery.remote_receipts, 0);
        ASSERT_EQ(recovery.unknown_attempts, 1);
        ASSERT_EQ(recovery.accepted_attempts, 1);
        ASSERT_EQ(recovery.rejected_attempts, 1);
        char other_dir[512];
        test_make_tmpdir(other_dir, sizeof(other_dir), "zcode_dev",
                         "publication_foreign_projection");
        ASSERT(vcs_object_store_init(other_dir));
        struct vcs_zcode_publication_index *foreign_projection =
            vcs_zcode_publication_index_build(other_dir);
        ASSERT(foreign_projection != NULL);
        ASSERT(vcs_zcode_publication_index_complete(foreign_projection));
        ASSERT(!vcs_zcode_publication_index_recovery(
            foreign_projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, 0);
        vcs_zcode_publication_index_free(foreign_projection);
        test_rm_rf(other_dir);
        char moved_dir[512];
        int moved_len = snprintf(moved_dir, sizeof(moved_dir), "%s-moved", dir);
        ASSERT(moved_len > 0 && (size_t)moved_len < sizeof(moved_dir));
        ASSERT_EQ(rename(dir, moved_dir), 0);
        ASSERT_EQ(mkdir(dir, 0700), 0);
        ASSERT(vcs_object_store_init(dir));
        ASSERT(vcs_zcode_publication_store_verified(
            dir, &intent, publisher, stored));
        ASSERT(!vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, 0);
        test_rm_rf(dir);
        ASSERT_EQ(rename(moved_dir, dir), 0);
        uint8_t unrelated_root[32] = {99};
        ASSERT(!vcs_zcode_publication_index_recovery(
            projection, dir, unrelated_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, 0);
        ASSERT_EQ(recovery.attempt_results, 0);
        ASSERT(!vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, producer, &recovery));
        ASSERT_EQ(recovery.state, 0);
        vcs_zcode_publication_index_free(projection);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

/* A work pull receipt is the canonical work receipt with fixed pull
 * conventions. These cases bind that shape without a package: the
 * derived action root, the fixed confinement statement, REPRODUCE/PASS,
 * the exact root, and a CAS copy addressed by it. */
static void zd_pull_receipt_shape(struct vcs_zcode_work_receipt_v1 *r,
                                  uint8_t fill)
{
    memset(r, 0, sizeof(*r));
    r->schema_version = VCS_ZCODE_DEV_VERSION;
    uint8_t *roots[] = {
        r->task_root, r->candidate_root, r->input_root, r->output_root,
        r->proof_policy_root, r->toolchain_capsule_root, r->lease_id,
        r->evidence_root,
    };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++)
        memset(roots[i], fill + (uint8_t)i, 32);
    (void)vcs_zcode_work_pull_action_root(r->task_root, r->input_root,
                                          r->lease_id, r->action_root);
    static const char statement[] = VCS_ZCODE_WORK_PULL_CONFINEMENT;
    sha3_256((const uint8_t *)statement, sizeof(statement) - 1u,
             r->confinement_root);
    r->work_kind = VCS_ZCODE_WORK_REPRODUCE;
    r->status = VCS_ZCODE_WORK_PASS;
    r->started_unix = 1000;
    r->finished_unix = 1001;
}

static int test_zd_work_pull_receipt_shape(const uint8_t secret[32],
                                           const uint8_t observer[32])
{
    int failures = 0;
    TEST("work pull receipt: only the fixed pull shape verifies") {
        struct vcs_zcode_work_receipt_v1 r, bad;
        zd_pull_receipt_shape(&r, 0x40);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&r, secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&r),
                  VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        /* The action root names the task AND the package. */
        bad = r;
        bad.input_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&bad, secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&bad),
                  VCS_ZCODE_WORK_PULL_RECEIPT_NOT_PULL);
        bad = r;
        bad.confinement_root[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&bad, secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&bad),
                  VCS_ZCODE_WORK_PULL_RECEIPT_NOT_PULL);
        bad = r;
        bad.status = VCS_ZCODE_WORK_REFUSED;
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&bad, secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&bad),
                  VCS_ZCODE_WORK_PULL_RECEIPT_NOT_PULL);
        /* Any unsigned change breaks the observer's signature. */
        bad = r;
        bad.lease_id[0] ^= 1u;
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&bad),
                  VCS_ZCODE_WORK_PULL_RECEIPT_SIGNATURE);
        /* The action root also names the pointer: a re-signed receipt
         * moved to another pointer without re-deriving it is refused, and
         * no pointer at all is never a pull receipt. */
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&bad, secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&bad),
                  VCS_ZCODE_WORK_PULL_RECEIPT_NOT_PULL);
        bad = r;
        memset(bad.lease_id, 0, 32);
        (void)vcs_zcode_work_pull_action_root(bad.task_root, bad.input_root,
                                              bad.lease_id, bad.action_root);
        ASSERT(vcs_zcode_work_receipt_seal(&bad, secret, observer) !=
               VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_work_pull_receipt_check(&bad) !=
               VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_pull_receipt_marks(const uint8_t secret[32],
                                           const uint8_t observer[32])
{
    int failures = 0;
    TEST("work pull receipt: either pull marker keeps a receipt out of "
         "build evidence; an ordinary receipt carries neither") {
        struct vcs_zcode_work_receipt_v1 r, other;
        zd_pull_receipt_shape(&r, 0x50);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&r, secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_work_pull_receipt_claims_pull(&r));
        other = r;
        memset(other.confinement_root, 0x21, 32);
        ASSERT(vcs_zcode_work_pull_receipt_claims_pull(&other));
        other = r;
        memset(other.action_root, 0x22, 32);
        ASSERT(vcs_zcode_work_pull_receipt_claims_pull(&other));
        memset(other.confinement_root, 0x21, 32);
        ASSERT(!vcs_zcode_work_pull_receipt_claims_pull(&other));
        ASSERT(!vcs_zcode_work_pull_receipt_claims_pull(NULL));
        /* The locator address ignores times and signature only. */
        uint8_t a[32], b[32];
        vcs_zcode_work_pull_locator_address(&r, a);
        other = r;
        other.finished_unix += 60;
        vcs_zcode_work_pull_locator_address(&other, b);
        ASSERT(memcmp(a, b, 32) == 0);
        other.lease_id[0] ^= 1u;
        vcs_zcode_work_pull_locator_address(&other, b);
        ASSERT(memcmp(a, b, 32) != 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_pull_receipt_cas(const uint8_t secret[32],
                                         const uint8_t observer[32])
{
    int failures = 0;
    TEST("work pull receipt: CAS copy loads by its exact root only") {
        char workspace[512];
        test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                         "work-pull-receipt");
        ASSERT(vcs_object_store_init(workspace));
        struct vcs_zcode_work_receipt_v1 r, loaded;
        zd_pull_receipt_shape(&r, 0x60);
        ASSERT_EQ(vcs_zcode_work_receipt_seal(&r, secret, observer),
                  VCS_ZCODE_DEV_OK);
        uint8_t root[32], other[32], checked[32];
        uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_work_receipt_id(&r, root), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&r, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_decode(
                      wire, sizeof(wire), root, &loaded, checked),
                  VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        ASSERT(memcmp(checked, root, 32) == 0);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_load(workspace, root, &loaded),
                  VCS_ZCODE_WORK_PULL_RECEIPT_NOT_FOUND);
        ASSERT(vcs_object_put_addressed(workspace, root, wire, sizeof(wire)));
        ASSERT_EQ(vcs_zcode_work_pull_receipt_load(workspace, root, &loaded),
                  VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        ASSERT(memcmp(loaded.lease_id, r.lease_id, 32) == 0);
        ASSERT(memcmp(loaded.signer_pubkey, observer, 32) == 0);
        /* The same bytes stored under another address are refused there. */
        memcpy(other, root, 32);
        other[31] ^= 1u;
        ASSERT(vcs_object_put_addressed(workspace, other, wire, sizeof(wire)));
        ASSERT_EQ(vcs_zcode_work_pull_receipt_load(workspace, other, &loaded),
                  VCS_ZCODE_WORK_PULL_RECEIPT_ROOT_MISMATCH);
        ASSERT(!zcl_bytes_any_set(loaded.signer_pubkey, 32));
        wire[100] ^= 1u;
        ASSERT(vcs_zcode_work_pull_receipt_decode(
                   wire, sizeof(wire), NULL, &loaded, checked) !=
               VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        PASS();
    } _test_next:;
    return failures;
}

/* Reopen fixtures: after the put, nothing is carried in memory except the
 * directory and the root. The load runs in a helper that sees only those. */
enum zd_receipt_damage {
    ZD_RECEIPT_DAMAGE_NONE,
    ZD_RECEIPT_DAMAGE_TRUNCATE_ONE,
    ZD_RECEIPT_DAMAGE_FLIP_BYTE,
    ZD_RECEIPT_DAMAGE_ZERO_LENGTH,
};

static bool zd_receipt_object_path(const char *workspace,
                                   const uint8_t root[32], char *path,
                                   size_t cap)
{
    char hex[65];
    zcl_hex_encode(root, 32, hex);
    int n = snprintf(path, cap, "%s/.zvcs/objects/%c%c/%s", workspace,
                     hex[0], hex[1], hex + 2);
    return n > 0 && (size_t)n < cap;
}

static bool zd_receipt_damage_object(const char *workspace,
                                     const uint8_t root[32],
                                     enum zd_receipt_damage damage)
{
    char path[1024];
    uint8_t bytes[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    if (!zd_receipt_object_path(workspace, root, path, sizeof(path)))
        return false;
    FILE *in = fopen(path, "rb");
    if (!in) return false;
    size_t got = fread(bytes, 1, sizeof(bytes), in);
    bool whole = got == sizeof(bytes) && fclose(in) == 0;
    if (!whole) return false;
    size_t keep = sizeof(bytes);
    if (damage == ZD_RECEIPT_DAMAGE_TRUNCATE_ONE) keep = sizeof(bytes) - 1u;
    if (damage == ZD_RECEIPT_DAMAGE_ZERO_LENGTH) keep = 0;
    if (damage == ZD_RECEIPT_DAMAGE_FLIP_BYTE) bytes[100] ^= 1u;
    if (remove(path) != 0) return false;
    FILE *out = fopen(path, "wb");
    if (!out) return false;
    bool ok = keep == 0 || fwrite(bytes, 1, keep, out) == keep;
    return fclose(out) == 0 && ok;
}

/* The reopened side: only the directory and the root cross over. */
static enum vcs_zcode_work_pull_receipt_result zd_receipt_reopen_load(
    const char *workspace, const uint8_t root[32],
    struct vcs_zcode_work_receipt_v1 *loaded)
{
    return vcs_zcode_work_pull_receipt_load(workspace, root, loaded);
}

/* Seal and durably store one receipt; return its root and the exact wire.
 * Uses seal + put (the cas fixture's route), not observe/mint, which needs a
 * full held pull package. */
static bool zd_receipt_store(const char *workspace, const uint8_t secret[32],
                             const uint8_t observer[32], uint8_t root[32],
                             uint8_t wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES])
{
    struct vcs_zcode_work_receipt_v1 r;
    zd_pull_receipt_shape(&r, 0x70);
    return vcs_object_store_init(workspace) &&
           vcs_zcode_work_receipt_seal(&r, secret, observer) ==
               VCS_ZCODE_DEV_OK &&
           vcs_zcode_work_receipt_id(&r, root) == VCS_ZCODE_DEV_OK &&
           vcs_zcode_work_receipt_serialize(&r, wire) == VCS_ZCODE_DEV_OK &&
           vcs_object_put_addressed(workspace, root, wire,
                                    VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES);
}

/* Store, damage, then reopen-load. Returns the load status. */
static enum vcs_zcode_work_pull_receipt_result zd_receipt_damage_and_load(
    const uint8_t secret[32], const uint8_t observer[32],
    enum zd_receipt_damage damage, struct vcs_zcode_work_receipt_v1 *loaded,
    bool *setup_ok)
{
    char workspace[512];
    uint8_t root[32], wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
    test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                     "pull-receipt-reopen");
    *setup_ok = zd_receipt_store(workspace, secret, observer, root, wire) &&
                zd_receipt_damage_object(workspace, root, damage);
    return zd_receipt_reopen_load(workspace, root, loaded);
}

static int test_zd_work_pull_receipt_reopen(const uint8_t secret[32],
                                            const uint8_t observer[32])
{
    int failures = 0;
    TEST("work pull receipt: stored receipt survives a reopen byte for byte") {
        char workspace[512];
        uint8_t root[32], wire[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        uint8_t back[VCS_ZCODE_WORK_RECEIPT_WIRE_BYTES];
        test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                         "pull-receipt-reopen");
        ASSERT(zd_receipt_store(workspace, secret, observer, root, wire));
        struct vcs_zcode_work_receipt_v1 loaded;
        ASSERT_EQ(zd_receipt_reopen_load(workspace, root, &loaded),
                  VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        ASSERT_EQ(vcs_zcode_work_receipt_serialize(&loaded, back),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(back, wire, sizeof(wire)) == 0);
        ASSERT_EQ(vcs_zcode_work_pull_receipt_check(&loaded),
                  VCS_ZCODE_WORK_PULL_RECEIPT_OK);
        ASSERT(memcmp(loaded.signer_pubkey, observer, 32) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_pull_receipt_reopen_damaged(const uint8_t secret[32],
                                                    const uint8_t observer[32])
{
    int failures = 0;
    TEST("work pull receipt: damaged receipt found on reopen is refused") {
        static const enum zd_receipt_damage kinds[] = {
            ZD_RECEIPT_DAMAGE_TRUNCATE_ONE,
            ZD_RECEIPT_DAMAGE_FLIP_BYTE,
            ZD_RECEIPT_DAMAGE_ZERO_LENGTH,
        };
        static const enum vcs_zcode_work_pull_receipt_result want[] = {
            VCS_ZCODE_WORK_PULL_RECEIPT_CODEC,
            VCS_ZCODE_WORK_PULL_RECEIPT_ROOT_MISMATCH,
            /* An emptied stored receipt is present but not canonical, not NOT_FOUND. */
            VCS_ZCODE_WORK_PULL_RECEIPT_CODEC,
        };
        for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
            struct vcs_zcode_work_receipt_v1 loaded;
            bool setup_ok = false;
            memset(&loaded, 0xA5, sizeof(loaded));
            enum vcs_zcode_work_pull_receipt_result got =
                zd_receipt_damage_and_load(secret, observer, kinds[i],
                                           &loaded, &setup_ok);
            ASSERT(setup_ok);
            ASSERT(got != VCS_ZCODE_WORK_PULL_RECEIPT_OK);
            ASSERT_EQ(got, want[i]);
            if (kinds[i] == ZD_RECEIPT_DAMAGE_ZERO_LENGTH)
                ASSERT(strcmp(vcs_zcode_work_pull_receipt_result_string(got),
                              "not-canonical") == 0);
            ASSERT(!zcl_bytes_any_set(loaded.signer_pubkey, 32));
            ASSERT(!zcl_bytes_any_set(loaded.task_root, 32));
        }
        PASS();
    } _test_next:;
    return failures;
}
static int test_zd_work_pull_receipt_unverified(const uint8_t secret[32],
                                                const uint8_t observer[32])
{
    int failures = 0;
    TEST("work pull receipt: nothing verified, nothing recorded") {
        struct vcs_zcode_work_pull_observation o;
        memset(&o, 0, sizeof(o));
        memset(o.task_root, 1, 32);
        memset(o.package_root, 2, 32);
        memset(o.pointer_root, 3, 32);
        o.started_unix = 1000;
        o.observed_unix = 1001;
        ASSERT_EQ(vcs_zcode_work_pull_observe(NULL, "/nonexistent", secret,
                                              observer, &o),
                  VCS_ZCODE_WORK_PULL_RECEIPT_NOT_VERIFIED);
        ASSERT_EQ(o.admit, VCS_ZCODE_WORK_ADMIT_NULL);
        ASSERT(!zcl_bytes_any_set(o.receipt_root, 32));
        ASSERT(!zcl_bytes_any_set(o.source_root, 32));
        PASS();
    } _test_next:;
    return failures;
}

static int test_zd_work_pull_receipt(void)
{
    int failures = 0;
    uint8_t seed[32], secret[32], observer[32];
    memset(seed, 0x91, sizeof(seed));
    ed25519_keypair(observer, secret, seed);
    failures += test_zd_work_pull_receipt_shape(secret, observer);
    failures += test_zd_work_pull_receipt_marks(secret, observer);
    failures += test_zd_work_pull_receipt_unverified(secret, observer);
    failures += test_zd_work_pull_receipt_cas(secret, observer);
    failures += test_zd_work_pull_receipt_reopen(secret, observer);
    failures += test_zd_work_pull_receipt_reopen_damaged(secret, observer);
    memset(secret, 0, sizeof(secret));
    return failures;
}

static int test_zd_remote_receipt(void)
{
    int failures = 0;
    TEST("remote receipt: statement requires a stored intent") {
        uint8_t publisher_seed[32] = {81}, observer_seed[32] = {82};
        uint8_t publisher_secret[32], publisher[32], observer_secret[32], observer[32];
        ed25519_keypair(publisher, publisher_secret, publisher_seed);
        ed25519_keypair(observer, observer_secret, observer_seed);
        struct vcs_zcode_candidate_v1 candidate = {
            .schema_version = 1,
            .sequence = 1,
            .created_unix = 999,
        };
        memset(candidate.task_root, 1, 32);
        memset(candidate.base_source_root, 2, 32);
        memset(candidate.patch_root, 3, 32);
        memset(candidate.candidate_source_root, 7, 32);
        memset(candidate.adapter_policy_root, 4, 32);
        memcpy(candidate.author_pubkey, publisher, 32);
        struct vcs_zcode_publication_v1 intent = {
            .schema_version = 1,
            .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
            .target_ref = "refs/heads/main",
            .created_unix = 1000,
        };
        ASSERT_EQ(vcs_zcode_candidate_root(&candidate, intent.candidate_root),
                  VCS_ZCODE_DEV_OK);
        memset(intent.proof_set_root, 2, 32);
        memset(intent.target_identity_root, 3, 32);
        memset(intent.authority_root, 4, 32);
        memset(intent.expected_base, 5, 20);
        memset(intent.head_commit, 6, 20);
        ASSERT_EQ(vcs_zcode_publication_seal(&intent, publisher_secret, publisher),
                  VCS_ZCODE_DEV_OK);
        uint8_t intent_root[32], receipt_root[32], stored[32];
        ASSERT_EQ(vcs_zcode_publication_root(&intent, intent_root), VCS_ZCODE_DEV_OK);
        struct vcs_zcode_remote_receipt_v1 receipt = {
            .schema_version = 1,
            .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
            .target_ref = "refs/heads/main",
            .observed_unix = 1001,
        };
        memcpy(receipt.publication_root, intent_root, 32);
        memcpy(receipt.target_identity_root, intent.target_identity_root, 32);
        memcpy(receipt.fetched_main_tip, intent.head_commit, 32);
        memset(receipt.fetched_main_source_root, 7, 32);
        memset(receipt.verified_ancestry_root, 8, 32);
        memset(receipt.evidence_root, 9, 32);
        ASSERT_EQ(vcs_zcode_remote_receipt_seal(&receipt, observer_secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_remote_receipt_root(&receipt, receipt_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_remote_receipt_candidate_matches(
            &receipt, &intent, &candidate, publisher, observer));
        struct vcs_zcode_remote_receipt_v1 different_tip = receipt;
        different_tip.fetched_main_tip[0] ^= 1;
        ASSERT_EQ(vcs_zcode_remote_receipt_seal(
            &different_tip, observer_secret, observer), VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(
            &different_tip, &intent, &candidate, publisher, observer));
        struct vcs_zcode_remote_receipt_v1 different_source = receipt;
        different_source.fetched_main_source_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_remote_receipt_seal(
            &different_source, observer_secret, observer), VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(
            &different_source, &intent, &candidate, publisher, observer));
        struct vcs_zcode_candidate_v1 different_candidate = candidate;
        different_candidate.candidate_source_root[0] ^= 1;
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(
            &receipt, &intent, &different_candidate, publisher, observer));
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(
            &receipt, &intent, &candidate, observer, observer));
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(
            &receipt, &intent, &candidate, publisher, publisher));
        char dir[512];
        test_make_tmpdir(dir, sizeof(dir), "zcode_dev", "remote_receipt");
        struct vcs_zcode_publication_index *projection =
            vcs_zcode_publication_index_build(dir);
        ASSERT(projection != NULL);
        ASSERT(!vcs_zcode_publication_index_complete(projection));
        struct vcs_zcode_publication_recovery_view recovery;
        ASSERT(!vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, 0);
        vcs_zcode_publication_index_free(projection);
        ASSERT(vcs_object_store_init(dir));
        ASSERT(!vcs_zcode_remote_receipt_store_verified(
            dir, &receipt, publisher, observer, stored));
        ASSERT(!zcl_bytes_any_set(stored, sizeof(stored)));
        ASSERT(!vcs_object_has(dir, receipt_root));
        ASSERT(vcs_zcode_publication_store_verified(dir, &intent, publisher, stored));
        ASSERT(memcmp(stored, intent_root, 32) == 0);
        projection = vcs_zcode_publication_index_build(dir);
        ASSERT(projection != NULL);
        ASSERT(vcs_zcode_publication_index_complete(projection));
        ASSERT(vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, VCS_ZCODE_RECOVERY_RECHECK_UNDER_LEASE);
        ASSERT_EQ(recovery.attempt_results, 0);
        ASSERT_EQ(recovery.remote_receipts, 0);
        vcs_zcode_publication_index_free(projection);
        struct vcs_zcode_remote_receipt_v1 wrong = receipt;
        memcpy(wrong.target_ref, "refs/heads/other", 17);
        ASSERT_EQ(vcs_zcode_remote_receipt_seal(&wrong, observer_secret, observer),
                  VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_store_verified(
            dir, &wrong, publisher, observer, stored));
        ASSERT(!zcl_bytes_any_set(stored, sizeof(stored)));
        ASSERT(!vcs_zcode_remote_receipt_store_verified(
            dir, &different_tip, publisher, observer, stored));
        ASSERT(!zcl_bytes_any_set(stored, sizeof(stored)));
        ASSERT(!vcs_zcode_remote_receipt_store_verified(
            dir, &receipt, publisher, publisher, stored));
        ASSERT(vcs_zcode_remote_receipt_store_verified(
            dir, &receipt, publisher, observer, stored));
        ASSERT(memcmp(stored, receipt_root, 32) == 0);
        struct vcs_zcode_remote_receipt_v1 recovered_receipt;
        struct vcs_zcode_candidate_v1 recovered_candidate;
        ASSERT(!vcs_zcode_remote_receipt_load_candidate_bound(
            dir, receipt_root, publisher, observer,
            &recovered_receipt, &recovered_candidate));
        ASSERT_EQ(recovered_receipt.schema_version, 0);
        ASSERT_EQ(recovered_candidate.schema_version, 0);
        uint8_t candidate_wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_candidate_serialize(&candidate, candidate_wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(dir, intent.candidate_root,
            candidate_wire, sizeof(candidate_wire)));
        ASSERT(vcs_zcode_remote_receipt_load_candidate_bound(
            dir, receipt_root, publisher, observer,
            &recovered_receipt, &recovered_candidate));
        ASSERT(memcmp(&recovered_receipt, &receipt, sizeof(receipt)) == 0);
        ASSERT(memcmp(&recovered_candidate, &candidate, sizeof(candidate)) == 0);
        ASSERT(!vcs_zcode_remote_receipt_load_candidate_bound(
            dir, receipt_root, publisher, publisher,
            &recovered_receipt, &recovered_candidate));
        ASSERT_EQ(recovered_receipt.schema_version, 0);
        ASSERT_EQ(recovered_candidate.schema_version, 0);
        struct vcs_zcode_remote_receipt_v1 loaded;
        ASSERT(vcs_zcode_remote_receipt_load_verified(
            dir, receipt_root, publisher, observer, &loaded));
        ASSERT(memcmp(&loaded, &receipt, sizeof(receipt)) == 0);
        ASSERT(!vcs_zcode_remote_receipt_load_verified(
            dir, receipt_root, publisher, publisher, &loaded));
        uint8_t wire[VCS_ZCODE_REMOTE_RECEIPT_WIRE_BYTES];
        ASSERT_EQ(vcs_zcode_remote_receipt_serialize(&receipt, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_remote_receipt_parse(wire, sizeof(wire), &loaded),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(&loaded, &receipt, sizeof(receipt)) == 0);
        ASSERT(vcs_zcode_remote_receipt_parse(wire, sizeof(wire) - 1, &loaded)
               != VCS_ZCODE_DEV_OK);
        ASSERT(zd_index_drop_object(dir, receipt_root));
        const uint8_t corrupt_remote_receipt[] = "interrupted-remote-receipt";
        ASSERT(vcs_object_put_addressed(
            dir, receipt_root, corrupt_remote_receipt,
            sizeof(corrupt_remote_receipt)));
        ASSERT(vcs_zcode_remote_receipt_store_verified(
            dir, &receipt, publisher, observer, stored));
        ASSERT(memcmp(stored, receipt_root, 32) == 0);
        ASSERT(vcs_zcode_remote_receipt_load_verified(
            dir, receipt_root, publisher, observer, &loaded));
        ASSERT(memcmp(&loaded, &receipt, sizeof(receipt)) == 0);
        projection = vcs_zcode_publication_index_build(dir);
        ASSERT(projection != NULL);
        ASSERT(vcs_zcode_publication_index_complete(projection));
        ASSERT_EQ(vcs_zcode_publication_index_count(projection), 1);
        const struct vcs_zcode_publication_observation_entry *entry =
            vcs_zcode_publication_index_at(projection, 0);
        ASSERT(entry != NULL);
        char receipt_hex[65], intent_hex[65];
        zcl_hex_encode(receipt_root, 32, receipt_hex);
        zcl_hex_encode(intent_root, 32, intent_hex);
        ASSERT_STR_EQ(entry->root_hex, receipt_hex);
        ASSERT_STR_EQ(entry->publication_root_hex, intent_hex);
        ASSERT_EQ(entry->kind, VCS_ZCODE_OBSERVATION_REMOTE_RECEIPT);
        ASSERT(vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, VCS_ZCODE_RECOVERY_RECONCILE_REMOTE);
        ASSERT_EQ(recovery.remote_receipts, 1);
        ASSERT_EQ(recovery.attempt_results, 0);
        vcs_zcode_publication_index_free(projection);
        uint8_t misplaced_root[32];
        memset(misplaced_root, 0xaa, sizeof(misplaced_root));
        ASSERT(vcs_object_put_addressed(dir, misplaced_root, wire, sizeof(wire)));
        projection = vcs_zcode_publication_index_build(dir);
        ASSERT(projection != NULL);
        ASSERT(!vcs_zcode_publication_index_complete(projection));
        ASSERT_EQ(vcs_zcode_publication_index_count(projection), 1);
        ASSERT(!vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, 0);
        vcs_zcode_publication_index_free(projection);
        uint8_t wrong_tip_root[32];
        ASSERT_EQ(vcs_zcode_remote_receipt_root(&different_tip, wrong_tip_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_remote_receipt_serialize(&different_tip, wire),
                  VCS_ZCODE_DEV_OK);
        ASSERT(vcs_object_put_addressed(dir, wrong_tip_root, wire, sizeof(wire)));
        ASSERT(!vcs_zcode_remote_receipt_load_verified(
            dir, wrong_tip_root, publisher, observer, &loaded));
        ASSERT_EQ(loaded.schema_version, 0);
        struct vcs_zcode_remote_receipt_v2 advanced = {
            .observation = receipt,
        };
        advanced.observation.schema_version =
            VCS_ZCODE_REMOTE_RECEIPT_V2_VERSION;
        advanced.observation.fetched_main_tip[0] ^= 1;
        advanced.observation.fetched_main_source_root[0] ^= 1;
        memcpy(advanced.intended_head_source_root,
               candidate.candidate_source_root, 32);
        ASSERT_EQ(vcs_zcode_remote_receipt_v2_seal(
            &advanced, observer_secret, observer), VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_remote_receipt_v2_candidate_matches(
            &advanced, &intent, &candidate, publisher, observer));
        struct vcs_zcode_remote_receipt_v2 wrong_head_source = advanced;
        wrong_head_source.intended_head_source_root[0] ^= 1;
        ASSERT_EQ(vcs_zcode_remote_receipt_v2_seal(
            &wrong_head_source, observer_secret, observer), VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_v2_candidate_matches(
            &wrong_head_source, &intent, &candidate, publisher, observer));
        struct vcs_zcode_remote_receipt_v2 inconsistent_exact = advanced;
        memcpy(inconsistent_exact.observation.fetched_main_tip,
               intent.head_commit, 32);
        ASSERT_EQ(vcs_zcode_remote_receipt_v2_seal(
            &inconsistent_exact, observer_secret, observer), VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_v2_candidate_matches(
            &inconsistent_exact, &intent, &candidate, publisher, observer));
        uint8_t advanced_root[32], advanced_wire[VCS_ZCODE_REMOTE_RECEIPT_V2_WIRE_BYTES];
        ASSERT(!vcs_zcode_remote_receipt_v2_store_verified(
            dir, &wrong_head_source, publisher, observer, stored));
        ASSERT(!zcl_bytes_any_set(stored, sizeof(stored)));
        ASSERT(!vcs_zcode_remote_receipt_v2_store_verified(
            dir, &inconsistent_exact, publisher, observer, stored));
        ASSERT(!zcl_bytes_any_set(stored, sizeof(stored)));
        ASSERT(vcs_zcode_remote_receipt_v2_store_verified(
            dir, &advanced, publisher, observer, stored));
        ASSERT_EQ(vcs_zcode_remote_receipt_v2_root(&advanced, advanced_root),
                  VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(stored, advanced_root, 32) == 0);
        struct vcs_zcode_remote_receipt_v2 advanced_loaded;
        ASSERT(vcs_zcode_remote_receipt_v2_load_verified(
            dir, advanced_root, publisher, observer, &advanced_loaded));
        ASSERT(memcmp(&advanced, &advanced_loaded, sizeof(advanced)) == 0);
        ASSERT_EQ(vcs_zcode_remote_receipt_v2_serialize(
            &advanced, advanced_wire), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_remote_receipt_v2_parse(
            advanced_wire, sizeof(advanced_wire), &advanced_loaded),
            VCS_ZCODE_DEV_OK);
        ASSERT(memcmp(&advanced, &advanced_loaded, sizeof(advanced)) == 0);
        ASSERT(vcs_zcode_remote_receipt_parse(
            advanced_wire, sizeof(advanced_wire), &loaded) != VCS_ZCODE_DEV_OK);
        ASSERT(vcs_zcode_remote_receipt_v2_parse(
            wire, sizeof(wire), &advanced_loaded) != VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_v2_load_verified(
            dir, advanced_root, publisher, publisher, &advanced_loaded));
        ASSERT_EQ(advanced_loaded.observation.schema_version, 0);
        ASSERT(zd_index_drop_object(dir, misplaced_root));
        ASSERT(zd_index_drop_object(dir, wrong_tip_root));
        projection = vcs_zcode_publication_index_build(dir);
        ASSERT(projection != NULL);
        ASSERT(vcs_zcode_publication_index_complete(projection));
        ASSERT_EQ(vcs_zcode_publication_index_count(projection), 2);
        size_t v1_count = 0, v2_count = 0;
        for (size_t i = 0; i < vcs_zcode_publication_index_count(projection); i++) {
            entry = vcs_zcode_publication_index_at(projection, i);
            ASSERT(entry != NULL);
            ASSERT_EQ(entry->kind, VCS_ZCODE_OBSERVATION_REMOTE_RECEIPT);
            if (entry->receipt_version == 1) v1_count++;
            if (entry->receipt_version == 2) v2_count++;
        }
        ASSERT_EQ(v1_count, 1);
        ASSERT_EQ(v2_count, 1);
        ASSERT(vcs_zcode_publication_index_recovery(
            projection, dir, intent_root, publisher, &recovery));
        ASSERT_EQ(recovery.state, VCS_ZCODE_RECOVERY_RECONCILE_REMOTE);
        ASSERT_EQ(recovery.remote_receipts, 2);
        vcs_zcode_publication_index_free(projection);
        test_rm_rf(dir);
        PASS();
    } _test_next:;
    return failures;
}

#ifndef _WIN32
static bool zd_git_run(const char *const args[], char *out, size_t cap)
{
    if (!out || cap < 2) return false;
    out[0] = '\0';
    const char *argv[36] = { "/usr/bin/env", "-i", "PATH=/usr/bin:/bin",
        "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_TERMINAL_PROMPT=0", "git" };
    size_t n = 8;
    for (size_t i = 0; args[i]; i++) {
        if (n + 1 >= sizeof(argv) / sizeof(argv[0])) return false;
        argv[n++] = args[i];
    }
    struct zcl_spawn_binary_observation observed = {0};
    struct zcl_result result = zcl_spawn_capture_binary(argv, out,
        cap - 1, 10000, &observed);
    if (!result.ok) return false;
    out[observed.output_len] = '\0';
    return true;
}

static bool zd_git_head(const char *work, char out[65])
{
    char bytes[128];
    const char *args[] = { "-C", work, "rev-parse", "HEAD", NULL };
    if (!zd_git_run(args, bytes, sizeof(bytes)) || strlen(bytes) != 41 ||
        bytes[40] != '\n') return false;
    memcpy(out, bytes, 40);
    out[40] = '\0';
    return true;
}

static int test_zd_git_remote_observation(void)
{
    int failures = 0;
    TEST("Git remote observation fetches and verifies exact ancestry and source") {
        char root[512], remote[700], work[700], path[750], output[128];
        char base[65], head[65], later[65];
        test_make_tmpdir(root, sizeof(root), "zcode_dev", "git_remote");
        ASSERT((size_t)snprintf(remote, sizeof(remote), "%s/remote.git", root) < sizeof(remote));
        ASSERT((size_t)snprintf(work, sizeof(work), "%s/work", root) < sizeof(work));
        ASSERT((size_t)snprintf(path, sizeof(path), "%s/source.c", work) < sizeof(path));
        ASSERT(zd_git_run((const char *const[]){ "init", "--bare", "--quiet", remote, NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "init", "--quiet", work, NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "config", "user.name", "Fixture", NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "config", "user.email", "fixture@example.invalid", NULL },
                          output, sizeof(output)));
        ASSERT(zd_write_text(path, "int a = 1;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "add", "source.c", NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qm", "base", NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_head(work, base));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet",
            remote, "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        ASSERT(zd_write_text(path, "int a = 2;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qam", "head", NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_head(work, head));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet",
            remote, "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        struct zcl_dev_git_tree intended = {0};
        ASSERT(zcl_dev_git_tree_read(work, head, 10000, &intended).ok);
        uint8_t identity[32] = {1};
        struct zcl_dev_git_remote_observation first, advanced;
        ASSERT(zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, intended.file_manifest_root,
            intended.source_closure_root, NULL, 0, 20000, &first).ok);
        ASSERT(first.complete);
        ASSERT_STR_EQ(first.fetched_tip, head);
        ASSERT(memcmp(first.intended_source_root, first.fetched_source_root, 32) == 0);
        const char *invalid_refs[] = {
            "refs/heads/main@{1}", "refs/heads/a..b", "refs/heads/a.lock",
            "refs/heads/a//b", "refs/heads/.hidden", "refs/heads/a.",
            "refs/tags/main"
        };
        for (size_t i = 0; i < sizeof(invalid_refs) / sizeof(invalid_refs[0]); i++) {
            memset(&advanced, 0xa5, sizeof(advanced));
            ASSERT(!zcl_dev_git_remote_observe(remote, invalid_refs[i], identity,
                base, head, intended.file_manifest_root,
                intended.source_closure_root, NULL, 0, 20000, &advanced).ok);
            ASSERT(!zcl_bytes_any_set((const uint8_t *)&advanced, sizeof(advanced)));
        }
        memset(&advanced, 0xa5, sizeof(advanced));
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            head, head, intended.file_manifest_root,
            intended.source_closure_root, NULL, 0, 20000, &advanced).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&advanced, sizeof(advanced)));
        ASSERT(zd_write_text(path, "int a = 3;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qam", "later", NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_head(work, later));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet",
            remote, "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        ASSERT(zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, intended.file_manifest_root,
            intended.source_closure_root, NULL, 0, 20000, &advanced).ok);
        ASSERT(advanced.complete);
        ASSERT_STR_EQ(advanced.fetched_tip, later);
        ASSERT(memcmp(advanced.intended_source_root, advanced.fetched_source_root, 32) != 0);
        ASSERT(memcmp(first.evidence_root, advanced.evidence_root, 32) != 0);
        uint8_t wrong_source[32];
        memcpy(wrong_source, intended.file_manifest_root, 32);
        wrong_source[0] ^= 1;
        memset(&advanced, 0xa5, sizeof(advanced));
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, wrong_source, intended.source_closure_root,
            NULL, 0, 20000, &advanced).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&advanced, sizeof(advanced)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "reset", "--hard", base, NULL },
                          output, sizeof(output)));
        ASSERT(zd_write_text(path, "int a = 9;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qam", "sibling", NULL },
                          output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet", "--force",
            remote, "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, intended.file_manifest_root,
            intended.source_closure_root, NULL, 0, 20000, &advanced).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&advanced, sizeof(advanced)));
        zcl_dev_git_tree_free(&intended);
        test_rm_rf(root);
        PASS();
    } _test_next:;
    return failures;
}

struct zd_gitlink_publication_fixture {
    uint8_t intent_root[32];
    uint8_t attachment_root[32];
    uint8_t signer[32];
    uint8_t target_identity[32];
    char bundle[800];
};

static bool zd_gitlink_publication_make(const char *work,
    const char *base, const char *head, const uint8_t source_root[32],
    struct zd_gitlink_publication_fixture *out)
{
    uint8_t seed[32] = {61}, secret[32];
    ed25519_keypair(out->signer, secret, seed);
    struct vcs_zcode_candidate_v1 candidate = {
        .schema_version = 1, .sequence = 1, .created_unix = 1000,
    };
    memset(candidate.task_root, 1, 32);
    memset(candidate.base_source_root, 2, 32);
    memset(candidate.patch_root, 3, 32);
    memcpy(candidate.candidate_source_root, source_root, 32);
    memset(candidate.adapter_policy_root, 4, 32);
    memcpy(candidate.author_pubkey, out->signer, 32);
    uint8_t candidate_root[32], wire[VCS_ZCODE_CANDIDATE_WIRE_BYTES];
    if (vcs_zcode_candidate_root(&candidate, candidate_root) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_candidate_serialize(&candidate, wire) != VCS_ZCODE_DEV_OK ||
        !vcs_object_put_addressed(work, candidate_root, wire, sizeof(wire)))
        return false;
    struct vcs_zcode_publication_v1 intent = {
        .schema_version = 1,
        .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_20,
        .target_ref = "refs/heads/main", .created_unix = 1001,
    };
    memcpy(intent.candidate_root, candidate_root, 32);
    memset(intent.proof_set_root, 5, 32);
    memset(intent.target_identity_root, 6, 32);
    memset(intent.authority_root, 7, 32);
    memcpy(out->target_identity, intent.target_identity_root, 32);
    if (!zcl_hex_decode_lower(base, intent.expected_base, 20) ||
        !zcl_hex_decode_lower(head, intent.head_commit, 20) ||
        vcs_zcode_publication_seal(&intent, secret, out->signer) != VCS_ZCODE_DEV_OK ||
        !vcs_zcode_publication_store_verified(work, &intent, out->signer,
            out->intent_root))
        return false;
    struct vcs_zcode_publication_attachment_v1 attachment = {
        .schema_version = 1, .created_unix = 1002,
    };
    memcpy(attachment.publication_root, out->intent_root, 32);
    memcpy(attachment.expected_base, intent.expected_base, 32);
    memcpy(attachment.head_commit, intent.head_commit, 32);
    if ((size_t)snprintf(out->bundle, sizeof(out->bundle),
            "%s/.zvcs/test.bundle", work) >= sizeof(out->bundle) ||
        !zd_write_text(out->bundle, "abc") ||
        !zcl_hex_decode_lower(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            attachment.bundle_sha256, 32) ||
        vcs_zcode_publication_attachment_seal(&attachment, secret,
            out->signer) != VCS_ZCODE_DEV_OK ||
        !vcs_zcode_publication_attachment_store_verified(work, &attachment,
            out->signer, out->attachment_root))
        return false;
    return true;
}

static int test_zd_git_remote_dependency(void)
{
    int failures = 0;
    TEST("Git remote observation verifies pinned gitlink bytes at both commits") {
        char root[512], remote[700], work[700], dependency[700];
        char source[750], dep_source[750], output[128];
        char base[65], head[65], dep_head[65], later_dep[65];
        test_make_tmpdir(root, sizeof(root), "zcode_dev", "git_remote_dependency");
        ASSERT((size_t)snprintf(remote, sizeof(remote), "%s/remote.git", root) < sizeof(remote));
        ASSERT((size_t)snprintf(work, sizeof(work), "%s/work", root) < sizeof(work));
        ASSERT((size_t)snprintf(dependency, sizeof(dependency), "%s/dependency", root) < sizeof(dependency));
        ASSERT((size_t)snprintf(source, sizeof(source), "%s/source.c", work) < sizeof(source));
        ASSERT((size_t)snprintf(dep_source, sizeof(dep_source), "%s/part.c", dependency) < sizeof(dep_source));
        ASSERT(zd_git_run((const char *const[]){ "init", "--bare", "--quiet", remote, NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "init", "--quiet", work, NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "init", "--quiet", dependency, NULL }, output, sizeof(output)));
        const char *repos[] = { work, dependency };
        for (size_t i = 0; i < 2; i++) {
            ASSERT(zd_git_run((const char *const[]){ "-C", repos[i], "config", "user.name", "Fixture", NULL }, output, sizeof(output)));
            ASSERT(zd_git_run((const char *const[]){ "-C", repos[i], "config", "user.email", "fixture@example.invalid", NULL }, output, sizeof(output)));
        }
        ASSERT(zd_write_text(dep_source, "int part = 1;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", dependency, "add", "part.c", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", dependency, "commit", "-qm", "pinned", NULL }, output, sizeof(output)));
        ASSERT(zd_git_head(dependency, dep_head));
        ASSERT(zd_write_text(source, "int a = 1;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "add", "source.c", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "update-index", "--add", "--cacheinfo", "160000", dep_head, "vendor/dep", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qm", "base", NULL }, output, sizeof(output)));
        ASSERT(zd_git_head(work, base));
        ASSERT(zd_write_text(source, "int a = 2;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "add", "source.c", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qm", "head", NULL }, output, sizeof(output)));
        ASSERT(zd_git_head(work, head));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet", remote,
            "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        struct zcl_dev_git_tree super = {0}, pinned = {0};
        ASSERT(zcl_dev_git_tree_read(work, head, 10000, &super).ok);
        ASSERT_EQ(super.gitlinks, 1);
        ASSERT(zcl_dev_git_tree_read(dependency, dep_head, 10000, &pinned).ok);
        struct zcl_dev_git_dependency_input input = {
            .path = "vendor/dep", .repo_locator = dependency,
        };
        memcpy(input.expected_source_closure_root, pinned.source_closure_root, 32);
        uint8_t source_root[32];
        ASSERT(chmod(source, 0644) == 0);
        ASSERT_EQ(vcs_tree_capture_path(work, source_root), 0);
        struct zcl_dev_git_source_check source_check = {0};
        struct zcl_dev_git_dependency_check pinned_check = {0};
        ASSERT(!zcl_dev_git_tree_check_source(work, head, source_root,
            10000, &source_check).ok);
        ASSERT_EQ(source_check.gitlinks, 1);
        ASSERT(!source_check.complete_content_matches);
        struct zcl_result source_result = zcl_dev_git_tree_check_source_with_dependencies(work, head,
            source_root, super.source_closure_root, &input, 1, 10000,
            &source_check, &pinned_check);
        ASSERT(source_result.ok);
        ASSERT(source_check.complete_content_matches && pinned_check.complete);
        ASSERT_EQ(pinned_check.dependencies_verified, 1);
        uint8_t wrong_closure[32];
        memcpy(wrong_closure, super.source_closure_root, 32);
        wrong_closure[0] ^= 1;
        memset(&source_check, 0xa5, sizeof(source_check));
        ASSERT(!zcl_dev_git_tree_check_source_with_dependencies(work, head,
            source_root, wrong_closure, &input, 1, 10000,
            &source_check, &pinned_check).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&source_check,
            sizeof(source_check)));
        ASSERT(!zcl_dev_git_tree_check_source_with_dependencies(work, head,
            source_root, super.source_closure_root, NULL, 0, 10000,
            &source_check, &pinned_check).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&source_check,
            sizeof(source_check)));
        struct zd_gitlink_publication_fixture publication = {0};
        ASSERT(zd_gitlink_publication_make(work, base, head, source_root,
            &publication));
        struct zcl_dev_git_publication_check admission = {0};
        ASSERT(!zcl_dev_git_publication_check(work, publication.intent_root,
            publication.attachment_root, publication.bundle,
            publication.signer, publication.target_identity,
            "refs/heads/main", base, head, 1024, 10000, &admission).ok);
        ASSERT(zcl_dev_git_publication_check_with_dependencies(work,
            publication.intent_root, publication.attachment_root,
            publication.bundle, publication.signer,
            publication.target_identity, "refs/heads/main", base, head,
            super.source_closure_root, &input, 1, 1024, 10000,
            &admission).ok);
        ASSERT(admission.verified && admission.source.complete_content_matches);
        memset(&admission, 0xa5, sizeof(admission));
        ASSERT(!zcl_dev_git_publication_check_with_dependencies(work,
            publication.intent_root, publication.attachment_root,
            publication.bundle, publication.signer,
            publication.target_identity, "refs/heads/main", base, head,
            wrong_closure, &input, 1, 1024, 10000,
            &admission).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&admission,
            sizeof(admission)));
        uint8_t identity[32] = {1};
        struct zcl_dev_git_remote_observation observed;
        ASSERT(zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, super.file_manifest_root, super.source_closure_root,
            &input, 1, 20000, &observed).ok);
        ASSERT(observed.complete);
        ASSERT(zcl_bytes_any_set(observed.intended_verified_dependency_root, 32));
        ASSERT(memcmp(observed.intended_verified_dependency_root,
            observed.fetched_verified_dependency_root, 32) == 0);
        memset(&observed, 0xa5, sizeof(observed));
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, super.file_manifest_root, super.source_closure_root,
            NULL, 0, 20000, &observed).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&observed, sizeof(observed)));
        input.expected_source_closure_root[0] ^= 1;
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, super.file_manifest_root, super.source_closure_root,
            &input, 1, 20000, &observed).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&observed, sizeof(observed)));
        input.expected_source_closure_root[0] ^= 1;
        ASSERT(zd_git_run((const char *const[]){ "-C", dependency, "commit",
            "--allow-empty", "-qm", "metadata only", NULL }, output, sizeof(output)));
        ASSERT(zd_git_head(dependency, later_dep));
        ASSERT(strcmp(later_dep, dep_head) != 0);
        struct zcl_dev_git_tree same_bytes = {0};
        ASSERT(zcl_dev_git_tree_read(dependency, later_dep, 10000, &same_bytes).ok);
        ASSERT(memcmp(same_bytes.source_closure_root,
            pinned.source_closure_root, 32) == 0);
        zcl_dev_git_tree_free(&same_bytes);
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "update-index",
            "--add", "--cacheinfo", "160000", later_dep, "vendor/dep", NULL },
            output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qm",
            "metadata dependency", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet",
            remote, "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, super.file_manifest_root, super.source_closure_root,
            &input, 1, 20000, &observed).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&observed, sizeof(observed)));
        ASSERT(zd_write_text(dep_source, "int part = 2;\n"));
        ASSERT(zd_git_run((const char *const[]){ "-C", dependency, "add", "part.c", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", dependency, "commit", "-qm", "changed", NULL }, output, sizeof(output)));
        ASSERT(zd_git_head(dependency, later_dep));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "update-index", "--add", "--cacheinfo", "160000", later_dep, "vendor/dep", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "commit", "-qm", "advanced dependency", NULL }, output, sizeof(output)));
        ASSERT(zd_git_run((const char *const[]){ "-C", work, "push", "--quiet", remote,
            "HEAD:refs/heads/main", NULL }, output, sizeof(output)));
        ASSERT(!zcl_dev_git_remote_observe(remote, "refs/heads/main", identity,
            base, head, super.file_manifest_root, super.source_closure_root,
            &input, 1, 20000, &observed).ok);
        ASSERT(!zcl_bytes_any_set((const uint8_t *)&observed, sizeof(observed)));
        zcl_dev_git_tree_free(&super);
        zcl_dev_git_tree_free(&pinned);
        test_rm_rf(root);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int test_zd_observation_mmr(void)
{
    int failures = 0;
    TEST("zcode_dev: signed MMR extension binds exact ordered observation roots") {
        uint8_t seed[32], secret[32], issuer[32], other[32];
        uint8_t roots[65][32], changed[2][32], first_changed[3][32];
        uint8_t checkpoint_root[32];
        uint8_t wire[VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES];
        struct vcs_zcode_observation_mmr_checkpoint first, next, fork, bad;
        zd_root(seed, 201);
        ed25519_keypair(issuer, secret, seed);
        memcpy(other, issuer, 32); other[0] ^= 1;
        for (size_t i = 0; i < 65; i++) zd_root(roots[i], (uint8_t)(i + 1));
        ASSERT(vcs_zcode_observation_mmr_extend(NULL, &roots[0][0], 3,
                                                100, secret, issuer, &first));
        ASSERT(vcs_zcode_observation_mmr_verify(&first, issuer));
        ASSERT(vcs_zcode_observation_mmr_verify_extension(
            NULL, &first, &roots[0][0], 3, issuer));
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            NULL, &first, &roots[0][0], 2, issuer));
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            NULL, &first, &roots[0][0], 4, issuer));
        memcpy(first_changed, roots, sizeof(first_changed));
        first_changed[0][0] ^= 1;
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            NULL, &first, &first_changed[0][0], 3, issuer));
        ASSERT(!vcs_zcode_observation_mmr_verify(&first, other));
        ASSERT(vcs_zcode_observation_mmr_serialize(&first, wire));
        ASSERT(vcs_zcode_observation_mmr_parse(wire, sizeof(wire), issuer, &bad));
        ASSERT(bad.leaf_count == first.leaf_count &&
               memcmp(bad.peaks, first.peaks, sizeof(first.peaks)) == 0);
        ASSERT(!vcs_zcode_observation_mmr_parse(wire, sizeof(wire) - 1, issuer, &bad));
        ASSERT(!vcs_zcode_observation_mmr_parse(wire, sizeof(wire), other, &bad));
        wire[80] ^= 1;
        ASSERT(!vcs_zcode_observation_mmr_parse(wire, sizeof(wire), issuer, &bad));
        ASSERT(vcs_zcode_observation_mmr_extend(&first, &roots[3][0], 2,
                                                101, secret, issuer, &next));
        ASSERT(vcs_zcode_observation_mmr_verify_extension(
            &first, &next, &roots[3][0], 2, issuer));
        ASSERT_EQ(next.leaf_count, 5u);
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            &first, &next, &roots[3][0], 1, issuer));
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            &first, &next, &roots[3][0], 3, issuer));
        memcpy(changed, &roots[3][0], sizeof(changed));
        changed[0][0] ^= 1;
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            &first, &next, &changed[0][0], 2, issuer));
        memcpy(changed[0], roots[4], 32);
        memcpy(changed[1], roots[3], 32);
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            &first, &next, &changed[0][0], 2, issuer));
        bad = next; bad.peaks[0][0] ^= 1;
        ASSERT(!vcs_zcode_observation_mmr_verify(&bad, issuer));
        bad = next; bad.signature[0] ^= 1;
        ASSERT(!vcs_zcode_observation_mmr_verify(&bad, issuer));
        bad = next; bad.previous_checkpoint_root[0] ^= 1;
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            &first, &bad, &roots[3][0], 2, issuer));
        memcpy(changed, &roots[3][0], sizeof(changed));
        changed[1][0] ^= 1;
        ASSERT(vcs_zcode_observation_mmr_extend(&first, &changed[0][0], 2,
                                                101, secret, issuer, &fork));
        ASSERT(vcs_zcode_observation_mmr_verify(&fork, issuer));
        ASSERT(memcmp(fork.peaks, next.peaks, sizeof(next.peaks)) != 0);
        ASSERT(!vcs_zcode_observation_mmr_verify_extension(
            &first, &fork, &roots[3][0], 2, issuer));
        ASSERT(!vcs_zcode_observation_mmr_extend(
            &first, &roots[3][0], 0, 101, secret, issuer, &bad));
        ASSERT(!vcs_zcode_observation_mmr_extend(
            &first, &roots[0][0], 65, 101, secret, issuer, &bad));
        memset(changed[0], 0, 32);
        ASSERT(!vcs_zcode_observation_mmr_extend(
            &first, &changed[0][0], 1, 101, secret, issuer, &bad));
        bad = first;
        bad.leaf_count = UINT32_MAX;
        for (unsigned level = 0; level < VCS_ZCODE_OBSERVATION_MMR_LEVELS;
             level++) memcpy(bad.peaks[level], first.peaks[0], 32);
        ASSERT(vcs_zcode_observation_mmr_root(&bad, checkpoint_root));
        ASSERT(vcs_signed_evidence_seal_root(checkpoint_root, secret, issuer,
                                             bad.signature));
        ASSERT(vcs_zcode_observation_mmr_verify(&bad, issuer));
        ASSERT(!vcs_zcode_observation_mmr_extend(
            &bad, &roots[3][0], 1, 101, secret, issuer, &fork));
        ASSERT(vcs_zcode_observation_mmr_root(&first, checkpoint_root));
        ASSERT(memcmp(next.previous_checkpoint_root, checkpoint_root, 32) == 0);
        clock_t cpu_start = clock();
        for (unsigned i = 0; i < 64; i++)
            ASSERT(vcs_zcode_observation_mmr_verify_extension(
                &first, &next, &roots[3][0], 2, issuer));
        clock_t cpu_end = clock();
        if (cpu_start != (clock_t)-1 && cpu_end != (clock_t)-1)
            printf("MMR_VERIFY_PROBE checks=64 cpu_us=%.0f wire_bytes=%u roots_bytes=64\n",
                   (double)(cpu_end - cpu_start) * 1000000.0 / CLOCKS_PER_SEC,
                   VCS_ZCODE_OBSERVATION_MMR_WIRE_BYTES);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* ── publish routes to the running node that holds the package store ──
 *
 * A running node answers package and work-pointer requests from the store
 * handle it opened at boot. A one-shot write into that node's on-disk store
 * leaves its handle unaware of the package, so its pointer gate refuses
 * WORK_NOT_RECONSTRUCTIBLE until restart. Plan and commit must therefore go
 * to the store's owner even when acceptance_datadir names a different,
 * unowned ledger, and must never fall back to writing locally. */
static unsigned zd_route_calls;
static char zd_route_method[64];
static char zd_route_params[4096];
static const char *zd_route_answer;

static char *zd_route_rpc_hook(const char *method, const char *params_json)
{
    zd_route_calls++;
    (void)snprintf(zd_route_method, sizeof(zd_route_method), "%s",
                   method ? method : "");
    (void)snprintf(zd_route_params, sizeof(zd_route_params), "%s",
                   params_json ? params_json : "");
    return zd_route_answer
        ? zcl_strdup(zd_route_answer, "test.zcode_dev.route_answer") : NULL;
}

/* Fork one child that holds <datadir>/node.db the way a running node does.
 * Returns the child pid (or -1); *release_fd ends the hold when closed. */
static pid_t zd_route_hold_datadir(const char *datadir, int *release_fd)
{
    char db_path[600];
    *release_fd = -1;
    int n = snprintf(db_path, sizeof(db_path), "%s/node.db", datadir);
    int ready[2] = { -1, -1 }, done[2] = { -1, -1 };
    if (n <= 0 || (size_t)n >= sizeof(db_path) || pipe(ready) != 0)
        return -1;
    if (pipe(done) != 0) {
        close(ready[0]); close(ready[1]);
        return -1;
    }
    pid_t child = fork();
    if (child == 0) {
        close(ready[0]); close(done[1]);
        struct node_db ndb = {0};
        if (!node_db_open(&ndb, db_path)) _exit(2);
        char b = 1;
        if (write(ready[1], &b, 1) != 1) _exit(3);
         TEST_DISCARD(read(done[0], &b, 1));
        node_db_close(&ndb);
        _exit(0);
    }
    close(ready[1]); close(done[0]);
    char b = 0;
    bool held = child > 0 && read(ready[0], &b, 1) == 1;
    close(ready[0]);
    if (!held) {
        close(done[1]);
        if (child > 0) (void)waitpid(child, NULL, 0);
        return -1;
    }
    *release_fd = done[1];
    return child;
}

static void zd_route_release(pid_t child, int release_fd)
{
    if (release_fd >= 0) close(release_fd);
    if (child > 0) (void)waitpid(child, NULL, 0);
}

static bool zd_route_path_absent(const char *dir, const char *leaf)
{
    char path[600];
    struct stat st;
    int n = snprintf(path, sizeof(path), "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < sizeof(path) && stat(path, &st) != 0 &&
           errno == ENOENT;
}

static void zd_route_input(struct json_value *input, const char *workspace,
                           const char *store, const char *acceptance)
{
    json_init(input);
    json_set_object(input);
    (void)json_push_kv_str(input, "workspace", workspace);
    (void)json_push_kv_str(input, "datadir", store);
    (void)json_push_kv_str(input, "acceptance_datadir", acceptance);
    (void)json_push_kv_str(input, "source_root",
        "1111111111111111111111111111111111111111111111111111111111111111");
    (void)json_push_kv_str(input, "release_hex", "00");
    (void)json_push_kv_str(input, "publisher_pubkey",
        "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
}

static void zd_route_run(bool commit, const struct json_value *input,
                         struct zcl_command_reply *reply)
{
    struct zcl_command_request request = {
        .input = (struct json_value *)input,
    };
    zcl_command_reply_init(reply, commit ? "zcl.zcode_publish_commit.v1"
                                         : "zcl.zcode_publish_plan.v1");
    if (commit)
        zcl_native_handle_zcode_publish_commit(&request, reply);
    else
        zcl_native_handle_zcode_publish_plan(&request, reply);
}

static int test_zd_publish_routes_to_store_owner(void)
{
    int failures = 0;
    pid_t store_child = -1, accept_child = -1;
    int store_release = -1, accept_release = -1;
    struct json_value input;
    json_init(&input);
    TEST("zcode_dev: publish plan/commit route to the live store owner") {
        char workspace[512], store[512], acceptance[512];
        test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                         "route-workspace");
        test_make_tmpdir(store, sizeof(store), "zcode_dev", "route-store");
        test_make_tmpdir(acceptance, sizeof(acceptance), "zcode_dev",
                         "route-acceptance");
        store_child = zd_route_hold_datadir(store, &store_release);
        ASSERT(store_child > 0);
        char store_db[600];
        (void)snprintf(store_db, sizeof(store_db), "%s/node.db", store);
        ASSERT_EQ(node_db_owner_lease_probe(store_db),
                  NODE_DB_OWNER_LEASE_LIVE);
        zd_route_input(&input, workspace, store, acceptance);
        char want_store[640], want_acceptance[640];
        (void)snprintf(want_store, sizeof(want_store), "\"datadir\":\"%s\"",
                       store);
        (void)snprintf(want_acceptance, sizeof(want_acceptance),
                       "\"acceptance_datadir\":\"%s\"", acceptance);
        node_rpc_client_set_test_hook(zd_route_rpc_hook);

        /* The acceptance ledger is an unowned scratch directory, yet both
         * surfaces go to the store's owner with the ledger still named. */
        static const char *const methods[2] = {
            "zcode_publish_plan_owned", "zcode_publish_commit_owned",
        };
        zd_route_answer =
            "{\"ok\":true,\"data\":{\"stage\":\"routed\"}}";
        for (int commit = 0; commit < 2; commit++) {
            unsigned before = zd_route_calls;
            struct zcl_command_reply reply;
            zd_route_run(commit != 0, &input, &reply);
            ASSERT_EQ(reply.exit_code, ZCL_COMMAND_EXIT_OK);
            ASSERT_STR_EQ(json_get_str(json_get(&reply.data, "stage")),
                          "routed");
            zcl_command_reply_free(&reply);
            ASSERT_EQ(zd_route_calls, before + 1u);
            ASSERT_STR_EQ(zd_route_method, methods[commit]);
            ASSERT(strstr(zd_route_params, want_store) != NULL);
            ASSERT(strstr(zd_route_params, want_acceptance) != NULL);
        }

        /* The owner's own refusal is the answer; it is never retried as a
         * one-shot write into the owner's store. */
        zd_route_answer =
            "{\"ok\":false,\"code\":\"LANE_NOT_ACCEPTED\",\"phase\":"
            "\"validate\",\"message\":\"not accepted\"}";
        struct zcl_command_reply refused;
        zd_route_run(true, &input, &refused);
        ASSERT(refused.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(refused.error.code, "LANE_NOT_ACCEPTED");
        zcl_command_reply_free(&refused);

        /* An unreachable owner is a transport refusal, not a fallback. */
        zd_route_answer = NULL;
        struct zcl_command_reply unreachable;
        zd_route_run(true, &input, &unreachable);
        ASSERT(unreachable.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(unreachable.error.code, "LIVE_ADMISSION_UNAVAILABLE");
        zcl_command_reply_free(&unreachable);

        /* Store and acceptance ledger held by two different running nodes:
         * neither can serve the command, so nothing is sent anywhere. */
        accept_child = zd_route_hold_datadir(acceptance, &accept_release);
        ASSERT(accept_child > 0);
        unsigned before_split = zd_route_calls;
        for (int commit = 0; commit < 2; commit++) {
            struct zcl_command_reply split;
            zd_route_run(commit != 0, &input, &split);
            ASSERT(split.exit_code != ZCL_COMMAND_EXIT_OK);
            ASSERT_STR_EQ(split.error.code, "PUBLISH_OWNER_SPLIT");
            zcl_command_reply_free(&split);
        }
        ASSERT_EQ(zd_route_calls, before_split);

        /* No attempt above wrote a package tree behind either owner. */
        ASSERT(zd_route_path_absent(store, "zcode"));
        ASSERT(zd_route_path_absent(acceptance, "zcode"));
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    zd_route_answer = NULL;
    json_free(&input);
    zd_route_release(accept_child, accept_release);
    zd_route_release(store_child, store_release);
    return failures;
}

/* Invalid database leaves must be refused before resolving identity or
 * checking a macOS sidecar that may not exist. */
static int test_zd_owner_probe_directory(void)
{
    int failures = 0;
    char dir[512] = {0}, missing[600];
    TEST("zcode_dev: directory database leaf is a probe error") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "owner-probe-dir") != NULL);
        ASSERT_EQ(node_db_owner_lease_probe(dir),
                  NODE_DB_OWNER_LEASE_PROBE_ERROR);
        int written = snprintf(missing, sizeof(missing), "%s/missing.db", dir);
        ASSERT(written > 0 && (size_t)written < sizeof(missing));
        ASSERT_EQ(node_db_owner_lease_probe(missing),
                  NODE_DB_OWNER_LEASE_UNOWNED);
        PASS();
    } _test_next:;
    test_cleanup_tmpdir(dir);
    return failures;
}

static int test_zd_owner_probe_regular_symlink(void)
{
    int failures = 0;
    char dir[512] = {0}, target[600];
    bool relocated = false;
    struct node_db ndb = {0};
    ndb.lifetime_owner_lease_slot = -1;
    TEST("zcode_dev: regular database symlink cannot bypass leaf rejection") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "owner-probe-link") != NULL);
        int written = snprintf(ndb.path, sizeof(ndb.path), "%s/node.db", dir);
        ASSERT(written > 0 && (size_t)written < sizeof(ndb.path));
        written = snprintf(target, sizeof(target), "%s/target.db", dir);
        ASSERT(written > 0 && (size_t)written < sizeof(target));
        ASSERT(node_db_owner_lease_acquire(&ndb, true));
        /* On macOS the lease creates only the sidecar, so seed the leaf. */
        FILE *file = fopen(ndb.path, "wb");
        ASSERT(file != NULL);
        ASSERT_EQ(fclose(file), 0);
        ASSERT_EQ(node_db_owner_lease_probe(ndb.path),
                  NODE_DB_OWNER_LEASE_OWNED_SELF);
        /* Replace the registered spelling with a symlink. Without the leaf
         * check Linux returns the registry's SELF; macOS resolves the target
         * and returns UNOWNED because its sidecar does not exist. */
        ASSERT_EQ(rename(ndb.path, target), 0);
        relocated = true;
        ASSERT_EQ(symlink(target, ndb.path), 0);
        ASSERT_EQ(node_db_owner_lease_probe(ndb.path),
                  NODE_DB_OWNER_LEASE_PROBE_ERROR);
        ASSERT_EQ(unlink(ndb.path), 0);
        ASSERT_EQ(rename(target, ndb.path), 0);
        relocated = false;
        node_db_owner_lease_release(&ndb);
        ASSERT_EQ(node_db_owner_lease_probe(ndb.path),
                  NODE_DB_OWNER_LEASE_UNOWNED);
        PASS();
    } _test_next:;
    if (relocated) {
        (void)unlink(ndb.path);
        if (rename(target, ndb.path) != 0) {
            printf("FAIL restoring owner-probe fixture: %s\n", strerror(errno));
            failures++;
        }
    }
    node_db_owner_lease_release(&ndb);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* An owner lease the harness cannot probe is a refusal, never a guess that
 * the store is free to write. */
static int test_zd_publish_owner_probe_error(void)
{
    int failures = 0;
    struct json_value input;
    json_init(&input);
    TEST("zcode_dev: unreadable store ownership refuses publish") {
        char workspace[512], store[512], acceptance[512], link[600];
        test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                         "probe-workspace");
        test_make_tmpdir(store, sizeof(store), "zcode_dev", "probe-store");
        test_make_tmpdir(acceptance, sizeof(acceptance), "zcode_dev",
                         "probe-acceptance");
        (void)snprintf(link, sizeof(link), "%s/node.db", store);
        ASSERT(symlink(acceptance, link) == 0);
        ASSERT_EQ(node_db_owner_lease_probe(link),
                  NODE_DB_OWNER_LEASE_PROBE_ERROR);
        zd_route_input(&input, workspace, store, acceptance);
        node_rpc_client_set_test_hook(zd_route_rpc_hook);
        zd_route_answer = "{\"ok\":true,\"data\":{}}";
        unsigned before = zd_route_calls;
        for (int commit = 0; commit < 2; commit++) {
            struct zcl_command_reply reply;
            zd_route_run(commit != 0, &input, &reply);
            ASSERT(reply.exit_code != ZCL_COMMAND_EXIT_OK);
            ASSERT_STR_EQ(reply.error.code, "LIVE_OWNER_PROBE_FAILED");
            ASSERT(reply.error.retryable);
            zcl_command_reply_free(&reply);
        }
        ASSERT_EQ(zd_route_calls, before);
        ASSERT(zd_route_path_absent(store, "zcode"));
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    zd_route_answer = NULL;
    json_free(&input);
    return failures;
}

/* A node that starts over the store after the ownership check and before
 * the write wins: the one-shot commit cannot take the store's owner lease,
 * so it refuses instead of writing behind the new node. */
static pid_t zd_lease_race_child = -1;
static int zd_lease_race_release = -1;

static void zd_lease_race_start_owner(const char *store_datadir)
{
    if (zd_lease_race_child <= 0)
        zd_lease_race_child = zd_route_hold_datadir(
            store_datadir, &zd_lease_race_release);
}

static int test_zd_publish_store_lease(void)
{
    int failures = 0;
    struct json_value input;
    json_init(&input);
    TEST("zcode_dev: one-shot publish commit holds the store owner lease") {
        char workspace[512], store[512], acceptance[512], store_db[600];
        test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                         "lease-workspace");
        test_make_tmpdir(store, sizeof(store), "zcode_dev", "lease-store");
        test_make_tmpdir(acceptance, sizeof(acceptance), "zcode_dev",
                         "lease-acceptance");
        (void)snprintf(store_db, sizeof(store_db), "%s/node.db", store);
        zd_route_input(&input, workspace, store, acceptance);
        node_rpc_client_set_test_hook(zd_route_rpc_hook);
        zd_route_answer = "{\"ok\":true,\"data\":{}}";
        unsigned before = zd_route_calls;

        zcl_native_zcode_publish_test_before_lease(zd_lease_race_start_owner);
        struct zcl_command_reply raced;
        zd_route_run(true, &input, &raced);
        zcl_native_zcode_publish_test_before_lease(NULL);
        ASSERT(zd_lease_race_child > 0);
        ASSERT(raced.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(raced.error.code, "LIVE_OWNER_PROBE_FAILED");
        ASSERT(raced.error.retryable);
        zcl_command_reply_free(&raced);
        ASSERT(zd_route_path_absent(store, "zcode"));
        zd_route_release(zd_lease_race_child, zd_lease_race_release);
        zd_lease_race_child = -1;
        zd_lease_race_release = -1;

        /* Without the race the same commit runs here, refuses the
         * unaccepted lane, and gives the lease back. */
        struct zcl_command_reply local;
        zd_route_run(true, &input, &local);
        ASSERT(local.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(local.error.code, "LANE_NOT_ACCEPTED");
        zcl_command_reply_free(&local);
        ASSERT_EQ(zd_route_calls, before);
        ASSERT_EQ(node_db_owner_lease_probe(store_db),
                  NODE_DB_OWNER_LEASE_UNOWNED);
        ASSERT(zd_route_path_absent(store, "zcode"));
        PASS();
    } _test_next:;
    zcl_native_zcode_publish_test_before_lease(NULL);
    zd_route_release(zd_lease_race_child, zd_lease_race_release);
    zd_lease_race_child = -1;
    zd_lease_race_release = -1;
    node_rpc_client_set_test_hook(NULL);
    zd_route_answer = NULL;
    json_free(&input);
    return failures;
}

static void zd_runtime_cleanup(struct db_service *svc)
{
    app_runtime_set_current(NULL);
    db_service_stop(svc);
}

/* Inside a running node: the node that holds the store verifies acceptance
 * against the named scratch ledger itself, and never relays a command for a
 * store or ledger another node holds. */
static int test_zd_publish_in_running_node(void)
{
    int failures = 0;
    pid_t other_child = -1;
    int other_release = -1;
    struct node_db ndb = {0};
    struct json_value input;
    json_init(&input);
    TEST("zcode_dev: running node reverifies or refuses publish routing") {
        char workspace[512], node_dir[512], other[512], scratch[512];
        char node_db_path[600];
        test_make_tmpdir(workspace, sizeof(workspace), "zcode_dev",
                         "node-workspace");
        test_make_tmpdir(node_dir, sizeof(node_dir), "zcode_dev",
                         "node-datadir");
        test_make_tmpdir(other, sizeof(other), "zcode_dev", "node-other");
        test_make_tmpdir(scratch, sizeof(scratch), "zcode_dev",
                         "node-scratch");
        (void)snprintf(node_db_path, sizeof(node_db_path), "%s/node.db",
                       node_dir);
        ASSERT(node_db_open(&ndb, node_db_path));
        struct db_service svc __attribute__((cleanup(zd_runtime_cleanup)));
        struct app_runtime_context runtime;
        memset(&runtime, 0, sizeof(runtime));
        db_service_init(&svc);
        ASSERT(db_service_attach(&svc, &ndb));
        ASSERT(db_service_start(&svc));
        runtime.db_service = &svc;
        app_runtime_set_current(&runtime);
        other_child = zd_route_hold_datadir(other, &other_release);
        ASSERT(other_child > 0);
        node_rpc_client_set_test_hook(zd_route_rpc_hook);
        zd_route_answer = "{\"ok\":true,\"data\":{}}";
        unsigned before = zd_route_calls;

        /* Store held by another node: this node must not relay. */
        zd_route_input(&input, workspace, other, scratch);
        for (int commit = 0; commit < 2; commit++) {
            struct zcl_command_reply reply;
            zd_route_run(commit != 0, &input, &reply);
            ASSERT_STR_EQ(reply.error.code, "PUBLISH_OWNER_MISROUTED");
            zcl_command_reply_free(&reply);
        }
        /* This node's store, another node's acceptance ledger. */
        json_free(&input);
        zd_route_input(&input, workspace, node_dir, other);
        for (int commit = 0; commit < 2; commit++) {
            struct zcl_command_reply reply;
            zd_route_run(commit != 0, &input, &reply);
            ASSERT_STR_EQ(reply.error.code, "PUBLISH_OWNER_SPLIT");
            zcl_command_reply_free(&reply);
        }
        /* This node's store and a scratch acceptance ledger: the node runs
         * the verification itself and refuses a lane never accepted. */
        json_free(&input);
        zd_route_input(&input, workspace, node_dir, scratch);
        struct zcl_command_reply reverified;
        zd_route_run(true, &input, &reverified);
        ASSERT(reverified.exit_code != ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(reverified.error.code, "LANE_NOT_ACCEPTED");
        zcl_command_reply_free(&reverified);
        ASSERT_EQ(zd_route_calls, before);
        ASSERT(zd_route_path_absent(node_dir, "zcode"));
        ASSERT(zd_route_path_absent(other, "zcode"));
        PASS();
    } _test_next:;
    node_rpc_client_set_test_hook(NULL);
    zd_route_answer = NULL;
    json_free(&input);
    zd_route_release(other_child, other_release);
    app_runtime_set_current(NULL);
    if (ndb.open) node_db_close(&ndb);
    return failures;
}
#endif

static bool zd_owner_probe_has_group(const struct agent_impact_acc *acc,
                                    const char *group)
{
    for (size_t i = 0; i < acc->groups_len; i++)
        if (strcmp(acc->groups[i], group) == 0)
            return true;
    return false;
}

static int test_zd_owner_probe_routes(void)
{
    int failures = 0;
    TEST("zcode_dev: database owner paths select leaf proof") {
        static const char *const paths[] = {
            "engine/models/src/database_owner_lease.c",
            "engine/models/include/models/database_owner_lease.h",
            "tests/harness/src/test_zcode_dev_objects.c",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            struct agent_impact_acc impact = {0};
            ASSERT(agent_impact_apply_shared_rules(paths[i], &impact));
            ASSERT(!impact.groups_lost);
            ASSERT(zd_owner_probe_has_group(&impact, "zcode_dev_objects"));
            ASSERT(zd_owner_probe_has_group(&impact, "sqlite"));
            ASSERT(zd_owner_probe_has_group(&impact, "store_listing"));
            ASSERT(zd_owner_probe_has_group(&impact, "make_lint_gates"));
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Every sub-suite below keeps its package stores (and the node/zcode
 * datadirs around them) in per-pid test-tmp directories that this same
 * process writes, reads back and removes; none of them cuts power or kills a
 * writer mid-write, so a package store's per-write fsync barrier protects
 * nothing here. The group therefore runs with the package store's documented
 * deferred-sync mode on, exactly as test_zcode_swarm_net's zwn_run_rows
 * does: measured under strace on a disk-backed test-tmp, that drops the
 * group's package-store fsyncs from 122 to 1. It drops only each
 * store_atomic_write's own fsync; content addressing, verification and the
 * temp+rename discipline are unchanged, so every assertion reads the same
 * bytes it did before. (Most of the group's remaining fsyncs, ~3.4k, are
 * vcs_object puts into .zvcs repositories, which have no such mode.) Every
 * sub-suite's TEST exits (ASSERT's goto included) return here, and the prior
 * mode is restored before this function's single return, so nothing outside
 * this group sees it. */
/* S366: independent canonical framing and adversarial PQ publication fixtures. */
struct zd_pq_fixture {
    struct zcode_publication_pq pub;
    uint8_t sk[96];
    uint8_t wire[16492];
    size_t len;
};

static bool zd_pq_init(struct zd_pq_fixture *f)
{
    uint8_t seed[72];
    memset(f, 0, sizeof(*f));
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)(i + 1);
    memcpy(f->pub.package_name, "pq-package_1.0", 15);
    memcpy(f->pub.license_spdx, "Apache-2.0", 11);
    memset(f->pub.source_root, 0x31, 32);
    memset(f->pub.recipe_lock_root, 0x52, 32);
    f->pub.revision = 1;
    f->pub.published_at_unix = 0x0102030405060708ULL;
    bool ok = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed,
        sizeof(seed), f->pub.publisher_pk, 48, f->sk, 96) == ZCL_SLHDSA_OK;
    memory_cleanse(seed, sizeof(seed));
    return ok;
}

static void zd_pq_body(const struct zcode_publication_pq *p, uint8_t body[267])
{
    memcpy(body, "ZCPUBPQ\n\1\0\1", 11);
    memcpy(body + 11, p->package_name, 64);
    memcpy(body + 75, p->license_spdx, 32);
    memcpy(body + 107, p->source_root, 32);
    memcpy(body + 139, p->recipe_lock_root, 32);
    memcpy(body + 171, p->parent_pub_id, 32);
    for (size_t i = 0; i < 8; ++i) {
        body[203 + i] = (uint8_t)(p->revision >> (8 * i));
        body[211 + i] = (uint8_t)(p->published_at_unix >> (8 * i));
    }
    memcpy(body + 219, p->publisher_pk, 48);
}

static bool zd_pq_refused(const uint8_t *wire, size_t n, const uint8_t *pin)
{
    struct zcode_publication_pq out, before;
    memset(&out, 0xa5, sizeof(out));
    before = out;
    return !zcode_publication_pq_verify(wire, n, pin, &out) &&
        memcmp(&out, &before, sizeof(out)) == 0;
}

static bool zd_pq_identity(struct zd_pq_fixture *f)
{
    uint8_t body[267], expected[32], id[32], changed[32];
    static const char domain[] = "z23.zcode.publication.id.v1";
    struct sha3_256_ctx hash;
    zd_pq_body(&f->pub, body);
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const uint8_t *)domain, sizeof(domain));
    sha3_256_write(&hash, body, sizeof(body));
    sha3_256_finalize(&hash, expected);
    if (!zcode_publication_pq_id(&f->pub, id) || memcmp(id, expected, 32)) return false;
    f->pub.signature[100] ^= 1;
    if (!zcode_publication_pq_id(&f->pub, changed) || memcmp(id, changed, 32)) return false;
    return true;
}

static bool zd_pq_roundtrip(struct zd_pq_fixture *f)
{
    uint8_t body[267], id[32];
    struct zcode_publication_pq decoded, next;
    zd_pq_body(&f->pub, body);
    if (!zcode_publication_pq_id(&f->pub, id)) return false;
    if (!zcode_publication_pq_sign(&f->pub, f->sk, f->wire, sizeof(f->wire), &f->len) ||
        f->len != 16491 || memcmp(body, f->wire, 267)) return false;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.zcode.publication.pq.v1", body, sizeof(body), f->pub.publisher_pk,
        48, f->wire + 267, 16224)) return false;
    if (!zcode_publication_pq_verify(f->wire, f->len, nullptr, &decoded) ||
        !zcode_publication_pq_verify(f->wire, f->len, f->pub.publisher_pk, &decoded)) return false;
    next = decoded;
    next.revision = 2;
    next.published_at_unix++;
    memcpy(next.parent_pub_id, id, 32);
    uint8_t wire[16491]; size_t n = 0;
    return zcode_publication_pq_sign(&next, f->sk, wire, sizeof(wire), &n) &&
        zcode_publication_pq_verify(wire, n, nullptr, &next) &&
        zcode_publication_pq_chains_from(&next, &decoded);
}

static bool zd_pq_tamper(struct zd_pq_fixture *f)
{
    static const size_t offsets[] = {0, 8, 10, 11, 75, 107, 139, 171,
        203, 211, 219, 267, 291, 1000, 8000, 16490};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        f->wire[offsets[i]] ^= 1;
        bool refused = zd_pq_refused(f->wire, f->len, nullptr);
        f->wire[offsets[i]] ^= 1;
        if (!refused) return false;
    }
    uint8_t pin[48]; memcpy(pin, f->pub.publisher_pk, sizeof(pin)); pin[47] ^= 1;
    if (!zd_pq_refused(f->wire, f->len, pin)) return false;
    memset(pin, 0, sizeof(pin));
    if (!zd_pq_refused(f->wire, f->len, pin)) return false;
    static const size_t lengths[] = {0, 1, 266, 267, 16490, 16492};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i)
        if (!zd_pq_refused(f->wire, lengths[i], nullptr)) return false;
    uint8_t replay[16491]; memcpy(replay, f->wire, sizeof(replay)); size_t n = 0;
    return zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.zcode.task.pq.v1", replay, 267, f->sk, 96, replay + 267, 16224, &n) &&
        zd_pq_refused(replay, sizeof(replay), nullptr);
}

static void zd_pq_bad_token(struct zcode_publication_pq *p, unsigned which)
{
    switch (which) {
    case 7: p->package_name[0] = 0; break;
    case 8: memset(p->package_name, 'a', 64); break;
    case 9: p->package_name[63] = 'x'; break;
    case 10: p->package_name[0] = '/'; break;
    case 11: p->package_name[0] = (char)0xff; break;
    case 12: p->license_spdx[0] = 0; break;
    case 13: memset(p->license_spdx, 'a', 32); break;
    case 14: p->license_spdx[31] = 'x'; break;
    default: p->license_spdx[0] = ' '; break;
    }
}

static void zd_pq_malformed(struct zcode_publication_pq *p, unsigned which)
{
    switch (which) {
    case 0: p->revision = 0; break;
    case 1: p->parent_pub_id[0] = 1; break;
    case 2: p->revision = 2; break;
    case 3: p->package_name[0] = '.'; break;
    case 4: memset(p->source_root, 0, 32); break;
    case 5: memset(p->recipe_lock_root, 0, 32); break;
    case 6: memset(p->publisher_pk, 0, 48); break;
    default: zd_pq_bad_token(p, which); break;
    }
}

static bool zd_pq_invalid(struct zd_pq_fixture *f)
{
    for (unsigned i = 0; i < 16; ++i) {
        struct zcode_publication_pq bad = f->pub;
        uint8_t id[32], wire[16491], body[267], id_before[32], wire_before[16491]; size_t n = 77;
        memset(id, 0xa5, sizeof(id)); memset(wire, 0xa5, sizeof(wire));
        memcpy(id_before, id, sizeof(id));
        memcpy(wire_before, wire, sizeof(wire));
        zd_pq_malformed(&bad, i);
        if (zcode_publication_pq_id(&bad, id) || memcmp(id, id_before, sizeof(id))) return false;
        if (zcode_publication_pq_sign(&bad, f->sk, wire, sizeof(wire), &n) ||
            n != 77 || memcmp(wire, wire_before, sizeof(wire))) return false;
        zd_pq_body(&bad, body);
        memcpy(wire, body, sizeof(body));
        size_t sig_len = 0;
        if (!zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
            "z23.zcode.publication.pq.v1", body, sizeof(body), f->sk, 96,
            wire + 267, 16224, &sig_len)) return false;
        if (!zd_pq_refused(wire, sizeof(wire), nullptr)) return false;
    }
    return true;
}

static void zd_pq_wrong_parent(struct zcode_publication_pq *p, unsigned which)
{
    switch (which) {
    case 0: p->parent_pub_id[0] ^= 1; break;
    case 1: p->revision = 3; break;
    case 2: p->package_name[0] ^= 1; break;
    case 3: p->publisher_pk[0] ^= 1; break;
    case 4: p->revision = 0; break;
    case 5: p->revision = 1; break;
    default: memset(p->parent_pub_id, 0, 32); break;
    }
}

static bool zd_pq_lineage(struct zd_pq_fixture *f)
{
    struct zcode_publication_pq next = f->pub;
    if (!zcode_publication_pq_id(&f->pub, next.parent_pub_id)) return false;
    next.revision = 2;
    if (!zcode_publication_pq_chains_from(&next, &f->pub)) return false;
    for (unsigned i = 0; i < 7; ++i) {
        struct zcode_publication_pq wrong = next;
        zd_pq_wrong_parent(&wrong, i);
        if (zcode_publication_pq_chains_from(&wrong, &f->pub)) return false;
    }
    struct zcode_publication_pq last = f->pub;
    last.revision = UINT64_MAX; last.parent_pub_id[0] = 1;
    return !zcode_publication_pq_chains_from(&next, &last) &&
        !zcode_publication_pq_chains_from(nullptr, &f->pub) &&
        !zcode_publication_pq_chains_from(&next, nullptr);
}

static bool zd_pq_aliases(struct zd_pq_fixture *f)
{
    struct zcode_publication_pq p = f->pub, before = p;
    size_t n = 77;
    if (zcode_publication_pq_id(&p, p.source_root) || memcmp(&p, &before, sizeof(p))) return false;
    if (zcode_publication_pq_sign(&p, f->sk, (uint8_t *)&p, sizeof(p), &n) ||
        memcmp(&p, &before, sizeof(p)) || n != 77) return false;
    return true;
}

static bool zd_pq_sign_aliases(struct zd_pq_fixture *f)
{
    struct zcode_publication_pq p = f->pub, before = p;
    uint8_t wire[16491]; memset(wire, 0xa5, sizeof(wire)); size_t n = 77;
    if (zcode_publication_pq_sign(&p, f->sk, wire, sizeof(wire) - 1, &n) ||
        n != 77 || wire[0] != 0xa5 || wire[16490] != 0xa5) return false;
    if (zcode_publication_pq_sign(&p, f->sk, wire, sizeof(wire), (size_t *)wire) || wire[0] != 0xa5) return false;
    if (zcode_publication_pq_sign(&p, (uint8_t *)&p, wire, sizeof(wire), &n)) return false;
    if (zcode_publication_pq_sign(&p, f->sk, wire, sizeof(wire), (size_t *)&p) ||
        memcmp(&p, &before, sizeof(p))) return false;
    return true;
}

static bool zd_pq_capacity_aliases(struct zd_pq_fixture *f)
{
    struct zcode_publication_pq p = f->pub, before = p;
    size_t n = 77;
    /* Capacity tail overlaps input even though the emitted prefix does not. */
    union { max_align_t align; uint8_t bytes[34000]; } arena;
    memset(arena.bytes, 0xa5, sizeof(arena.bytes));
    struct zcode_publication_pq *tail = (void *)(arena.bytes + 17000);
    *tail = f->pub;
    if (zcode_publication_pq_sign(tail, f->sk, arena.bytes, sizeof(arena.bytes), &n) ||
        arena.bytes[0] != 0xa5 || memcmp(tail, &f->pub, sizeof(*tail))) return false;
    memcpy(arena.bytes + 17000, f->sk, 96);
    bool refused = !zcode_publication_pq_sign(&p, arena.bytes + 17000,
        arena.bytes, sizeof(arena.bytes), &n);
    bool unchanged = memcmp(arena.bytes + 17000, f->sk, 96) == 0;
    memory_cleanse(arena.bytes + 17000, 96);
    if (!refused || !unchanged) return false;
    if (zcode_publication_pq_verify(f->wire, f->len, nullptr, (void *)f->wire)) return false;
    return !zcode_publication_pq_verify(f->wire, f->len, p.publisher_pk, &p) &&
        memcmp(&p, &before, sizeof(p)) == 0;
}

static bool zd_pq_nulls(struct zd_pq_fixture *f)
{
    uint8_t id[32], wire[16491]; size_t n = 77;
    if (zcode_publication_pq_id(nullptr, id)) return false;
    if (zcode_publication_pq_id(&f->pub, nullptr)) return false;
    if (zcode_publication_pq_sign(nullptr, f->sk, wire, sizeof(wire), &n)) return false;
    if (zcode_publication_pq_sign(&f->pub, nullptr, wire, sizeof(wire), &n)) return false;
    if (zcode_publication_pq_sign(&f->pub, f->sk, nullptr, sizeof(wire), &n)) return false;
    if (zcode_publication_pq_sign(&f->pub, f->sk, wire, sizeof(wire), nullptr)) return false;
    if (!zd_pq_refused(nullptr, f->len, nullptr)) return false;
    if (zcode_publication_pq_verify(f->wire, f->len, nullptr, nullptr)) return false;
    struct zcode_publication_pq changed = f->pub;
    changed.publisher_pk[0] ^= 1;
    return !zcode_publication_pq_sign(&changed, f->sk, wire, sizeof(wire), &n);
}

static bool zd_pq_corrupt_secret(struct zd_pq_fixture *f)
{
    uint8_t sk[96], wire[16491], before[16491];
    size_t n = 77;
    memcpy(sk, f->sk, sizeof(sk));
    sk[0] ^= 1;
    memset(wire, 0xa5, sizeof(wire));
    memcpy(before, wire, sizeof(before));
    bool refused = !zcode_publication_pq_sign(&f->pub, sk, wire, sizeof(wire), &n);
    memory_cleanse(sk, sizeof(sk));
    return refused && n == 77 && memcmp(wire, before, sizeof(wire)) == 0;
}

static int test_zd_publication_pq(void)
{
    int failures = 0;
    struct zd_pq_fixture f = {0};
    TEST("zcode PQ publication: canonical wire, real signatures, lineage and refusal") {
        ASSERT(zd_pq_init(&f));
        ASSERT(zd_pq_identity(&f));
        ASSERT(zd_pq_roundtrip(&f));
        ASSERT(zd_pq_tamper(&f));
        ASSERT(zd_pq_invalid(&f));
        ASSERT(zd_pq_lineage(&f));
        ASSERT(zd_pq_aliases(&f));
        ASSERT(zd_pq_sign_aliases(&f));
        ASSERT(zd_pq_capacity_aliases(&f));
        ASSERT(zd_pq_nulls(&f));
        ASSERT(zd_pq_corrupt_secret(&f));
    }
_test_next:
    memory_cleanse(f.sk, sizeof(f.sk));
    return failures;
}

int test_zcode_dev_objects(void)
{
    int failures = 0;
    bool zd_prior_store_sync = vcs_package_store_deferred_sync_enabled();
    vcs_package_store_set_deferred_sync(true);
    failures += test_zd_owner_probe_routes();
#if !defined(_WIN32)
    failures += test_zd_owner_probe_directory();
    failures += test_zd_owner_probe_regular_symlink();
    failures += test_zd_publish_routes_to_store_owner();
    failures += test_zd_publish_owner_probe_error();
    failures += test_zd_publish_store_lease();
    failures += test_zd_publish_in_running_node();
#endif
    failures += test_zd_write_scope();
    failures += test_zd_patch();
    failures += test_zd_task_context();
    failures += test_zd_agent_context();
    failures += test_zd_acceptance_tests_bound();
    failures += test_zd_policy_and_task();
    failures += test_zd_candidate_review();
    failures += test_zd_lane_receipt();
    failures += zd_lane_view_edges();
    failures += test_zd_publication_intent();
    failures += test_zd_publication_pq();
    failures += test_zd_publication_attachment();
    failures += test_zd_publication_result();
    failures += test_zd_remote_receipt();
    failures += test_zd_work_pull_receipt();
#ifndef _WIN32
    failures += test_zd_git_remote_observation();
    failures += test_zd_git_remote_dependency();
#endif
    failures += test_zd_receipt();
    failures += test_zd_work_context();
    failures += test_zd_review_context();
    failures += test_zd_work_swarm();
    failures += test_zd_review_recovery_restart();
    failures += test_zd_review_recovery_committed();
    failures += test_zd_review_recovery_terminal();
    failures += test_zd_observation_mmr();
    failures += test_zd_work_node_duplicate_sessions();
    failures += test_zd_work_node_session_moved();
    failures += test_zd_work_node_cancel_generation();
    failures += test_zd_work_node_atomic_admission();
    failures += test_zd_work_node_reclaims_expired_tracks();
    failures += test_zd_work_node_pending_result_keeps_binding();
    failures += test_zd_work_node_pinned_worker_signer();
    failures += test_zd_work_node_independent_domains();
    failures += test_zd_work_node_refused_attachment_cancel();
    failures += test_zd_work_node_unadmitted_attachment_holds_slot();
    failures += test_zd_work_node();
    failures += test_zd_work_node_projection();
    failures += test_zd_work_node_three();
    failures += test_zd_improve_command();
    failures += test_zd_task_index();
    failures += test_zd_async_no_peer_next();
    { extern int test_zcode_async_select_cases(void);
      failures += test_zcode_async_select_cases(); }
    { extern int test_zcode_tu_dag_cases(void);
      failures += test_zcode_tu_dag_cases(); }
    { extern int test_zcode_review_quorum_cases(void);
      failures += test_zcode_review_quorum_cases(); }
    { extern int test_zcode_sealed_capsule_cases(void);
      failures += test_zcode_sealed_capsule_cases(); }
    { extern int test_zcode_physics_dispatch_cases(void);
      failures += test_zcode_physics_dispatch_cases(); }
    { extern int test_zcode_world_epoch_cases(void);
      failures += test_zcode_world_epoch_cases(); }
    { extern int test_zcode_hotswap_graph_cases(void);
      failures += test_zcode_hotswap_graph_cases(); }
    vcs_package_store_set_deferred_sync(zd_prior_store_sync);
    printf("=== zcode_dev_objects: %d failures ===\n", failures);
    return failures;
}

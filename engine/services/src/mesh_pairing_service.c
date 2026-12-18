/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Chain-bound local authorization for paired machine identities. */

// one-result-type-ok:closed-security-verdict — callers must branch on the
// bounded mesh_pairing_reason taxonomy; no diagnostic text crosses the wire.

#include "services/mesh_pairing_service.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/log_macros.h"
#include "base/serialize_le.h"
#include "crypto/sha3.h"
#include "models/block.h"
#include "models/zid_identity.h"
#include "net/v2_identity.h"
#include "platform/rng.h"
#include "services/mesh_overlay_addr.h"
#include "util/safe_alloc.h"
#include "validation/main_constants.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

static const char *const mesh_pairing_reason_tokens[] = {
    [MESH_PAIRING_OK] = "ok",
    [MESH_PAIRING_BAD_ARGUMENT] = "bad_argument",
    [MESH_PAIRING_CAPABILITY_UNAVAILABLE] = "capability_unavailable",
    [MESH_PAIRING_FINGERPRINT_MISMATCH] = "fingerprint_mismatch",
    [MESH_PAIRING_NETWORK_MISMATCH] = "network_mismatch",
    [MESH_PAIRING_MASTER_INACTIVE] = "master_inactive",
    [MESH_PAIRING_BEACON_UNAVAILABLE] = "beacon_unavailable",
    [MESH_PAIRING_BEACON_PROVISIONAL] = "beacon_provisional",
    [MESH_PAIRING_DELEGATION_INVALID] = "delegation_invalid",
    [MESH_PAIRING_WINDOW_INVALID] = "window_invalid",
    [MESH_PAIRING_ALREADY_REVOKED] = "already_revoked",
    [MESH_PAIRING_IDENTITY_COLLISION] = "identity_collision",
    [MESH_PAIRING_PERSIST_FAILED] = "persist_failed",
    [MESH_PAIRING_NOT_FOUND] = "not_found",
    [MESH_PAIRING_EXPIRED] = "expired",
    [MESH_PAIRING_SESSION_MISMATCH] = "session_mismatch",
    [MESH_PAIRING_AUTHORITY_CHANGED] = "authority_changed",
    [MESH_PAIRING_CONFIRMATION_INVALID] = "confirmation_invalid",
    [MESH_PAIRING_ALIAS_INVALID] = "alias_invalid",
    [MESH_PAIRING_ALIAS_COLLISION] = "alias_collision",
    [MESH_PAIRING_SCOPE_MISMATCH] = "scope_mismatch",
    [MESH_PAIRING_PLAN_EXPIRED] = "plan_expired",
};

const char *mesh_pairing_reason_token(enum mesh_pairing_reason reason)
{
    size_t index = (size_t)reason;
    if (index < sizeof(mesh_pairing_reason_tokens) /
                    sizeof(mesh_pairing_reason_tokens[0]) &&
        mesh_pairing_reason_tokens[index])
        return mesh_pairing_reason_tokens[index];
    return "bad_argument";
}

static bool mesh_pairing_bytes_equal(const void *left, const void *right,
                                     size_t len)
{
    const uint8_t *a = left;
    const uint8_t *b = right;
    /* Keep the compiler from replacing the full scan with an early exit. */
    volatile uint8_t different = 0;
    for (size_t i = 0; i < len; i++)
        different = (uint8_t)(different | (a[i] ^ b[i]));
    return different == 0;
}

static bool mesh_pairing_genesis_bound(
    const uint8_t network_genesis[32],
    const struct vcs_zcode_dht_delegation *delegation)
{
    return zcl_bytes_any_set(network_genesis, 32) &&
           mesh_pairing_bytes_equal(network_genesis,
                                    delegation->network_genesis, 32);
}

static bool mesh_pairing_master_active(
    struct node_db *ndb, const struct vcs_zcode_dht_delegation *delegation,
    struct zid_identity *identity)
{
    return db_zid_identity_find(ndb, delegation->doc.master_pubkey,
                                identity) &&
           strcmp(identity->status, ZID_IDENTITY_STATUS_ACTIVE) == 0;
}

static bool mesh_pairing_beacon_height_bound(
    const struct zid_identity *identity,
    const struct vcs_zcode_dht_delegation *delegation)
{
    return identity->anchor_height >= 0 &&
           identity->anchor_height <= INT_MAX - 2 * ZCL_FINALITY_DEPTH &&
           delegation->beacon_height ==
               (uint32_t)(identity->anchor_height + ZCL_FINALITY_DEPTH);
}

static bool mesh_pairing_beacon_row_bound(
    struct node_db *ndb, const struct vcs_zcode_dht_delegation *delegation,
    struct db_block *beacon)
{
    return db_block_find_by_height(ndb, (int)delegation->beacon_height,
                                   beacon) &&
           mesh_pairing_bytes_equal(beacon->hash, delegation->beacon_hash, 32);
}

static enum mesh_pairing_reason mesh_pairing_delegation_check(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct vcs_zcode_dht_delegation *delegation, int64_t now)
{
    if (!ndb || !ndb->open || !delegation || !network_genesis || now <= 0)
        return MESH_PAIRING_BAD_ARGUMENT;
    /* The genesis binding is the caller-resolved local consensus constant,
     * never a node.db row: a locally-mining node never persists a genesis
     * row (ConnectBlock special-cases the genesis hash), so a row read here
     * refused every pairing on exactly the nodes that mint delegations. The
     * beacon row below still proves the db itself rides the delegation's
     * chain. */
    if (!mesh_pairing_genesis_bound(network_genesis, delegation))
        return MESH_PAIRING_NETWORK_MISMATCH;
    struct zid_identity identity;
    if (!mesh_pairing_master_active(ndb, delegation, &identity))
        return MESH_PAIRING_MASTER_INACTIVE;
    if (!mesh_pairing_beacon_height_bound(&identity, delegation))
        return MESH_PAIRING_BEACON_UNAVAILABLE;
    struct db_block beacon;
    if (!mesh_pairing_beacon_row_bound(ndb, delegation, &beacon))
        return MESH_PAIRING_BEACON_UNAVAILABLE;
    int tip = db_block_max_height(ndb);
    if (tip < 0 || tip < (int)delegation->beacon_height + ZCL_FINALITY_DEPTH)
        return MESH_PAIRING_BEACON_PROVISIONAL;
    enum vcs_zcode_dht_delegation_error result =
        vcs_zcode_dht_delegation_verify(
            delegation, network_genesis, delegation->noise_static_pubkey,
            delegation->beacon_height, beacon.hash, (uint64_t)now);
    return result == VCS_ZCODE_DHT_DELEGATION_OK
        ? MESH_PAIRING_OK : MESH_PAIRING_DELEGATION_INVALID;
}

static bool mesh_pairing_same(const struct db_mesh_pairing *left,
                              const struct db_mesh_pairing *right)
{
    return mesh_pairing_bytes_equal(left->pairing_id, right->pairing_id,
                                    MESH_PAIRING_ID_HEX) &&
           mesh_pairing_bytes_equal(left->network_genesis,
                                    right->network_genesis, 32) &&
           mesh_pairing_bytes_equal(left->peer_master_pubkey,
                                    right->peer_master_pubkey, 32) &&
           mesh_pairing_bytes_equal(left->peer_noise_pubkey,
                                    right->peer_noise_pubkey, 32) &&
           left->auth_mode == right->auth_mode &&
           left->capability_mask == right->capability_mask &&
           left->delegation_sequence == right->delegation_sequence;
}

static bool mesh_pairing_accept_arguments_valid(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct vcs_zcode_dht_delegation *delegation,
    const uint8_t expected_noise_fingerprint[32],
    const uint8_t authenticated_session_noise_static[32], int64_t now,
    const struct db_mesh_pairing *out)
{
    return ndb && ndb->open && delegation && network_genesis &&
           expected_noise_fingerprint && authenticated_session_noise_static &&
           now > 0 && out;
}

static bool mesh_pairing_session_bound(
    bool session_authenticated,
    const uint8_t authenticated_session_noise_static[32],
    const struct vcs_zcode_dht_delegation *delegation)
{
    return session_authenticated &&
           mesh_pairing_bytes_equal(authenticated_session_noise_static,
                                    delegation->noise_static_pubkey, 32);
}

/* Status-read is the base capability; privileged operations are explicit
 * commit-time additions and can never appear without it. */
static bool mesh_pairing_capability_mask_known(uint64_t capability_mask)
{
    uint64_t optional = MESH_PAIRING_CAP_TERMINAL_EXEC |
        MESH_PAIRING_CAP_PRIVATE_OBJECT | MESH_PAIRING_CAP_COMPILE;
    return (capability_mask & MESH_PAIRING_CAP_STATUS_READ) != 0 &&
        (capability_mask & ~(MESH_PAIRING_CAP_STATUS_READ | optional)) == 0;
}

static bool mesh_pairing_accept_window_valid(int64_t now, int64_t expires_at)
{
    return expires_at > now &&
           expires_at - now <= MESH_PAIRING_MAX_LIFETIME_SECONDS;
}

static void mesh_pairing_accept_row(
    const struct vcs_zcode_dht_delegation *delegation, uint64_t capability_mask,
    int64_t now, int64_t expires_at, struct db_mesh_pairing *next)
{
    memcpy(next->network_genesis, delegation->network_genesis, 32);
    memcpy(next->peer_master_pubkey, delegation->doc.master_pubkey, 32);
    memcpy(next->peer_noise_pubkey, delegation->noise_static_pubkey, 32);
    next->capability_mask = capability_mask;
    next->delegation_sequence = delegation->doc.seq;
    next->paired_at = now;
    next->expires_at = expires_at;
}

static enum mesh_pairing_reason mesh_pairing_existing_verdict(
    const struct db_mesh_pairing *existing,
    const struct db_mesh_pairing *next)
{
    if (existing->revoked_at != 0)
        return MESH_PAIRING_ALREADY_REVOKED;
    if (next->paired_at < existing->paired_at)
        return MESH_PAIRING_WINDOW_INVALID;
    if (!mesh_pairing_same(existing, next))
        return MESH_PAIRING_IDENTITY_COLLISION;
    if (next->paired_at >= existing->expires_at)
        return MESH_PAIRING_EXPIRED;
    return MESH_PAIRING_OK;
}

/* Renew only after verifying the same live authority and session. */
static enum mesh_pairing_reason mesh_pairing_accept_existing(
    struct node_db *ndb, const struct db_mesh_pairing *existing,
    const struct db_mesh_pairing *next, struct db_mesh_pairing *out)
{
    enum mesh_pairing_reason verdict =
        mesh_pairing_existing_verdict(existing, next);
    if (verdict != MESH_PAIRING_OK)
        return verdict;
    if (!db_mesh_pairing_renew(ndb, existing, next->expires_at, next->peer_endpoint, out))
        LOG_RETURN(MESH_PAIRING_PERSIST_FAILED, "mesh_pairing", "accept: renewal failed");
    return MESH_PAIRING_OK;
}

enum mesh_pairing_reason mesh_pairing_service_accept_endpoint(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct vcs_zcode_dht_delegation *delegation,
    const uint8_t expected_noise_fingerprint[32],
    const uint8_t authenticated_session_noise_static[32],
    bool session_authenticated, uint64_t capability_mask, int64_t now,
    int64_t expires_at, const char *peer_endpoint, struct db_mesh_pairing *out)
{
    if (!mesh_pairing_accept_arguments_valid(
            ndb, network_genesis, delegation, expected_noise_fingerprint,
            authenticated_session_noise_static, now, out))
        return MESH_PAIRING_BAD_ARGUMENT;
    if (!mesh_pairing_session_bound(session_authenticated,
                                    authenticated_session_noise_static,
                                    delegation))
        return MESH_PAIRING_SESSION_MISMATCH;
    if (!mesh_pairing_capability_mask_known(capability_mask))
        return MESH_PAIRING_CAPABILITY_UNAVAILABLE;
    if (!mesh_pairing_accept_window_valid(now, expires_at))
        return MESH_PAIRING_WINDOW_INVALID;
    uint8_t actual_fingerprint[32];
    if (!v2_identity_public_fingerprint(delegation->noise_static_pubkey,
                                        actual_fingerprint) ||
        !mesh_pairing_bytes_equal(actual_fingerprint,
                                  expected_noise_fingerprint, 32))
        return MESH_PAIRING_FINGERPRINT_MISMATCH;
    enum mesh_pairing_reason verified =
        mesh_pairing_delegation_check(ndb, network_genesis, delegation, now);
    if (verified != MESH_PAIRING_OK)
        return verified;

    struct db_mesh_pairing next = {0};
    mesh_pairing_accept_row(delegation, capability_mask, now, expires_at,
                            &next);
    if (peer_endpoint) {
        size_t size = strlen(peer_endpoint);
        if (size >= sizeof(next.peer_endpoint))
            return MESH_PAIRING_BAD_ARGUMENT;
        memcpy(next.peer_endpoint, peer_endpoint, size + 1);
    }
    if (!mesh_pairing_id_derive(
            next.network_genesis, next.peer_master_pubkey,
            next.peer_noise_pubkey, next.pairing_id))
        return MESH_PAIRING_BAD_ARGUMENT;
    struct db_mesh_pairing existing;
    if (db_mesh_pairing_find(ndb, next.pairing_id, &existing))
        return mesh_pairing_accept_existing(ndb, &existing, &next, out);
    if (!db_mesh_pairing_insert(ndb, &next))
        LOG_RETURN(MESH_PAIRING_PERSIST_FAILED, "mesh_pairing",
                   "accept: insert failed");
    *out = next;
    return MESH_PAIRING_OK;
}

enum mesh_pairing_reason mesh_pairing_service_accept(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct vcs_zcode_dht_delegation *delegation,
    const uint8_t expected_noise_fingerprint[32],
    const uint8_t authenticated_session_noise_static[32],
    bool session_authenticated, uint64_t capability_mask, int64_t now,
    int64_t expires_at, struct db_mesh_pairing *out)
{
    return mesh_pairing_service_accept_endpoint(ndb, network_genesis, delegation,
        expected_noise_fingerprint, authenticated_session_noise_static,
        session_authenticated, capability_mask, now, expires_at, NULL, out);
}

enum mesh_pairing_reason mesh_pairing_service_revoke(
    struct node_db *ndb, const char *pairing_id, int64_t now)
{
    if (!ndb || !ndb->open || !pairing_id || now <= 0)
        return MESH_PAIRING_BAD_ARGUMENT;
    struct db_mesh_pairing row;
    if (!db_mesh_pairing_find(ndb, pairing_id, &row))
        return MESH_PAIRING_NOT_FOUND;
    if (row.revoked_at != 0)
        return MESH_PAIRING_OK;
    return db_mesh_pairing_revoke(ndb, pairing_id, now)
        ? MESH_PAIRING_OK : MESH_PAIRING_PERSIST_FAILED;
}

static bool mesh_pairing_canonical_id(const char *pairing_id)
{
    uint8_t decoded[32];
    return pairing_id && zcl_hex_decode_lower(pairing_id, decoded,
                                               sizeof(decoded));
}

static void mesh_pairing_fingerprint(const char *domain,
                                     const uint8_t key[32], char out[65])
{
    struct sha3_256_ctx hash;
    uint8_t digest[32];
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const uint8_t *)domain, strlen(domain));
    sha3_256_write(&hash, key, 32);
    sha3_256_finalize(&hash, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
}

static void mesh_pairing_public_project(
    const struct db_mesh_pairing *row, int64_t now,
    struct mesh_pairing_public_view *out)
{
    memset(out, 0, sizeof(*out));
    memcpy(out->pairing_id, row->pairing_id, sizeof(out->pairing_id));
    mesh_pairing_fingerprint("zcl.mesh.master.fingerprint.v1",
                             row->peer_master_pubkey,
                             out->peer_master_fingerprint);
    uint8_t noise_fingerprint[32];
    if (v2_identity_public_fingerprint(row->peer_noise_pubkey,
                                       noise_fingerprint))
        zcl_hex_encode(noise_fingerprint, sizeof(noise_fingerprint),
                       out->peer_noise_fingerprint);
    out->capability_mask = row->capability_mask;
    out->delegation_sequence = row->delegation_sequence;
    out->paired_at = row->paired_at;
    out->expires_at = row->expires_at;
    out->revoked_at = row->revoked_at;
    out->revocation_generation = row->revocation_generation;
    const char *state = row->revoked_at != 0 ? "revoked" :
                        now >= row->expires_at ? "expired" : "active";
    memcpy(out->state, state, strlen(state) + 1);
}

bool mesh_pairing_service_list(
    struct node_db *ndb, int64_t now, struct mesh_pairing_public_view *out,
    size_t max, size_t *count, struct db_mesh_pairing_counts *counts)
{
    return mesh_pairing_service_list_after(ndb, now, 0, out, max, count, counts);
}

static bool mesh_pairing_list_arguments_valid(
    const struct node_db *ndb, int64_t now,
    const struct mesh_pairing_public_view *out, size_t max,
    const size_t *count, const struct db_mesh_pairing_counts *counts)
{
    return ndb && ndb->open && now > 0 && out && max != 0 && count && counts;
}

bool mesh_pairing_service_list_after(
    struct node_db *ndb, int64_t now, size_t skip,
    struct mesh_pairing_public_view *out, size_t max, size_t *count,
    struct db_mesh_pairing_counts *counts)
{
    if (count)
        *count = 0;
    if (!mesh_pairing_list_arguments_valid(ndb, now, out, max, count, counts))
        LOG_FAIL("mesh_pairing", "list_after: invalid list arguments");
    if (skip > INT64_MAX)
        LOG_FAIL("mesh_pairing", "Cannot list paired devices: the requested offset is too large. Request an earlier page.");
    if (max > MESH_PAIRING_LIST_MAX)
        max = MESH_PAIRING_LIST_MAX;
    if (!db_mesh_pairing_count_states(ndb, now, counts))
        LOG_FAIL("mesh_pairing", "list_after: count states failed");
    struct db_mesh_pairing *rows = zcl_calloc(
        max, sizeof(*rows), "mesh_pairing.redacted_list_after");
    if (!rows) {
        LOG_ERROR("mesh_pairing", "list_after: allocate %zu rows failed", max);
        return false;
    }
    int found = db_mesh_pairing_list_after_checked(ndb, rows, max, skip);
    if (found < 0)
        LOG_ERROR("mesh_pairing", "list_after: membership read failed");
    for (int i = 0; i < found; i++)
        mesh_pairing_public_project(&rows[i], now, &out[i]);
    free(rows);
    *count = found > 0 ? (size_t)found : 0;
    return found >= 0;
}

static void mesh_pairing_revoke_digest(
    const char *pairing_id, uint64_t generation, int64_t issued_at,
    int64_t expires_at, uint8_t out[32])
{
    static const char domain[] = "zcl.mesh.pairing.revoke.plan.v1";
    uint8_t binding[24];
    zcl_write_u64_le(binding, generation);
    zcl_write_u64_le(binding + 8, (uint64_t)issued_at);
    zcl_write_u64_le(binding + 16, (uint64_t)expires_at);
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const uint8_t *)domain, sizeof(domain) - 1);
    sha3_256_write(&hash, (const uint8_t *)pairing_id, MESH_PAIRING_ID_HEX);
    sha3_256_write(&hash, binding, sizeof(binding));
    sha3_256_finalize(&hash, out);
}

static void mesh_pairing_revoke_token(
    const char *pairing_id, uint64_t generation, int64_t issued_at,
    int64_t expires_at, char out[MESH_PAIRING_REVOKE_TOKEN_HEX + 1])
{
    uint8_t raw[MESH_PAIRING_REVOKE_TOKEN_BYTES];
    zcl_write_u64_le(raw, generation);
    zcl_write_u64_le(raw + 8, (uint64_t)issued_at);
    zcl_write_u64_le(raw + 16, (uint64_t)expires_at);
    mesh_pairing_revoke_digest(pairing_id, generation, issued_at, expires_at,
                               raw + 24);
    zcl_hex_encode(raw, sizeof(raw), out);
}

enum mesh_pairing_reason mesh_pairing_service_revoke_plan(
    struct node_db *ndb, const char *pairing_id, int64_t now,
    struct mesh_pairing_revoke_plan *out)
{
    if (!ndb || !ndb->open || !mesh_pairing_canonical_id(pairing_id) ||
        now <= 0 || now > INT64_MAX - MESH_PAIRING_REVOKE_PLAN_SECONDS || !out)
        return MESH_PAIRING_BAD_ARGUMENT;
    struct db_mesh_pairing row;
    if (!db_mesh_pairing_find(ndb, pairing_id, &row))
        return MESH_PAIRING_NOT_FOUND;
    if (row.revoked_at != 0)
        return MESH_PAIRING_ALREADY_REVOKED;
    if (now < row.paired_at)
        return MESH_PAIRING_WINDOW_INVALID;
    memset(out, 0, sizeof(*out));
    memcpy(out->pairing_id, row.pairing_id, sizeof(out->pairing_id));
    out->revocation_generation = row.revocation_generation;
    out->pairing_expired = now >= row.expires_at;
    out->issued_at = now;
    out->expires_at = now + MESH_PAIRING_REVOKE_PLAN_SECONDS;
    mesh_pairing_revoke_token(pairing_id, out->revocation_generation,
                              out->issued_at, out->expires_at,
                              out->confirmation_token);
    return MESH_PAIRING_OK;
}

enum mesh_pairing_reason mesh_pairing_service_diagnose(
    const struct mesh_pairing_public_view *view, int64_t now, uint64_t scope)
{
    if (!view || now <= 0)
        return MESH_PAIRING_BAD_ARGUMENT;
    if (view->revoked_at)
        return MESH_PAIRING_ALREADY_REVOKED;
    if (now >= view->expires_at)
        return MESH_PAIRING_EXPIRED;
    if (now < view->paired_at)
        return MESH_PAIRING_WINDOW_INVALID;
    if (scope && scope != view->capability_mask)
        return MESH_PAIRING_SCOPE_MISMATCH;
    return MESH_PAIRING_OK;
}

static bool mesh_pairing_alias_label(const char *input,
                                     char label[MESH_OVERLAY_ALIAS_MAX])
{
    if (!input)
        return false;
    size_t i = 0;
    for (; i < MESH_OVERLAY_ALIAS_MAX && input[i]; i++) {
        char c = input[i];
        label[i] = c >= 'A' && c <= 'Z' ? (char)(c + ('a' - 'A')) : c;
    }
    if (i == MESH_OVERLAY_ALIAS_MAX)
        return false;
    label[i] = '\0';
    return mesh_overlay_alias_valid(label) && strcmp(label, "localhost") &&
           strcmp(label, "self") && strcmp(label, "local") &&
           strcmp(label, "mesh") && strcmp(label, "z23");
}

static enum mesh_pairing_reason mesh_pairing_alias_find(
    const struct mesh_overlay_table *table, const char *alias,
    const struct mesh_overlay_entry **match)
{
    char label[MESH_OVERLAY_ALIAS_MAX];
    if (!mesh_pairing_alias_label(alias, label))
        return MESH_PAIRING_ALIAS_INVALID;
    for (size_t i = 0; i < table->count; i++) {
        const struct mesh_overlay_entry *entry = &table->entries[i];
        char candidate[MESH_OVERLAY_ALIAS_MAX];
        if (!mesh_pairing_alias_label(entry->alias, candidate) ||
            strcmp(label, candidate) != 0)
            continue;
        if (*match)
            return MESH_PAIRING_ALIAS_COLLISION;
        *match = entry;
    }
    return *match ? MESH_PAIRING_OK : MESH_PAIRING_NOT_FOUND;
}

static bool mesh_pairing_alias_args_valid(
    const struct node_db *ndb, const struct mesh_overlay_table *table,
    const char *expected_id, int64_t now, const struct mesh_pairing_revoke_plan *out)
{
    return ndb && ndb->open && table && table->count <= MESH_OVERLAY_TABLE_MAX &&
           out && now > 0 && (!expected_id || mesh_pairing_canonical_id(expected_id));
}

enum mesh_pairing_reason mesh_pairing_service_alias_plan(
    struct node_db *ndb, const struct mesh_overlay_table *table,
    const char *alias, const char *expected_id, int64_t now,
    struct mesh_pairing_revoke_plan *out)
{
    if (!mesh_pairing_alias_args_valid(ndb, table, expected_id, now, out))
        return MESH_PAIRING_BAD_ARGUMENT;
    const struct mesh_overlay_entry *entry = NULL;
    enum mesh_pairing_reason reason = mesh_pairing_alias_find(table, alias, &entry);
    if (reason != MESH_PAIRING_OK)
        return reason;
    char id[MESH_PAIRING_ID_HEX + 1];
    zcl_hex_encode(entry->pairing_id, 32, id);
    if (expected_id && strcmp(expected_id, id))
        return MESH_PAIRING_ALIAS_COLLISION;
    struct db_mesh_pairing row;
    if (!db_mesh_pairing_find(ndb, id, &row))
        return MESH_PAIRING_NOT_FOUND;
    if (!mesh_pairing_bytes_equal(entry->noise_pubkey, row.peer_noise_pubkey, 32))
        return MESH_PAIRING_ALIAS_COLLISION;
    if (row.revoked_at)
        return MESH_PAIRING_ALREADY_REVOKED;
    if (now >= row.expires_at)
        return MESH_PAIRING_EXPIRED;
    /* Preserve lookup diagnostics, but never issue a token for a mutable name alone. */
    if (!expected_id)
        return MESH_PAIRING_BAD_ARGUMENT;
    return mesh_pairing_service_revoke_plan(ndb, id, now, out);
}

static bool mesh_pairing_commit_arguments_valid(
    struct node_db *ndb, const char *pairing_id,
    const char *confirmation_token,
    uint8_t raw[MESH_PAIRING_REVOKE_TOKEN_BYTES], int64_t now,
    const struct mesh_pairing_revoke_result *out)
{
    return ndb && ndb->open && mesh_pairing_canonical_id(pairing_id) &&
           zcl_hex_decode_lower(confirmation_token, raw,
                                MESH_PAIRING_REVOKE_TOKEN_BYTES) &&
           now > 0 && out;
}

static bool mesh_pairing_token_window_valid(uint64_t issued_u,
                                            uint64_t expires_u)
{
    return issued_u != 0 && issued_u <= INT64_MAX && expires_u <= INT64_MAX &&
           expires_u > issued_u &&
           expires_u - issued_u <= MESH_PAIRING_REVOKE_PLAN_SECONDS;
}

static bool mesh_pairing_token_authentic(
    const char *pairing_id, const uint8_t raw[MESH_PAIRING_REVOKE_TOKEN_BYTES],
    uint64_t generation, int64_t issued_at, int64_t expires_at)
{
    uint8_t expected[32];
    mesh_pairing_revoke_digest(pairing_id, generation, issued_at, expires_at,
                               expected);
    return mesh_pairing_bytes_equal(raw + 24, expected, sizeof(expected));
}

static bool mesh_pairing_replay_matches(const struct db_mesh_pairing *row,
                                        uint64_t generation,
                                        int64_t issued_at, int64_t expires_at)
{
    return generation != UINT64_MAX &&
           row->revocation_generation == generation + 1 &&
           row->revoked_at >= issued_at && row->revoked_at < expires_at;
}

enum mesh_pairing_reason mesh_pairing_service_revoke_commit(
    struct node_db *ndb, const char *pairing_id,
    const char *confirmation_token, int64_t now,
    struct mesh_pairing_revoke_result *out)
{
    uint8_t raw[MESH_PAIRING_REVOKE_TOKEN_BYTES];
    if (!mesh_pairing_commit_arguments_valid(ndb, pairing_id,
                                             confirmation_token, raw, now, out))
        return MESH_PAIRING_BAD_ARGUMENT;
    uint64_t generation = zcl_read_u64_le(raw);
    uint64_t issued_u = zcl_read_u64_le(raw + 8);
    uint64_t expires_u = zcl_read_u64_le(raw + 16);
    if (!mesh_pairing_token_window_valid(issued_u, expires_u))
        return MESH_PAIRING_CONFIRMATION_INVALID;
    int64_t issued_at = (int64_t)issued_u;
    int64_t expires_at = (int64_t)expires_u;
    if (!mesh_pairing_token_authentic(pairing_id, raw, generation, issued_at,
                                      expires_at))
        return MESH_PAIRING_CONFIRMATION_INVALID;

    struct db_mesh_pairing row;
    if (!db_mesh_pairing_find(ndb, pairing_id, &row))
        return MESH_PAIRING_NOT_FOUND;
    memset(out, 0, sizeof(*out));
    if (row.revoked_at != 0) {
        if (!mesh_pairing_replay_matches(&row, generation, issued_at,
                                         expires_at))
            return MESH_PAIRING_AUTHORITY_CHANGED;
        out->pairing = row;
        out->replayed = true;
        return MESH_PAIRING_OK;
    }
    if (now < issued_at || now >= expires_at)
        return MESH_PAIRING_PLAN_EXPIRED;
    if (row.revocation_generation != generation)
        return MESH_PAIRING_AUTHORITY_CHANGED;
    if (!db_mesh_pairing_revoke(ndb, pairing_id, now) ||
        !db_mesh_pairing_find(ndb, pairing_id, &out->pairing))
        return MESH_PAIRING_PERSIST_FAILED;
    out->replayed = false;
    return MESH_PAIRING_OK;
}

static bool mesh_pairing_has_capability(const struct db_mesh_pairing *row,
                                        uint64_t required_capability)
{
    return required_capability == 0 ||
           (row->capability_mask & required_capability) == required_capability;
}

static enum mesh_pairing_reason mesh_pairing_row_gate(
    const struct db_mesh_pairing *row, int64_t now,
    uint64_t required_capability)
{
    if (row->revoked_at != 0)
        return MESH_PAIRING_ALREADY_REVOKED;
    if (now >= row->expires_at)
        return MESH_PAIRING_EXPIRED;
    if (now < row->paired_at)
        return MESH_PAIRING_WINDOW_INVALID;
    if (!mesh_pairing_has_capability(row, required_capability))
        return MESH_PAIRING_CAPABILITY_UNAVAILABLE;
    return MESH_PAIRING_OK;
}

static bool mesh_pairing_row_bound_to_session(
    const struct db_mesh_pairing *row,
    const struct vcs_zcode_dht_delegation *live_delegation,
    const uint8_t session_noise_static[32])
{
    return mesh_pairing_bytes_equal(row->peer_master_pubkey,
                                    live_delegation->doc.master_pubkey, 32) &&
           mesh_pairing_bytes_equal(row->peer_noise_pubkey,
                                    live_delegation->noise_static_pubkey, 32) &&
           mesh_pairing_bytes_equal(row->peer_noise_pubkey,
                                    session_noise_static, 32) &&
           mesh_pairing_bytes_equal(row->network_genesis,
                                    live_delegation->network_genesis, 32) &&
           live_delegation->doc.seq >= row->delegation_sequence;
}

static bool mesh_pairing_row_still_live(const struct db_mesh_pairing *before,
                                        const struct db_mesh_pairing *after,
                                        int64_t now,
                                        uint64_t required_capability)
{
    return before->revocation_generation == after->revocation_generation &&
           after->revoked_at == 0 && now < after->expires_at &&
           mesh_pairing_has_capability(after, required_capability);
}

static bool mesh_pairing_reauthorized(
    struct node_db *ndb, const char *pairing_id,
    const struct db_mesh_pairing *before, uint64_t zid_generation,
    int64_t now, uint64_t required_capability)
{
    struct db_mesh_pairing after;
    return zid_generation == zid_identity_status_generation() &&
           db_mesh_pairing_find(ndb, pairing_id, &after) &&
           mesh_pairing_row_still_live(before, &after, now,
                                       required_capability);
}

static bool mesh_pairing_owner_invite_inputs_valid(
    struct node_db *ndb, const uint8_t owner_pubkey[32], uint64_t capability_mask,
    int64_t ttl, int64_t now, const uint8_t out_secret_32[32],
    const uint8_t out_invite_hash_32[32])
{
    /* Owner opt-ins are tunnel (16) and drop (32), granted independently;
     * 0 keeps the historical "base grant only" default. */
    bool capability_ok = capability_mask == 0 ||
        mesh_pairing_owner_mask_valid(capability_mask);
    return ndb && owner_pubkey && out_secret_32 && out_invite_hash_32 &&
        out_secret_32 != out_invite_hash_32 && ttl > 0 && ttl <= 3600 &&
        now > 0 && now <= INT64_MAX - ttl && capability_ok;
}

bool mesh_pairing_owner_invite_create(
    struct node_db *ndb, const uint8_t owner_pubkey[32],
    uint64_t capability_mask, int64_t ttl_s, int64_t now,
    uint8_t out_secret_32[32], uint8_t out_invite_hash_32[32])
{
    int64_t ttl = ttl_s == 0 ? 900 : ttl_s;
    if (!mesh_pairing_owner_invite_inputs_valid(
            ndb, owner_pubkey, capability_mask, ttl, now, out_secret_32,
            out_invite_hash_32))
        return false;
    if (capability_mask != 0 && !mesh_pairing_owner_mask_valid(capability_mask))
        return false;

    struct db_mesh_pair_invite invite = {
        .capability_mask = capability_mask | MESH_PAIRING_CAP_STATUS_READ,
        .created_at = now,
        .expires_at = now + ttl,
    };
    memcpy(invite.owner_pubkey, owner_pubkey, 32);
    uint8_t secret[32];
    if (!rng_host_fill(secret, sizeof(secret)))
        LOG_FAIL("mesh_pairing", "invite create: OS entropy unavailable");
    sha3_256(secret, sizeof(secret), invite.invite_hash);
    bool ok = db_mesh_pair_invite_insert(ndb, &invite);
    if (ok) {
        memcpy(out_secret_32, secret, 32);
        memcpy(out_invite_hash_32, invite.invite_hash, 32);
    }
    memory_cleanse(secret, sizeof(secret));
    return ok;
}

static bool mesh_pairing_owner_invite_apply(
    struct node_db *ndb, const uint8_t invite_secret_32[32],
    const uint8_t local_noise_pub_32[32], const uint8_t peer_noise_pub_32[32],
    int64_t now, struct db_mesh_pairing *out_record, bool renew,
    struct mesh_pairing_relay_credential *credential)
{
    if (!ndb || !ndb->open || !invite_secret_32 || !local_noise_pub_32 ||
        !peer_noise_pub_32 || !out_record || now <= 0 ||
        now > INT64_MAX - MESH_PAIRING_MAX_LIFETIME_SECONDS ||
        !zcl_bytes_any_set(local_noise_pub_32, 32) ||
        !zcl_bytes_any_set(peer_noise_pub_32, 32))
        return false;

    struct db_mesh_pairing row = {
        .auth_mode = MESH_PAIR_AUTH_OWNER_KEY,
        .delegation_sequence = 1,
        .paired_at = now,
        .expires_at = now + MESH_PAIRING_MAX_LIFETIME_SECONDS,
    };
    /* Reuse the fixed-width identity namespace column for the local Noise
     * key digest. Owner-key authority belongs to this local pairing store. */
    sha3_256(local_noise_pub_32, 32, row.network_genesis);
    memcpy(row.peer_noise_pubkey, peer_noise_pub_32, 32);
    uint8_t invite_hash[32];
    sha3_256(invite_secret_32, 32, invite_hash);
    if (!db_mesh_pair_invite_accept(ndb, invite_hash, &row, renew, credential))
        LOG_FAIL("mesh_pairing", "invite accept: invite or pairing refused");
    *out_record = row;
    return true;
}

bool mesh_pairing_owner_invite_accept(
    struct node_db *ndb, const uint8_t invite_secret_32[32],
    const uint8_t local_noise_pub_32[32], const uint8_t peer_noise_pub_32[32],
    const char *peer_label, int64_t now, struct db_mesh_pairing *out_record)
{
    (void)peer_label;
    struct mesh_pairing_relay_credential credential;
    bool ok = mesh_pairing_owner_invite_apply(ndb, invite_secret_32, local_noise_pub_32,
        peer_noise_pub_32, now, out_record, false, &credential);
    memory_cleanse(&credential, sizeof(credential));
    return ok;
}

bool mesh_pairing_owner_invite_redeem(
    struct node_db *ndb, const uint8_t invite_secret_32[32],
    const uint8_t local_noise_pub_32[32], const uint8_t peer_noise_pub_32[32],
    int64_t now, struct db_mesh_pairing *out_record,
    struct mesh_pairing_relay_credential *credential)
{
    if (!credential)
        return false;
    memory_cleanse(credential, sizeof(*credential));
    return mesh_pairing_owner_invite_apply(ndb, invite_secret_32, local_noise_pub_32,
        peer_noise_pub_32, now, out_record, true, credential);
}

static enum mesh_pairing_reason mesh_pairing_authorize_owner(
    struct node_db *ndb, const struct db_mesh_pairing *before,
    const uint8_t session_noise_static[32],
    uint64_t required_capability, int64_t now)
{
    if (required_capability != MESH_PAIRING_CAP_STATUS_READ &&
        required_capability != MESH_PAIRING_CAP_PRIVATE_OBJECT &&
        required_capability != MESH_PAIRING_CAP_COMPILE)
        return MESH_PAIRING_CAPABILITY_UNAVAILABLE;
    enum mesh_pairing_reason gate = mesh_pairing_row_gate(before, now, required_capability);
    if (gate != MESH_PAIRING_OK)
        return gate;
    if (!mesh_pairing_bytes_equal(before->peer_noise_pubkey, session_noise_static, 32))
        return MESH_PAIRING_SESSION_MISMATCH;
    struct db_mesh_pairing after;
    if (!db_mesh_pairing_find(ndb, before->pairing_id, &after) ||
        !mesh_pairing_row_still_live(before, &after, now, required_capability) ||
        !mesh_pairing_same(before, &after) ||
        before->paired_at != after.paired_at || before->expires_at != after.expires_at)
        return MESH_PAIRING_AUTHORITY_CHANGED;
    return MESH_PAIRING_OK;
}

static enum mesh_pairing_reason mesh_pairing_authorize(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const char *pairing_id,
    const struct vcs_zcode_dht_delegation *live_delegation,
    const uint8_t session_noise_static[32], uint64_t required_capability,
    int64_t now)
{
    if (!ndb || !ndb->open || !pairing_id || !session_noise_static || now <= 0)
        return MESH_PAIRING_BAD_ARGUMENT;
    struct db_mesh_pairing before;
    bool chain_inputs = network_genesis && live_delegation;
    if (!db_mesh_pairing_find(ndb, pairing_id, &before))
        return chain_inputs ? MESH_PAIRING_NOT_FOUND : MESH_PAIRING_BAD_ARGUMENT;
    if (before.auth_mode == MESH_PAIR_AUTH_OWNER_KEY)
        return mesh_pairing_authorize_owner(ndb, &before, session_noise_static,
                                           required_capability, now);
    if (!chain_inputs)
        return MESH_PAIRING_BAD_ARGUMENT;
    enum mesh_pairing_reason gate =
        mesh_pairing_row_gate(&before, now, required_capability);
    if (gate != MESH_PAIRING_OK)
        return gate;
    if (!mesh_pairing_row_bound_to_session(&before, live_delegation,
                                           session_noise_static))
        return MESH_PAIRING_SESSION_MISMATCH;
    uint64_t zid_generation = zid_identity_status_generation();
    enum mesh_pairing_reason verified =
        mesh_pairing_delegation_check(ndb, network_genesis, live_delegation,
                                      now);
    if (verified != MESH_PAIRING_OK)
        return verified;
    if (!mesh_pairing_reauthorized(ndb, pairing_id, &before, zid_generation,
                                   now, required_capability))
        return MESH_PAIRING_AUTHORITY_CHANGED;
    return MESH_PAIRING_OK;
}

enum mesh_pairing_reason mesh_pairing_service_authorize_status(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const char *pairing_id,
    const struct vcs_zcode_dht_delegation *live_delegation,
    const uint8_t session_noise_static[32], int64_t now)
{
    return mesh_pairing_authorize(
        ndb, network_genesis, pairing_id, live_delegation,
        session_noise_static, MESH_PAIRING_CAP_STATUS_READ, now);
}

enum mesh_pairing_reason mesh_pairing_service_authorize_terminal(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const char *pairing_id,
    const struct vcs_zcode_dht_delegation *live_delegation,
    const uint8_t session_noise_static[32], int64_t now)
{
    return mesh_pairing_authorize(
        ndb, network_genesis, pairing_id, live_delegation,
        session_noise_static, MESH_PAIRING_CAP_TERMINAL_EXEC, now);
}

enum mesh_pairing_reason mesh_pairing_service_authorize_private_object(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const char *pairing_id,
    const struct vcs_zcode_dht_delegation *live_delegation,
    const uint8_t session_noise_static[32], int64_t now)
{
    return mesh_pairing_authorize(
        ndb, network_genesis, pairing_id, live_delegation,
        session_noise_static, MESH_PAIRING_CAP_PRIVATE_OBJECT, now);
}

enum mesh_pairing_reason mesh_pairing_service_authorize_delegation(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const char *pairing_id,
    const struct vcs_zcode_dht_delegation *live_delegation,
    const uint8_t session_noise_static[32], int64_t now)
{
    return mesh_pairing_authorize(
        ndb, network_genesis, pairing_id, live_delegation,
        session_noise_static, 0, now);
}

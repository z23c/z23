/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Fail-closed responder receipt identities and owner-key authorization
 * for mesh status. */

#include "config/boot_mesh_status.h"
#include "config/runtime.h"
#include "boot_mesh_status_internal.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "crypto/sha3.h"
#include "models/mesh_pairing.h"
#include "models/zid_identity.h"
#include "net/noise_transport.h"
#include "services/mesh_pairing_service.h"
#include "util/log_macros.h"
#include "vcs/zcode_dht_identity.h"

#include <limits.h>
#include <string.h>

struct mesh_status_reason_row {
    enum mesh_pairing_reason reason;
    enum mesh_status_receipt_status status;
};

enum mesh_status_receipt_status mesh_status_from_pairing_reason(
    enum mesh_pairing_reason reason)
{
    static const struct mesh_status_reason_row rows[] = {
        {MESH_PAIRING_OK, MESH_STATUS_RECEIPT_OK},
        {MESH_PAIRING_NOT_FOUND, MESH_STATUS_RECEIPT_NOT_PAIRED},
        {MESH_PAIRING_NETWORK_MISMATCH, MESH_STATUS_RECEIPT_NOT_PAIRED},
        {MESH_PAIRING_ALREADY_REVOKED, MESH_STATUS_RECEIPT_REVOKED},
        {MESH_PAIRING_EXPIRED, MESH_STATUS_RECEIPT_EXPIRED},
        {MESH_PAIRING_SESSION_MISMATCH, MESH_STATUS_RECEIPT_SESSION_MISMATCH},
        {MESH_PAIRING_AUTHORITY_CHANGED,
         MESH_STATUS_RECEIPT_AUTHORITY_CHANGED},
        {MESH_PAIRING_DELEGATION_INVALID,
         MESH_STATUS_RECEIPT_DELEGATION_INVALID},
        {MESH_PAIRING_MASTER_INACTIVE, MESH_STATUS_RECEIPT_DELEGATION_INVALID},
        {MESH_PAIRING_BEACON_UNAVAILABLE,
         MESH_STATUS_RECEIPT_DELEGATION_INVALID},
        {MESH_PAIRING_BEACON_PROVISIONAL,
         MESH_STATUS_RECEIPT_DELEGATION_INVALID},
        {MESH_PAIRING_CAPABILITY_UNAVAILABLE,
         MESH_STATUS_RECEIPT_CAPABILITY_UNAVAILABLE},
        {MESH_PAIRING_BAD_ARGUMENT, MESH_STATUS_RECEIPT_INTERNAL},
        {MESH_PAIRING_FINGERPRINT_MISMATCH, MESH_STATUS_RECEIPT_INTERNAL},
        {MESH_PAIRING_WINDOW_INVALID, MESH_STATUS_RECEIPT_INTERNAL},
        {MESH_PAIRING_IDENTITY_COLLISION, MESH_STATUS_RECEIPT_INTERNAL},
        {MESH_PAIRING_PERSIST_FAILED, MESH_STATUS_RECEIPT_INTERNAL},
        {MESH_PAIRING_CONFIRMATION_INVALID, MESH_STATUS_RECEIPT_INTERNAL},
        {MESH_PAIRING_PLAN_EXPIRED, MESH_STATUS_RECEIPT_INTERNAL},
    };
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (rows[i].reason == reason)
            return rows[i].status;
    }
    return MESH_STATUS_RECEIPT_INTERNAL;
}

bool boot_mesh_status_owner_request_fill(
    struct mesh_status_request_v1 *request, const uint8_t network_genesis[32],
    const uint8_t requester_noise_static[32],
    const struct db_mesh_pairing *row, const uint8_t pairing_id[32],
    const struct noise_transport_snapshot *session, uint64_t now_unix)
{
    if (!request || !network_genesis || !requester_noise_static || !row ||
        row->auth_mode != MESH_PAIR_AUTH_OWNER_KEY || !pairing_id || !session ||
        !session->established || now_unix == 0 ||
        now_unix > UINT64_MAX - MESH_STATUS_REQUEST_LIFETIME_SECONDS)
        return false;
    memcpy(request->network_genesis, network_genesis, 32);
    memcpy(request->target_master_pubkey, row->peer_master_pubkey, 32);
    memcpy(request->requester_master_pubkey, row->peer_master_pubkey, 32);
    memcpy(request->requester_noise_static, requester_noise_static, 32);
    memcpy(request->pairing_id, pairing_id, 32);
    memcpy(request->transcript_hash, session->transcript_hash, 32);
    request->connection_generation = session->connection_generation;
    request->issued_unix = now_unix;
    request->expires_unix = now_unix + MESH_STATUS_REQUEST_LIFETIME_SECONDS;
    return true;
}

static bool mesh_status_owner_row_matches(
    const struct db_mesh_pairing *row, const uint8_t local_genesis[32],
    const uint8_t remote_static[32])
{
    return row->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
           memcmp(row->network_genesis, local_genesis, 32) == 0 &&
           memcmp(row->peer_noise_pubkey, remote_static, 32) == 0;
}

static enum mesh_status_receipt_status mesh_status_owner_unique_row(
    struct node_db *ndb, const uint8_t local_noise_static[32],
    const uint8_t remote_static[32], struct db_mesh_pairing *row_out)
{
    if (!ndb || !local_noise_static || !remote_static || !row_out)
        return MESH_STATUS_RECEIPT_INTERNAL;
    uint8_t local_genesis[32];
    sha3_256(local_noise_static, 32, local_genesis);
    struct db_mesh_pairing rows[MESH_PAIRING_LIST_MAX];
    int count = db_mesh_pairing_list_after_checked(
        ndb, rows, sizeof(rows) / sizeof(rows[0]), 0);
    if (count < 0)
        return MESH_STATUS_RECEIPT_INTERNAL;
    size_t matched_count = 0;
    for (int i = 0; i < count; i++) {
        if (!mesh_status_owner_row_matches(&rows[i], local_genesis,
                                           remote_static))
            continue;
        matched_count++;
        if (matched_count == 1)
            *row_out = rows[i];
    }
    return matched_count == 1 ? MESH_STATUS_RECEIPT_OK
                              : MESH_STATUS_RECEIPT_DELEGATION_INVALID;
}

static bool mesh_status_owner_after_matches(
    const struct db_mesh_pairing *before,
    const struct db_mesh_pairing *after, int64_t now)
{
    return after->auth_mode == MESH_PAIR_AUTH_OWNER_KEY &&
           after->revoked_at == 0 &&
           after->revocation_generation == before->revocation_generation &&
           memcmp(after->network_genesis, before->network_genesis, 32) == 0 &&
           memcmp(after->peer_master_pubkey, before->peer_master_pubkey, 32) ==
               0 &&
           memcmp(after->peer_noise_pubkey, before->peer_noise_pubkey, 32) ==
               0 &&
           mesh_pairing_allows(after, MESH_PAIRING_CAP_STATUS_READ, now);
}

enum mesh_status_receipt_status boot_mesh_status_owner_decide(
    struct node_db *ndb, const struct mesh_status_request_v1 *request,
    const struct noise_transport_snapshot *session,
    const uint8_t local_noise_static[32], uint64_t now_unix,
    struct db_mesh_pairing *owner_row_out,
    uint64_t *revocation_generation_out)
{
    struct db_mesh_pairing row;
    enum mesh_status_receipt_status found = mesh_status_owner_unique_row(
        ndb, local_noise_static, session->remote_static, &row);
    if (found != MESH_STATUS_RECEIPT_OK)
        return found;
    if (memcmp(request->requester_master_pubkey, row.peer_master_pubkey, 32) !=
            0 ||
        memcmp(request->target_master_pubkey, row.peer_master_pubkey, 32) != 0)
        return MESH_STATUS_RECEIPT_DELEGATION_INVALID;
    if (owner_row_out)
        *owner_row_out = row;
    if (now_unix > INT64_MAX)
        return MESH_STATUS_RECEIPT_INTERNAL;
    enum mesh_pairing_reason authorized =
        mesh_pairing_service_authorize_status(
            ndb, NULL, row.pairing_id, NULL, session->remote_static,
            (int64_t)now_unix);
    if (authorized != MESH_PAIRING_OK)
        return mesh_status_from_pairing_reason(authorized);
    struct db_mesh_pairing after;
    if (!db_mesh_pairing_find(ndb, row.pairing_id, &after) ||
        !mesh_status_owner_after_matches(&row, &after, (int64_t)now_unix))
        return MESH_STATUS_RECEIPT_AUTHORITY_CHANGED;
    if (owner_row_out)
        *owner_row_out = after;
    if (revocation_generation_out)
        *revocation_generation_out = after.revocation_generation;
    return MESH_STATUS_RECEIPT_OK;
}

bool boot_mesh_status_owner_identity(
    const char *datadir, const struct db_mesh_pairing *owner_row,
    uint8_t master_out[32], uint8_t online_pub_out[32],
    uint8_t online_seed_out[32])
{
    if (!datadir || !owner_row ||
        owner_row->auth_mode != MESH_PAIR_AUTH_OWNER_KEY || !master_out ||
        !online_pub_out || !online_seed_out)
        return false;
    memset(master_out, 0, 32);
    memset(online_pub_out, 0, 32);
    memset(online_seed_out, 0, 32);
    char error[160];
    if (!vcs_zcode_dht_online_key_load_or_create(
            datadir, online_seed_out, online_pub_out, error, sizeof(error))) {
        memory_cleanse(online_seed_out, 32);
        LOG_ERROR("net.mesh_status", "owner responder online key (%s)", error);
        return false;
    }
    memcpy(master_out, owner_row->peer_master_pubkey, 32);
    return true;
}

bool boot_mesh_status_owner_receipt_accept(
    const struct mesh_status_receipt_v1 *receipt,
    const struct mesh_status_request_v1 *request,
    const struct noise_transport_snapshot *session,
    const uint8_t expected_responder_master[32])
{
    if (!receipt ||
        !zcl_bytes_any_set(receipt->responder_online_pubkey, 32) ||
        mesh_status_receipt_v1_validate(receipt) != MESH_STATUS_PROTO_OK)
        return false;
    return boot_mesh_status_receipt_accept(
        receipt, request, session, expected_responder_master,
        receipt->responder_online_pubkey);
}

/* The responder's own receipt identity: the filed local delegation names the
 * master (which must be ACTIVE in the local ZID projection) and the online
 * key the receipt is signed with. Any inconsistency fails closed: the codec
 * refuses to sign zeroed identity fields, so there is no honest receipt to
 * emit and the request is dropped after logging. Shared with the mesh
 * terminal lane (declared in the internal header) so fail-closed identity
 * can never drift between the two lanes. */
bool boot_mesh_local_identity(struct node_db *ndb, const char *datadir,
                                uint8_t master_out[32],
                                uint8_t online_pub_out[32],
                                uint8_t online_seed_out[32])
{
    char error[160];
    struct vcs_zcode_dht_delegation local;
    if (!vcs_zcode_dht_delegation_load(datadir, &local, error,
                                       sizeof(error))) {
        LOG_ERROR("net.mesh_status",
                  "responder identity unavailable: no filed delegation (%s)",
                  error);
        return false;
    }
    struct zid_identity identity;
    if (!ndb || !app_runtime_node_db_handle_open(ndb) ||
        !db_zid_identity_find(ndb, local.doc.master_pubkey, &identity) ||
        strcmp(identity.status, ZID_IDENTITY_STATUS_ACTIVE) != 0) {
        LOG_ERROR("net.mesh_status",
                  "responder identity unavailable: delegation master is not "
                  "ACTIVE in the local ZID projection");
        return false;
    }
    if (!vcs_zcode_dht_online_key_load(datadir, online_seed_out,
                                      online_pub_out, error,
                                      sizeof(error))) {
        LOG_ERROR("net.mesh_status",
                  "responder identity unavailable: online key (%s)", error);
        return false;
    }
    if (memcmp(online_pub_out, local.online_pubkey, 32) != 0) {
        LOG_ERROR("net.mesh_status",
                  "responder identity inconsistent: online key differs from "
                  "the filed delegation");
        memory_cleanse(online_seed_out, 32);
        return false;
    }
    memcpy(master_out, local.doc.master_pubkey, 32);
    return true;
}

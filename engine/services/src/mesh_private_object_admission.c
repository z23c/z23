/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Session, delegation, pairing, grant, and claim convergence. */

#include "services/mesh_private_object_admission.h"

#include "base/hex.h"
#include "models/mesh_pairing.h"
#include "services/mesh_pairing_service.h"

#include <limits.h>
#include <string.h>

static struct zcl_result admission_refuse(
    struct mesh_private_object_admission *out,
    enum mesh_private_object_admission_reason reason)
{
    out->reason = reason;
    return ZCL_OK;
}

static bool admission_delegation_matches(
    const struct mesh_private_object_offer_v1 *offer,
    const struct vcs_zcode_dht_delegation *delegation)
{
    return memcmp(delegation->network_genesis,
                  offer->network_genesis, 32) == 0 &&
           memcmp(delegation->doc.master_pubkey,
                  offer->source_master_pubkey, 32) == 0 &&
           memcmp(delegation->online_pubkey,
                  offer->source_online_pubkey, 32) == 0 &&
           memcmp(delegation->noise_static_pubkey,
                  offer->source_noise_static, 32) == 0;
}

static bool admission_pairing_matches(
    const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_pairing *pairing,
    const struct vcs_zcode_dht_delegation *delegation)
{
    uint8_t pairing_id[32];
    bool authority = pairing->auth_mode == MESH_PAIR_AUTH_OWNER_KEY
        ? !delegation
        : delegation && delegation->doc.seq >= pairing->delegation_sequence;
    return authority && zcl_hex_decode_lower(pairing->pairing_id, pairing_id, 32) &&
           memcmp(pairing_id, offer->pairing_id, 32) == 0 &&
           memcmp(pairing->network_genesis, offer->network_genesis, 32) == 0;
}

static bool admission_quota_exceeded(
    const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_capability_grant *grant)
{
    return offer->ciphertext_size_bytes > grant->transfer_limit_bytes ||
           offer->ciphertext_size_bytes > grant->storage_limit_bytes ||
           offer->object_size_bytes >
               grant->storage_limit_bytes - offer->ciphertext_size_bytes;
}

static bool admission_grant_geometry_matches(
    const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_capability_grant *grant)
{
    return grant->object_size_bytes == offer->object_size_bytes &&
           grant->ciphertext_size_bytes == offer->ciphertext_size_bytes &&
           grant->max_chunk_bytes == offer->chunk_size &&
           grant->chunk_count == offer->chunk_count &&
           grant->deny_mask == offer->deny_mask;
}

static bool admission_delegation_authority_failure(
    enum mesh_pairing_reason reason)
{
    return reason == MESH_PAIRING_NETWORK_MISMATCH ||
           reason == MESH_PAIRING_MASTER_INACTIVE ||
           reason == MESH_PAIRING_BEACON_UNAVAILABLE ||
           reason == MESH_PAIRING_BEACON_PROVISIONAL ||
           reason == MESH_PAIRING_DELEGATION_INVALID;
}

static bool admission_context_missing(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session,
    const struct vcs_zcode_dht_delegation *source_delegation,
    const uint8_t local_master_pubkey[32],
    const uint8_t local_noise_static[32], uint64_t now_unix)
{
    (void)source_delegation;
    return !ndb || !ndb->open || !network_genesis || !offer || !session ||
           !local_master_pubkey || !local_noise_static ||
           now_unix == 0 || now_unix > (uint64_t)INT64_MAX;
}

/* Each admission_*_refusal helper returns the reason for the first failed
 * check, or MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT when every check in
 * its phase passes. */
static enum mesh_private_object_admission_reason admission_identity_refusal(
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session,
    const struct vcs_zcode_dht_delegation *delegation)
{
    if (mesh_private_object_offer_v1_validate(offer) !=
        MESH_PRIVATE_OBJECT_PROTO_OK)
        return MESH_PRIVATE_OBJECT_ADMISSION_OFFER_INVALID;
    if (!session->established)
        return MESH_PRIVATE_OBJECT_ADMISSION_SESSION_MISMATCH;
    if (memcmp(offer->source_noise_static, session->remote_static, 32) != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH;
    if (memcmp(offer->transcript_hash, session->transcript_hash, 32) != 0 ||
        offer->connection_generation != session->connection_generation)
        return MESH_PRIVATE_OBJECT_ADMISSION_SESSION_MISMATCH;
    if (delegation && !admission_delegation_matches(offer, delegation))
        return MESH_PRIVATE_OBJECT_ADMISSION_DELEGATION_INVALID;
    return MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT;
}

static enum mesh_private_object_admission_reason admission_pairing_refusal(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct mesh_private_object_offer_v1 *offer,
    const struct vcs_zcode_dht_delegation *delegation,
    const char *pairing_id, uint64_t now_unix,
    struct db_mesh_pairing *pairing)
{
    if (!db_mesh_pairing_find(ndb, pairing_id, pairing) ||
        !admission_pairing_matches(offer, pairing, delegation))
        return MESH_PRIVATE_OBJECT_ADMISSION_PAIRING_INVALID;
    if (memcmp(pairing->peer_master_pubkey,
               offer->source_master_pubkey, 32) != 0 ||
        memcmp(pairing->peer_noise_pubkey, offer->source_noise_static, 32) != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH;
    if (pairing->revoked_at != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_REVOKED;
    if (now_unix >= (uint64_t)pairing->expires_at)
        return MESH_PRIVATE_OBJECT_ADMISSION_EXPIRED;
    if (now_unix < (uint64_t)pairing->paired_at ||
        pairing->revocation_generation != offer->pairing_revocation_generation)
        return MESH_PRIVATE_OBJECT_ADMISSION_PAIRING_INVALID;
    bool owner = pairing->auth_mode == MESH_PAIR_AUTH_OWNER_KEY;
    enum mesh_pairing_reason delegated =
        mesh_pairing_service_authorize_private_object(
            ndb, owner ? NULL : network_genesis, pairing_id,
            owner ? NULL : delegation, offer->source_noise_static,
            (int64_t)now_unix);
    if (delegated == MESH_PAIRING_ALREADY_REVOKED)
        return MESH_PRIVATE_OBJECT_ADMISSION_REVOKED;
    if (delegated == MESH_PAIRING_EXPIRED)
        return MESH_PRIVATE_OBJECT_ADMISSION_EXPIRED;
    if (delegated != MESH_PAIRING_OK)
        return admission_delegation_authority_failure(delegated)
                   ? MESH_PRIVATE_OBJECT_ADMISSION_DELEGATION_INVALID
                   : MESH_PRIVATE_OBJECT_ADMISSION_PAIRING_INVALID;
    return MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT;
}

static enum mesh_private_object_admission_reason admission_grant_refusal(
    struct node_db *ndb, const char *grant_id, const char *pairing_id,
    const struct mesh_private_object_offer_v1 *offer,
    struct db_mesh_capability_grant *grant)
{
    if (!db_mesh_capability_grant_find(ndb, grant_id, grant))
        return MESH_PRIVATE_OBJECT_ADMISSION_GRANT_INVALID;
    if (memcmp(grant->pairing_id, pairing_id, MESH_PAIRING_ID_HEX + 1) != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH;
    struct ar_errors errors;
    if (!db_mesh_capability_grant_validate(grant, &errors))
        return MESH_PRIVATE_OBJECT_ADMISSION_GRANT_INVALID;
    if (memcmp(grant->plaintext_root, offer->plaintext_root, 32) != 0 ||
        memcmp(grant->ciphertext_root, offer->ciphertext_root, 32) != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_ROOT_MISMATCH;
    if (admission_quota_exceeded(offer, grant))
        return MESH_PRIVATE_OBJECT_ADMISSION_QUOTA_EXCEEDED;
    if (!admission_grant_geometry_matches(offer, grant))
        return MESH_PRIVATE_OBJECT_ADMISSION_LIMIT_MISMATCH;
    return MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT;
}

static bool admission_target_mismatch(
    const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_capability_grant *grant,
    const uint8_t local_master_pubkey[32],
    const uint8_t local_noise_static[32])
{
    return memcmp(offer->target_master_pubkey, local_master_pubkey, 32) != 0 ||
           memcmp(offer->target_noise_static, local_noise_static, 32) != 0 ||
           memcmp(grant->target_master_pubkey, local_master_pubkey, 32) != 0 ||
           memcmp(grant->target_noise_static, local_noise_static, 32) != 0;
}

static enum mesh_private_object_admission_reason admission_window_refusal(
    const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_capability_grant *grant, int64_t now)
{
    if (grant->revoked_at != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_REVOKED;
    if (now >= grant->expires_at || (uint64_t)now >= offer->expires_unix)
        return MESH_PRIVATE_OBJECT_ADMISSION_EXPIRED;
    if (now < grant->not_before || now < grant->claimed_at ||
        (uint64_t)now < offer->issued_unix ||
        offer->issued_unix < (uint64_t)grant->not_before ||
        offer->expires_unix > (uint64_t)grant->expires_at ||
        offer->expires_unix - offer->issued_unix > grant->wall_limit_seconds)
        return MESH_PRIVATE_OBJECT_ADMISSION_TIME_MISMATCH;
    return MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT;
}


static bool admission_request_id_mismatch(
    const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_capability_grant *grant)
{
    uint8_t expected_request[32];
    if (mesh_private_object_offer_request_id_v1_derive(
               offer, grant->nonce, expected_request) !=
               MESH_PRIVATE_OBJECT_PROTO_OK) return true;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= expected_request[i] ^ offer->request_id[i];
    return diff != 0;
}

static enum mesh_private_object_admission_reason admission_claim_reason(
    struct node_db *ndb, const struct mesh_private_object_offer_v1 *offer,
    const struct db_mesh_capability_grant *grant,
    const struct mesh_private_object_admission *candidate, int64_t now)
{
    enum mesh_capability_claim_result claimed = db_mesh_capability_grant_claim(
        ndb, grant->grant_id, candidate->transfer_id,
        candidate->pairing_revocation_generation,
        candidate->grant_revocation_generation, now);
    if (claimed == MESH_CAPABILITY_CLAIM_NEW)
        return MESH_PRIVATE_OBJECT_ADMISSION_NEW;

    /* A concurrent first claim can be newer than the snapshot used above.
     * Resume is read-only, so recheck the durable time floor and revocation. */
    struct db_mesh_capability_grant current;
    if (!db_mesh_capability_grant_find(ndb, grant->grant_id, &current))
        return MESH_PRIVATE_OBJECT_ADMISSION_CLAIM_REFUSED;
    enum mesh_private_object_admission_reason refusal =
        admission_window_refusal(offer, &current, now);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return refusal;
    if (claimed == MESH_CAPABILITY_CLAIM_RESUME &&
        current.consumed_at == 0 &&
        current.revocation_generation == grant->revocation_generation)
        return MESH_PRIVATE_OBJECT_ADMISSION_RESUME;
    struct db_mesh_pairing current_pairing;
    if (db_mesh_pairing_find(ndb, grant->pairing_id, &current_pairing) &&
        current_pairing.revoked_at != 0)
        return MESH_PRIVATE_OBJECT_ADMISSION_REVOKED;
    return MESH_PRIVATE_OBJECT_ADMISSION_CLAIM_REFUSED;
}

struct zcl_result mesh_private_object_authorize_offer(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session,
    const struct vcs_zcode_dht_delegation *source_delegation,
    const uint8_t local_master_pubkey[32],
    const uint8_t local_noise_static[32], uint64_t now_unix,
    bool *allowed_out)
{
    if (!allowed_out)
        return ZCL_ERR(-1, "private-object authorization requires output");
    *allowed_out = false;
    if (admission_context_missing(ndb, network_genesis, offer, session,
                                  source_delegation, local_master_pubkey,
                                  local_noise_static, now_unix))
        return ZCL_ERR(-1, "private-object authorization context unavailable");
    enum mesh_private_object_admission_reason refusal =
        admission_identity_refusal(offer, session, source_delegation);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return ZCL_OK;
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    zcl_hex_encode(offer->pairing_id, 32, pairing_id);
    struct db_mesh_pairing pairing;
    refusal = admission_pairing_refusal(ndb, network_genesis, offer,
                                        source_delegation, pairing_id,
                                        now_unix, &pairing);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return ZCL_OK;
    if (memcmp(offer->target_master_pubkey, local_master_pubkey, 32) != 0 ||
        memcmp(offer->target_noise_static, local_noise_static, 32) != 0)
        return ZCL_OK;
    if (now_unix < offer->issued_unix || now_unix >= offer->expires_unix)
        return ZCL_OK;
    *allowed_out = true;
    return ZCL_OK;
}

struct zcl_result mesh_private_object_admit_offer(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session,
    const struct vcs_zcode_dht_delegation *source_delegation,
    const uint8_t local_master_pubkey[32],
    const uint8_t local_noise_static[32], uint64_t now_unix,
    struct mesh_private_object_admission *out)
{
    if (!out)
        return ZCL_ERR(-1, "private-object admission requires output");
    memset(out, 0, sizeof(*out));
    out->reason = MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT;
    if (admission_context_missing(ndb, network_genesis, offer, session,
                                  source_delegation, local_master_pubkey,
                                  local_noise_static, now_unix))
        return ZCL_ERR(-1, "private-object admission context unavailable");
    enum mesh_private_object_admission_reason refusal =
        admission_identity_refusal(offer, session, source_delegation);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return admission_refuse(out, refusal);
    char pairing_id[MESH_PAIRING_ID_HEX + 1];
    zcl_hex_encode(offer->pairing_id, 32, pairing_id);
    struct db_mesh_pairing pairing;
    refusal = admission_pairing_refusal(ndb, network_genesis, offer,
                                        source_delegation, pairing_id,
                                        now_unix, &pairing);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return admission_refuse(out, refusal);
    char grant_id[MESH_CAPABILITY_GRANT_ID_HEX + 1];
    zcl_hex_encode(offer->grant_id, 32, grant_id);
    struct db_mesh_capability_grant grant;
    refusal = admission_grant_refusal(ndb, grant_id, pairing_id, offer,
                                      &grant);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return admission_refuse(out, refusal);
    if (admission_target_mismatch(offer, &grant, local_master_pubkey,
                                  local_noise_static))
        return admission_refuse(out, MESH_PRIVATE_OBJECT_ADMISSION_TARGET_MISMATCH);
    refusal = admission_window_refusal(offer, &grant, (int64_t)now_unix);
    if (refusal != MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT)
        return admission_refuse(out, refusal);
    if (admission_request_id_mismatch(offer, &grant))
        return admission_refuse(out, MESH_PRIVATE_OBJECT_ADMISSION_NONCE_MISMATCH);
    struct mesh_private_object_admission candidate = {
        .pairing_revocation_generation = pairing.revocation_generation,
        .grant_revocation_generation = grant.revocation_generation,
    };
    if (mesh_private_object_offer_v1_root(offer, candidate.offer_root) !=
        MESH_PRIVATE_OBJECT_PROTO_OK)
        return ZCL_ERR(-1, "private-object offer root failed after validation");
    if (mesh_private_object_offer_transfer_id_v1(
            offer, candidate.transfer_id) != MESH_PRIVATE_OBJECT_PROTO_OK)
        return ZCL_ERR(-1, "private-object transfer id failed after validation");
    candidate.reason = admission_claim_reason(
        ndb, offer, &grant, &candidate, (int64_t)now_unix);
    if (candidate.reason != MESH_PRIVATE_OBJECT_ADMISSION_NEW &&
        candidate.reason != MESH_PRIVATE_OBJECT_ADMISSION_RESUME)
        return admission_refuse(out, candidate.reason);
    *out = candidate;
    return ZCL_OK;
}

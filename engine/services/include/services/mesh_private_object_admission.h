/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: One exact authority decision before private-object transfer work. */

#ifndef ZCL_SERVICES_MESH_PRIVATE_OBJECT_ADMISSION_H
#define ZCL_SERVICES_MESH_PRIVATE_OBJECT_ADMISSION_H

#include "base/result.h"
#include "models/mesh_capability_grant.h"
#include "net/noise_transport.h"
#include "session/mesh_private_object_proto.h"
#include "vcs/zcode_dht_delegation.h"

#include <stdbool.h>
#include <stdint.h>

enum mesh_private_object_admission_reason {
    MESH_PRIVATE_OBJECT_ADMISSION_NEW = 0,
    MESH_PRIVATE_OBJECT_ADMISSION_RESUME,
    MESH_PRIVATE_OBJECT_ADMISSION_BAD_ARGUMENT,
    MESH_PRIVATE_OBJECT_ADMISSION_OFFER_INVALID,
    MESH_PRIVATE_OBJECT_ADMISSION_SESSION_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_DELEGATION_INVALID,
    MESH_PRIVATE_OBJECT_ADMISSION_PAIRING_INVALID,
    MESH_PRIVATE_OBJECT_ADMISSION_GRANT_INVALID,
    MESH_PRIVATE_OBJECT_ADMISSION_TARGET_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_LIMIT_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_TIME_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_NONCE_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_CLAIM_REFUSED,
    MESH_PRIVATE_OBJECT_ADMISSION_PEER_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_ROOT_MISMATCH,
    MESH_PRIVATE_OBJECT_ADMISSION_EXPIRED,
    MESH_PRIVATE_OBJECT_ADMISSION_REVOKED,
    MESH_PRIVATE_OBJECT_ADMISSION_QUOTA_EXCEEDED,
};

struct mesh_private_object_admission {
    enum mesh_private_object_admission_reason reason;
    uint8_t offer_root[32];
    uint8_t transfer_id[32];
    uint64_t pairing_revocation_generation;
    uint64_t grant_revocation_generation;
};

/* Check only signature, Noise session, target keys, offer window, and pairing
 * authority. This performs no grant lookup, claim, or database write. */
struct zcl_result mesh_private_object_authorize_offer(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session,
    const struct vcs_zcode_dht_delegation *source_delegation,
    const uint8_t local_master_pubkey[32],
    const uint8_t local_noise_static[32], uint64_t now_unix,
    bool *allowed_out);

/* Validate one already decoded signed offer against the authenticated Noise
 * session, target-local identities, private-object pairing capability, and
 * exact durable grant. Chain rows also need active source delegation; owner
 * rows pass NULL and bind the agreed owner master and session Noise static.
 * NEW/RESUME atomically claims the grant for the derived
 * transfer id. Expected policy refusals return ZCL_OK with a non-success
 * reason and zero binding fields. Infrastructure failure returns a non-ok
 * zcl_result. Use trusted, nondecreasing receiver Unix time for now_unix.
 * Resume also rejects times earlier than the durable first claim. */
struct zcl_result mesh_private_object_admit_offer(
    struct node_db *ndb, const uint8_t network_genesis[32],
    const struct mesh_private_object_offer_v1 *offer,
    const struct noise_transport_snapshot *session,
    const struct vcs_zcode_dht_delegation *source_delegation,
    const uint8_t local_master_pubkey[32],
    const uint8_t local_noise_static[32], uint64_t now_unix,
    struct mesh_private_object_admission *out);

#endif /* ZCL_SERVICES_MESH_PRIVATE_OBJECT_ADMISSION_H */

/* purpose: Define durable owner-approved pairing grants, credential bindings and held authority guards. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_MODELS_DEVICE_PAIRING_H
#define ZCL_MODELS_DEVICE_PAIRING_H
#include "models/activerecord.h"
#include "platform/private_file_state.h"
#include <stdbool.h>
#include <stdint.h>

#define DEVICE_PAIRING_CAP_STATUS_READ UINT64_C(1)
#define DEVICE_PAIRING_CAP_GUEST_STREAM UINT64_C(2)
#define DEVICE_PAIRING_CAP_GUEST_BIND UINT64_C(4)
#define DEVICE_PAIRING_CAP_HOST_FORWARD UINT64_C(8)
#define DEVICE_PAIRING_CAP_KNOWN (DEVICE_PAIRING_CAP_STATUS_READ | DEVICE_PAIRING_CAP_GUEST_STREAM | DEVICE_PAIRING_CAP_GUEST_BIND | DEVICE_PAIRING_CAP_HOST_FORWARD)
struct device_pairing_psk_binding {
    uint8_t credential_id[32];
    uint64_t key_epoch;
    uint8_t endpoint_a[32], endpoint_b[32];
};
struct device_pairing_host_binding {
    uint32_t backend_profile;
    uint8_t local_pq_key_root[32], peer_pq_key_root[32];
    struct device_pairing_psk_binding psk;
};
struct device_pairing_host_scope {
    uint16_t inbound_port, outbound_port;
    struct device_pairing_host_binding binding;
};
enum device_pairing_host_backend {
    /* Candidate contract only: MLKEM768X25519 KEX plus composite
     * MLDSA44Ed25519 authentication. This is not backend qualification. */
    DEVICE_PAIRING_HOST_OPENSSH_MLKEM768X25519_MLDSA44ED25519 = 1,
    DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK = 2
};
/* PQ key roots identify canonical SSH public-key wire blobs, not authorized_keys
 * text: SHA3-256("Z23HOSTSSHKEY1" || uint32_le(backend_profile) ||
 * uint32_be(blob_length) || blob). The blob includes its SSH algorithm string
 * and exact composite authentication public key. An adapter must validate the
 * profile's canonical encoding and prove possession independently; ephemeral
 * KEX keys are not these identity roots. No algorithm is implemented here. */
enum device_pairing_host_direction {
    DEVICE_PAIRING_HOST_INBOUND,
    DEVICE_PAIRING_HOST_OUTBOUND
};
struct device_pairing_guest_scope {
    uint8_t guest_id[32], requester_ssh_key[32], owner_grant_root[32];
    uint64_t enrollment_generation, port_mask;
};
struct db_device_pairing {
    uint8_t profile[32], local_key[32], peer_key[32];
    uint64_t paired_at, expires_at, revoked_at, generation, capabilities;
    struct device_pairing_guest_scope guest_scope;
    struct device_pairing_host_scope host_scope;
};
struct device_pairing_store {
    char directory[1024];
    uint8_t profile[32], local_key[32];
};
/* Opaque shared-lock lease a revalidating guard borrows from its cache. */
struct device_pairing_lock_lease;
struct device_pairing_guard {
    struct platform_private_file lock;
    struct db_device_pairing row;
    uint8_t root[32];
    bool held;
    struct device_pairing_lock_lease *lease;
};
enum device_pairing_publication {
    DEVICE_PAIRING_NOT_PUBLISHED,
    DEVICE_PAIRING_DURABLE,
    DEVICE_PAIRING_DURABILITY_UNKNOWN
};
/* This offline authority grants explicit status, guest or scoped host authority, never
 * anchored mesh access. Legacy v1 grants and zero-initialized inserts are
 * status-only. Nonbinding v2 bytes are unchanged; scoped guest binds use v3
 * and directional host forwards use v4 (backend1) or v5 (backend2).
 * Old grants never imply host authority.
 * Bind requires stream and complete scope. Runtime owner/session/receiver-pin,
 * instance and epoch checks remain independent; this does not bind a runtime.
 * Open validates an existing private profile; it does not create an identity.
 * A held guard serializes revocation with response encryption/release.
 * Windows insert, upgrade and revocation refuse before filesystem mutation
 * until directory publication durability is qualified. Reads are unaffected. */
bool device_pairing_store_open(struct device_pairing_store *store,
                               const char *directory,
                               const uint8_t profile[32],
                               const uint8_t local_key[32]);
bool db_device_pairing_validate(const struct db_device_pairing *row,
                                struct ar_errors *errors);
bool db_device_pairing_insert(struct device_pairing_store *store,
                              struct db_device_pairing *row,
                              const uint8_t confirmed_fingerprint[32],
                              enum device_pairing_publication *publication);
/* Complete owner-approved proposal: SHA3-256("Z23HOSTPROPOSAL1" || exact
 * checksummed v4/v5 wire), domain-separated from persisted roots. Computing a
 * reference is not owner approval; callers supply independently confirmed roots.
 * Refuses invalid, revoked or non-host rows; output unchanged on failure. */
bool device_pairing_host_proposal_root(const struct db_device_pairing *row,
    uint8_t root[32]);
bool db_device_pairing_insert_host(struct device_pairing_store *store,
    struct db_device_pairing *row, const uint8_t confirmed_proposal_root[32],
    enum device_pairing_publication *publication);
bool db_device_pairing_upgrade_host(struct device_pairing_store *store,
    const struct db_device_pairing *replacement,
    const uint8_t confirmed_proposal_root[32], const uint8_t expected_root[32],
    uint64_t now, enum device_pairing_publication *publication);
/* Generic insert/upgrade refuse HOST rows: a peer-key fingerprint does not
 * approve backend, PQ keys, ports or lifetime. Rotation uses upgrade_host with
 * both the complete new proposal approval and exact inspected previous root. */
bool db_device_pairing_find(struct device_pairing_store *store,
                            const uint8_t peer_key[32],
                            struct db_device_pairing *row);
/* Shared-lock inspection hashes exact full persisted bytes, including checksum.
 * Both outputs remain unchanged on failure; pending publication fails closed. */
bool db_device_pairing_inspect(struct device_pairing_store *store,
    const uint8_t peer_key[32], struct db_device_pairing *row, uint8_t root[32]);
/* Exclusive-lock owner-confirmed replacement requires an exact inspected root,
 * explicit validated authority and immutable identity/paired_at. Unknown
 * publication requires fresh inspection/reconciliation; never automatic retry
 * or clearing a pending marker. Revoked grants cannot be upgraded. */
bool db_device_pairing_upgrade(struct device_pairing_store *store,
    const struct db_device_pairing *replacement, const uint8_t confirmed_fingerprint[32],
    const uint8_t expected_root[32], uint64_t now,
    enum device_pairing_publication *publication);
bool db_device_pairing_revoke(struct device_pairing_store *store,
                              const uint8_t peer_key[32], uint64_t now,
                              enum device_pairing_publication *publication);
/* Owner approval names the exact inspected full-wire root. Compare and revoke
 * under one exclusive authority lock; stale roots must not change the grant. */
bool db_device_pairing_revoke_expected(struct device_pairing_store *store,
    const uint8_t peer_key[32], uint64_t now, const uint8_t expected_root[32],
    enum device_pairing_publication *publication);
/* Every acquire requires a fresh, unheld guard. Release a successful guard
 * before reuse; acquisition initializes its storage and cannot preserve a
 * previously held lock. The caller releases guards on every exit path. */
bool device_pairing_guard_acquire(struct device_pairing_store *store,
                                  const uint8_t peer_key[32], uint64_t now,
                                  struct device_pairing_guard *guard);
/* required is a nonzero subset of status/guest-stream capabilities. The held authority
 * lock covers the exact current record, expiry, revocation and full subset.
 * root hashes the full persisted bytes, including checksum, under that lock. */
bool device_pairing_guard_acquire_capability(struct device_pairing_store *store,
    const uint8_t peer_key[32], uint64_t now, uint64_t required,
    struct device_pairing_guard *guard);
/* Exact directional scope and bit(slot * 2 + role), with slot and role below 2.
 * Use a fresh unheld guard. Success holds the authority lock; refusal releases it. */
bool device_pairing_guard_acquire_guest_bind(struct device_pairing_store *store,
    const uint8_t peer_key[32], uint64_t now,
    const struct device_pairing_guest_scope *scope, unsigned slot, unsigned role,
    struct device_pairing_guard *guard);
void device_pairing_guard_release(struct device_pairing_guard *guard);
/* Local inbound accepts a peer into this exact loopback target; outbound
 * initiates toward the peer target. Zero denies a direction. Host authority
 * This legacy API admits backend1 PQ-bound v4 only and explicitly refuses
 * backend2. Host cannot mix with guest authority and grants no transport by itself.
 * authenticated_binding must come from independent handshake possession and
 * canonical key verification, never merely from reading this grant.
 * Fresh unheld guard required; success retains the current authority lock. */
bool device_pairing_guard_acquire_host_forward(struct device_pairing_store *store,
    const uint8_t peer_key[32], uint64_t now,
    const struct device_pairing_host_binding *authenticated_binding,
    enum device_pairing_host_direction direction, uint16_t port,
    struct device_pairing_guard *guard);
/* Backend2 uses a distinct v5 public row and an immutable owner-private
 * credential file, under this same authority.lock and peer.grant.pending.
 * A/B are canonical lexicographically ordered local/peer owner labels; wire
 * client/server roles are independently bound by the future handshake.
 * Existing host_forward guard and insert/upgrade_host refuse backend2.
 * Inputs/outputs must be independent valid storage. Secret import is explicit
 * owner authority: caller establishes authenticated confidential provisioning
 * and qualified random256-bit provenance; bytes cannot establish entropy.
 * Never serialize secrets/snapshots in argv/env/logs/CAS/public receipts.
 * Trusted private profile/ancestors required; no general path-confinement claim.
 * IDs are never reused/adopted, even for an identical orphan. Rotation requires
 * a new ID, increasing epoch, exact old root and complete new proposal approval;
 * paired_at remains immutable, revoked rows cannot rotate. No backend1 conversion.
 * Legacy immediate rotation leaves old secrets private. Use the renewal
 * lifecycle below for bounded overlap and retirement.
 * After mutation_attempted, authority.lock/intent/staging may exist even when
 * publication says NOT_PUBLISHED. After intent retirement, final directory
 * barrier failure is UNKNOWN: bytes may be readable, never auto-retry. */
struct device_pairing_psk_publication {
    enum device_pairing_publication secret, grant;
    bool mutation_attempted, intent_retired;
};
struct device_pairing_psk_snapshot {
    struct db_device_pairing row;
    uint8_t root[32], secret[32];
};
bool db_device_pairing_insert_host_psk(struct device_pairing_store *store,
    struct db_device_pairing *row, const uint8_t secret[32],
    const uint8_t confirmed_proposal_root[32], struct device_pairing_psk_publication *report);
bool db_device_pairing_rotate_host_psk(struct device_pairing_store *store,
    const struct db_device_pairing *replacement, const uint8_t secret[32],
    const uint8_t confirmed_proposal_root[32], const uint8_t expected_root[32],
    uint64_t now, struct device_pairing_psk_publication *report);

enum device_pairing_renewal_phase {
    DEVICE_PAIRING_RENEWAL_ACTIVE,
    DEVICE_PAIRING_RENEWAL_PREPARED,
    DEVICE_PAIRING_RENEWAL_COMMITTED,
    DEVICE_PAIRING_RENEWAL_RETIRED
};
enum { DEVICE_PAIRING_RENEWAL_OVERLAP_MAX = 600 };
struct device_pairing_renewal {
    enum device_pairing_renewal_phase phase;
    uint8_t transaction_id[32], predecessor_root[32], next_root[32];
    uint64_t overlap_deadline_utc, retired_floor;
};
/* Owner-approved local transaction, serialized by authority.lock. Recover
 * discards an incomplete preparation or rolls a committed transaction forward.
 * Acknowledgement requires independently authenticated mutual activation.
 * A separate peer floor survives restoration of a route epoch directory,
 * including its journal. Whole-machine offline rollback requires external
 * peer state or another independent authority to detect. */
bool db_device_pairing_renewal_prepare(struct device_pairing_store *store,
    const struct db_device_pairing *replacement, const uint8_t secret[32],
    const uint8_t confirmed_proposal_root[32], const uint8_t expected_root[32],
    const uint8_t transaction_id[32], uint64_t now, uint64_t overlap_deadline_utc,
    struct device_pairing_renewal *renewal);
bool db_device_pairing_renewal_commit(struct device_pairing_store *store,
    const uint8_t peer[32], const uint8_t transaction_id[32], uint64_t now,
    struct device_pairing_renewal *renewal);
bool db_device_pairing_renewal_recover(struct device_pairing_store *store,
    const uint8_t peer[32], uint64_t now, struct device_pairing_renewal *renewal);
bool db_device_pairing_renewal_ack(struct device_pairing_store *store,
    const uint8_t peer[32], const uint8_t transaction_id[32], uint64_t now,
    struct device_pairing_renewal *renewal);
bool db_device_pairing_renewal_inspect(struct device_pairing_store *store,
    const uint8_t peer[32], struct device_pairing_renewal *renewal);
/* An epoch-specific route directory retains its predecessor row for inspection.
 * Its PSK authority expires at the same transaction deadline. The caller
 * must have durably staged the corresponding next route before committing. */
bool db_device_pairing_renewal_cutoff(struct device_pairing_store *store,
    const struct db_device_pairing *replacement, const uint8_t expected_root[32],
    const uint8_t transaction_id[32], uint64_t now, uint64_t overlap_deadline_utc,
    struct device_pairing_renewal *renewal);
/* Overwrite and flush a bounded private credential before unlinking it. */
bool device_pairing_renewal_wipe_file(const char *path);
/* Fresh unheld guard. Snapshot unchanged on failure, owning private secret on
 * success. Current grant/root and secret metadata are read/copied under the
 * same retained guard; release before every network wait, destroy snapshot on
 * every exit. Snapshot alone is not peer secret possession/authentication. */
bool device_pairing_psk_snapshot_acquire(struct device_pairing_store *store,
    const uint8_t peer[32], const uint8_t expected_root[32], uint64_t now,
    enum device_pairing_host_direction direction, uint16_t port,
    struct device_pairing_guard *guard, struct device_pairing_psk_snapshot *snapshot);
bool device_pairing_guard_acquire_host_psk(struct device_pairing_store *store,
    const uint8_t peer[32], const uint8_t expected_root[32], uint64_t now,
    const struct device_pairing_psk_binding *binding,
    enum device_pairing_host_direction direction, uint16_t port,
    struct device_pairing_guard *guard);
void device_pairing_psk_snapshot_destroy(struct device_pairing_psk_snapshot *snapshot);
/* Per-session revalidation memo for device_pairing_guard_acquire_host_psk.
 * A full acquisition retains the grant file it read (pinning its inode), keeps
 * an open descriptor of authority.lock (pinning that inode, never locked between
 * acquisitions) and records directory, lock and grant identity. A later
 * acquisition with identical arguments takes the shared lock on that descriptor,
 * then accepts the remembered row only if the directory identity and the lock
 * path inode are unchanged, the grant path stat is unchanged, no
 * <grant>.pending intent exists and the last full read is under
 * DEVICE_PAIRING_GUARD_CACHE_NS old. The guard holds the shared lock until
 * device_pairing_guard_release; while one is outstanding the memo is not lent
 * again (a second acquisition takes the full path); destroying the memo while
 * a guard is outstanding is safe, the lease outlives it. Every grant mutation
 * renames a freshly created inode over the path, so a committed revoke,
 * rotation or upgrade always misses and the full acquisition decides.
 * Zero-initialized storage is empty. One owner; never copy a live memo. */
enum { DEVICE_PAIRING_GUARD_CACHE_NS = 250000000 };
struct device_pairing_guard_cache {
    struct platform_private_file grant;
    struct platform_private_path_state directory, grant_state;
    struct device_pairing_lock_lease *lease;
    struct db_device_pairing row;
    struct device_pairing_psk_binding binding;
    const struct device_pairing_store *store;
    int64_t validated_ns;
    uint8_t root[32], peer[32], expected_root[32];
    enum device_pairing_host_direction direction;
    uint16_t port;
    bool valid;
};
/* Same contract and refusals as device_pairing_guard_acquire_host_psk; a NULL
 * cache always takes the full path. Any miss or refusal empties the cache. */
bool device_pairing_guard_acquire_host_psk_cached(struct device_pairing_store *store,
    const uint8_t peer[32], const uint8_t expected_root[32], uint64_t now,
    const struct device_pairing_psk_binding *binding,
    enum device_pairing_host_direction direction, uint16_t port,
    struct device_pairing_guard_cache *cache, struct device_pairing_guard *guard);
/* Closes the retained grant and wipes the memo; safe on empty storage. */
void device_pairing_guard_cache_destroy(struct device_pairing_guard_cache *cache);
/* Process-wide counts of full grant acquisitions and cheap revalidations. */
void device_pairing_guard_counts(uint64_t *full, uint64_t *cached);
#ifdef ZCL_TESTING
/* One-shot interruption of the actual durable publication sequence. */
void device_pairing_test_interrupt(unsigned stage);
#endif

/* Private row validation and canonical codecs. Only the model translation
 * unit enables these definitions. Filesystem authority and transitions live
 * in device_pairing.c. */
#ifdef ZCL_DEVICE_PAIRING_CODEC
#include "base/hex.h"
#include <stdio.h>
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "net/v2_identity.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"
#include <string.h>

static bool host_binding_valid(const struct device_pairing_host_binding *binding);
static bool decode_host_binding(const uint8_t *wire, struct device_pairing_host_binding *binding);

enum { DEVICE_PAIRING_V1_WIRE = 168, DEVICE_PAIRING_V2_WIRE = 176,
       DEVICE_PAIRING_HOST_WIRE = 256,
       DEVICE_PAIRING_GUEST_WIRE = 288, DEVICE_PAIRING_WIRE = 304 };
static const uint8_t pairing_magic[8] = {'Z','2','3','D','E','V',2,0};

static bool nonzero_key(const uint8_t value[32])
{
    uint8_t bits = 0;
    for (size_t i = 0; i < 32; ++i) bits |= value[i];
    return bits != 0;
}

static bool guest_scope_complete(const struct device_pairing_guest_scope *scope)
{
    return nonzero_key(scope->guest_id) && nonzero_key(scope->requester_ssh_key) &&
        nonzero_key(scope->owner_grant_root) && scope->enrollment_generation &&
        scope->port_mask && !(scope->port_mask & ~UINT64_C(15));
}

static bool guest_scope_empty(const struct device_pairing_guest_scope *scope)
{
    return !nonzero_key(scope->guest_id) && !nonzero_key(scope->requester_ssh_key) &&
        !nonzero_key(scope->owner_grant_root) && !scope->enrollment_generation &&
        !scope->port_mask;
}

static bool guest_authority_valid(const struct db_device_pairing *row)
{
    if (!(row->capabilities & DEVICE_PAIRING_CAP_GUEST_BIND))
        return guest_scope_empty(&row->guest_scope);
    return (row->capabilities & DEVICE_PAIRING_CAP_GUEST_STREAM) &&
        guest_scope_complete(&row->guest_scope);
}

static bool pairing_revocation_valid(const struct db_device_pairing *row)
{
    return (!row->revoked_at && !row->generation) ||
        (row->revoked_at >= row->paired_at && row->generation == 1);
}

static bool psk_binding_empty(const struct device_pairing_psk_binding *binding)
{
    return !nonzero_key(binding->credential_id) && !binding->key_epoch &&
        !nonzero_key(binding->endpoint_a) && !nonzero_key(binding->endpoint_b);
}
static bool psk_binding_valid(const struct device_pairing_psk_binding *binding)
{
    return nonzero_key(binding->credential_id) && binding->key_epoch &&
        nonzero_key(binding->endpoint_a) && nonzero_key(binding->endpoint_b) &&
        memcmp(binding->endpoint_a, binding->endpoint_b, 32) < 0;
}

static bool host_binding_empty(const struct device_pairing_host_binding *binding)
{
    return !binding->backend_profile && !nonzero_key(binding->local_pq_key_root) &&
        !nonzero_key(binding->peer_pq_key_root) && psk_binding_empty(&binding->psk);
}
static bool psk_endpoints_match(const struct db_device_pairing *row)
{
    if (row->host_scope.binding.backend_profile != DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK) return true;
    const uint8_t *a = row->local_key, *b = row->peer_key;
    if (memcmp(a, b, 32) > 0) { a = row->peer_key; b = row->local_key; }
    return !memcmp(a, row->host_scope.binding.psk.endpoint_a, 32) &&
        !memcmp(b, row->host_scope.binding.psk.endpoint_b, 32);
}

static bool host_authority_valid(const struct db_device_pairing *row)
{
    bool scoped = row->host_scope.inbound_port || row->host_scope.outbound_port;
    if (!(row->capabilities & DEVICE_PAIRING_CAP_HOST_FORWARD))
        return !scoped && host_binding_empty(&row->host_scope.binding);
    return scoped && host_binding_valid(&row->host_scope.binding) && psk_endpoints_match(row) && !(row->capabilities &
        (DEVICE_PAIRING_CAP_GUEST_STREAM | DEVICE_PAIRING_CAP_GUEST_BIND));
}

static bool bound(const struct device_pairing_store *store,
                   const struct db_device_pairing *row)
{
    return !memcmp(store->profile, row->profile, 32) &&
           !memcmp(store->local_key, row->local_key, 32);
}

static size_t encode_host(const struct db_device_pairing *row, uint8_t wire[DEVICE_PAIRING_WIRE])
{
    memset(wire + 144, 0, 128);
    zcl_write_u16_le(wire + 144, row->host_scope.inbound_port);
    zcl_write_u16_le(wire + 146, row->host_scope.outbound_port);
    zcl_write_u64_le(wire + 152, row->host_scope.binding.backend_profile);
    if (row->host_scope.binding.backend_profile == DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK) {
        wire[6] = 5;
        const struct device_pairing_psk_binding *binding = &row->host_scope.binding.psk;
        memcpy(wire + 160, binding->credential_id, 32); zcl_write_u64_le(wire + 192, binding->key_epoch);
        memcpy(wire + 200, binding->endpoint_a, 32); memcpy(wire + 232, binding->endpoint_b, 32);
        return 272;
    }
    wire[6] = 4;
    memcpy(wire + 160, row->host_scope.binding.local_pq_key_root, 32);
    memcpy(wire + 192, row->host_scope.binding.peer_pq_key_root, 32);
    return 224;
}
static size_t encode(const struct db_device_pairing *row, uint8_t wire[DEVICE_PAIRING_WIRE])
{
    memcpy(wire, pairing_magic, 8);
    memcpy(wire + 8, row->profile, 32);
    memcpy(wire + 40, row->local_key, 32);
    memcpy(wire + 72, row->peer_key, 32);
    zcl_write_u64_le(wire + 104, row->paired_at);
    zcl_write_u64_le(wire + 112, row->expires_at);
    zcl_write_u64_le(wire + 120, row->revoked_at);
    zcl_write_u64_le(wire + 128, row->generation);
    zcl_write_u64_le(wire + 136, row->capabilities);
    size_t body = 144;
    if (row->capabilities & DEVICE_PAIRING_CAP_GUEST_BIND) {
        wire[6] = 3;
        memcpy(wire + 144, row->guest_scope.guest_id, 32);
        memcpy(wire + 176, row->guest_scope.requester_ssh_key, 32);
        memcpy(wire + 208, row->guest_scope.owner_grant_root, 32);
        zcl_write_u64_le(wire + 240, row->guest_scope.enrollment_generation);
        zcl_write_u64_le(wire + 248, row->guest_scope.port_mask);
        body = 256;
    }
    if (row->capabilities & DEVICE_PAIRING_CAP_HOST_FORWARD) body = encode_host(row, wire);
    zcl_sha3_256(wire, body, wire + body);
    return body + 32;
}

static bool pairing_version_valid(const uint8_t *wire, size_t length)
{
    bool legacy = length == DEVICE_PAIRING_V1_WIRE && wire[6] == 1;
    bool current = length == DEVICE_PAIRING_V2_WIRE && wire[6] == 2;
    bool scoped = length == DEVICE_PAIRING_GUEST_WIRE && wire[6] == 3;
    bool host = length == DEVICE_PAIRING_HOST_WIRE && wire[6] == 4;
    bool psk = length == DEVICE_PAIRING_WIRE && wire[6] == 5;
    return (legacy || current || scoped || host || psk) && !memcmp(wire, pairing_magic, 6) &&
        wire[7] == 0;
}

static bool decode_host_scope(const uint8_t *wire, struct db_device_pairing *row)
{
    bool host = wire[6] == 4 || wire[6] == 5;
    if (host != ((row->capabilities & DEVICE_PAIRING_CAP_HOST_FORWARD) != 0))
        LOG_FAIL("device_pairing", "host requires scoped v4/v5 encoding");
    if (!host) return true;
    if (wire[148] || wire[149] || wire[150] || wire[151])
        LOG_FAIL("device_pairing", "nonzero host reserved bytes");
    row->host_scope.inbound_port = zcl_read_u16_le(wire + 144);
    row->host_scope.outbound_port = zcl_read_u16_le(wire + 146);
    uint64_t profile = zcl_read_u64_le(wire + 152);
    if (profile > UINT32_MAX) LOG_FAIL("device_pairing", "host backend profile overflows");
    row->host_scope.binding.backend_profile = (uint32_t)profile;
    return decode_host_binding(wire, &row->host_scope.binding);
}

static bool decode(const uint8_t *wire, size_t length, struct db_device_pairing *row)
{
    if (!pairing_version_valid(wire, length))
        LOG_FAIL("device_pairing", "unsupported grant version or length");
    bool legacy = wire[6] == 1, scoped = wire[6] == 3;
    uint8_t digest[32];
    size_t body = length - sizeof(digest);
    zcl_sha3_256(wire, body, digest);
    if (memcmp(digest, wire + body, sizeof(digest)))
        LOG_FAIL("device_pairing", "corrupt grant");
    memset(row, 0, sizeof(*row));
    row->capabilities = legacy ? DEVICE_PAIRING_CAP_STATUS_READ : zcl_read_u64_le(wire + 136);
    memcpy(row->profile, wire + 8, 32);
    memcpy(row->local_key, wire + 40, 32);
    memcpy(row->peer_key, wire + 72, 32);
    row->paired_at = zcl_read_u64_le(wire + 104);
    row->expires_at = zcl_read_u64_le(wire + 112);
    row->revoked_at = zcl_read_u64_le(wire + 120);
    row->generation = zcl_read_u64_le(wire + 128);
    if (scoped) {
        memcpy(row->guest_scope.guest_id, wire + 144, 32);
        memcpy(row->guest_scope.requester_ssh_key, wire + 176, 32);
        memcpy(row->guest_scope.owner_grant_root, wire + 208, 32);
        row->guest_scope.enrollment_generation = zcl_read_u64_le(wire + 240);
        row->guest_scope.port_mask = zcl_read_u64_le(wire + 248);
    }
    if (scoped != ((row->capabilities & DEVICE_PAIRING_CAP_GUEST_BIND) != 0))
        LOG_FAIL("device_pairing", "bind requires scoped v3 encoding");
    if (!decode_host_scope(wire, row)) return false;
    struct ar_errors errors;
    if (!db_device_pairing_validate(row, &errors))
        LOG_FAIL("device_pairing", "invalid grant: %s", ar_errors_full(&errors));
    return true;
}

/* The journal contains public metadata only. The staged credential lives in
 * its existing checksummed, owner-private PSK file. */
struct pairing_renewal_record {
    struct device_pairing_renewal state;
    struct db_device_pairing predecessor, next;
    bool cutoff;
};
enum {
    RENEWAL_OLD = 64,
    RENEWAL_NEXT = RENEWAL_OLD + DEVICE_PAIRING_WIRE,
    RENEWAL_CHECKSUM = RENEWAL_NEXT + DEVICE_PAIRING_WIRE,
    RENEWAL_WIRE = RENEWAL_CHECKSUM + 32
};

static uint64_t pairing_epoch(const struct db_device_pairing *row)
{
    return row->host_scope.binding.psk.key_epoch;
}

/* The native route layout is STATE/PEER-eN/profile, with sibling hidden
 * .rollover-* stages. Keep the floor outside both. Standalone profiles
 * keep the floor beside their grants, independent of the renewal journal. */
static const char *renewal_floor_scope_end(const char *directory)
{
    const char *profile = strrchr(directory, '/');
    if (!profile || strcmp(profile, "/profile")) return directory + strlen(directory);
    const char *scope = profile;
    while (scope > directory && scope[-1] != '/') --scope;
    if (scope == directory) return profile + strlen(profile);
    if (!strncmp(scope, ".rollover-", sizeof(".rollover-") - 1)) return scope - 1;
    const char *epoch = profile;
    while (epoch > scope && epoch[-1] >= '0' && epoch[-1] <= '9') --epoch;
    if (epoch < profile && epoch - scope > 2 && epoch[-1] == 'e' && epoch[-2] == '-') return scope - 1;
    return profile + strlen(profile);
}

static bool renewal_rows_valid(const struct pairing_renewal_record *record,
    const struct device_pairing_store *store, const uint8_t peer[32])
{
    const struct db_device_pairing *old = &record->predecessor, *next = &record->next;
    return bound(store, old) && bound(store, next) &&
        !memcmp(peer, old->peer_key, 32) && !memcmp(peer, next->peer_key, 32) &&
        !old->revoked_at && !next->revoked_at &&
        old->host_scope.binding.backend_profile == DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK &&
        next->host_scope.binding.backend_profile == DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK &&
        memcmp(old->host_scope.binding.psk.credential_id, next->host_scope.binding.psk.credential_id, 32) &&
        pairing_epoch(old) < UINT64_MAX && pairing_epoch(next) == pairing_epoch(old) + 1;
}

static bool renewal_floor_path(const struct device_pairing_store *store, const uint8_t peer[32], char path[1200])
{
    char hex[65];
    zcl_hex_encode(peer, 32, hex);
    int width = (int)(renewal_floor_scope_end(store->directory) - store->directory);
    int n = snprintf(path, 1200, "%.*s/%s.retired", width, store->directory, hex);
    return n > 0 && n < 1200;
}

static bool renewal_floor_read(const char *path, uint64_t *floor)
{
    *floor = 0;
    if (platform_private_path_absent(path)) return true;
    struct platform_private_file file;
    platform_private_file_init(&file);
    uint8_t wire[16];
    uint64_t length;
    bool ok = platform_private_file_open_observation(path, &file) &&
        platform_private_file_validate_owner_private(&file) &&
        platform_private_file_size(&file, &length) && length == sizeof(wire) &&
        platform_private_file_read_at(&file, wire, sizeof(wire), 0) && !memcmp(wire, "Z23DPFL1", 8);
    platform_private_file_close(&file);
    if (!ok) LOG_FAIL("device_pairing", "invalid or unreadable peer retirement floor");
    *floor = zcl_read_u64_le(wire + 8);
    return *floor != 0;
}

static bool renewal_floor_allows(const struct device_pairing_store *store, const struct db_device_pairing *row)
{
    if (row->host_scope.binding.backend_profile != DEVICE_PAIRING_HOST_SHAKE256_WRAP_PSK) return true;
    char path[1200];
    uint64_t floor;
    return renewal_floor_path(store, row->peer_key, path) && renewal_floor_read(path, &floor) &&
        pairing_epoch(row) > floor;
}

static bool renewal_replace(const char *directory, const char *path,
    const uint8_t *wire, size_t length, bool replace);

static bool renewal_floor_raise(const struct device_pairing_store *store,
    const uint8_t peer[32], uint64_t generation)
{
    char directory[sizeof(store->directory)], path[1200], lock[1240];
    size_t length = (size_t)(renewal_floor_scope_end(store->directory) - store->directory);
    if (!renewal_floor_path(store, peer, path)) return false;
    memcpy(directory, store->directory, length);
    directory[length] = 0;
    int n = snprintf(lock, sizeof(lock), "%s.lock", path);
    struct platform_private_file file;
    platform_private_file_init(&file);
    uint64_t floor;
    bool ok = n > 0 && (size_t)n < sizeof(lock) && platform_private_file_open_locked_create(lock, &file) &&
        renewal_floor_read(path, &floor);
    if (ok && floor < generation) {
        uint8_t wire[16] = "Z23DPFL1";
        zcl_write_u64_le(wire + 8, generation);
        ok = renewal_replace(directory, path, wire, sizeof(wire), floor != 0);
    } else if (ok) ok = platform_private_parent_flush(directory);
    platform_private_file_close(&file);
    if (!ok) LOG_ERROR("device_pairing", "could not persist peer retirement floor");
    return ok;
}

static bool renewal_decode(const struct device_pairing_store *store, const uint8_t peer[32],
    const uint8_t wire[RENEWAL_WIRE], struct pairing_renewal_record *record)
{
    uint8_t checksum[32];
    zcl_sha3_256(wire, RENEWAL_CHECKSUM, checksum);
    if (memcmp(wire, "Z23DPRE1", 8) || memcmp(checksum, wire + RENEWAL_CHECKSUM, 32) ||
        wire[8] > DEVICE_PAIRING_RENEWAL_RETIRED || wire[9] > 1 ||
        memcmp(wire + 10, (uint8_t[6]){0}, 6) ||
        !decode(wire + RENEWAL_OLD, DEVICE_PAIRING_WIRE, &record->predecessor) ||
        !decode(wire + RENEWAL_NEXT, DEVICE_PAIRING_WIRE, &record->next))
        return false;
    record->state.phase = (enum device_pairing_renewal_phase)wire[8];
    record->cutoff = wire[9] != 0;
    record->state.overlap_deadline_utc = zcl_read_u64_le(wire + 16);
    record->state.retired_floor = zcl_read_u64_le(wire + 24);
    memcpy(record->state.transaction_id, wire + 32, 32);
    zcl_sha3_256(wire + RENEWAL_OLD, DEVICE_PAIRING_WIRE, record->state.predecessor_root);
    zcl_sha3_256(wire + RENEWAL_NEXT, DEVICE_PAIRING_WIRE, record->state.next_root);
    uint64_t old = pairing_epoch(&record->predecessor);
    return renewal_rows_valid(record, store, peer) &&
        record->state.overlap_deadline_utc && nonzero_key(record->state.transaction_id) &&
        (record->state.phase == DEVICE_PAIRING_RENEWAL_RETIRED ?
            record->state.retired_floor == old : record->state.retired_floor < old) &&
        (!record->cutoff || record->state.phase >= DEVICE_PAIRING_RENEWAL_COMMITTED);
}

enum { PSK_SECRET_WIRE = 216 };
static const uint8_t psk_magic[8] = {'Z','2','3','P','S','K','C','1'};

static void psk_checksum(const uint8_t wire[PSK_SECRET_WIRE], uint8_t output[32])
{
    static const uint8_t domain[] = "Z23PSKCREDENTIAL1";
    struct sha3_256_ctx hash;
    sha3_256_init(&hash); sha3_256_write(&hash, domain, sizeof(domain) - 1);
    sha3_256_write(&hash, wire, 184); sha3_256_finalize(&hash, output);
    memory_cleanse(&hash, sizeof(hash));
}
static void psk_encode(const struct db_device_pairing *row, const uint8_t secret[32],
    uint8_t wire[PSK_SECRET_WIRE])
{
    memset(wire, 0, PSK_SECRET_WIRE); memcpy(wire, psk_magic, 8);
    wire[9] = 1; wire[15] = PSK_SECRET_WIRE;
    memcpy(wire + 16, row->profile, 32);
    const struct device_pairing_psk_binding *binding = &row->host_scope.binding.psk;
    memcpy(wire + 48, binding->credential_id, 32);
    zcl_write_u64_be(wire + 80, binding->key_epoch);
    memcpy(wire + 88, binding->endpoint_a, 32); memcpy(wire + 120, binding->endpoint_b, 32);
    memcpy(wire + 152, secret, 32); psk_checksum(wire, wire + 184);
}

static bool psk_wire_metadata_matches(const uint8_t wire[PSK_SECRET_WIRE],
    const struct db_device_pairing *row)
{
    const struct device_pairing_psk_binding *binding = &row->host_scope.binding.psk;
    uint64_t epoch = zcl_read_u64_be(wire + 80);
    return !memcmp(wire + 16, row->profile, 32) && !memcmp(wire + 48, binding->credential_id, 32) &&
        epoch == binding->key_epoch && !memcmp(wire + 88, binding->endpoint_a, 32) &&
        !memcmp(wire + 120, binding->endpoint_b, 32);
}
static bool psk_wire_valid(const uint8_t wire[PSK_SECRET_WIRE], const struct db_device_pairing *row)
{
    static const uint8_t header[16] = {'Z','2','3','P','S','K','C','1',0,1,0,0,0,0,0,216};
    uint8_t checksum[32]; psk_checksum(wire, checksum);
    bool ok = !memcmp(wire, header, sizeof(header)) && !memcmp(wire + 184, checksum, 32) &&
        psk_wire_metadata_matches(wire, row);
    memory_cleanse(checksum, sizeof(checksum));
    return ok;
}
#endif
#endif

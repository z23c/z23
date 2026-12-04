/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Canonical signed discovery and evidence DHT records. */

#ifndef ZCL_VCS_ZCODE_DHT_RECORD_H
#define ZCL_VCS_ZCODE_DHT_RECORD_H

#include "vcs/zcode_dht.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_DHT_RECORD_VERSION 1u
#define VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES 32u
#define VCS_ZCODE_DHT_RECORD_NAMESPACE_MAX 31u
#define VCS_ZCODE_DHT_RECORD_SIGNATURE_BYTES 64u
#define VCS_ZCODE_DHT_RECORD_WIRE_BYTES                                  \
  (12u + VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES + 5u * 32u + 3u * 8u +    \
   VCS_ZCODE_DHT_DELEGATION_WIRE_BYTES +                                \
   VCS_ZCODE_DHT_RECORD_SIGNATURE_BYTES)
#define VCS_ZCODE_DHT_PROVIDER_MAX_SECONDS UINT64_C(7200)
#define VCS_ZCODE_DHT_POINTER_MAX_SECONDS UINT64_C(604800)
#define VCS_ZCODE_DHT_STORAGE_ACK_MAX_SECONDS UINT64_C(604800)
#define VCS_ZCODE_DHT_SOURCE_REPRODUCTION_ACK_MAX_SECONDS UINT64_C(604800)
#define VCS_ZCODE_DHT_AGENT_SCOPE_MAX_SECONDS UINT64_C(604800)
#define VCS_ZCODE_DHT_RECORD_SIGNATURE_DOMAIN "zcl.zcode.dht.record.v1"
#define VCS_ZCODE_DHT_RECORD_KEY_DOMAIN "zcl.zcode.dht.record-key.v1"
#define VCS_ZCODE_DHT_RECORD_ID_DOMAIN "zcl.zcode.dht.record-id.v1"

enum vcs_zcode_dht_record_kind {
  VCS_ZCODE_DHT_RECORD_PROVIDER = 1,
  VCS_ZCODE_DHT_RECORD_POINTER = 2,
  VCS_ZCODE_DHT_RECORD_STORAGE_ACK = 3,
  VCS_ZCODE_DHT_RECORD_SOURCE_REPRODUCTION_ACK = 4,
  /* Appended last so the values ahead of it stay stable for any future
   * numeric use; older binaries fail closed on the unknown kind byte. */
  VCS_ZCODE_DHT_RECORD_AGENT_SCOPE = 5,
};

enum vcs_zcode_dht_record_error {
  VCS_ZCODE_DHT_RECORD_OK = 0,
  VCS_ZCODE_DHT_RECORD_NULL,
  VCS_ZCODE_DHT_RECORD_SIZE,
  VCS_ZCODE_DHT_RECORD_MAGIC,
  VCS_ZCODE_DHT_RECORD_VERSION_ERROR,
  VCS_ZCODE_DHT_RECORD_KIND,
  VCS_ZCODE_DHT_RECORD_NAMESPACE,
  VCS_ZCODE_DHT_RECORD_ROOT,
  VCS_ZCODE_DHT_RECORD_OWNER_GROUP,
  VCS_ZCODE_DHT_RECORD_SEQUENCE,
  VCS_ZCODE_DHT_RECORD_WINDOW,
  /* The record's own window is well-formed but the loaded delegation does
   * not cover it — a different operator action than reshaping the record:
   * re-delegate with a longer expiry or publish a shorter window. */
  VCS_ZCODE_DHT_RECORD_DELEGATION_WINDOW,
  VCS_ZCODE_DHT_RECORD_NOT_YET_VALID,
  VCS_ZCODE_DHT_RECORD_EXPIRED,
  VCS_ZCODE_DHT_RECORD_DELEGATION,
  VCS_ZCODE_DHT_RECORD_NETWORK,
  VCS_ZCODE_DHT_RECORD_PROVIDER_ID,
  VCS_ZCODE_DHT_RECORD_SIGNER,
  VCS_ZCODE_DHT_RECORD_SIGNATURE,
  VCS_ZCODE_DHT_RECORD_CHAIN,
};

const char *vcs_zcode_dht_record_error_string(
    enum vcs_zcode_dht_record_error error);

/* namespace is canonical lower-case ASCII with a zero tail. PROVIDER and
 * STORAGE_ACK address transport_root directly and require semantic_root=0.
 * POINTER binds semantic_root -> transport_root. SOURCE_REPRODUCTION_ACK
 * binds the re-derived source semantic_root to its complete transport_root.
 * AGENT_SCOPE reserves transport_root for a future namespace-authority key;
 * its codec is stable but service admission remains fail-closed until a
 * master-signed namespace credential exists. semantic_root and owner_group
 * are zero. owner_group is present on both ACK kinds and is explicitly
 * declared diversity, never physical-host or separate-operator proof. */
struct vcs_zcode_dht_record {
  enum vcs_zcode_dht_record_kind kind;
  char namespace_name[VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES];
  uint8_t network_genesis[32];
  uint8_t semantic_root[32];
  uint8_t transport_root[32];
  uint8_t provider_node_id[32];
  uint8_t owner_group[32];
  uint64_t sequence;
  uint64_t not_before;
  uint64_t expiry;
  struct vcs_zcode_dht_delegation delegation;
  uint8_t signature[VCS_ZCODE_DHT_RECORD_SIGNATURE_BYTES];
};

struct vcs_zcode_dht_record_verify_context {
  uint8_t network_genesis[32];
  uint64_t now_unix;
  vcs_zcode_dht_chain_verify_fn authority_verify;
  void *authority_ctx;
};

/* Derive the Kademlia routing target for one logical record stream. `root`
 * is semantic_root for POINTER and transport_root for every other kind.
 * The fixed-size canonical namespace prevents alternate encodings from
 * routing the same stream to different responsible nodes. */
bool vcs_zcode_dht_record_key(
    const uint8_t network_genesis[32],
    enum vcs_zcode_dht_record_kind kind,
    const char namespace_name[VCS_ZCODE_DHT_RECORD_NAMESPACE_BYTES],
    const uint8_t root[32], uint8_t out[32]);

/* Sign a fully populated record with the delegated online seed. The seed's
 * public key must equal delegation.online_pubkey. */
enum vcs_zcode_dht_record_error vcs_zcode_dht_record_sign(
    struct vcs_zcode_dht_record *record, const uint8_t online_seed[32]);

enum vcs_zcode_dht_record_error vcs_zcode_dht_record_encode(
    const struct vcs_zcode_dht_record *record,
    uint8_t wire[VCS_ZCODE_DHT_RECORD_WIRE_BYTES]);

/* Root of the complete canonical signed wire. This is an evidence coordinate,
 * not a routing key: callers must still parse/verify the record before using
 * its claims. The domain includes its trailing NUL byte. */
enum vcs_zcode_dht_record_error vcs_zcode_dht_record_id(
    const struct vcs_zcode_dht_record *record, uint8_t out[32]);

/* Bounds and canonical structure are checked before delegation/signature/chain
 * work. `out` is zero on every rejection. */
enum vcs_zcode_dht_record_error vcs_zcode_dht_record_parse(
    const uint8_t *wire, size_t wire_len,
    const struct vcs_zcode_dht_record_verify_context *verify,
    struct vcs_zcode_dht_record *out);

/* At-rest verification keeps expired signed evidence parseable so a rebuild
 * can prune it rather than treating ordinary expiry as store corruption.
 * Future records still reject. `expired_out` and `out` are zero on failure. */
enum vcs_zcode_dht_record_error vcs_zcode_dht_record_parse_persisted(
    const uint8_t *wire, size_t wire_len,
    const struct vcs_zcode_dht_record_verify_context *verify,
    bool *expired_out, struct vcs_zcode_dht_record *out);

/* True only for two distinct, valid-looking records occupying the same signed
 * sequence slot. Callers retain both as equivocation evidence. */
bool vcs_zcode_dht_record_conflicts(
    const struct vcs_zcode_dht_record *a,
    const struct vcs_zcode_dht_record *b);

/* Sequence is meaningful only inside one kind/namespace/root/master/provider
 * stream. These bounded-set helpers keep equivocation and supersession out of
 * consumer-specific global ordering. */
bool vcs_zcode_dht_record_same_stream(
    const struct vcs_zcode_dht_record *a,
    const struct vcs_zcode_dht_record *b);
bool vcs_zcode_dht_record_conflicted_at(
    const struct vcs_zcode_dht_record *records, size_t count, size_t index);
bool vcs_zcode_dht_record_superseded_at(
    const struct vcs_zcode_dht_record *records, size_t count, size_t index);

/* True for two records of one SOURCE_REPRODUCTION_ACK stream asserting
 * different semantic_roots. The transport bytes determine exactly one
 * re-derived source closure, so both assertions cannot be observations a
 * receiver may keep substituting newest-first: they are a preserved
 * contradiction, refused as usable evidence until expiry removes them.
 * Same-root renewal across sequences is NOT a contradiction and keeps
 * ordinary supersession. */
bool vcs_zcode_dht_record_contradicts(
    const struct vcs_zcode_dht_record *a,
    const struct vcs_zcode_dht_record *b);

/* Independent HASH_PQ_ONLY discovery wire. No delegation or chain authority
 * is implied. Integers are little endian; fixed arrays have no length prefix.
 * Magic is ASCII "Z23DHTPQ", version is 1, algorithm is 1 (SLH-DSA-SHAKE-192s),
 * and kind is one of the existing record kinds 1..5 above.
 * Wire: magic[8], version[1], algorithm[1], kind[2], namespace[32], value[32],
 * sequence[8], issued[8], expires[8], signer[48], locator[256], signature[16224]. */
#define ZCODE_DHT_RECORD_PQ_PUBLIC_KEY_BYTES 48u
#define ZCODE_DHT_RECORD_PQ_SECRET_KEY_BYTES 96u
#define ZCODE_DHT_RECORD_PQ_SIGNATURE_BYTES 16224u
#define ZCODE_DHT_RECORD_PQ_LOCATOR_BYTES 256u
#define ZCODE_DHT_RECORD_PQ_UNSIGNED_BYTES 404u
#define ZCODE_DHT_RECORD_PQ_WIRE_BYTES 16628u
#define ZCODE_DHT_RECORD_PQ_DOMAIN "z23.zcode.dht.record.pq.v1"

struct zcode_dht_record_pq {
  uint16_t record_kind;
  uint8_t namespace_key[32];
  uint8_t value_root[32];
  uint64_t sequence;
  uint64_t issued_at;
  uint64_t expires_at;
  uint8_t signer_pk[ZCODE_DHT_RECORD_PQ_PUBLIC_KEY_BYTES];
  char locator[ZCODE_DHT_RECORD_PQ_LOCATOR_BYTES];
};

/* Pure, allocation-free operations. Every failure leaves caller outputs
 * unchanged. Sign refuses overlap between ANY supplied spans (including the
 * whole output capacity and out_len); verify/id also refuse output aliases.
 * Keys, namespace and value must be nonzero; expires_at >= issued_at.
 * Locator is nonempty, NUL terminated,
 * zero padded ASCII letters/digits or . _ - : / only. Sign checks sk's embedded
 * public key and self-verifies before publishing. */
bool zcode_dht_record_pq_sign(const struct zcode_dht_record_pq *record,
    const uint8_t sk[ZCODE_DHT_RECORD_PQ_SECRET_KEY_BYTES],
    uint8_t *out, size_t capacity, size_t *out_len);
/* Freshness bounds are inclusive. expected_pk may be NULL; otherwise it pins
 * all 48 signer bytes. All supplied input/output spans must be disjoint. */
bool zcode_dht_record_pq_verify(const uint8_t *wire, size_t wire_len,
    uint64_t now, const uint8_t expected_pk[ZCODE_DHT_RECORD_PQ_PUBLIC_KEY_BYTES],
    struct zcode_dht_record_pq *out);
/* SHA3-256 of the complete canonical signed wire. Checks shape and signature,
 * without a freshness policy; an ID alone is not current discovery evidence. */
bool zcode_dht_record_pq_id(const uint8_t *wire, size_t wire_len,
    uint8_t out[32]);
/* Inputs must already be verified; stream identity is kind/namespace/signer. */
bool zcode_dht_record_pq_supersedes(const struct zcode_dht_record_pq *newer,
    const struct zcode_dht_record_pq *older);

#endif /* ZCL_VCS_ZCODE_DHT_RECORD_H */

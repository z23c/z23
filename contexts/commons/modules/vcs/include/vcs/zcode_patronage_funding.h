/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical fully simulated ZC23 patronage funding receipts. */
#ifndef ZCL_VCS_ZCODE_PATRONAGE_FUNDING_H
#define ZCL_VCS_ZCODE_PATRONAGE_FUNDING_H

#include "vcs/zcode_patronage.h"

#define VCS_ZCODE_PATRONAGE_FUNDING_DOMAIN \
    "zcl.zcode.patronage_funding.v1"
#define VCS_ZCODE_PATRONAGE_FUNDING_ROOT_DOMAIN \
    "zcl.zcode.patronage_funding.root.v1"
#define VCS_ZCODE_PATRONAGE_SIMULATION_PLAN_DOMAIN \
    "zcl.zcode.patronage_simulation_plan.v1"
#define VCS_ZCODE_PATRONAGE_FUNDING_VERSION 1u
#define VCS_ZCODE_PATRONAGE_FUNDING_BODY_BYTES 200u
#define VCS_ZCODE_PATRONAGE_FUNDING_WIRE_BYTES 264u

#define VCS_ZCODE_PATRONAGE_FUNDING_NO_LIVE_FUNDS 0x01u
#define VCS_ZCODE_PATRONAGE_FUNDING_NO_TRANSACTION_BYTES 0x02u

enum vcs_zcode_patronage_funding_kind {
    VCS_ZCODE_PATRONAGE_FUNDING_FULLY_SIMULATED = 1,
};

enum vcs_zcode_patronage_funding_error {
    VCS_ZCODE_PATRONAGE_FUNDING_OK = 0,
    VCS_ZCODE_PATRONAGE_FUNDING_NULL,
    VCS_ZCODE_PATRONAGE_FUNDING_WIRE_SIZE,
    VCS_ZCODE_PATRONAGE_FUNDING_MAGIC,
    VCS_ZCODE_PATRONAGE_FUNDING_SHAPE,
    VCS_ZCODE_PATRONAGE_FUNDING_ROOT,
    VCS_ZCODE_PATRONAGE_FUNDING_AMOUNT,
    VCS_ZCODE_PATRONAGE_FUNDING_TIME,
    VCS_ZCODE_PATRONAGE_FUNDING_SIGNATURE,
    VCS_ZCODE_PATRONAGE_FUNDING_INTENT,
    VCS_ZCODE_PATRONAGE_FUNDING_CONTEXT,
};

struct vcs_zcode_patronage_funding_v1 {
    uint16_t schema_version;
    uint8_t funding_kind;
    uint8_t flags;
    uint8_t network_genesis_root[32];
    uint8_t patronage_intent_root[32];
    uint8_t simulation_plan_root[32];
    uint8_t funder_contributor_binding_root[32];
    uint8_t funder_zid_pubkey[32];
    uint64_t amount_atoms;
    int64_t created_unix;
    uint64_t sequence;
    uint8_t signature[64];
};

const char *vcs_zcode_patronage_funding_error_string(
    enum vcs_zcode_patronage_funding_error error);
enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_simulation_plan_root(
    const uint8_t patronage_intent_root[32], uint64_t amount_atoms,
    uint8_t out[32]);
enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_funding_validate(
    const struct vcs_zcode_patronage_funding_v1 *funding);
enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_funding_serialize(
    const struct vcs_zcode_patronage_funding_v1 *funding,
    uint8_t out[VCS_ZCODE_PATRONAGE_FUNDING_WIRE_BYTES]);
enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_patronage_funding_v1 *out);
enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_root(
    const struct vcs_zcode_patronage_funding_v1 *funding, uint8_t out[32]);
enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_seal(
    struct vcs_zcode_patronage_funding_v1 *funding,
    const uint8_t secret[32], const uint8_t pubkey[32]);
enum vcs_zcode_patronage_funding_error vcs_zcode_patronage_funding_verify(
    const struct vcs_zcode_patronage_funding_v1 *funding);
enum vcs_zcode_patronage_funding_error
vcs_zcode_patronage_funding_verify_cas(
    const struct vcs_zcode_patronage_funding_v1 *funding,
    const struct vcs_zcode_patronage_validation_context *context);

/* S400: HASH_PQ_ONLY pledge. This is a signed statement, not a transfer or
 * proof of funds. The legacy simulated-receipt interface above is unchanged.
 * Wire: goal_root || policy_root || sponsor_pk || le64(amount_zatoshis) ||
 * le64(pledged_at_unix) || le64(expires_at_unix) || le32(funding_flags) ||
 * pledge_label || SLH-DSA-SHAKE-192s signature. Labels are opaque 64 bytes;
 * all flag bits are bound without assigning transfer semantics. */
#define ZCODE_PATRONAGE_FUNDING_PQ_DOMAIN "z23.zcode.patronage_funding.pq.v1"
#define ZCODE_PATRONAGE_FUNDING_PQ_PAYLOAD_BYTES 204u
#define ZCODE_PATRONAGE_FUNDING_PQ_SIGNATURE_BYTES 16224u
#define ZCODE_PATRONAGE_FUNDING_PQ_WIRE_BYTES 16428u
#define ZCODE_PATRONAGE_FUNDING_PQ_MAX_MONEY 2100000000000000ULL

struct zcode_patronage_funding_pq {
    uint8_t goal_root[32];
    uint8_t policy_root[32];
    uint8_t sponsor_pk[48];
    uint64_t amount_zatoshis;
    uint64_t pledged_at_unix;
    uint64_t expires_at_unix;
    uint32_t funding_flags;
    uint8_t pledge_label[64];
};

/* Allocation-free. Every supplied range must be addressable, non-wrapping
 * and pairwise disjoint, including inputs, the FULL out_cap and out_len.
 * The 96-byte secret key must match sponsor_pk. Self-verification precedes
 * publication. Failure leaves out unchanged; out_len becomes zero only
 * after range validation succeeds (invalid/aliased ranges cause no writes).
 * The caller owns and must cleanse the secret key. */
[[nodiscard]] bool zcode_patronage_funding_pq_sign(
    const struct zcode_patronage_funding_pq *pledge,
    const uint8_t *sk, size_t sk_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Exact-sized wire only. expected_sponsor_pk is NULL or a 48-byte pin,
 * checked before cryptographic verification. All supplied ranges must be
 * non-wrapping and pairwise disjoint. Required out is unchanged on failure. */
[[nodiscard]] bool zcode_patronage_funding_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t *expected_sponsor_pk,
    struct zcode_patronage_funding_pq *out);

/* Field validity and pledged_at <= now < expires_at only. Call verify first
 * for untrusted input: this predicate does not authenticate a pledge. */
[[nodiscard]] bool zcode_patronage_funding_pq_active(
    const struct zcode_patronage_funding_pq *pledge, uint64_t now_unix);

#endif

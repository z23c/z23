/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * fleet_ledger_row_pq — strong hash-based post-quantum fleet ledger rows.
 *
 * Security rests solely on SHAKE256 (FIPS 205 SLH-DSA-SHAKE-192s, NIST
 * Category 3 — 192-bit conservative hash-based signatures) and SHA3-256.
 * Zero elliptic curves and zero lattice schemes are used anywhere here.
 *
 * WIRE LAYOUT (version 3, big-endian, no padding, single canonical encoding):
 *
 *     0  version   u8   = ZCL_FLEET_ROW_PQ_VERSION (3)
 *     1  alg       u8   = ZCL_FLEET_PQ_ALG_SLHDSA_SHAKE_192S (1)
 *     2  kind      u8
 *     3  subject   u16
 *     5  pairs     u8   <= ZCL_FLEET_PAIRS_MAX (16)
 *     6  note_len  u8   <= ZCL_FLEET_NOTE_MAX (160)
 *     7  story_len u8   <= ZCL_FLEET_STORY_MAX (96)
 *     8  seq       u64  1-based, dense within its chain
 *    16  ts_unix   i64  writer timestamp
 *    24  box_id    [32] SHA3-256 domain-separated master PQ key fingerprint
 *    56  signer_pk [48] SLH-DSA-SHAKE-192s online public key
 *   104  prev_hash [32] SHA3-256(PQ_DOMAIN including NUL || previous encoded PQ row)
 *   136  pairs     each { key u8, value i64 }, ascending by key, no repeats
 *   ...  note      note_len bytes, no NUL, no control bytes (0x00..0x1f, 0x7f refused)
 *   ...  story     story_len bytes, no NUL, no control bytes (0x00..0x1f, 0x7f refused)
 *   ...  sig       [16224] pure FIPS 205 SLH-DSA-SHAKE-192s signature over
 *                          the canonical body with ctx = ZCL_FLEET_ROW_PQ_DOMAIN
 *                          excluding its terminating NUL
 */
#ifndef ZCL_FLEET_LEDGER_ROW_PQ_H
#define ZCL_FLEET_LEDGER_ROW_PQ_H

#include "fleetledger/fleet_ledger.h"
#include "slhdsa/slhdsa.h"

#include <stddef.h>
#include <stdint.h>

#define ZCL_FLEET_ROW_PQ_VERSION           3u
#define ZCL_FLEET_ROW_PQ_DOMAIN            "zcl.fleet_ledger_row.pq.v1"
#define ZCL_FLEET_PQ_BOX_ID_DOMAIN         "zcl.fleet_ledger_box_id.pq.v1"
#define ZCL_FLEET_PQ_ALG_SLHDSA_SHAKE_192S 1u

#define ZCL_FLEET_PQ_PK_BYTES  ((size_t)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE)
#define ZCL_FLEET_PQ_SK_BYTES  ((size_t)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE)
#define ZCL_FLEET_PQ_SIG_BYTES ((size_t)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE)

#define ZCL_FLEET_ROW_PQ_HEAD_BYTES 136u
#define ZCL_FLEET_ROW_PQ_BODY_MAX_BYTES                                        \
    (ZCL_FLEET_ROW_PQ_HEAD_BYTES +                                             \
     ZCL_FLEET_PAIRS_MAX * ZCL_FLEET_ROW_PAIR_BYTES + ZCL_FLEET_NOTE_MAX +     \
     ZCL_FLEET_STORY_MAX)
#define ZCL_FLEET_ROW_PQ_MAX_BYTES                                             \
    (ZCL_FLEET_ROW_PQ_BODY_MAX_BYTES + ZCL_FLEET_PQ_SIG_BYTES)

struct zcl_fleet_row_pq {
    uint8_t version; /* ZCL_FLEET_ROW_PQ_VERSION (3) */
    uint8_t alg;     /* ZCL_FLEET_PQ_ALG_SLHDSA_SHAKE_192S (1) */
    uint64_t seq;
    int64_t ts_unix;
    uint8_t box_id[ZCL_FLEET_ID_BYTES];
    uint8_t signer_pk[ZCL_FLEET_PQ_PK_BYTES];
    uint8_t kind;
    uint16_t subject;
    uint8_t pair_count;
    uint8_t note_len;
    struct zcl_fleet_pair pair[ZCL_FLEET_PAIRS_MAX];
    char note[ZCL_FLEET_NOTE_MAX];
    uint8_t story_len;
    char story[ZCL_FLEET_STORY_MAX];
    uint8_t prev_hash[ZCL_FLEET_HASH_BYTES];
    uint8_t sig[ZCL_FLEET_PQ_SIG_BYTES];
};

/* Derive the 32-byte box_id fingerprint from a master SLH-DSA-SHAKE-192s
 * public key by hashing ZCL_FLEET_PQ_BOX_ID_DOMAIN including its terminating
 * NUL, the one-byte algorithm tag, then master_pk with SHA3-256.
 * Safe if master_pk and out alias.
 * Zeroes out if master_pk is NULL. */
void zcl_fleet_pq_box_id(const uint8_t master_pk[ZCL_FLEET_PQ_PK_BYTES],
                         uint8_t out[ZCL_FLEET_ID_BYTES]);

/* Generate a FIPS 205 SLH-DSA-SHAKE-192s keypair using caller-supplied
 * randomness. Refuses NULL or overlapping buffers and cleanses pk/sk on error.
 * Caller owns sk and must cleanse it with memory_cleanse() when done. */
[[nodiscard]] enum zcl_fleet_status zcl_fleet_pq_keygen(
    uint8_t pk[ZCL_FLEET_PQ_PK_BYTES], uint8_t sk[ZCL_FLEET_PQ_SK_BYTES],
    zcl_slhdsa_random_fn random, void *random_ctx);

/* Validate row version, algorithm tag, bounds, printable note/story,
 * canonical pair ordering and experiment-enum rules. No crypto, no I/O. */
[[nodiscard]] enum zcl_fleet_status
zcl_fleet_row_pq_validate(const struct zcl_fleet_row_pq *row);

/* Canonical wire encoding of a PQ row. Returns exact byte length written, or
 * 0 on invalid row, insufficient capacity or overlapping row/out buffers. */
[[nodiscard]] size_t
zcl_fleet_row_pq_encode(const struct zcl_fleet_row_pq *row, uint8_t *out,
                        size_t cap);

/* Decode one canonical PQ row from the front of `in`. Validates shape and
 * bounds BEFORE reading the tail; does not verify the signature. `in`, `out`,
 * and `consumed` must be disjoint. On any refusal, *out is zeroed (when
 * non-NULL) and *consumed is set to 0 (when non-NULL and not aliasing `in`). */
[[nodiscard]] enum zcl_fleet_status
zcl_fleet_row_pq_decode(const uint8_t *in, size_t len,
                        struct zcl_fleet_row_pq *out, size_t *consumed);

/* Hash ZCL_FLEET_ROW_PQ_DOMAIN including its terminating NUL, followed by
 * the encoded PQ row including its signature, with SHA3-256.
 * Safe if encoded and out overlap. */
void zcl_fleet_row_pq_hash(const uint8_t *encoded, size_t len,
                           uint8_t out[ZCL_FLEET_HASH_BYTES]);

/* Sign row with SLH-DSA-SHAKE-192s (hedged FIPS 205, caller randomness
 * mandatory). Verifies sk matches row->signer_pk in constant time. Refuses
 * NULL/overlapping args and cleanses row->sig on any failure. Works under both
 * COMPAT and HASH_PQ_ONLY policies. */
[[nodiscard]] enum zcl_fleet_status zcl_fleet_row_pq_sign(
    struct zcl_fleet_row_pq *row, const uint8_t sk[ZCL_FLEET_PQ_SK_BYTES],
    zcl_slhdsa_random_fn random, void *random_ctx);

/* Sign row with SLH-DSA-SHAKE-192s (deterministic FIPS 205, opt_rand=PK.seed).
 * Verifies sk matches row->signer_pk in constant time and cleanses row->sig on
 * any failure. Works under both COMPAT and HASH_PQ_ONLY policies. */
[[nodiscard]] enum zcl_fleet_status zcl_fleet_row_pq_sign_deterministic(
    struct zcl_fleet_row_pq *row, const uint8_t sk[ZCL_FLEET_PQ_SK_BYTES]);

/* Verify row->sig under row->signer_pk using pure FIPS 205 SLH-DSA-SHAKE-192s
 * with context ZCL_FLEET_ROW_PQ_DOMAIN. Works under both COMPAT and
 * HASH_PQ_ONLY policies. */
[[nodiscard]] enum zcl_fleet_status
zcl_fleet_row_pq_verify(const struct zcl_fleet_row_pq *row);

#endif /* ZCL_FLEET_LEDGER_ROW_PQ_H */

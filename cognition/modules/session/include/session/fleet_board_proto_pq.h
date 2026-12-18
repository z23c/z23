/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure-PQ FIPS 205 SLH-DSA-SHAKE-128s fleet board/wiki post codec,
 *          gossip post frame, and fail-closed PQ_ONLY verifier policy. */

#ifndef ZCL_SESSION_FLEET_BOARD_PROTO_PQ_H
#define ZCL_SESSION_FLEET_BOARD_PROTO_PQ_H

#include "session/fleet_board_proto.h"
#include "slhdsa/slhdsa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Canonical PQ post identity, signature context, and gossip frame magic.
 * Domain strings are NUL-terminated in hash/wire pre-images so PQ post ids
 * and frames can never collide with legacy Ed25519 posts. */
#define FLEET_BOARD_POST_PQ_V1_DOMAIN "zcl.fleet_board_post.pq.v1"
#define FLEET_BOARD_POST_PQ_V1_SIG_CTX "zcl.fleet_board_post.pq.sig.v1"
#define FLEET_BOARD_FRAME_PQ_MAGIC "ZFBQ"

enum {
    FLEET_BOARD_PQ_PUBKEY_BYTES = ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE,
    FLEET_BOARD_PQ_SECRET_BYTES = ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE,
    FLEET_BOARD_PQ_HEADER_BYTES =
        sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN) + 4u,
    FLEET_BOARD_PQ_WIRE_MAX =
        FLEET_BOARD_PQ_HEADER_BYTES + FLEET_BOARD_BODY_MAX +
        FLEET_BOARD_PQ_SIG_BYTES,
    FLEET_BOARD_FRAME_PQ_HEADER_BYTES = 5u,
    FLEET_BOARD_FRAME_PQ_POST = 4u,
    FLEET_BOARD_FRAME_PQ_MAX =
        FLEET_BOARD_FRAME_PQ_HEADER_BYTES + FLEET_BOARD_PQ_WIRE_MAX,
};

/* Pure-PQ board/wiki post. `post.host_pubkey` holds the 32-byte FIPS 205
 * SLH-DSA-SHAKE-128s public key and `post.signature` remains all-zero.
 * Policy enforcement (`fleet_board_crypto_policy_set`/`_get`) lives in
 * `session/fleet_board_proto.h` and gates legacy Ed25519 sign/verify/decode. */
struct fleet_board_post_pq {
    struct fleet_board_post post;
    uint8_t pq_signature[FLEET_BOARD_PQ_SIG_BYTES];
};

/* Generate a pure-PQ FIPS 205 SLH-DSA-SHAKE-128s host keypair using rng_fill.
 * On NULL or overlap failure, buffers are untouched; on RNG/crypto failure,
 * both output buffers are cleansed. Caller must cleanse `secret_key`. */
enum fleet_board_result fleet_board_pq_keygen(
    uint8_t public_key[FLEET_BOARD_PQ_PUBKEY_BYTES],
    uint8_t secret_key[FLEET_BOARD_PQ_SECRET_BYTES]);

/* Sign a live post using the pure-PQ board wire format. */
enum fleet_board_result fleet_board_post_sign_pq(
    struct fleet_board_post *post,
    const uint8_t secret[FLEET_BOARD_PQ_SECRET_BYTES]);

/* Compute domain-separated pure-PQ post id:
 *   SHA3-256(FLEET_BOARD_POST_PQ_V1_DOMAIN "\0" || canonical_v2_body).
 * Requires explicit PUBLIC or FLEET scope (refuses LEGACY_PUBLIC). */
enum fleet_board_result fleet_board_post_pq_compute_id(
    const struct fleet_board_post *post, uint8_t out_id[FLEET_BOARD_ID_BYTES]);

/* Sign `pq->post` with pure-PQ FIPS 205 SLH-DSA-SHAKE-128s (hedged via
 * rng_fill). Validates that `host_pubkey` matches `host_sk[32..64)`, clears
 * `pq->post.signature`, sets `pq->post.host_pubkey` and `pq->post.id`, and
 * fills `pq->pq_signature`. Zeroes id/signature on RNG/signing failure. */
enum fleet_board_result fleet_board_post_pq_sign(
    struct fleet_board_post_pq *pq,
    const uint8_t host_sk[FLEET_BOARD_PQ_SECRET_BYTES],
    const uint8_t host_pubkey[FLEET_BOARD_PQ_PUBKEY_BYTES]);

/* Re-derive pure-PQ post id, require zero legacy signature bytes, and verify
 * the FIPS 205 SLH-DSA-SHAKE-128s signature (zero ECC). */
enum fleet_board_result fleet_board_post_pq_verify(
    const struct fleet_board_post_pq *pq);

/* Encode a pure-PQ post to wire bytes. Passing `out == NULL` or short `cap`
 * writes the exact required length to `*out_len` and returns
 * FLEET_BOARD_ERR_CAPACITY. Buffers must not overlap. */
enum fleet_board_result fleet_board_post_pq_encode(
    const struct fleet_board_post_pq *pq, uint8_t *out, size_t out_capacity,
    size_t *out_len);

/* Decode, canonicality-check, re-derive id, and SLH-DSA-verify a pure-PQ wire
 * post. Zeroes `*out` on every refusal; trailing bytes are refused. */
enum fleet_board_result fleet_board_post_pq_decode(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post_pq *out);

/* Gossip frame helpers (`ZFBQ` + FLEET_BOARD_FRAME_PQ_POST + wire post). */
bool fleet_board_frame_is_pq(const uint8_t *wire, size_t wire_len);
enum fleet_board_result fleet_board_frame_encode_pq_post(
    const struct fleet_board_post_pq *pq, uint8_t *out, size_t out_capacity,
    size_t *out_len);
enum fleet_board_result fleet_board_frame_decode_pq_post(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post_pq *out);

#endif /* ZCL_SESSION_FLEET_BOARD_PROTO_PQ_H */

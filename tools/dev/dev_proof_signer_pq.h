/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: hash-based development proof identity and explicit crypto policy. */
#ifndef ZCL_TOOLS_DEV_PROOF_SIGNER_PQ_H
#define ZCL_TOOLS_DEV_PROOF_SIGNER_PQ_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define ZCL_DEV_PROOF_PQ_ALG_SLHDSA_192S 1u
#define ZCL_DEV_PROOF_PQ_PK_BYTES 48u
#define ZCL_DEV_PROOF_PQ_SK_BYTES 96u
#define ZCL_DEV_PROOF_PQ_SIG_BYTES 16224u
#define ZCL_DEV_PROOF_PQ_SEED_BYTES 72u
#define ZCL_DEV_PROOF_PQ_RAND_BYTES 24u
#define ZCL_DEV_PROOF_PQ_KEY_ID_BYTES 32u

enum zcl_dev_proof_crypto_policy {
    ZCL_DEV_PROOF_CRYPTO_LEGACY_ALLOWED = 0,
    ZCL_DEV_PROOF_CRYPTO_HASH_PQ_ONLY = 1
};
void zcl_dev_proof_crypto_policy_set(enum zcl_dev_proof_crypto_policy policy);
enum zcl_dev_proof_crypto_policy zcl_dev_proof_crypto_policy_get(void);
[[nodiscard]] bool zcl_dev_proof_crypto_policy_parse(
    const char *text, enum zcl_dev_proof_crypto_policy *out);
/* Buffers must not overlap inputs or each other. Invalid address ranges are
 * refused. Failure clears only outputs disjoint from every supplied range. */
[[nodiscard]] bool zcl_dev_proof_pq_keygen(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
[[nodiscard]] bool zcl_dev_proof_pq_key_id(uint8_t alg, const uint8_t *pk, uint8_t *out_id);
[[nodiscard]] bool zcl_dev_proof_pq_sign_deterministic(
    const uint8_t *msg, size_t len, const uint8_t *sk, uint8_t *pk, uint8_t *sig);
[[nodiscard]] bool zcl_dev_proof_pq_sign_hedged(
    const uint8_t *msg, size_t len, const uint8_t *sk,
    const uint8_t *opt_rand, uint8_t *pk, uint8_t *sig);
[[nodiscard]] bool zcl_dev_proof_pq_verify(
    const uint8_t *msg, size_t len, const uint8_t *pk, const uint8_t *sig);
[[nodiscard]] bool zcl_dev_proof_pq_paths(char *key_path, size_t key_cap,
    char *allow_path, size_t allow_cap);
[[nodiscard]] bool zcl_dev_proof_pq_sign(const uint8_t *msg, size_t len,
    uint8_t *pk, uint8_t *sig, const char **why);
[[nodiscard]] bool zcl_dev_proof_pq_verify_trusted(const uint8_t *msg, size_t len,
    const uint8_t *pk, const uint8_t *sig, const char **why);
[[nodiscard]] bool zcl_dev_proof_pq_public(uint8_t *pk, bool *present, const char **why);
#endif

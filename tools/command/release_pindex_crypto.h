/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: HASH_PQ_ONLY real FIPS 205 SLH-DSA-SHAKE-128s + SHA3-512 signing,
 *          canonical signature formatting, and end-to-end verification bridge
 *          for z23-pindex-v1 multi-platform release indices. */

#ifndef ZCL_COMMAND_RELEASE_PINDEX_CRYPTO_H
#define ZCL_COMMAND_RELEASE_PINDEX_CRYPTO_H

#include "install/front_door.h"
#include "slhdsa/slhdsa.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Constant-time SHA3-512 key-binding verifier callback (HASH_PQ_ONLY: zero
 * classical elliptic-curve primitives). Verifies sig[64] ==
 * SHA3-512(domain || 0x00 || pk[32] || msg). */
bool release_pindex_hash_bind_verify(const char *domain, const uint8_t *msg,
                                     size_t msg_len,
                                     const uint8_t pk[FD_PINDEX_ED_PK_LEN],
                                     const uint8_t sig[FD_PINDEX_ED_SIG_LEN],
                                     void *ctx);

/* Real FIPS 205 SLH-DSA-SHAKE-128s verifier callback for
 * fd_pindex_verify_authority(): verifies sig with context=domain. */
bool release_pindex_pq_verify(const char *domain, const uint8_t *msg,
                              size_t msg_len,
                              const uint8_t pk[FD_PINDEX_PQ_PK_LEN],
                              const uint8_t sig[FD_PINDEX_PQ_SIG_LEN],
                              void *ctx);

/* Sign canonical z23-pindex-v1 bytes with a deterministic FIPS 205
 * SLH-DSA-SHAKE-128s 48-byte seed and bind the owner's 32-byte pair key ID
 * via SHA3-512. Wipes all secret key material before returning on every path. */
bool release_pindex_sign_pq(
    const char *canonical_text, size_t canonical_len,
    const uint8_t pair_key_id[FD_PINDEX_ED_PK_LEN],
    const uint8_t pq_seed[ZCL_SLHDSA_SHAKE_128S_KEYGEN_SEED_SIZE],
    struct fd_pindex_sig *out_sig);

/* Format a detached signature into canonical z23-pindex-sig-v1 ASCII text that
 * round-trips cleanly through fd_pindex_sig_parse(). */
bool release_pindex_sig_format(const struct fd_pindex_sig *sig,
                               char *out, size_t cap, size_t *written);

/* Verify canonical z23-pindex-v1 bytes under HASH_PQ_ONLY real FIPS 205
 * SLH-DSA-SHAKE-128s authority AND enforce validity-window / monotonic
 * rollback policy. Zeroes *out_index on any refusal. */
bool release_pindex_verify_real(const char *index_text, size_t index_len,
                                const struct fd_pindex_pin_set *pins,
                                const struct fd_pindex_sig *sigs,
                                size_t sig_count,
                                uint64_t now_unix, uint64_t min_seq,
                                struct fd_platform_index *out_index,
                                size_t *out_matched,
                                enum fd_pindex_auth_err *auth_err,
                                enum fd_pindex_err *policy_err);

struct zcl_command_request;
struct zcl_command_reply;

void release_pindex_cmd_fail(struct zcl_command_reply *reply, int exit_code,
                             const char *code, const char *phase,
                             const char *msg, const char *evidence);
const char *release_pindex_cmd_str(const struct zcl_command_request *req,
                                   const char *key);

void zcl_native_handle_ops_release_index_verify(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

void zcl_native_handle_ops_release_index_build(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

void zcl_native_handle_ops_release_index_sign(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply);

#endif /* ZCL_COMMAND_RELEASE_PINDEX_CRYPTO_H */

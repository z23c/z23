/* purpose: Constant-time RedPallas spend-auth, binding signing and value commits. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_SIGN_H
#define ZCL_IRONWOOD_SIGN_H
#include "base/result.h"
#include <stdint.h>

/* Randomize a spend-authorizing key ask by canonical scalar alpha:
 * rsk = (ask + alpha) mod q, rk = [rsk] * SpendAuthG (non-identity). */
struct zcl_result ironwood_spend_auth_randomize(const uint8_t ask[32],
                                                const uint8_t alpha[32],
                                                uint8_t rsk[32],
                                                uint8_t rk[32]);

/* Sign a 32-byte ZIP-244 sighash with randomized spend-auth key rsk and 80
 * bytes of fresh randomness using RedPallas (SpendAuthG). */
struct zcl_result ironwood_spend_auth_sign(const uint8_t rsk[32],
                                           const uint8_t sighash[32],
                                           const uint8_t rng80[80],
                                           uint8_t sig[64]);

/* Sign a 32-byte ZIP-244 sighash with binding signing key bsk = sum(rcv) mod q
 * and 80 bytes of fresh randomness using RedPallas (BindingSigG). */
struct zcl_result ironwood_binding_auth_sign(const uint8_t bsk[32],
                                             const uint8_t sighash[32],
                                             const uint8_t rng80[80],
                                             uint8_t sig[64]);

/* Compute Pallas Pedersen value commitment cv = [value_net]*V + [rcv]*R. */
struct zcl_result ironwood_value_commit(int64_t value_net,
                                        const uint8_t rcv[32],
                                        uint8_t cv[32]);
#endif

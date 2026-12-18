/* purpose: Derive Orchard/Ironwood spending, viewing and diversified payment keys. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_KEYS_H
#define ZCL_IRONWOOD_KEYS_H
#include "base/result.h"
#include <stdint.h>

struct ironwood_fvk {
    uint8_t ak[32];
    uint8_t nk[32];
    uint8_t rivk[32];
};

struct ironwood_keyset {
    uint8_t sk[32];
    uint8_t ask[32];
    struct ironwood_fvk fvk;
    uint8_t ivk[32];
    uint8_t dk[32];
    uint8_t ovk[32];
};

struct ironwood_payment_address {
    uint8_t d[11];
    uint8_t pk_d[32];
};

/* Derive the complete external Orchard/Ironwood key hierarchy from a 32-byte
 * spending key. Rejects zero ask/ivk and leaves out unchanged on failure. */
struct zcl_result ironwood_keyset_derive(const uint8_t sk[32],
                                         struct ironwood_keyset *out);

/* Derive external ivk, dk and ovk from a canonical Full Viewing Key. */
struct zcl_result ironwood_fvk_derive_external(const struct ironwood_fvk *fvk,
                                               uint8_t ivk[32],
                                               uint8_t dk[32],
                                               uint8_t ovk[32]);

/* Derive the internal (change) incoming viewing key and dk/ovk from an FVK. */
struct zcl_result ironwood_fvk_derive_internal(const struct ironwood_fvk *fvk,
                                               uint8_t ivk[32],
                                               uint8_t dk[32],
                                               uint8_t ovk[32]);

/* Derive the diversified payment address (d, pk_d) for a 64-bit index using
 * FF1-AES256 on 88-bit index j, DiversifyHash(d), and constant-time Pallas
 * scalar multiplication [ivk] * g_d. */
struct zcl_result ironwood_address_derive(const uint8_t dk[32],
                                          const uint8_t ivk[32],
                                          uint64_t diversifier_index,
                                          struct ironwood_payment_address *out);

/* Securely erase all secret material in a derived keyset. */
/* Derive g_d = DiversifyHash(d) and pk_d = [ivk] * g_d for a known diversifier. */
struct zcl_result ironwood_derive_pkd(const uint8_t ivk[32],
                                      const uint8_t d[11],
                                      uint8_t gd_out[32],
                                      uint8_t pk_d_out[32]);

void ironwood_keyset_wipe(struct ironwood_keyset *ks);
#endif

/* purpose: Encode and decode native Bech32m Ironwood payment addresses. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_ADDRESS_H
#define ZCL_IRONWOOD_ADDRESS_H
#include "services/ironwood_keys.h"
#include "base/result.h"
#include <stddef.h>

#define IRONWOOD_ADDRESS_RAW_LEN 43u
#define IRONWOOD_ADDRESS_MAX_STR 96u

/* Encode a 43-byte Orchard/Ironwood payment address (d || pk_d) using BIP-350
 * Bech32m with the supplied HRP (e.g. "ziron" -> 81-char "ziron1..."). */
struct zcl_result ironwood_address_encode(const char *hrp,
                                          const struct ironwood_payment_address *addr,
                                          char *out, size_t out_cap);

/* Decode a Bech32m Ironwood address, requiring exact HRP match, 43-byte raw
 * payload, and a valid canonical non-identity Pallas point pk_d. */
struct zcl_result ironwood_address_decode(const char *str,
                                          const char *expected_hrp,
                                          struct ironwood_payment_address *out);
#endif

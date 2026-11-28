/* purpose: Derive public Orchard diversifier hash-to-field inputs. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_DIVERSIFY_HASH_H
#define ZCL_IRONWOOD_DIVERSIFY_HASH_H
#include "base/result.h"
#include <stddef.h>
#include <stdint.h>

/* Public research inputs only; not qualified for wallet secrets. Accepts an
 * 11-byte diversifier or the empty fallback message. Each output is a
 * canonical little-endian Pallas base-field element. On failure out is
 * unchanged. This does not compute or authenticate a curve point. */
struct zcl_result ironwood_diversify_field_public(const uint8_t *message, size_t size,
                                                   uint8_t out[2][32]);
/* Public-input research only. Map canonical Fp LE to Iso-Pallas affine
 * x || y, each canonical LE. Output is unchanged on failure; this is an
 * intermediate map, not a Pallas point or note authentication. */
struct zcl_result ironwood_diversify_swu_public(const uint8_t input[32], uint8_t out[64]);
/* Map a public diversifier to its compressed, nonidentity Pallas point.
 * This operation is not qualified for wallet secrets. On error out remains
 * unchanged. It does not establish note ownership. */
struct zcl_result ironwood_diversify_hash_public(const uint8_t input[11], uint8_t out[32]);
#endif

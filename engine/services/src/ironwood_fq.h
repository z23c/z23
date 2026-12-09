/* purpose: Fixed-width Pallas scalar-field arithmetic and point helpers. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_FQ_H
#define ZCL_IRONWOOD_FQ_H
#include "ironwood_pallas_point.h"
#include "base/result.h"
#include <stdbool.h>
#include <stdint.h>

/* Canonical little-endian 64-bit limbs strictly below Pallas scalar order q. */
struct pallas_fq { uint64_t limb[4]; };

struct zcl_result pallas_fq_read(struct pallas_fq *out, const uint8_t bytes[32]);
void pallas_fq_write(uint8_t out[32], const struct pallas_fq *a);
void pallas_fq_add(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b);
void pallas_fq_sub(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b);
void pallas_fq_neg(struct pallas_fq *out, const struct pallas_fq *a);
void pallas_fq_mul(struct pallas_fq *out, const struct pallas_fq *a, const struct pallas_fq *b);
uint64_t pallas_fq_is_zero(const struct pallas_fq *a);
struct zcl_result pallas_fq_invert(struct pallas_fq *out, const struct pallas_fq *a);
struct zcl_result pallas_fq_sqrt(struct pallas_fq *out, const struct pallas_fq *a);
void pallas_fq_reduce_wide(struct pallas_fq *out, const uint8_t wide[64]);
void pallas_fp_reduce_wide(struct pallas_fp *out, const uint8_t wide[64]);

struct zcl_result ironwood_pallas_decode_jacobian(const uint8_t encoded[32],
                                                  struct pallas_point *out);
struct zcl_result ironwood_pallas_encode_jacobian(const struct pallas_point *point,
                                                  bool allow_identity,
                                                  uint8_t out[32]);
#endif

/* purpose: Pure C23 Vesta curve operations and Pippenger MSM for PostNu6_3 Halo2 proving. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_VESTA_POINT_H
#define ZCL_IRONWOOD_VESTA_POINT_H
#include "ironwood_fq.h"
#include "ironwood_pallas_field.h"
#include "base/result.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Vesta curve: y^2 = x^3 + 5 over Fq (Pallas scalar field). */
struct vesta_affine {
    struct pallas_fq x, y;
    bool infinity;
};

struct vesta_point {
    struct pallas_fq x, y, z;
};

void vesta_point_identity(struct vesta_point *out);
static inline bool vesta_point_is_identity(const struct vesta_point *p) { return pallas_fq_is_zero(&p->z) != 0; }
void vesta_point_from_affine(struct vesta_point *out, const struct vesta_affine *a);
void vesta_point_neg(struct vesta_point *out, const struct vesta_point *a);
void vesta_point_double(struct vesta_point *out, const struct vesta_point *a);
void vesta_point_add(struct vesta_point *out, const struct vesta_point *a,
                     const struct vesta_point *b);
void vesta_point_add_mixed(struct vesta_point *out, const struct vesta_point *a,
                           const struct vesta_affine *b);
void vesta_point_mul(struct vesta_point *out, const struct vesta_point *base,
                     const struct pallas_fp *scalar);

struct zcl_result vesta_point_decode(const uint8_t enc[32], struct vesta_affine *out);
struct zcl_result vesta_point_encode(const struct vesta_point *p, uint8_t out[32]);
struct zcl_result vesta_point_to_affine(const struct vesta_point *p, struct vesta_affine *out);

/* 8-bit windowed Pippenger MSM: sum_{i=0..n-1} scalars[i] * bases[i]. */
struct zcl_result vesta_msm_pippenger(const struct vesta_affine *bases,
                                      const struct pallas_fp *scalars,
                                      size_t n,
                                      struct vesta_point *out);
#endif

/* purpose: Pure C23 Vesta curve operations and parallel signed-digit Pippenger MSM. */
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

/* Montgomery-form Vesta coordinates (x*R, y*R, z*R mod q) for fast prover math. */
struct vesta_affine_m {
    struct pallas_fq x, y;
    bool infinity;
};

struct vesta_point_m {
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

/* Fast Montgomery-form Vesta point operations. */
static inline bool vesta_point_m_is_identity(const struct vesta_point_m *p)
{
    return (p->z.limb[0] | p->z.limb[1] | p->z.limb[2] | p->z.limb[3]) == 0u;
}
void vesta_affine_to_m(struct vesta_affine_m *out, const struct vesta_affine *a);
void vesta_point_m_from_affine(struct vesta_point_m *out, const struct vesta_affine_m *a);
void vesta_point_m_to_canonical(struct vesta_point *out, const struct vesta_point_m *p);
void vesta_point_m_double(struct vesta_point_m *out, const struct vesta_point_m *a);
void vesta_point_m_add(struct vesta_point_m *out, const struct vesta_point_m *a,
                       const struct vesta_point_m *b);
void vesta_point_m_add_mixed(struct vesta_point_m *out, const struct vesta_point_m *a,
                             const struct vesta_affine_m *b);
void vesta_point_m_mul_wnaf(struct vesta_point_m *out, const struct vesta_affine_m *base,
                            const struct pallas_fp *scalar);
struct zcl_result vesta_point_m_encode_pair(const struct vesta_point_m *p,
                                            uint8_t out_wire[32],
                                            uint8_t out_affine[64]);

/* Signed-digit 8-bit Pippenger MSM over precomputed Montgomery-form bases.
 * `parallel` selects multi-core window fan-out (pass false inside outer parallel loops). */
struct zcl_result vesta_msm_pippenger_m(const struct vesta_affine_m *bases,
                                        const struct pallas_fp *scalars,
                                        size_t n,
                                        bool parallel,
                                        struct vesta_point_m *out);

/* 8-bit windowed Pippenger MSM: sum_{i=0..n-1} scalars[i] * bases[i]. */
struct zcl_result vesta_msm_pippenger(const struct vesta_affine *bases,
                                      const struct pallas_fp *scalars,
                                      size_t n,
                                      struct vesta_point *out);
#endif

/* purpose: Isolated synthetic Orchard key-agreement research adapter. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_pallas_agreement.h"
#include "ironwood_pallas_point.h"
#include "ironwood_pasta_internal.h"
#include "base/cleanse.h"
#include <string.h>
struct zcl_result ironwood_research_pallas_agree(const uint8_t ivk[32],
    const uint8_t epk[32], uint8_t out[32])
{
    if (!ivk || !epk || !out) return ZCL_ERR(-1, "Invalid agreement input");
    struct pallas_fp scalar = {{0}};
    struct zcl_result result = pallas_fp_read(&scalar, ivk);
    bool zero = (scalar.limb[0] | scalar.limb[1] | scalar.limb[2] | scalar.limb[3]) == 0;
    memory_cleanse(&scalar, sizeof scalar);
    if (!result.ok) return result;
    if (zero) return ZCL_ERR(-1, "Invalid zero Orchard IVK");
    uint8_t affine[64];
    result = ironwood_pasta_point(epk, IRONWOOD_PALLAS, false, affine);
    if (!result.ok) return result;
    struct pallas_point point = { .z = {{1,0,0,0}} }, shared = {0};
    result = pallas_fp_read(&point.x, affine);
    if (!result.ok) return result;
    result = pallas_fp_read(&point.y, affine + 32);
    if (!result.ok) return result;
    pallas_point_multiply(&shared, &point, ivk);
    struct {
        struct pallas_fp inv, sq, cube, x, y;
        uint8_t encoded[32], ybytes[32];
    } scratch = {0};
    result = pallas_fp_invert(&scratch.inv, &shared.z);
    if (result.ok) {
        pallas_fp_mul(&scratch.sq, &scratch.inv, &scratch.inv);
        pallas_fp_mul(&scratch.cube, &scratch.sq, &scratch.inv);
        pallas_fp_mul(&scratch.x, &shared.x, &scratch.sq);
        pallas_fp_mul(&scratch.y, &shared.y, &scratch.cube);
        pallas_fp_write(scratch.encoded, &scratch.x);
        pallas_fp_write(scratch.ybytes, &scratch.y);
        scratch.encoded[31] |= (uint8_t)((scratch.ybytes[0] & 1) << 7);
        memcpy(out, scratch.encoded, sizeof scratch.encoded);
    }
    memory_cleanse(&scratch, sizeof scratch);
    memory_cleanse(&shared, sizeof shared);
    return result;
}

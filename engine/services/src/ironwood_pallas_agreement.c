/* purpose: Isolated synthetic Orchard key-agreement research adapter. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ironwood_pallas_agreement.h"
#include "ironwood_pallas_point.h"
#include "ironwood_pasta_internal.h"
#include "services/ironwood_diversify_hash.h"
#include "base/cleanse.h"
#include <string.h>
static struct zcl_result multiply_encoded(const uint8_t scalar[32],
    const uint8_t encoded[32], uint8_t out[32])
{
    uint8_t affine[64];
    struct zcl_result result = ironwood_pasta_point(encoded, IRONWOOD_PALLAS, false, affine);
    if (!result.ok) return result;
    struct pallas_point point = { .z = {{1,0,0,0}} }, shared = {0};
    result = pallas_fp_read(&point.x, affine);
    if (!result.ok) return result;
    result = pallas_fp_read(&point.y, affine + 32);
    if (!result.ok) return result;
    pallas_point_multiply(&shared, &point, scalar);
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
    return multiply_encoded(ivk, epk, out);
}

struct zcl_result ironwood_research_sender_agree_gd(const uint8_t esk[32],
    const uint8_t gd[32], const uint8_t pk_d[32], struct ironwood_public_sender_agreement *out)
{
    static const uint8_t zero[32] = {0};
    if (!esk || !gd || !pk_d || !out) return ZCL_ERR(-1, "Missing public sender agreement input");
    if (!memcmp(esk, zero, sizeof zero)) return ZCL_ERR(-1, "Invalid zero public sender scalar");
    struct zcl_result result = ironwood_pasta_fq_canonical(esk);
    if (!result.ok) return result;
    struct ironwood_public_sender_agreement next;
    result = multiply_encoded(esk, gd, next.epk);
    if (result.ok) result = multiply_encoded(esk, pk_d, next.shared);
    if (result.ok) *out = next;
    memory_cleanse(&next, sizeof next);
    return result;
}

struct zcl_result ironwood_research_sender_agree(const uint8_t esk[32],
    const uint8_t d[11], const uint8_t pk_d[32], struct ironwood_public_sender_agreement *out)
{
    if (!esk || !d || !pk_d || !out) return ZCL_ERR(-1, "Missing public sender agreement input");
    uint8_t gd[32];
    struct zcl_result result = ironwood_diversify_hash_public(d, gd);
    return result.ok ? ironwood_research_sender_agree_gd(esk, gd, pk_d, out) : result;
}

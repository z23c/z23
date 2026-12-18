/* SPDX-License-Identifier: Apache-2.0 */
/* purpose: Shared numerical checks and canonical budget serialization. */
#include "zrc_internal.h"

bool zrc_disjoint(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && (x < y ? y - x >= na : x - y >= nb);
}

bool zrc_finite(zrc_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double dot(const double row[3], zrc_vec3 v)
{
    return row[0] * v.x + row[1] * v.y + row[2] * v.z;
}

zrc_vec3 zrc_mul(zrc_mat3 a, zrc_vec3 v)
{
    return (zrc_vec3){dot(a.m[0], v), dot(a.m[1], v), dot(a.m[2], v)};
}

bool zrc_scalar(double value, double *out)
{
    if (!out || !isfinite(value) || value < 0)
        return false;
    *out = value;
    return true;
}

bool zrc_digest(const zrc_caps *caps, uint64_t *out)
{
    zrc_budget b;
    if (!zrc_disjoint(caps, sizeof *caps, out, sizeof *out) || !zrc_select(caps, &b))
        return false;
    const uint32_t words[] = {
        1, b.tier, b.frame_mb, b.shadow_px, b.probe_px, b.reflection_px,
        b.reversed_z, b.fp16, b.bindless, b.hw_rt, b.mesh_shader
    };
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof words / sizeof words[0]; ++i)
        for (unsigned shift = 0; shift < 32; shift += 8)
            h = (h ^ ((words[i] >> shift) & 255u)) * UINT64_C(1099511628211);
    *out = h;
    return true;
}

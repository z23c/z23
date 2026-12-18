/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Shared checks and the qualification digest.
 */
#include "zbk_internal.h"

#include <string.h>

bool zbk_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return an > 0 && bn > 0 && (x < y ? y - x < an : x - y < bn);
}

static uint32_t float_bits(float f)
{
    uint32_t u;
    static_assert(sizeof u == sizeof f, "float must be 32 bits");
    memcpy(&u, &f, sizeof u);
    return u;
}

enum zbk_status zbk_digest(const struct zbk_bake *bake,
                           const struct zbk_output *out,
                           uint8_t digest[ZBK_HASH_LEN])
{
    if (!bake || !out || !digest || !out->rgb || !out->counts || !bake->units)
        return ZBK_ERR_ARG;
    size_t n = zbk_target_count(&bake->job);
    if (out->count_cap < n || out->rgb_cap / 3 < n)
        return ZBK_ERR_CAPACITY;
    const struct zbk_job *j = &bake->job;
    const uint32_t fields[] = {j->integrator_ver,  j->atlas_w,
                               j->atlas_h,         j->tile_size,
                               j->probe_count,     j->probes_per_unit,
                               j->total_samples,   j->spp_per_chunk};
    struct zbk_sha3 s;
    zbk_sha3_init(&s);
    zbk_sha3_update(&s, j->world_root, ZBK_HASH_LEN);
    zbk_sha3_update(&s, j->light_cfg_hash, ZBK_HASH_LEN);
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i)
        zbk_sha3_u32(&s, fields[i]);
    zbk_sha3_update(&s, bake->store.admitted, bake->unit_count);
    for (size_t i = 0; i < n; ++i) {
        for (int c = 0; c < 3; ++c)
            zbk_sha3_u32(&s, float_bits(out->rgb[i * 3 + c]));
        zbk_sha3_u32(&s, out->counts[i]);
    }
    zbk_sha3_final(&s, digest);
    return ZBK_OK;
}

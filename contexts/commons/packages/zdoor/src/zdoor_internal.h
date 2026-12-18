/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDOOR_INTERNAL_H
#define ZDOOR_INTERNAL_H

#include "zdoor/zdoor.h"

#include <string.h>

[[maybe_unused]] static inline int zd_finite(float v)
{
    return v == v && v < 1.0e20f && v > -1.0e20f;
}

[[maybe_unused]] static inline int zd_finite3(struct zcol_vec3 v)
{
    return zd_finite(v.x) && zd_finite(v.y) && zd_finite(v.z);
}

[[maybe_unused]] static inline float zd_dot(struct zcol_vec3 a, struct zcol_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

[[maybe_unused]] static inline int zd_unit(struct zcol_vec3 v)
{
    float l2 = zd_dot(v, v);
    return zd_finite(l2) && l2 > 0.98f && l2 < 1.02f;
}

[[maybe_unused]] static inline struct zcol_vec3 zd_cross(struct zcol_vec3 a,
                                                        struct zcol_vec3 b)
{
    struct zcol_vec3 o;
    o.x = a.y * b.z - a.z * b.y;
    o.y = a.z * b.x - a.x * b.z;
    o.z = a.x * b.y - a.y * b.x;
    return o;
}

[[maybe_unused]] static inline struct zcol_vec3 zd_mad(struct zcol_vec3 p,
                                                       struct zcol_vec3 d, float s)
{
    p.x += d.x * s;
    p.y += d.y * s;
    p.z += d.z * s;
    return p;
}

[[maybe_unused]] static inline uint64_t zd_fnv_byte(uint64_t h, uint8_t b)
{
    h ^= b;
    h *= UINT64_C(1099511628211);
    return h;
}

[[maybe_unused]] static inline uint64_t zd_fnv_u32(uint64_t h, uint32_t v)
{
    for (int i = 0; i < 4; ++i)
        h = zd_fnv_byte(h, (uint8_t)(v >> (8 * i)));
    return h;
}

[[maybe_unused]] static inline uint64_t zd_fnv_u64(uint64_t h, uint64_t v)
{
    for (int i = 0; i < 8; ++i)
        h = zd_fnv_byte(h, (uint8_t)(v >> (8 * i)));
    return h;
}

[[maybe_unused]] static inline uint64_t zd_fnv_f(uint64_t h, float v)
{
    uint32_t bits = 0;
    memcpy(&bits, &v, sizeof bits);
    return zd_fnv_u32(h, bits);
}

[[maybe_unused]] static inline uint64_t zd_fnv_init(void)
{
    return UINT64_C(14695981039346656037);
}

[[maybe_unused]] static inline zdoor_leaf *zd_leaf(zdoor_registry *r, uint32_t id)
{
    if (!r || id >= r->count || !r->leaf[id].used)
        return 0;
    return &r->leaf[id];
}

[[maybe_unused]] static inline const zdoor_leaf *zd_leaf_c(const zdoor_registry *r,
                                                          uint32_t id)
{
    if (!r || id >= r->count || !r->leaf[id].used)
        return 0;
    return &r->leaf[id];
}

int zd_panel(const zdoor_leaf *d, int which, struct zcol_obb *box);
zdoor_status zd_project(zdoor_registry *r, uint32_t id);
void zd_note(zdoor_registry *r, uint32_t id, uint32_t bit);
zdoor_status zd_refresh(zdoor_registry *r, uint32_t id);
void zd_rewind(zdoor_registry *r, const zdoor_leaf *snap);
int zd_hole(const zdoor_leaf *d, struct zcol_aabb *out);
uint64_t zd_record_sum(const zdoor_leaf *d, uint32_t id);

#endif

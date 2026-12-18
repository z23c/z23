/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshlet/zmeshlet.h"
#include "zml_vec.h"

#define OCT_MAX 16382u /* even, so -1, 0 and 1 are exact */
#define POS_MAX 4095u

static uint32_t snorm(double v)
{
    double q = floor((v * 0.5 + 0.5) * OCT_MAX + 0.5);
    return (uint32_t)fmin(fmax(q, 0), OCT_MAX);
}

uint32_t zml_oct_encode(struct zmsh_vec3 normal)
{
    double x = 0, y = 0, z = 1;
    if (zml_finite(normal) && (normal.x != 0 || normal.y != 0 || normal.z != 0)) {
        x = normal.x;
        y = normal.y;
        z = normal.z;
    }
    double sum = fabs(x) + fabs(y) + fabs(z);
    double u = x / sum, v = y / sum;
    if (z < 0) {
        double fold = copysign(1 - fabs(v), u);
        v = copysign(1 - fabs(u), v);
        u = fold;
    }
    return snorm(u) | snorm(v) << 14;
}

struct zmsh_vec3 zml_oct_decode(uint32_t code)
{
    double u = 2.0 * (code & 0x3fffu) / OCT_MAX - 1;
    double v = 2.0 * (code >> 14 & 0x3fffu) / OCT_MAX - 1;
    double z = 1 - fabs(u) - fabs(v);
    if (z < 0) {
        double fold = copysign(1 - fabs(v), u);
        v = copysign(1 - fabs(u), v);
        u = fold;
    }
    struct zml_v n = zml_unit((struct zml_v){u, v, z});
    return (struct zmsh_vec3){(float)n.x, (float)n.y, (float)n.z};
}

/* Every code 0..POS_MAX must decode to a finite float. The margin covers
 * float rounding of the product and sum, fused or not. NaN fails each test. */
static bool frame_valid(const struct zml_packed_meshlet *m)
{
    const double limit = FLT_MAX * (1 - 0x1p-20);
    for (unsigned a = 0; a < 3; ++a) {
        double origin = m->origin[a], extent = (double)POS_MAX * m->step[a];
        if (!(fabs(origin) <= FLT_MAX) || !(extent >= 0) || !(extent <= limit) ||
            !(origin + extent <= limit)) return false;
    }
    return true;
}

static bool frame(const struct zml_cluster_view *view, struct zml_packed_meshlet *m)
{
    double lo[3], hi[3];
    for (uint32_t i = 0; i < view->id_count; ++i) {
        struct zmsh_vec3 p = view->positions[view->vert_ids[i]];
        const double c[3] = {p.x, p.y, p.z};
        for (unsigned a = 0; a < 3; ++a) {
            lo[a] = i ? fmin(lo[a], c[a]) : c[a];
            hi[a] = i ? fmax(hi[a], c[a]) : c[a];
        }
    }
    for (unsigned a = 0; a < 3; ++a) {
        m->origin[a] = (float)lo[a];
        m->step[a] = (float)((hi[a] - lo[a]) / POS_MAX);
    }
    return frame_valid(m);
}

static uint64_t quantize(float value, float origin, float step)
{
    if (step <= 0) return 0;
    double q = floor(((double)value - origin) / step + 0.5);
    return (uint64_t)fmin(fmax(q, 0), POS_MAX);
}

static uint64_t vertex(const struct zml_packed_meshlet *m, struct zmsh_vec3 p,
                       struct zmsh_vec3 n)
{
    return quantize(p.x, m->origin[0], m->step[0]) |
           quantize(p.y, m->origin[1], m->step[1]) << 12 |
           quantize(p.z, m->origin[2], m->step[2]) << 24 |
           (uint64_t)zml_oct_encode(n) << 36;
}

bool zml_pack_meshlet(const struct zml_cluster_view *view, const struct zmsh_vec3 *normals,
    struct zml_packed_meshlet *out, uint64_t *out_verts, uint32_t vert_cap,
    uint8_t *out_tris, uint32_t tri_cap)
{
    if (!out) return false;
    *out = (struct zml_packed_meshlet){0};
    if (!zml_view_valid(view) || !normals || !out_verts || !out_tris ||
        vert_cap < view->id_count || tri_cap < 3 * view->tri_count) return false;
    struct zml_packed_meshlet m = {
        .vert_count = (uint16_t)view->id_count, .tri_count = (uint16_t)view->tri_count
    };
    if (!frame(view, &m)) return false;
    for (uint32_t i = 0; i < view->id_count; ++i) {
        uint32_t id = view->vert_ids[i];
        out_verts[i] = vertex(&m, view->positions[id], normals[id]);
    }
    for (uint32_t i = 0; i < 3 * view->tri_count; ++i) out_tris[i] = view->local_tris[i];
    *out = m;
    return true;
}

bool zml_unpack_meshlet(const struct zml_packed_meshlet *m, const uint64_t *verts,
    struct zmsh_vec3 *out_positions, struct zmsh_vec3 *out_normals, uint32_t cap)
{
    if (!m || !verts || m->vert_count > ZMESHLET_MAX_VERTS || cap < m->vert_count ||
        !frame_valid(m)) return false;
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        uint64_t w = verts[i];
        if (out_positions)
            out_positions[i] = (struct zmsh_vec3){
                m->origin[0] + (float)(w & POS_MAX) * m->step[0],
                m->origin[1] + (float)(w >> 12 & POS_MAX) * m->step[1],
                m->origin[2] + (float)(w >> 24 & POS_MAX) * m->step[2]};
        if (out_normals) out_normals[i] = zml_oct_decode((uint32_t)(w >> 36));
    }
    return true;
}

size_t zml_packed_bytes(uint32_t vert_count, uint32_t tri_count)
{
    return sizeof(struct zml_packed_meshlet) + (size_t)vert_count * sizeof(uint64_t) +
           (size_t)tri_count * 3;
}

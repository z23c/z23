/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"
static int index_span_ok(const uint32_t *indices, uint32_t index_count,
                         uint32_t vert_count)
{
    uint32_t i;
    if (!indices || index_count == 0u || (index_count % 3u) != 0u)
        return 0;
    for (i = 0; i < index_count; i++) {
        if (indices[i] >= vert_count)
            return 0;
    }
    return 1;
}

static void accum_tri(zmesh_vertex *verts, uint32_t a, uint32_t b, uint32_t c)
{
    zanim_vec3 pa;
    zanim_vec3 pb;
    zanim_vec3 pc;
    zanim_vec3 n;
    pa.x = verts[a].px;
    pa.y = verts[a].py;
    pa.z = verts[a].pz;
    pb.x = verts[b].px;
    pb.y = verts[b].py;
    pb.z = verts[b].pz;
    pc.x = verts[c].px;
    pc.y = verts[c].py;
    pc.z = verts[c].pz;
    n = vcross(vsub(pb, pa), vsub(pc, pa));
    verts[a].nx += n.x;
    verts[a].ny += n.y;
    verts[a].nz += n.z;
    verts[b].nx += n.x;
    verts[b].ny += n.y;
    verts[b].nz += n.z;
    verts[c].nx += n.x;
    verts[c].ny += n.y;
    verts[c].nz += n.z;
}

static void normalize_normals(zmesh_vertex *verts, uint32_t count)
{
    uint32_t i;
    zanim_vec3 up;
    up.x = 0.f;
    up.y = 1.f;
    up.z = 0.f;
    for (i = 0; i < count; i++) {
        zanim_vec3 n;
        zanim_vec3 u;
        n.x = verts[i].nx;
        n.y = verts[i].ny;
        n.z = verts[i].nz;
        u = vnorm(n, up);
        verts[i].nx = u.x;
        verts[i].ny = u.y;
        verts[i].nz = u.z;
    }
}

int zmesh_recompute_normals(zmesh_vertex *verts, uint32_t vert_count,
                            const uint32_t *indices, uint32_t index_count)
{
    uint32_t i;
    if (!verts || vert_count == 0)
        return -1;
    if (!index_span_ok(indices, index_count, vert_count))
        return -1;
    for (i = 0; i < vert_count; i++) {
        verts[i].nx = 0.f;
        verts[i].ny = 0.f;
        verts[i].nz = 0.f;
    }
    for (i = 0; i < index_count; i += 3u)
        accum_tri(verts, indices[i], indices[i + 1u], indices[i + 2u]);
    normalize_normals(verts, vert_count);
    return 0;
}

int zmesh_compute_aabb(const zmesh_vertex *verts, uint32_t count,
                       zanim_vec3 *min_out, zanim_vec3 *max_out)
{
    uint32_t i;
    zanim_vec3 lo;
    zanim_vec3 hi;
    if (!verts || !min_out || !max_out || count == 0)
        return -1;
    lo.x = verts[0].px;
    lo.y = verts[0].py;
    lo.z = verts[0].pz;
    hi = lo;
    if (!vec3_ok(lo))
        return -1;
    for (i = 1; i < count; i++) {
        zanim_vec3 p;
        p.x = verts[i].px;
        p.y = verts[i].py;
        p.z = verts[i].pz;
        if (!vec3_ok(p))
            return -1;
        if (p.x < lo.x)
            lo.x = p.x;
        if (p.y < lo.y)
            lo.y = p.y;
        if (p.z < lo.z)
            lo.z = p.z;
        if (p.x > hi.x)
            hi.x = p.x;
        if (p.y > hi.y)
            hi.y = p.y;
        if (p.z > hi.z)
            hi.z = p.z;
    }
    *min_out = lo;
    *max_out = hi;
    return 0;
}

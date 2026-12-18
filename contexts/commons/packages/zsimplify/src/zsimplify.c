// SPDX-License-Identifier: Apache-2.0
// Purpose: Mesh validation and deterministic checksum.
#include "zsmp_internal.h"
#include <string.h>

bool zs_disjoint(const zs_span *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        uintptr_t a = (uintptr_t)s[i].ptr;
        if (!a || !s[i].count || s[i].count > (UINTPTR_MAX-a)/s[i].width)
            return false;
        uintptr_t end = a + s[i].count*s[i].width;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].ptr;
            if (a < b+s[j].count*s[j].width && b < end) return false;
        }
    }
    return true;
}

bool zs_finite(zsim_point p)
{
    return isfinite(p.xyz[0]) && isfinite(p.xyz[1]) && isfinite(p.xyz[2]);
}

static bool valid(const zsim_mesh *m, zsim_result *r)
{
    if (!m || m->vertices > UINT32_MAX || m->triangles > UINT32_MAX)
        return false;
    zs_span s[] = {
        {m,1,sizeof *m}, {m->points,m->vertices,sizeof *m->points},
        {m->faces,m->triangles,sizeof *m->faces},
        {m->work,m->capacity,sizeof *m->work}, {r,1,sizeof *r},
        {m->locked_vertex_mask,m->vertices,1}
    };
    if (m->capacity < m->vertices || !zs_disjoint(s,m->locked_vertex_mask ? 6 : 5))
        return false;
    for (size_t i = 0; i < m->vertices; ++i)
        if (!zs_finite(m->points[i])) return false;
    return true;
}

bool zsim_simplify(zsim_mesh *m, size_t target, float weight, zsim_result *r)
{
    if (!target || !isfinite(weight) || weight < 0 || !valid(m,r)) return false;
    if (!zs_prepare(m,weight)) return false;
    *r = (zsim_result){0};
    zs_reduce(m,target,r);
    return true;
}

static uint64_t mix(uint64_t h, uint32_t word)
{
    for (int i = 0; i < 4; ++i) {
        h = (h ^ (word & 255u))*UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

uint64_t zsim_digest(const zsim_mesh *m)
{
    static_assert(sizeof(float) == sizeof(uint32_t));
    zsim_result unused;
    if (!valid(m,&unused)) return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037), (uint32_t)m->vertices);
    h = mix(h,(uint32_t)m->triangles);
    for (size_t i = 0; i < m->vertices; ++i) {
        for (int j = 0; j < 3; ++j) {
            uint32_t bits;
            memcpy(&bits,&m->points[i].xyz[j],sizeof bits);
            h = mix(h,bits);
        }
    }
    for (size_t i = 0; i < m->triangles; ++i) {
        for (int j = 0; j < 3; ++j) {
            uint32_t v = m->faces[i].v[j];
            if (v >= m->vertices) return 0;
            h = mix(h,v);
        }
    }
    return h;
}

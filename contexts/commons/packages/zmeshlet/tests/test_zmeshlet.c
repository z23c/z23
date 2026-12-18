/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmeshlet/zmeshlet.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zmsh_frustum box = {.planes = {
    {2,0,0,20}, {-2,0,0,20}, {0,1,0,10}, {0,-1,0,10}, {0,0,1,10}, {0,0,-1,10}
}};
static const struct zmsh_vec3 front = {0,0,5}, back = {0,0,-5};
static const struct zmsh_vec3 quad[] = {{-1,-1,0}, {1,-1,0}, {1,1,0}, {-1,1,0}};
static const uint32_t faces[] = {0,1,2, 0,2,3};
static uint64_t digest = UINT64_C(14695981039346656037);

static void hash_word(uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        digest ^= (uint8_t)(word >> (8*i));
        digest *= UINT64_C(1099511628211);
    }
}

static void hash_float(float f)
{
    uint32_t bits;
    static_assert(sizeof bits == sizeof f);
    memcpy(&bits, &f, sizeof bits);
    hash_word(bits);
}

struct result {
    struct zmsh_meshlet mesh[128];
    uint32_t ids[1024], n, verts, bytes;
    uint8_t local[1024];
};

static struct result build(const struct zmsh_vec3 *p, uint32_t n, const uint32_t *idx,
                           uint32_t size, uint32_t v, uint32_t t)
{
    struct result r = {0};
    assert(zmsh_build_meshlets(p, n, idx, size, v, t, r.mesh, 128, r.ids, 1024,
                               r.local, 1024, &r.n, &r.verts, &r.bytes));
    assert(r.bytes == size);
    return r;
}

static void check_vertices(const struct result *r, const struct zmsh_meshlet *m,
                           const struct zmsh_vec3 *p, uint32_t n)
{
    for (uint32_t i = 0; i < m->vert_count; ++i) {
        uint32_t id = r->ids[m->vert_offset + i];
        assert(id < n);
        for (uint32_t j = 0; j < i; ++j) assert(r->ids[m->vert_offset + j] != id);
        double x = (double)p[id].x - m->bounds_center[0];
        double y = (double)p[id].y - m->bounds_center[1];
        double z = (double)p[id].z - m->bounds_center[2];
        assert(sqrt(x*x + y*y + z*z) <= m->bounds_radius);
        hash_word(id);
    }
    hash_float(m->bounds_radius);
    hash_float(m->cone_cutoff);
    for (unsigned j = 0; j < 3; ++j) {
        hash_float(m->bounds_center[j]);
        hash_float(m->cone_axis[j]);
    }
}

static void grid(void)
{
    struct zmsh_vec3 p[121];
    uint32_t idx[600], size = 0;
    for (unsigned i = 0; i < 121; ++i)
        p[i] = (struct zmsh_vec3){i % 11, i / 11, 0};
    for (unsigned i = 0; i < 110; ++i) {
        if (i % 11 == 10) continue;
        const uint32_t cell[] = {i,i+1,i+12, i,i+12,i+11};
        for (unsigned j = 0; j < 6; ++j) idx[size++] = cell[j];
    }
    struct result r = build(p, 121, idx, size, 64, 124);
    assert(r.n > 1);
    uint32_t bytes = 0, verts = 0;
    for (uint32_t i = 0; i < r.n; ++i) {
        const struct zmsh_meshlet *m = &r.mesh[i];
        assert(m->vert_count <= 64 && m->tri_count <= 124);
        assert(m->vert_offset == verts && m->tri_offset == bytes);
        check_vertices(&r, m, p, 121);
        for (uint32_t j = 0; j < 3*m->tri_count; ++j) {
            uint8_t k = r.local[bytes];
            assert(k < m->vert_count);
            assert(r.ids[verts + k] == idx[bytes]);
            hash_word(k);
            ++bytes;
        }
        verts += m->vert_count;
    }
    assert(bytes == size && verts == r.verts);
}

static void limits(void)
{
    uint32_t idx[375];
    for (unsigned i = 0; i < 375; ++i) idx[i] = i % 3;
    struct result r = build(quad, 4, idx, 375, 64, 124);
    assert(r.n == 2 && r.mesh[0].tri_count == 124 && r.mesh[1].tri_count == 1);
    assert(r.verts == 6 && r.mesh[1].tri_offset == 372);
    const uint32_t repeated[] = {0,1,2, 3,3,3};
    r = build(quad, 4, repeated, 6, 4, 2);
    assert(r.n == 1 && r.verts == 4 && r.mesh[0].cone_cutoff >= 1);
    r = build(quad, 4, faces, 6, 3, 2);
    assert(r.n == 2 && r.verts == 6);
}

static bool seen(const struct zmsh_meshlet *m, struct zmsh_vec3 camera)
{
    bool result;
    assert(zmsh_cull_meshlet(m, &box, camera, &result));
    return result;
}

static void culling(void)
{
    struct result r = build(quad, 4, faces, 6, 64, 124);
    struct zmsh_meshlet m = r.mesh[0];
    assert(m.cone_cutoff < 1 && m.cone_axis[2] == 1);
    assert(seen(&m, front) && !seen(&m, back));
    assert(seen(&m, (struct zmsh_vec3){0}));
    assert(fabs(m.bounds_radius - sqrt(2)) < 1e-6);
    m.bounds_radius = 1;
    for (unsigned i = 0; i < 6; ++i) {
        float sign = i % 2 ? 1 : -1;
        m.bounds_center[i/2] = sign*11;
        assert(seen(&m, (struct zmsh_vec3){0,0,20}));
        m.bounds_center[i/2] = sign*12;
        assert(!seen(&m, (struct zmsh_vec3){0,0,20}));
        m.bounds_center[i/2] = 0;
    }
    m.cone_axis[2] = 2;
    m.cone_cutoff = 0.75f;
    assert(!seen(&m, (struct zmsh_vec3){2,0,-1}));
    const struct zmsh_vec3 cube[] = {
        {-1,-1,-1},{1,-1,-1},{1,1,-1},{-1,1,-1},
        {-1,-1,1},{1,-1,1},{1,1,1},{-1,1,1}
    };
    const uint32_t idx[] = {0,2,1,0,3,2,4,5,6,4,6,7,0,1,5,0,5,4,
                            1,2,6,1,6,5,2,3,7,2,7,6,3,0,4,3,4,7};
    r = build(cube, 8, idx, 36, 64, 124);
    assert(r.n == 1 && r.mesh[0].cone_cutoff >= 1);
    assert(seen(r.mesh, front) && seen(r.mesh, back));
    check_vertices(&r, r.mesh, cube, 8);
}

static void lod(void)
{
    struct result r = build(quad, 4, faces, 6, 64, 124);
    struct zmsh_meshlet m[] = {r.mesh[0], r.mesh[0], r.mesh[0]};
    m[0].lod_error = 2;
    m[0].lod_level = 1;
    for (unsigned i = 1; i < 3; ++i) {
        m[i].parent_error = 2;
        m[i].tri_count = 1;
        m[i].tri_offset = 3*i + 3;
        m[i].vert_offset = 4*i;
    }
    struct zmsh_indirect_cmd cmd[3];
    uint32_t n;
    for (int z = 30; z >= 0; --z) {
        struct zmsh_vec3 camera = {0,0,z};
        assert(zmsh_select_lod_cut(m, 3, camera, 10, 1, &box, cmd, 3, &n));
        assert(n == (z >= 20 ? 1u : 2u));
        for (unsigned j = 0; j < n; ++j) {
            unsigned i = z >= 20 ? 0 : j + 1;
            assert(cmd[j].first_instance == i && cmd[j].instance_count == 1);
            assert(cmd[j].index_count == 3*m[i].tri_count);
            assert(cmd[j].first_index == m[i].tri_offset);
            assert(cmd[j].base_vertex == m[i].vert_offset);
            hash_word(cmd[j].first_index);
            hash_word(cmd[j].base_vertex);
            hash_word(cmd[j].first_instance);
        }
    }
    assert(!zmsh_select_lod_cut(m, 3, front, 10, 1, &box, cmd, 1, &n));
    assert(!n && !cmd[0].index_count && !cmd[0].first_instance);
    assert(zmsh_select_lod_cut(m, 3, back, 10, 1, &box, cmd, 3, &n) && !n);
    m[1].bounds_center[0] = 13;
    assert(zmsh_select_lod_cut(m, 3, front, 10, 1, &box, cmd, 3, &n));
    assert(n == 1 && cmd[0].first_instance == 2);
}

#include "test_zmeshlet_geom.h"

static void reject(const struct zmsh_vec3 *p, const uint32_t *idx, uint32_t size,
                   uint32_t v, uint32_t t, uint32_t mc, uint32_t vc, uint32_t bc)
{
    struct result r = {.n = 1, .verts = 1, .bytes = 1};
    assert(!zmsh_build_meshlets(p, 4, idx, size, v, t, r.mesh, mc, r.ids, vc,
                                r.local, bc, &r.n, &r.verts, &r.bytes));
    assert(!r.n && !r.verts && !r.bytes);
    assert(!r.mesh[0].tri_count && !r.ids[1] && !r.local[2]);
}

static void bad_build(void)
{
    const uint32_t bad[] = {0,1,4};
    struct zmsh_vec3 p[4] = {{NAN,0,0}};
    reject(p, faces, 6, 4, 2, 2, 6, 6);
    p[0] = (struct zmsh_vec3){FLT_MAX,FLT_MAX,0};
    p[1] = (struct zmsh_vec3){-FLT_MAX,-FLT_MAX,0};
    reject(p, faces, 6, 4, 2, 2, 6, 6);
    reject(quad, bad, 3, 4, 2, 2, 6, 6);
    reject(quad, faces, 5, 4, 2, 2, 6, 6);
    reject(quad, faces, 6, 2, 2, 2, 6, 6);
    reject(quad, faces, 6, 65, 2, 2, 6, 6);
    reject(quad, faces, 6, 4, 125, 2, 6, 6);
    reject(quad, faces, 6, 4, 0, 2, 6, 6);
    reject(quad, faces, 6, 4, 1, 1, 6, 6);
    reject(quad, faces, 6, 4, 1, 2, 5, 6);
    reject(quad, faces, 6, 4, 1, 2, 6, 5);
    reject(quad, faces, UINT32_MAX, 4, 1, 2, 6, 6);
    reject(nullptr, faces, 6, 4, 1, 2, 6, 6);
}

static void bad_view(void)
{
    struct result r = build(quad, 4, faces, 6, 4, 2);
    struct zmsh_meshlet m = r.mesh[0];
    struct zmsh_frustum f = box;
    f.planes[5][3] = NAN;
    bool v = true;
    assert(!zmsh_cull_meshlet(&m, &f, front, &v) && !v);
    assert(!zmsh_cull_meshlet(&m, &box, (struct zmsh_vec3){INFINITY,0,0}, &v));
    m.bounds_radius = -1;
    assert(!zmsh_cull_meshlet(&m, &box, front, &v));
    m = r.mesh[0];
    struct zmsh_indirect_cmd cmd;
    uint32_t n = 1;
    assert(!zmsh_select_lod_cut(&m, 1, front, NAN, 1, &box, &cmd, 1, &n) && !n);
    assert(!zmsh_select_lod_cut(&m, 1, front, 1, -1, &box, &cmd, 1, &n));
    m.parent_error = NAN;
    assert(!zmsh_select_lod_cut(&m, 1, front, 1, 1, &box, &cmd, 1, &n));
    m = r.mesh[0];
    m.tri_offset = UINT32_MAX;
    assert(!zmsh_select_lod_cut(&m, 1, front, 1, 1, &box, &cmd, 1, &n));
    m = r.mesh[0];
    m.vert_offset = UINT32_MAX;
    assert(!zmsh_select_lod_cut(&m, 1, front, 1, 1, &box, &cmd, 1, &n));
}

int main(void)
{
    grid();
    limits();
    culling();
    lod();
    bad_build();
    bad_view();
    printf("zmeshlet FNV-1a-64 %016" PRIx64 "\n", digest);
    geometry();
    return 0;
}

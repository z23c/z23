/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdecal/zdecal.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zdc_projector box = {
    .right = {1,0,0}, .up = {0,1,0}, .forward = {0,0,-1},
    .half_extents = {1,1,0.5f}, .min_normal_dot = 0.5f
};
static const struct zdc_tri quad[] = {
    {{{-4,-4,0}, {4,-4,0}, {4,4,0}}},
    {{{-4,-4,0}, {4,4,0}, {-4,4,0}}}
};

static uint64_t digest = UINT64_C(14695981039346656037);

static void hash_word(uint32_t word)
{
    for (int i = 0; i < 4; ++i) {
        digest ^= word & 255u;
        digest *= UINT64_C(1099511628211);
        word >>= 8;
    }
}

static void hash_float(float value)
{
    static_assert(sizeof(float) == sizeof(uint32_t));
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    hash_word(bits);
}

static void hash_vertex(struct zdc_vert v)
{
    hash_float(v.pos.x);
    hash_float(v.pos.y);
    hash_float(v.pos.z);
    hash_float(v.normal.x);
    hash_float(v.normal.y);
    hash_float(v.normal.z);
    hash_float(v.u);
    hash_float(v.v);
}

static void footprint(void)
{
    struct zdc_vert v[42];
    uint32_t count;
    assert(zdc_project_mesh(&box, quad, 2, v, 42, &count));
    assert(count == 6);
    float area = 0;
    for (uint32_t i = 0; i < count; i += 3) {
        struct zdc_vec3 a = v[i].pos, b = v[i+1].pos, c = v[i+2].pos;
        float twice = (b.x-a.x)*(c.y-a.y) - (b.y-a.y)*(c.x-a.x);
        assert(twice > 0);
        area += twice / 2;
    }
    assert(area == 4);
    for (uint32_t i = 0; i < count; ++i) {
        struct zdc_vec3 q = v[i].pos;
        assert(fabsf(q.x) <= 1 && fabsf(q.y) <= 1 && q.z == 0);
        assert(v[i].u == (q.x+1)/2 && v[i].v == (q.y+1)/2);
        assert(v[i].normal.z == 1);
        hash_vertex(v[i]);
    }
}

static void depth(void)
{
    const struct zdc_tri slope = {{{-1,-1,-1}, {1,-1,1}, {0,1,0}}};
    struct zdc_vert v[21];
    uint32_t count;
    assert(zdc_project_mesh(&box, &slope, 1, v, 21, &count));
    assert(count == 9);
    bool low = false, high = false;
    for (uint32_t i = 0; i < count; ++i) {
        struct zdc_vec3 q = v[i].pos;
        assert(fabsf(q.z) <= 0.5f && q.x == q.z);
        assert(v[i].u >= 0 && v[i].u <= 1 && v[i].v >= 0 && v[i].v <= 1);
        low |= q.z == -0.5f;
        high |= q.z == 0.5f;
        hash_vertex(v[i]);
    }
    assert(low && high);
}

static void rotated(void)
{
    struct zdc_projector p = {
        .center = {3,4,5}, .right = {0,1,0}, .up = {0,0,1}, .forward = {-1,0,0},
        .half_extents = {2,1,0.5f}, .min_normal_dot = 1, .normal_bias = 0.125f
    };
    const struct zdc_tri face = {{{3,2,4}, {3,6,4}, {3,2,6}}};
    struct zdc_vert v[3];
    uint32_t count;
    assert(zdc_project_mesh(&p, &face, 1, v, 3, &count) && count == 3);
    for (uint32_t i = 0; i < count; ++i) {
        assert(v[i].pos.x == 3.125f && v[i].normal.x == 1);
        assert(v[i].u == (v[i].pos.y-2)/4 && v[i].v == (v[i].pos.z-4)/2);
        hash_vertex(v[i]);
    }
}

static void culled(void)
{
    const struct zdc_tri faces[] = {
        {{{-1,-1,0}, {-1,1,0}, {1,1,0}}},
        {{{0,-1,0}, {0.1f,-1,1}, {0,1,0}}},
        {{{0,0,2}, {1,0,2}, {0,1,2}}},
        {{{0,0,0}, {0,0,0}, {0,0,0}}}
    };
    uint32_t count = 5;
    struct zdc_vert v[21];
    assert(zdc_project_mesh(&box, faces, 4, v, 21, &count) && !count);
    struct zdc_projector p = box;
    p.min_normal_dot = 0;
    assert(zdc_project_mesh(&p, faces+1, 1, v, 21, &count) && count > 0);
}

static void rejected(struct zdc_projector p, const struct zdc_tri *tris)
{
    uint32_t count = 9;
    struct zdc_vert v[6];
    for (int i = 0; i < 6; ++i)
        v[i].u = 1;
    assert(!zdc_project_mesh(&p, tris, 2, v, 6, &count));
    assert(!count);
    for (int i = 0; i < 6; ++i) {
        assert(!v[i].pos.x && !v[i].pos.y && !v[i].pos.z);
        assert(!v[i].normal.x && !v[i].normal.y && !v[i].normal.z);
        assert(!v[i].u && !v[i].v);
    }
}

static void errors(void)
{
    struct zdc_projector p = box;
    p.up = p.right;
    rejected(p, quad);
    p = box;
    p.forward.z = -2;
    rejected(p, quad);
    p = box;
    p.half_extents[2] = 0;
    rejected(p, quad);
    p = box;
    p.center.y = NAN;
    rejected(p, quad);
    p = box;
    p.normal_bias = INFINITY;
    rejected(p, quad);
    p = box;
    p.min_normal_dot = NAN;
    rejected(p, quad);
    p.min_normal_dot = 1.1f;
    rejected(p, quad);
    struct zdc_tri bad[] = {quad[0], quad[1]};
    bad[1].v[2].x = NAN;
    rejected(box, bad);
    rejected(box, NULL);
    struct zdc_vert v[3];
    uint32_t count = 8;
    assert(!zdc_project_mesh(&box, quad, 2, v, 3, &count));
    assert(!count && !v[0].normal.z && !v[2].pos.x);
    assert(!zdc_project_mesh(NULL, quad, 2, v, 3, &count));
    assert(!zdc_project_mesh(&box, quad, 2, NULL, 3, &count));
    assert(!zdc_project_mesh(&box, quad, 2, v, 3, NULL));
}

static void ring(void)
{
    struct zdc_pool pool;
    struct zdc_instance items[2];
    uint32_t id, count;
    assert(zdc_pool_init(&pool, items, 2));
    assert(zdc_pool_spawn(&pool, 5, &box, 8, 2, &id) && id == 1);
    assert(zdc_pool_spawn(&pool, 6, &box, 8, 0, &id) && id == 2);
    assert(zdc_pool_step(&pool, 1, &count) && count == 2);
    assert(zdc_pool_spawn(&pool, 7, &box, 4, 2, &id) && id == 3);
    assert(items[0].decal_id == id && items[0].material_id == 7 && items[0].age_s == 0);
    assert(items[1].decal_id == 2 && items[1].age_s == 1);
    hash_word(id);
    const float expected[] = {1, 1, 1, 0.5f, 0};
    for (int i = 0; i <= 4; ++i) {
        assert(zdc_pool_step(&pool, i ? 1 : 0, &count));
        float opacity = zdc_instance_opacity(items);
        assert(opacity == expected[i]);
        hash_float(opacity);
        hash_word(count);
    }
    assert(!items[0].active && count == 1 && zdc_instance_opacity(items+1) == 1);
    assert(zdc_pool_step(&pool, FLT_MAX, &count) && count == 0);
    pool.next_id = UINT32_MAX;
    assert(zdc_pool_spawn(&pool, 1, &box, 1, 1, &id));
    assert(id == UINT32_MAX && pool.next_id == 1);
}

static void pool_errors(void)
{
    struct zdc_pool pool;
    struct zdc_instance item;
    uint32_t id = 9, count = 9;
    assert(!zdc_pool_init(&pool, &item, 0) && !pool.items);
    assert(zdc_pool_init(&pool, &item, 1));
    assert(!zdc_pool_spawn(&pool, 1, &box, 0, 0, &id) && !id);
    assert(!zdc_pool_spawn(&pool, 1, &box, 1, 2, &id));
    assert(!zdc_pool_spawn(&pool, 1, &box, 1, NAN, &id));
    assert(!zdc_pool_spawn(&pool, 1, NULL, 1, 0, &id));
    assert(zdc_pool_spawn(&pool, 1, &box, 1, 0, &id) && id == 1);
    assert(!zdc_pool_step(&pool, NAN, &count) && !count);
    assert(!zdc_pool_step(&pool, -1, &count));
    assert(item.active && !item.age_s);
    assert(zdc_instance_opacity(NULL) == 0);
}

int main(void)
{
    footprint();
    depth();
    rotated();
    culled();
    errors();
    ring();
    pool_errors();
    assert(digest == UINT64_C(0xc8f88e4674364573));
    printf("zdecal FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}

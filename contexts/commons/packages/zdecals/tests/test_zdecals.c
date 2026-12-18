/* SPDX-License-Identifier: Apache-2.0 */
#include "zdecals/zdecals.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zdec_decal mark = {
    .half = {1,1,0.5f}, .rot.w = 1, .cos_max_angle = 0.25f,
    .depth_fade = 0.5f, .lifetime = 100, .fade_out = 20, .clusters = 1
};
static const zdec_vec up = {0,0,1};
static const zdec_vec floor_tri[] = {{-5,-5,0}, {5,-5,0}, {0,5,0}};

static void projection(void)
{
    zdec_hit h;
    assert(zdec_project(&mark, mark.center, up, 0, &h));
    assert(h.u == 0.5 && h.v == 0.5 && h.weight == 1);
    assert(zdec_project(&mark, mark.center, (zdec_vec){1,0,0}, 0, &h));
    assert(h.weight == 0);
    assert(zdec_project(&mark, mark.center, (zdec_vec){1,0,1}, 0, &h));
    assert(h.weight > 0 && h.weight < 1);
    assert(zdec_project(&mark, (zdec_vec){1,-1,0.375f}, up, 90, &h));
    assert(h.u == 1 && h.v == 0 && h.weight == 0.25);
    assert(zdec_project(&mark, mark.center, up, 100, &h));
    assert(h.weight == 0);
    assert(!zdec_project(&mark, (zdec_vec){1.01f,0,0}, up, 0, &h));
    assert(h.weight == 0);
}

static void rotated(void)
{
    zdec_decal d = mark;
    d.center = (zdec_vec){1,2,3};
    d.rot = (zdec_quat){0.5f,0.5f,0.5f,0.5f};
    zdec_hit h;
    assert(zdec_project(&d, (zdec_vec){1,3,2}, (zdec_vec){2,0,0}, 0, &h));
    assert(h.u == 1 && h.v == 0 && h.weight == 1);
    assert(zdec_project(&d, d.center, up, 0, &h) && h.weight == 0);
    const zdec_vec tri[] = {{1,-3,-2}, {1,7,-2}, {1,2,8}};
    zdec_polygon poly;
    assert(zdec_clip(&d, tri, 0.125f, 0, &poly));
    assert(poly.count == 4);
    for (size_t i = 0; i < poly.count; ++i)
        assert(poly.vertices[i].position[0] == 1.125);
}

static void area(zdec_quat rot)
{
    zdec_decal d = mark;
    d.rot = rot;
    zdec_polygon poly;
    assert(zdec_clip(&d, floor_tri, 0.001f, 0, &poly));
    assert(poly.count == 4);
    double twice = 0;
    for (size_t i = 0; i < poly.count; ++i) {
        const zdec_vertex *v = &poly.vertices[i];
        const double *a = v->position, *b = poly.vertices[(i+1)%poly.count].position;
        twice += a[0]*b[1] - b[0]*a[1];
        assert(fabs(v->local[0]) <= 1 && fabs(v->local[1]) <= 1);
        assert(v->local[2] == 0 && a[2] == 0.001f);
        assert(v->hit.u >= 0 && v->hit.u <= 1);
        assert(v->hit.v >= 0 && v->hit.v <= 1);
        assert(v->hit.weight == 1);
    }
    assert(fabs(0.5*twice - 4) <= 1e-5);
}

static void depth(void)
{
    zdec_vec tri[] = {{-5,-5,-5}, {5,-5,5}, {0,5,0}};
    zdec_polygon poly;
    assert(zdec_clip(&mark, tri, 0, 0, &poly));
    assert(poly.count == 4);
    for (size_t i = 0; i < poly.count; ++i) {
        const zdec_vertex *v = &poly.vertices[i];
        assert(fabs(v->local[2]) == 0.5 && v->local[0] == v->local[2]);
        assert(v->hit.weight == 0);
    }
    for (int i = 0; i < 3; ++i) tri[i].z = 1;
    assert(!zdec_clip(&mark, tri, 0, 0, &poly));
    assert(poly.count == 0);
    tri[0] = tri[1];
    assert(!zdec_clip(&mark, tri, 0, 0, &poly));
}

static void eviction(void)
{
    zdec_pool pool;
    zdec_slot slots[8];
    assert(zdec_init(&pool, slots, 8));
    zdec_decal pin = {.rot.w = 1, .half = {1,1,1}, .pinned = true};
    assert(zdec_spawn(&pool, &pin));
    for (int i = 1; i < 58; ++i) assert(zdec_spawn(&pool, &mark));
    assert(pool.count == 8 && slots[0].spawn_seq == 1);
    size_t ids[8];
    zdec_view view = {.clusters = 1};
    assert(zdec_visible(&pool, &view, ids, 8) == 8);
    for (size_t i = 1; i < 8; ++i) assert(slots[ids[i]].spawn_seq == 51+i);
    assert(zdec_tick(&pool, 99) && pool.count == 8);
    assert(zdec_tick(&pool, 100) && pool.count == 1);
    assert(!zdec_tick(&pool, 99));
    for (int i = 1; i < 8; ++i) assert(zdec_spawn(&pool, &pin));
    uint64_t digest = zdec_digest(&pool);
    assert(!zdec_spawn(&pool, &mark));
    assert(zdec_digest(&pool) == digest);
}

static void gap(void)
{
    zdec_pool pool;
    zdec_slot slots[3];
    assert(zdec_init(&pool, slots, 3));
    zdec_decal d = mark;
    d.lifetime = d.fade_out = 0;
    assert(zdec_spawn(&pool, &d));
    assert(zdec_spawn(&pool, &mark));
    assert(zdec_spawn(&pool, &d));
    assert(zdec_tick(&pool, 100));
    assert(zdec_spawn(&pool, &d));
    assert(zdec_spawn(&pool, &d));
    assert(slots[0].spawn_seq == 5 && slots[1].spawn_seq == 4 && slots[2].spawn_seq == 3);
}

static void visibility(void)
{
    zdec_pool pool;
    zdec_slot slots[6];
    size_t ids[6];
    assert(zdec_init(&pool, slots, 6));
    zdec_view v = {.clusters = 1, .count = 1, .planes = {{{1,0,0}, 0}}};
    zdec_decal d = mark;
    d.layer = 1;
    assert(zdec_spawn(&pool, &d));
    d.layer = 0;
    d.material_id = 3;
    assert(zdec_spawn(&pool, &d));
    d.material_id = 1;
    d.center.x = -2;
    d.half.y = 2;
    assert(zdec_spawn(&pool, &d));
    d.rot = (zdec_quat){0,0,0.70710678f,0.70710678f};
    assert(zdec_spawn(&pool, &d));
    assert(zdec_spawn(&pool, &d));
    d.clusters = 2;
    assert(zdec_spawn(&pool, &d));
    assert(zdec_visible(&pool, &v, ids, 6) == 4);
    assert(ids[0] == 3 && ids[1] == 4 && ids[2] == 1 && ids[3] == 0);
    assert(zdec_visible(&pool, &v, ids, 5) == SIZE_MAX);
    v.planes[0].offset = NAN;
    assert(zdec_visible(&pool, &v, ids, 6) == SIZE_MAX);
}

static void invalid(void)
{
    zdec_hit hit;
    zdec_decal d = mark;
    d.rot.w = 0;
    assert(!zdec_valid(&d));
    d.rot.w = NAN;
    assert(!zdec_valid(&d));
    d = mark;
    d.half.x = 0;
    assert(!zdec_valid(&d));
    d.half.x = -1;
    assert(!zdec_valid(&d));
    zdec_vec bad = {0,NAN,0};
    assert(!zdec_project(&mark, bad, up, 0, &hit));
    assert(!zdec_project(&mark, mark.center, bad, 0, &hit));
    assert(!zdec_project(&mark, mark.center, mark.center, 0, &hit));
    zdec_polygon poly;
    zdec_vec tri[] = {bad, up, mark.center};
    assert(!zdec_clip(&mark, tri, 0, 0, &poly));
    assert(!zdec_clip(&mark, floor_tri, NAN, 0, &poly));
}

int main(void)
{
    projection();
    rotated();
    area(mark.rot);
    area((zdec_quat){0,0,0.38268343f,0.92387953f});
    depth();
    eviction();
    gap();
    visibility();
    invalid();
    zdec_slot slots[4];
    zdec_pool pool;
    assert(zdec_init(&pool, slots, 4));
    assert(zdec_spawn(&pool, &mark));
    assert(zdec_tick(&pool, 90));
    assert(zdec_digest(&pool) == UINT64_C(0x81461057be63dd09));
    printf("zdec_digest=%016" PRIx64 "\n", zdec_digest(&pool));
    return 0;
}

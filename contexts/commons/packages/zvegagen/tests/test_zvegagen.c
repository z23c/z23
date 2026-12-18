/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvegagen/zvegagen.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { W = 30, D = 12, STRIDE = 80, ROWS = 40, CAP = 400 };

static float g_h[W * D], g_ny[W * D], g_m[W * D];
static uint16_t g_biome[W * D];
static uint32_t g_head[STRIDE * ROWS], g_next[CAP];
static struct zvg_instance g_a[CAP], g_b[CAP];

static double dist2(const struct zvg_instance *a, const struct zvg_instance *b)
{
    double dx = (double)a->x - (double)b->x;
    double dz = (double)a->z - (double)b->z;
    return dx * dx + dz * dz;
}

static void paint(void)
{
    uint32_t z, x;
    for (z = 0; z < D; z++) {
        for (x = 0; x < W; x++) {
            uint32_t i = z * W + x;
            g_m[i] = 0.55f;
            g_h[i] = 8.f;
            g_ny[i] = 0.99f;
            g_biome[i] = 1u;
            if (x < 6u) {
                g_h[i] = -4.f;
                g_ny[i] = 1.f;
            } else if (x < 10u) {
                g_h[i] = 14.f;
                g_ny[i] = 0.2f;
            } else if (x >= 22u) {
                g_biome[i] = 2u;
            }
        }
    }
}

static void species_of(struct zvg_species *s, uint8_t kind, float clearance,
                       uint32_t mask)
{
    memset(s, 0, sizeof *s);
    s->kind = kind;
    s->alt_min = kind == ZVG_KIND_TREE ? -50.f : 0.f;
    s->alt_max = 40.f;
    s->slope_max_deg = 45.f;
    s->moisture_lo = 0.2f;
    s->moisture_hi = 0.9f;
    s->moisture_weight = 1.f;
    s->biome_mask = mask;
    s->clearance = clearance;
    s->scale_min = 0.8f;
    s->scale_max = 1.4f;
    s->yaw_amp = 0.4f;
    s->tilt_amp = 0.15f;
    s->stiffness = kind == ZVG_KIND_GRASS ? 0.05f : 0.85f;
    s->lod_fade = 48.f;
    s->density = 1.f;
}

static void bind(struct zvg_request *req, struct zvg_species *sp, uint64_t seed)
{
    memset(req, 0, sizeof *req);
    req->seed = seed;
    req->species = sp;
    req->species_count = 3u;
    req->tile.width = W;
    req->tile.depth = D;
    req->tile.spacing = 1.f;
    req->tile.sea_level = 0.f;
    req->tile.height = g_h;
    req->tile.normal_y = g_ny;
    req->tile.moisture = g_m;
    req->tile.biome = g_biome;
    req->grid.head = g_head;
    req->grid.next = g_next;
    req->grid.stride = STRIDE;
    req->grid.rows = ROWS;
    req->grid.slot_cap = CAP;
}

static void check_place(const struct zvg_instance *v, uint32_t n)
{
    uint32_t i, j, trees = 0, grass = 0;
    for (i = 0; i < n; i++) {
        int col = (int)v[i].x;
        if (v[i].kind == ZVG_KIND_TREE) {
            assert(col >= 10 && col <= 21);
            assert(v[i].y >= 0.f);
            trees++;
        }
        if (v[i].kind == ZVG_KIND_GRASS) {
            assert(col >= 22);
            grass++;
        }
    }
    assert(trees >= 8u);
    assert(grass >= 4u);
    for (i = 0; i < n; i++) {
        if (v[i].kind != ZVG_KIND_TREE) continue;
        for (j = 0; j < n; j++) {
            if (i == j) continue;
            if (v[j].kind != ZVG_KIND_TREE && v[j].kind != ZVG_KIND_GRASS)
                continue;
            assert(dist2(&v[i], &v[j]) >= 4.0);
        }
    }
}

static uint64_t meadow(struct zvg_instance *out, struct zvg_report *rep, uint64_t seed)
{
    struct zvg_species sp[3];
    struct zvg_request req;
    paint();
    species_of(&sp[0], ZVG_KIND_GRASS, 0.5f, (1u << 1) | (1u << 2));
    species_of(&sp[1], ZVG_KIND_SHRUB, 1.5f, 1u << 1);
    species_of(&sp[2], ZVG_KIND_TREE, 2.f, 1u << 1);
    bind(&req, sp, seed);
    assert(zvg_scatter(&req, out, CAP, rep) == ZVG_OK);
    assert(rep->count > 0u && rep->count <= CAP);
    assert(rep->by_kind[ZVG_KIND_TREE] + rep->by_kind[ZVG_KIND_SHRUB] +
               rep->by_kind[ZVG_KIND_GRASS] ==
           rep->count);
    check_place(out, rep->count);
    return rep->digest;
}

static void test_seed(void)
{
    struct zvg_report a, b;
    uint64_t da = meadow(g_a, &a, 42u);
    uint32_t n = a.count;
    uint64_t db = meadow(g_b, &b, 42u);
    assert(n == b.count);
    assert(memcmp(g_a, g_b, n * sizeof g_a[0]) == 0);
    assert(da == db && da == a.digest);
    db = meadow(g_b, &b, 99u);
    assert(db != da);
    assert(memcmp(g_a, g_b, n * sizeof g_a[0]) != 0);
}

static void test_wind_extreme(struct zvg_instance grass, struct zvg_wind wind)
{
    struct zvg_bend z = {1.f, 2.f, 3.f};
    wind.gust = NAN;
    assert(zvg_wind_bend(&grass, &wind, &z) == ZVG_ERR_NAN);
    assert(zvg_wind_bend(NULL, &wind, &z) == ZVG_ERR_NULL);
    grass.stiffness = 0.f;
    grass.scale = 1.e20f;
    wind.gust = 1.e20f;
    assert(zvg_wind_bend(&grass, &wind, &z) == ZVG_ERR_OVERFLOW);
    assert(z.x == 1.f && z.y == 2.f && z.z == 3.f);
    wind.gust = 1.e15f;
    wind.dir_x = 1.e-5f;
    assert(zvg_wind_bend(&grass, &wind, &z) == ZVG_OK);
    assert(isfinite(z.x) && z.x > 1.e34f && z.y == 0.f && z.z == 0.f);
    wind.dir_x = 1.e20f;
    wind.gust = 2.f;
    grass.scale = 1.f;
    assert(zvg_wind_bend(&grass, &wind, &z) == ZVG_OK);
    assert(isfinite(z.x) && z.x > 0.f && z.y == 0.f && z.z == 0.f);
}

static void test_wind(void)
{
    struct zvg_instance grass;
    struct zvg_wind wind;
    struct zvg_bend z, a, b, side, stiff;
    memset(&grass, 0, sizeof grass);
    grass.scale = 1.f;
    grass.stiffness = 0.f;
    grass.kind = ZVG_KIND_GRASS;
    memset(&wind, 0, sizeof wind);
    wind.dir_x = 1.f;
    assert(zvg_wind_bend(&grass, &wind, &z) == ZVG_OK);
    assert(z.x == 0.f && z.y == 0.f && z.z == 0.f);
    wind.gust = 2.f;
    assert(zvg_wind_bend(&grass, &wind, &a) == ZVG_OK);
    wind.gust = 4.f;
    assert(zvg_wind_bend(&grass, &wind, &b) == ZVG_OK);
    assert(a.x > 0.f && a.y == 0.f && a.z == 0.f);
    assert(b.x == a.x * 2.f);
    wind.dir_x = 0.f;
    wind.dir_z = 3.f;
    wind.gust = 2.f;
    assert(zvg_wind_bend(&grass, &wind, &side) == ZVG_OK);
    assert(side.z > 0.f && side.x == 0.f);
    wind.dir_x = 0.f;
    wind.dir_z = 0.f;
    wind.gust = 5.f;
    assert(zvg_wind_bend(&grass, &wind, &z) == ZVG_OK);
    assert(z.x == 0.f && z.z == 0.f);
    grass.stiffness = 0.75f;
    wind.dir_x = 1.f;
    wind.dir_z = 0.f;
    wind.gust = 2.f;
    assert(zvg_wind_bend(&grass, &wind, &stiff) == ZVG_OK);
    assert(stiff.x > 0.f && stiff.x < a.x);
    test_wind_extreme(grass, wind);
}

static void tiny(struct zvg_request *req, struct zvg_species *sp,
                 float *h, float *ny, float *m, uint16_t *biome)
{
    species_of(sp, ZVG_KIND_TREE, 2.f, 1u << 1);
    sp->alt_min = 0.f;
    memset(req, 0, sizeof *req);
    req->seed = 7u;
    req->species = sp;
    req->species_count = 1u;
    req->tile.width = 1u;
    req->tile.depth = 1u;
    req->tile.spacing = 1.f;
    req->tile.height = h;
    req->tile.normal_y = ny;
    req->tile.moisture = m;
    req->tile.biome = biome;
    req->grid.head = g_head;
    req->grid.next = g_next;
    req->grid.stride = STRIDE;
    req->grid.rows = ROWS;
    req->grid.slot_cap = CAP;
    *h = 3.f;
    *ny = 1.f;
    *m = 0.5f;
    *biome = 1u;
}

static void test_alias(void)
{
    union {
        struct zvg_report report;
        struct zvg_species species;
        struct zvg_request request;
        uint32_t scratch[STRIDE * ROWS];
        float height;
    } shared;
    struct zvg_request req;
    struct zvg_species sp;
    struct zvg_report rep = {.count = 123u};
    float h, ny, m;
    uint16_t biome;
    unsigned char before[sizeof shared];
    tiny(&req, &shared.species, &h, &ny, &m, &biome);
    memcpy(before, &shared.species, sizeof shared.species);
    assert(zvg_scatter(&req, g_a, 1u, &shared.report) == ZVG_ERR_ALIAS);
    assert(zvg_scatter(&req, NULL, 0u, &shared.report) == ZVG_ERR_ALIAS);
    assert(memcmp(before, &shared.species, sizeof shared.species) == 0);
    tiny(&req, &sp, &shared.height, &ny, &m, &biome);
    req.grid.head = shared.scratch;
    assert(zvg_scatter(&req, g_a, 1u, &rep) == ZVG_ERR_ALIAS);
    assert(shared.height == 3.f && rep.count == 123u);
    req.grid.head = g_head;
    req.grid.next = shared.scratch;
    assert(zvg_scatter(&req, g_a, 1u, &rep) == ZVG_ERR_ALIAS);
    assert(shared.height == 3.f && rep.count == 123u);
    req.grid.next = g_head;
    assert(zvg_scatter(&req, g_a, 1u, &rep) == ZVG_ERR_ALIAS);
    req.grid.next = shared.scratch;
    req.tile.height = &h;
    assert(zvg_scatter(&req, g_a, 1u, &shared.report) == ZVG_ERR_ALIAS);
    tiny(&shared.request, &sp, &h, &ny, &m, &biome);
    shared.request.species_count = 0u;
    memcpy(before, &shared.request, sizeof shared.request);
    assert(zvg_scatter(&shared.request, NULL, 0u, &shared.report) == ZVG_ERR_ALIAS);
    assert(memcmp(before, &shared.request, sizeof shared.request) == 0);
}

static void test_surface(void)
{
    struct zvg_request req;
    struct zvg_species sp;
    struct zvg_report rep;
    float h, ny, m;
    uint16_t biome;
    tiny(&req, &sp, &h, &ny, &m, &biome);
    req.tile.sea_level = 3.f;
    sp.slope_max_deg = 90.f;
    for (sp.kind = 0; sp.kind < ZVG_KIND_COUNT; sp.kind++) {
        h = 2.f;
        ny = 1.f;
        assert(zvg_scatter(&req, g_a, 1u, &rep) == ZVG_OK && rep.count == 0u);
        h = 3.f;
        ny = -1.e-8f;
        assert(zvg_scatter(&req, g_a, 1u, &rep) == ZVG_OK && rep.count == 0u);
        ny = 0.f;
        assert(zvg_scatter(&req, g_a, 1u, &rep) == ZVG_OK && rep.count == 1u);
    }
}

static void test_guards(void)
{
    struct zvg_species sp;
    struct zvg_request req;
    struct zvg_report rep;
    struct zvg_instance slot[4];
    float h, ny, m;
    uint16_t biome;
    uint64_t d0, d1;
    tiny(&req, &sp, &h, &ny, &m, &biome);
    req.species_count = 0u;
    req.species = NULL;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_OK);
    assert(rep.count == 0u);
    d0 = rep.digest;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_OK);
    d1 = rep.digest;
    assert(d0 == d1 && d0 != 0u);
    req.seed = 8u;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_OK);
    assert(rep.digest != d0);
    tiny(&req, &sp, &h, &ny, &m, &biome);
    sp.alt_min = 10.f;
    sp.alt_max = 1.f;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_RANGE);
    sp.alt_min = 0.f;
    sp.alt_max = 20.f;
    sp.slope_max_deg = -1.f;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_RANGE);
    sp.slope_max_deg = 45.f;
    sp.scale_min = 2.f;
    sp.scale_max = 1.f;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_RANGE);
    sp.scale_min = 0.f;
    sp.scale_max = 1.f;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_RANGE);
    sp.scale_min = 1.f;
    h = NAN;
    rep.count = 123u;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_NAN);
    assert(rep.count == 123u);
    h = 3.f;
    req.tile.width = 70000u;
    req.tile.depth = 70000u;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_OVERFLOW);
    assert(zvg_scatter(NULL, slot, 4u, &rep) == ZVG_ERR_NULL);
    tiny(&req, &sp, &h, &ny, &m, &biome);
    req.tile.height = (const float *)slot;
    assert(zvg_scatter(&req, slot, 4u, &rep) == ZVG_ERR_ALIAS);
    assert(zvg_scatter(&(struct zvg_request){
                            .seed = 42u,
                            .species = req.species,
                            .species_count = 0u,
                        },
                        NULL, 0u, &rep) == ZVG_OK);
}

static void test_cap(void)
{
    struct zvg_report rep;
    paint();
    memset(&g_a[3], 0, sizeof g_a[3]);
    g_a[3].x = 1234.f;
    {
        struct zvg_species sp[3];
        struct zvg_request req;
        species_of(&sp[0], ZVG_KIND_GRASS, 0.5f, (1u << 1) | (1u << 2));
        species_of(&sp[1], ZVG_KIND_SHRUB, 1.5f, 1u << 1);
        species_of(&sp[2], ZVG_KIND_TREE, 2.f, 1u << 1);
        bind(&req, sp, 42u);
        assert(zvg_scatter(&req, g_a, 3u, &rep) == ZVG_OK);
    }
    assert(rep.count == 3u);
    assert(g_a[3].x == 1234.f);
    assert(rep.digest != 0u);
}

int main(void)
{
    struct zvg_report rep;
    uint64_t digest = meadow(g_a, &rep, 42u);
    test_seed();
    test_wind();
    test_alias();
    test_surface();
    test_guards();
    test_cap();
    digest ^= meadow(g_a, &rep, 42u);
    assert(digest == 0u);
    printf("%016" PRIx64 "\n", rep.digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_TEST_CASES_RAY_H
#define ZBITGRID_TEST_CASES_RAY_H

#include "brute.h"

enum { ZBT_RAYS = 128 };

/* Both depths must reproduce the dense walk: same voxel, same entry parameter,
   and exactly the step and skip counts the dense path predicts, because a run
   of k voxels inside one empty cell collapses into one skip. Returns the voxel
   steps the two-level walk saved. */
static inline uint32_t zbt_check_ray(const struct zbitgrid *g2, const struct zbitgrid *g3,
                                     const struct zbt_model *m, const struct zbitgrid_ray *ray)
{
    struct zbitgrid_hit dense, h2, h3;
    struct zbt_walk_stats s;
    bool want = zbt_brute_ray(m, ray, &dense, g2, &s);
    assert(zbitgrid_raycast(g2, *ray, &h2) == want);
    assert(zbitgrid_raycast(g3, *ray, &h3) == want);
    for (unsigned a = 0; a < 3; ++a) {
        assert(dense.voxel[a] == h2.voxel[a] && dense.voxel[a] == h3.voxel[a]);
        zbt_mix(dense.voxel[a]);
    }
    assert(h2.t == dense.t && h3.t == dense.t);
    assert(h2.steps + s.voxels_empty_bricks - s.bricks == dense.steps);
    assert(h2.skips == s.bricks);
    assert(h3.steps + s.voxels_empty_bricks - s.cells - s.bricks_open == dense.steps);
    assert(h3.skips == s.cells + s.bricks_open);
    assert(h3.steps <= h2.steps && h2.steps <= dense.steps);
    zbt_mix(want);
    zbt_mix(dense.steps);
    zbt_mix(h2.steps);
    zbt_mix(h3.steps);
    zbt_mix(h3.skips);
    return dense.steps - h2.steps;
}

/* 36 axis rays: six directions from six points of the entry face. */
static inline unsigned zbt_rays_axis(struct zbitgrid_ray *r, uint32_t d)
{
    unsigned n = 0;
    for (unsigned s = 0; s < 6; ++s) {
        unsigned axis = s / 2u;
        for (unsigned k = 0; k < 6; ++k) {
            r[n] = (struct zbitgrid_ray){{d / 2.0, d / 2.0, d / 2.0}, {0.0, 0.0, 0.0}};
            r[n].origin[axis] = (s & 1u) ? d - 0.5 : 0.5;
            r[n].dir[axis] = (s & 1u) ? -1.0 : 1.0;
            r[n].origin[(axis + 1u) % 3u] = 1.5 + 5.0 * k;
            r[n].origin[(axis + 2u) % 3u] = 2.5 + 4.0 * k;
            ++n;
        }
    }
    return n;
}

/* 12 face diagonals from the centre, both ways. */
static inline unsigned zbt_rays_face(struct zbitgrid_ray *r, uint32_t d)
{
    unsigned n = 0;
    for (unsigned a = 0; a < 3; ++a)
        for (unsigned b = a + 1u; b < 3; ++b)
            for (unsigned s = 0; s < 4; ++s) {
                r[n] = (struct zbitgrid_ray){{d / 2.0, d / 2.0, d / 2.0}, {0.0, 0.0, 0.0}};
                r[n].dir[a] = (s & 1u) ? -1.0 : 1.0;
                r[n].dir[b] = (s & 2u) ? -1.0 : 1.0;
                ++n;
            }
    return n;
}

/* 16 space diagonals: the eight directions from the centre and from off-centre cell centres. */
static inline unsigned zbt_rays_space(struct zbitgrid_ray *r, uint32_t d)
{
    unsigned n = 0;
    double c = d / 2.0;
    for (unsigned s = 0; s < 8; ++s) {
        r[n] = (struct zbitgrid_ray){{c, c, c}, {0.0, 0.0, 0.0}};
        for (unsigned a = 0; a < 3; ++a)
            r[n].dir[a] = (s & (1u << a)) ? -1.0 : 1.0;
        ++n;
    }
    for (unsigned s = 0; s < 8; ++s) {
        r[n] = r[s];
        r[n].origin[0] += (s & 1u) ? 1.5 : -1.5;
        r[n].origin[1] += (s & 2u) ? 2.5 : -2.5;
        r[n].origin[2] += (s & 4u) ? 0.5 : -0.5;
        ++n;
    }
    return n;
}

/* 8 rays of shape (1, 2, 1): two axes tie exactly at every crossing. */
static inline unsigned zbt_rays_mixed(struct zbitgrid_ray *r, uint32_t d)
{
    unsigned n = 0;
    for (unsigned s = 0; s < 8; ++s) {
        r[n] = (struct zbitgrid_ray){{d / 2.0 + 0.5, d / 2.0 + 1.5, d / 2.0 + 2.5}, {0.0, 0.0, 0.0}};
        r[n].dir[0] = (s & 1u) ? -1.0 : 1.0;
        r[n].dir[1] = (s & 2u) ? -2.0 : 2.0;
        r[n].dir[2] = (s & 4u) ? -1.0 : 1.0;
        ++n;
    }
    return n;
}

/* Random origins on a 1/1024 lattice and directions on a 1/1000 lattice. */
static inline unsigned zbt_rays_random(struct zbitgrid_ray *r, unsigned count, uint32_t d,
                                       uint32_t *state)
{
    unsigned n = 0;
    while (n < count) {
        struct zbitgrid_ray ray;
        for (unsigned a = 0; a < 3; ++a) {
            ray.origin[a] = (double)(zbt_rand(state) % (d * 1024u)) / 1024.0;
            ray.dir[a] = (double)(zbt_rand(state) % 2001u) / 1000.0 - 1.0;
        }
        if (ray.dir[0] == 0.0 && ray.dir[1] == 0.0 && ray.dir[2] == 0.0)
            continue;
        r[n++] = ray;
    }
    return n;
}

static inline void zbt_case_ray_empty(void)
{
    static struct zbt_pool pools[2];
    static uint8_t vox[64 * 16 * 16];
    struct zbt_model m = {{64, 16, 16}, vox};
    struct zbitgrid g2, g3;
    struct zbitgrid_hit hit;
    struct zbitgrid_ray ray = {{0.5, 8.5, 8.5}, {1.0, 0.0, 0.0}};
    zbt_open(&g2, &pools[0], ZBT_LEAVES, 64, 16, 16, ZBITGRID_LEVELS_2);
    zbt_open(&g3, &pools[1], ZBT_LEAVES, 64, 16, 16, ZBITGRID_LEVELS_3);
    zbt_erase(&m);
    /* known answers: sixteen coarse skips, or four root skips, across an empty 64 wide grid */
    memset(&hit, 0xFF, sizeof hit);
    assert(!zbitgrid_raycast(&g2, ray, &hit) && hit.steps == 16 && hit.skips == 16);
    assert(hit.voxel[0] == 0 && hit.voxel[2] == 0 && hit.t == 0.0);
    assert(!zbitgrid_raycast(&g3, ray, &hit) && hit.steps == 4 && hit.skips == 4);
    assert(zbt_check_ray(&g2, &g3, &m, &ray) == 48); /* the dense walk takes 64 steps */
    ray = (struct zbitgrid_ray){{0.5, 0.5, 0.5}, {1.0, 1.0, 1.0}};
    zbt_check_ray(&g2, &g3, &m, &ray);
    ray = (struct zbitgrid_ray){{0.25, 15.75, 0.125}, {1.0, 0.5, 0.25}};
    zbt_check_ray(&g2, &g3, &m, &ray);
    ray = (struct zbitgrid_ray){{63.5, 8.5, 8.5}, {-1.0, 0.0, 0.0}};
    zbt_check_ray(&g2, &g3, &m, &ray);
}

/* Rays through exact voxel edges and corners, where axis ties decide the voxel. */
static inline void zbt_case_ray_edges(void)
{
    static struct zbt_pool pools[2];
    static uint8_t vox[16 * 16 * 16];
    struct zbt_model m = {{16, 16, 16}, vox};
    struct zbitgrid g2, g3;
    uint32_t state = UINT32_C(99);
    const struct zbitgrid_ray rays[] = {
        {{0.0, 0.0, 0.0}, {1.0, 1.0, 1.0}},       /* along voxel corners */
        {{0.5, 0.0, 0.0}, {1.0, 0.0, 0.0}},       /* along a grid edge */
        {{4.0, 8.0, 8.5}, {-1.0, -1.0, 0.0}},     /* through edges, from a boundary, backwards */
        {{8.0, 8.0, 8.0}, {-1.0, 1.0, -1.0}},     /* from a root cell corner */
        {{15.5, 15.5, 15.5}, {1.0, 1.0, 1.0}},    /* leaves at once */
        {{15.5, 15.5, 15.5}, {-1.0, -1.0, -1.0}}, /* the long diagonal backwards */
        {{0.5, 0.5, 0.5}, {1.0, 1.0, 0.5}},       /* two axes tie, the third lags */
        {{0.5, 0.5, 0.5}, {1.0, 0.5, 0.5}},       /* two axes tie, the first leads */
        {{0.5, 0.5, 0.5}, {1.0, 2.0, 3.0}},       /* on a voxel boundary at a cell exit */
        {{0.5, 0.5, 0.5}, {3.0, 1.0, 2.0}},
        {{0.0, 7.5, 7.5}, {1.0, 0.0, 0.0}},       /* on a face, between two cells */
        {{0.25, 7.75, 7.5}, {1.0, 1.0, 0.0}},     /* through the centre of a cell face */
    };
    zbt_open(&g2, &pools[0], ZBT_LEAVES, 16, 16, 16, ZBITGRID_LEVELS_2);
    zbt_open(&g3, &pools[1], ZBT_LEAVES, 16, 16, 16, ZBITGRID_LEVELS_3);
    zbt_scene(&m, &state);
    zbt_load(&g2, &m);
    zbt_load(&g3, &m);
    for (unsigned i = 0; i < sizeof rays / sizeof rays[0]; ++i)
        zbt_check_ray(&g2, &g3, &m, &rays[i]);
}

static inline void zbt_case_ray_scene(void)
{
    static struct zbt_pool pools[2];
    static uint8_t vox[32 * 32 * 32];
    struct zbt_model m = {{32, 32, 32}, vox};
    struct zbitgrid g2, g3;
    struct zbitgrid_ray rays[ZBT_RAYS];
    uint32_t state = UINT32_C(20260607);
    unsigned n, hits = 0, saved = 0, strict = 0;
    zbt_open(&g2, &pools[0], ZBT_LEAVES, 32, 32, 32, ZBITGRID_LEVELS_2);
    zbt_open(&g3, &pools[1], ZBT_LEAVES, 32, 32, 32, ZBITGRID_LEVELS_3);
    zbt_scene(&m, &state);
    zbt_load(&g2, &m);
    zbt_load(&g3, &m);
    zbt_require_agree(&g2, &m);
    assert(zbitgrid_active_bricks(&g3) == zbitgrid_active_bricks(&g2));
    assert(zbitgrid_active_bricks(&g2) < 512); /* the scene leaves empty bricks to skip */
    n = zbt_rays_axis(rays, 32);
    n += zbt_rays_face(rays + n, 32);
    n += zbt_rays_space(rays + n, 32);
    n += zbt_rays_mixed(rays + n, 32);
    n += zbt_rays_random(rays + n, 48, 32, &state);
    assert(n == 120);
    for (unsigned i = 0; i < n; ++i) {
        struct zbitgrid_hit probe;
        hits += zbitgrid_raycast(&g2, rays[i], &probe);
        uint32_t gain = zbt_check_ray(&g2, &g3, &m, &rays[i]);
        strict += gain != 0;
        saved += gain;
    }
    assert(hits >= 40 && hits <= 100);   /* hits and misses both occur */
    assert(strict >= 80);                 /* most rays save steps strictly */
    assert(saved >= 600);                 /* and the savings are substantial */
    zbt_mix(hits);
    zbt_mix(strict);
    zbt_mix(saved);
}

static inline void zbt_case_ray_guards(void)
{
    static struct zbt_pool pools[4];
    static uint8_t vox[32 * 32 * 32], vox4[4 * 4 * 4];
    struct zbt_model m = {{32, 32, 32}, vox}, m4 = {{4, 4, 4}, vox4};
    struct zbitgrid g2, g3, tiny, tiny3;
    struct zbitgrid_hit hit, dense, slow;
    const struct zbitgrid_ray bad[] = {
        {{NAN, 0.5, 0.5}, {1.0, 0.0, 0.0}},
        {{0.5, NAN, 0.5}, {1.0, 0.0, 0.0}},
        {{0.5, 0.5, NAN}, {1.0, 0.0, 0.0}},
        {{0.5, 0.5, 0.5}, {NAN, 1.0, 1.0}},
        {{0.5, 0.5, 0.5}, {1.0, 1.0, NAN}},
        {{0.5, 0.5, 0.5}, {1.0, INFINITY, 1.0}},
        {{0.5, 0.5, 0.5}, {-INFINITY, 0.0, 0.0}},
        {{INFINITY, 0.5, 0.5}, {1.0, 0.0, 0.0}},
        {{-INFINITY, 0.5, 0.5}, {1.0, 0.0, 0.0}},
        {{0.5, 0.5, 0.5}, {0.0, 0.0, 0.0}},
        {{0.5, 0.5, 0.5}, {0.0, -0.0, 0.0}},
        {{-0.5, 0.5, 0.5}, {1.0, 0.0, 0.0}},
        {{32.0, 0.5, 0.5}, {1.0, 0.0, 0.0}},
        {{0.5, 32.0, 0.5}, {0.0, 0.0, 1.0}},
        {{0.5, 0.5, 32.5}, {0.0, 1.0, 0.0}},
    };
    const struct zbitgrid_ray odd[] = {
        {{-0.0, 3.5, 3.5}, {1.0, 0.0, 0.0}},          /* negative zero origin */
        {{0.5, 0.5, 0.5}, {1e-300, 1e300, 0.0}},      /* one axis sweeps the grid at once */
        {{16.0, 3.5, 3.5}, {-1.0, 0.0, 0.0}},         /* on a cell boundary, going back */
        {{31.999, 31.999, 31.999}, {1.0, 1.0, 1.0}},  /* a corner voxel */
        {{0.5, 3.5, 3.5}, {0.5, 0.0, 0.0}},           /* half speed */
        {{0.5, 3.5, 3.5}, {2.0, 0.0, 0.0}},           /* double speed */
    };
    const struct zbitgrid_ray subnormal = {{0.5, 3.5, 3.5}, {1e-320, 0.0, 0.0}};
    zbt_open(&g2, &pools[0], 8, 32, 32, 32, ZBITGRID_LEVELS_2);
    zbt_open(&g3, &pools[1], 8, 32, 32, 32, ZBITGRID_LEVELS_3);
    zbt_open(&tiny, &pools[2], 64, 4, 4, 4, ZBITGRID_LEVELS_2);
    zbt_open(&tiny3, &pools[3], 64, 4, 4, 4, ZBITGRID_LEVELS_3);
    zbt_erase(&m);
    zbt_put(&m, 17, 3, 3, true);
    zbt_load(&g2, &m);
    zbt_load(&g3, &m);
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        memset(&hit, 0xFF, sizeof hit);
        assert(!zbitgrid_raycast(&g2, bad[i], &hit));
        assert(hit.voxel[0] == 0 && hit.voxel[2] == 0 && hit.t == 0.0 && hit.steps == 0 && hit.skips == 0);
        assert(!zbitgrid_raycast(&g3, bad[i], &hit));
        assert(!zbt_brute_ray(&m, &bad[i], &dense, NULL, NULL));
    }
    for (unsigned i = 0; i < sizeof odd / sizeof odd[0]; ++i)
        zbt_check_ray(&g2, &g3, &m, &odd[i]);
    /* a subnormal direction has no finite crossing time, so the walk cannot
       skip: it takes every voxel step the dense walk takes and finds the same voxel */
    assert(zbt_brute_ray(&m, &subnormal, &dense, NULL, NULL) && dense.voxel[0] == 17);
    assert(dense.steps == 17);
    assert(zbitgrid_raycast(&g2, subnormal, &slow) && slow.voxel[0] == 17);
    assert(slow.steps == 17 && slow.skips == 0 && slow.t == dense.t);
    assert(zbitgrid_raycast(&g3, subnormal, &slow) && slow.voxel[0] == 17);
    assert(slow.steps == 17 && slow.skips == 0 && slow.t == dense.t);
    zbt_mix(slow.steps);
    /* every ray through an empty grid misses */
    zbt_erase(&m4);
    zbt_check_ray(&tiny, &tiny3, &m4, &odd[1]);
    zbt_check_ray(&tiny, &tiny3, &m4, &odd[5]);
}
#endif

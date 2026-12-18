/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_TEST_CASES_MORPH_H
#define ZBITGRID_TEST_CASES_MORPH_H

#include "brute.h"

/* Fill the box [x0, x1) x [y0, y1) x [z0, z1). */
static inline void zbt_fill(struct zbt_model *m, uint32_t x0, uint32_t y0, uint32_t z0,
                            uint32_t x1, uint32_t y1, uint32_t z1)
{
    for (uint32_t x = x0; x < x1; ++x)
        for (uint32_t y = y0; y < y1; ++y)
            for (uint32_t z = z0; z < z1; ++z)
                zbt_put(m, x, y, z, true);
}

/* One operation from a grid holding the source into dst, against the dense reference. */
static inline void zbt_check_morph(struct zbitgrid *srcg, struct zbitgrid *dstg,
                                   const struct zbt_model *expect, bool dilate)
{
    enum zbitgrid_rc rc = dilate ? zbitgrid_dilate(srcg, dstg) : zbitgrid_erode(srcg, dstg);
    assert(rc == ZBITGRID_OK);
    zbt_require_agree(dstg, expect);
}

static inline void zbt_case_morph_basic(void)
{
    static struct zbt_pool pools[3];
    static uint8_t va[8 * 8 * 8], vb[8 * 8 * 8], vc[8 * 8 * 8];
    struct zbt_model a = {{8, 8, 8}, va}, b = {{8, 8, 8}, vb}, c = {{8, 8, 8}, vc};
    struct zbitgrid g, dil, ero;
    zbt_open(&g, &pools[0], 64, 8, 8, 8, ZBITGRID_LEVELS_3);
    zbt_open(&dil, &pools[1], 64, 8, 8, 8, ZBITGRID_LEVELS_2);
    zbt_open(&ero, &pools[2], 64, 8, 8, 8, ZBITGRID_LEVELS_2);

    /* a corner voxel grows into four voxels, none beyond the grid */
    zbt_erase(&a);
    zbt_put(&a, 0, 0, 0, true);
    zbt_load(&g, &a);
    zbt_brute_morph(&a, &b, true);
    assert(zbt_count(&b) == 4);
    zbt_check_morph(&g, &dil, &b, true);
    /* closing a corner point returns the point: the clipped erosion keeps its centre */
    zbt_brute_morph(&b, &c, false);
    assert(zbt_count(&c) == 1 && zbt_get(&c, 0, 0, 0));
    zbt_check_morph(&dil, &ero, &c, false);
    /* eroding a lone voxel leaves nothing, and it frees the leaf */
    zbt_brute_morph(&a, &c, false);
    assert(zbt_count(&c) == 0);
    zbt_check_morph(&g, &ero, &c, false);
    assert(zbitgrid_active_bricks(&ero) == 0);

    /* corner, edge centre, face centre and interior of the grid: 4, 5, 6 and 7 voxels */
    const uint32_t spots[4][4] = {{7, 7, 7, 4}, {0, 3, 7, 5}, {4, 0, 4, 6}, {3, 3, 3, 7}};
    for (unsigned i = 0; i < 4; ++i) {
        zbt_erase(&a);
        zbt_put(&a, spots[i][0], spots[i][1], spots[i][2], true);
        zbitgrid_clear_all(&g);
        zbt_load(&g, &a);
        zbt_brute_morph(&a, &b, true);
        assert(zbt_count(&b) == spots[i][3]);
        zbt_check_morph(&g, &dil, &b, true);
        zbt_mix(zbt_count(&b));
    }

    /* a full grid is closed under both: the boundary is clipped, not peeled */
    zbt_erase(&a);
    zbt_fill(&a, 0, 0, 0, 8, 8, 8);
    zbitgrid_clear_all(&g);
    zbt_load(&g, &a);
    zbt_brute_morph(&a, &b, true);
    assert(zbt_count(&b) == 512);
    zbt_check_morph(&g, &dil, &b, true);
    zbt_brute_morph(&a, &c, false);
    assert(zbt_count(&c) == 512);
    zbt_check_morph(&g, &ero, &c, false);

    /* one full brick in a corner of an empty grid: its three shared faces erode
       to the inner cube, its growth stops at the grid and reaches eight bricks */
    zbt_erase(&a);
    zbt_fill(&a, 0, 0, 0, 4, 4, 4);
    zbitgrid_clear_all(&g);
    zbt_load(&g, &a);
    zbt_brute_morph(&a, &c, false);
    assert(zbt_count(&c) == 27 && !zbt_get(&c, 3, 0, 0) && zbt_get(&c, 0, 0, 0));
    zbt_check_morph(&g, &ero, &c, false);
    zbt_brute_morph(&a, &b, true);
    assert(zbt_count(&b) == 112 && zbt_get(&b, 4, 1, 1) && !zbt_get(&b, 5, 1, 1));
    zbt_check_morph(&g, &dil, &b, true);
    assert(zbitgrid_active_bricks(&dil) == 4); /* the growth reaches no brick diagonally */
}

static inline void zbt_case_morph_random(void)
{
    static struct zbt_pool pools[7];
    static uint8_t va[4096], vb[4096], vc[4096], vd[4096], ve[4096], vf[4096];
    struct zbt_model a = {{16, 16, 16}, va}, b = {{16, 16, 16}, vb}, c = {{16, 16, 16}, vc};
    struct zbt_model d = {{16, 16, 16}, vd}, e = {{16, 16, 16}, ve}, f = {{16, 16, 16}, vf};
    struct zbitgrid g, inv, dil, ero, closing, opening, tmp;
    struct zbitgrid *grids[7] = {&g, &inv, &dil, &ero, &closing, &opening, &tmp};
    uint32_t state = UINT32_C(31415);
    for (unsigned i = 0; i < 7; ++i)
        zbt_open(grids[i], &pools[i], ZBT_LEAVES, 16, 16, 16, (i & 1u) ? 3u : 2u);
    zbt_scene(&a, &state);
    zbt_load(&g, &a);
    zbt_require_agree(&g, &a);

    /* both operations against the naive seven-neighbour reference */
    zbt_brute_morph(&a, &b, true);
    zbt_brute_morph(&a, &c, false);
    zbt_check_morph(&g, &dil, &b, true);
    zbt_check_morph(&g, &ero, &c, false);

    /* symmetry: erode(a) is the complement of dilate(complement(a)) */
    zbt_complement(&a, &d);
    zbt_load(&inv, &d);
    zbt_brute_morph(&d, &e, true);
    zbt_check_morph(&inv, &tmp, &e, true);
    zbt_complement(&e, &e);
    zbt_download(&tmp, &f);
    zbt_complement(&f, &f);
    assert(zbt_same(&f, &e) && zbt_same(&f, &c));

    /* closing is extensive and idempotent, opening is anti-extensive */
    zbt_brute_morph(&b, &e, false);
    zbt_check_morph(&dil, &closing, &e, false);
    assert(zbt_within(&a, &e));
    zbt_brute_morph(&c, &f, true);
    zbt_check_morph(&ero, &opening, &f, true);
    assert(zbt_within(&f, &a));
    assert(zbitgrid_dilate(&closing, &tmp) == ZBITGRID_OK);
    assert(zbitgrid_erode(&tmp, &opening) == ZBITGRID_OK);
    zbt_download(&opening, &f);
    assert(zbt_same(&f, &e));
}

static inline void zbt_case_morph_guards(void)
{
    static struct zbt_pool pools[4];
    struct zbitgrid g, h, k, narrow;
    struct zbitgrid alias;
    const uint32_t ok = ZBITGRID_OK;
    zbt_open(&g, &pools[0], 64, 8, 8, 8, ZBITGRID_LEVELS_3);
    zbt_open(&h, &pools[1], 64, 8, 8, 8, ZBITGRID_LEVELS_2);
    zbt_open(&k, &pools[2], 2, 8, 8, 8, ZBITGRID_LEVELS_2);
    zbt_open(&narrow, &pools[3], 64, 4, 8, 8, ZBITGRID_LEVELS_2);
    /* three bricks, one voxel each: the dilation needs three leaves and holds 18 voxels */
    assert(zbitgrid_set(&g, 0, 0, 0) == ok);
    assert(zbitgrid_set(&g, 4, 2, 2) == ok);
    assert(zbitgrid_set(&g, 2, 4, 2) == ok);
    uint64_t source = zbitgrid_digest(&g);
    uint64_t empty = zbitgrid_digest(&h);

    /* the same grid twice, or two grids over any shared array */
    assert(zbitgrid_dilate(&g, &g) == ZBITGRID_EALIAS);
    assert(zbitgrid_erode(&g, &g) == ZBITGRID_EALIAS);
    alias = h;
    alias.map = g.map;
    assert(zbitgrid_dilate(&g, &alias) == ZBITGRID_EALIAS && zbitgrid_erode(&alias, &g) == ZBITGRID_EALIAS);
    alias = h;
    alias.leaves = g.leaves;
    assert(zbitgrid_dilate(&g, &alias) == ZBITGRID_EALIAS);
    alias = h;
    alias.alloc = g.alloc;
    assert(zbitgrid_dilate(&g, &alias) == ZBITGRID_EALIAS);
    alias = h;
    alias.root = g.root;
    assert(zbitgrid_dilate(&g, &alias) == ZBITGRID_EALIAS);
    /* different extents, or a missing grid */
    assert(zbitgrid_dilate(&g, &narrow) == ZBITGRID_EARG && zbitgrid_erode(&narrow, &g) == ZBITGRID_EARG);
    assert(zbitgrid_dilate(NULL, &h) == ZBITGRID_EARG && zbitgrid_dilate(&g, NULL) == ZBITGRID_EARG);
    assert(zbitgrid_erode(NULL, &h) == ZBITGRID_EARG && zbitgrid_erode(&g, NULL) == ZBITGRID_EARG);
    /* every refusal left both grids as they were */
    assert(zbitgrid_digest(&g) == source && zbitgrid_digest(&h) == empty);

    /* erosion never needs more leaves than the source holds; two is not three */
    assert(zbitgrid_erode(&g, &k) == ZBITGRID_EFULL);
    assert(zbitgrid_is_empty(&k) && zbitgrid_active_bricks(&k) == 0);
    /* a dilation that outruns its pool leaves the destination empty */
    assert(zbitgrid_dilate(&g, &k) == ZBITGRID_EFULL);
    assert(zbitgrid_is_empty(&k) && zbitgrid_active_bricks(&k) == 0);
    assert(zbitgrid_digest(&g) == source);
    /* with enough leaves the same work succeeds: 18 voxels on three bricks */
    assert(zbitgrid_dilate(&g, &h) == ok);
    assert(zbitgrid_active_bricks(&h) == 3 && zbitgrid_count(&h) == 18);
    /* closing three lone voxels returns exactly them, and needs their three leaves */
    assert(zbitgrid_erode(&h, &k) == ZBITGRID_EFULL);
    assert(zbitgrid_is_empty(&k));
    assert(zbitgrid_erode(&h, &g) == ok);
    assert(zbitgrid_count(&g) == 3 && zbitgrid_digest(&g) == source);
    zbt_mix(zbitgrid_digest(&h));
    zbt_mix(source);
}
#endif

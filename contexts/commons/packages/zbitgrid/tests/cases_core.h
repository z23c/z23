/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBITGRID_TEST_CASES_CORE_H
#define ZBITGRID_TEST_CASES_CORE_H

#include "brute.h"

enum { ZBT_BASIS = 14695981039346656037ULL };

static inline void zbt_expect_empty(const struct zbitgrid *g)
{
    assert(zbitgrid_is_empty(g));
    assert(zbitgrid_count(g) == 0 && zbitgrid_recount(g) == 0 && zbitgrid_active_bricks(g) == 0);
}

static inline void zbt_expect_box(const struct zbitgrid *g, uint32_t x0, uint32_t y0, uint32_t z0,
                                  uint32_t x1, uint32_t y1, uint32_t z1)
{
    struct zbitgrid_aabb box;
    assert(zbitgrid_aabb(g, &box));
    assert(box.min[0] == x0 && box.min[1] == y0 && box.min[2] == z0);
    assert(box.max[0] == x1 && box.max[1] == y1 && box.max[2] == z1);
}

/* Bit layout: one voxel in a single brick, read back through the leaf word. */
static inline void zbt_check_layout(void)
{
    static struct zbt_pool pool;
    struct zbitgrid g;
    zbt_open(&g, &pool, 1, 4, 4, 4, ZBITGRID_LEVELS_3);
    assert(zbitgrid_set(&g, 1, 2, 3) == ZBITGRID_OK);
    assert(g.map[0] == 0 && g.leaves[0] == (UINT64_C(1) << 57)); /* 1 | 2 << 2 | 3 << 4 */
    /* the pool word keeps every bit beyond the pool set, so a one leaf pool reads all ones */
    assert(g.root[0] == 1 && g.alloc[0] == UINT64_MAX);
    assert(zbitgrid_clear(&g, 1, 2, 3) == ZBITGRID_OK);
    assert(g.map[0] == ZBITGRID_EMPTY && g.alloc[0] == ~UINT64_C(1) && g.root[0] == 0);
}

/* One voxel at the corner of every brick: all 512 leaves are taken. */
static inline void zbt_roundtrip_bricks(struct zbitgrid *g, uint32_t d)
{
    for (uint32_t z = 0; z < d; z += 4)
        for (uint32_t y = 0; y < d; y += 4)
            for (uint32_t x = 0; x < d; x += 4)
                assert(zbitgrid_set(g, x, y, z) == ZBITGRID_OK);
    assert(zbitgrid_active_bricks(g) == 512 && zbitgrid_count(g) == 512);
    assert(zbitgrid_recount(g) == 512);
    zbt_expect_box(g, 0, 0, 0, 28, 28, 28);
    for (uint32_t x = 0; x < d; ++x)
        for (uint32_t y = 0; y < d; ++y)
            for (uint32_t z = 0; z < d; ++z)
                assert(zbitgrid_test(g, x, y, z) == (x % 4 == 0 && y % 4 == 0 && z % 4 == 0));
}

/* A second voxel joins brick (7,7,7) and leaves again without touching its leaf. */
static inline void zbt_roundtrip_second(struct zbitgrid *g)
{
    assert(zbitgrid_set(g, 5, 5, 5) == ZBITGRID_OK);
    assert(zbitgrid_active_bricks(g) == 512 && zbitgrid_count(g) == 513);
    assert(zbitgrid_clear(g, 5, 5, 5) == ZBITGRID_OK);
    assert(zbitgrid_active_bricks(g) == 512 && zbitgrid_count(g) == 512);
}

/* Every brick but (7,7,7) loses its only voxel, and with it its leaf. */
static inline void zbt_roundtrip_reclaim(struct zbitgrid *g)
{
    for (uint32_t i = 0; i < 511; ++i) {
        uint32_t bx = i % 8, by = (i / 8) % 8, bz = i / 64;
        assert(zbitgrid_clear(g, 4u * bx, 4u * by, 4u * bz) == ZBITGRID_OK);
        assert(zbitgrid_active_bricks(g) == 511u - i);
    }
    assert(zbitgrid_active_bricks(g) == 1 && zbitgrid_count(g) == 1);
    assert(zbitgrid_test(g, 28, 28, 28) && !zbitgrid_test(g, 5, 5, 5));
    zbt_expect_box(g, 28, 28, 28, 28, 28, 28);
    /* a leaf whose last voxel is cleared is gone; setting it again takes a new leaf */
    assert(zbitgrid_clear(g, 28, 28, 28) == ZBITGRID_OK && zbitgrid_active_bricks(g) == 0);
    assert(zbitgrid_set(g, 28, 28, 28) == ZBITGRID_OK && zbitgrid_active_bricks(g) == 1);
}

/* The leaf of a full brick stays until its last voxel is cleared. */
static inline void zbt_roundtrip_full(struct zbitgrid *g, uint32_t d)
{
    for (uint32_t x = 28; x < d; ++x)
        for (uint32_t y = 28; y < d; ++y)
            for (uint32_t z = 28; z < d; ++z)
                assert(zbitgrid_set(g, x, y, z) == ZBITGRID_OK);
    assert(zbitgrid_active_bricks(g) == 1 && zbitgrid_count(g) == 64);
    assert(zbitgrid_recount(g) == 64);
    zbt_expect_box(g, 28, 28, 28, 31, 31, 31);
    for (uint32_t i = 0; i < 63; ++i) {
        assert(zbitgrid_clear(g, 28u + i % 4u, 28u + (i / 4u) % 4u, 28u + i / 16u) == ZBITGRID_OK);
        assert(zbitgrid_active_bricks(g) == 1 && zbitgrid_count(g) == 63u - i);
    }
    assert(zbitgrid_test(g, 31, 31, 31)); /* the one voxel the loop has not reached */
    assert(zbitgrid_clear(g, 31, 31, 31) == ZBITGRID_OK);
    zbt_expect_empty(g);
}

static inline void zbt_case_roundtrip(void)
{
    static struct zbt_pool pool;
    struct zbitgrid g;
    struct zbitgrid_aabb box;
    const uint32_t d = 32;
    zbt_open(&g, &pool, ZBT_LEAVES, d, d, d, ZBITGRID_LEVELS_3);
    zbt_expect_empty(&g);
    assert(!zbitgrid_aabb(&g, &box));
    assert(box.min[0] == 0 && box.min[2] == 0 && box.max[0] == 0 && box.max[2] == 0);
    zbt_roundtrip_bricks(&g, d);
    zbt_roundtrip_second(&g);
    zbt_roundtrip_reclaim(&g);
    zbt_roundtrip_full(&g, d);
    zbt_mix(zbitgrid_digest(&g));
}

static inline void zbt_case_random_ops(void)
{
    static struct zbt_pool pool;
    static uint8_t vox[16 * 16 * 16];
    struct zbt_model m = {{16, 16, 16}, vox};
    struct zbitgrid g;
    uint32_t state = UINT32_C(20261215);
    zbt_open(&g, &pool, ZBT_LEAVES, 16, 16, 16, ZBITGRID_LEVELS_2);
    zbt_erase(&m);
    for (uint32_t i = 0; i < 40000u; ++i) {
        uint32_t x = zbt_rand(&state) % 16u;
        uint32_t y = zbt_rand(&state) % 16u;
        uint32_t z = zbt_rand(&state) % 16u;
        bool on = (zbt_rand(&state) & 1u) != 0;
        enum zbitgrid_rc rc = on ? zbitgrid_set(&g, x, y, z) : zbitgrid_clear(&g, x, y, z);
        assert(rc == ZBITGRID_OK);
        zbt_put(&m, x, y, z, on);
        if (i % 1003u == 0)
            assert(zbt_agree(&g, &m));
    }
    zbt_require_agree(&g, &m);
    zbitgrid_clear_all(&g);
    zbt_erase(&m);
    zbt_require_agree(&g, &m);
}

static inline void zbt_case_exhaustion(void)
{
    static struct zbt_pool pool, spare;
    struct zbitgrid g, z;
    const uint32_t ok = ZBITGRID_OK, full = ZBITGRID_EFULL;
    zbt_open(&g, &pool, 3, 8, 8, 8, ZBITGRID_LEVELS_3);
    assert(zbitgrid_set(&g, 0, 0, 0) == ok);
    assert(zbitgrid_set(&g, 4, 0, 0) == ok);
    assert(zbitgrid_set(&g, 0, 4, 0) == ok);
    assert(zbitgrid_active_bricks(&g) == 3);
    assert(zbitgrid_set(&g, 1, 1, 0) == ok); /* same brick as (0,0,0): no new leaf */
    uint64_t before = zbitgrid_digest(&g);
    assert(zbitgrid_set(&g, 0, 0, 4) == full); /* a fourth brick, no leaf left */
    assert(!zbitgrid_test(&g, 0, 0, 4));
    assert(zbitgrid_count(&g) == 4 && zbitgrid_recount(&g) == 4);
    assert(zbitgrid_active_bricks(&g) == 3);
    assert(zbitgrid_digest(&g) == before); /* nothing changed */
    assert(zbitgrid_clear(&g, 4, 0, 0) == ok); /* brick (1,0,0) is now empty */
    assert(zbitgrid_active_bricks(&g) == 2);
    assert(zbitgrid_set(&g, 0, 0, 4) == ok); /* the released leaf is reused */
    assert(zbitgrid_active_bricks(&g) == 3 && zbitgrid_test(&g, 0, 0, 4));
    assert(zbitgrid_set(&g, 7, 7, 7) == full);
    zbt_mix(zbitgrid_digest(&g));

    /* a pool without leaves can only stay empty */
    zbt_open(&z, &spare, 0, 4, 4, 4, ZBITGRID_LEVELS_2);
    assert(zbitgrid_set(&z, 0, 0, 0) == full);
    assert(!zbitgrid_test(&z, 0, 0, 0) && zbitgrid_is_empty(&z));
    assert(zbitgrid_clear(&z, 0, 0, 0) == ok);
    zbt_mix(zbitgrid_digest(&z));
}

/* Every face of the box touches an occupied voxel and no occupied voxel lies outside. */
static inline bool zbt_tight(const struct zbt_model *m, const struct zbitgrid_aabb *box)
{
    bool touch[6] = {false};
    for (uint32_t x = 0; x < m->dim[0]; ++x)
        for (uint32_t y = 0; y < m->dim[1]; ++y)
            for (uint32_t z = 0; z < m->dim[2]; ++z) {
                uint32_t v[3] = {x, y, z};
                if (!zbt_get(m, x, y, z))
                    continue;
                for (unsigned a = 0; a < 3; ++a) {
                    if (v[a] < box->min[a] || v[a] > box->max[a])
                        return false;
                    touch[2u * a] = touch[2u * a] || v[a] == box->min[a];
                    touch[2u * a + 1u] = touch[2u * a + 1u] || v[a] == box->max[a];
                }
            }
    for (unsigned i = 0; i < 6; ++i)
        if (!touch[i])
            return false;
    return true;
}

static inline void zbt_case_aabb(void)
{
    static struct zbt_pool pool;
    static uint8_t vox[16 * 16 * 16];
    struct zbt_model m = {{16, 16, 16}, vox};
    struct zbitgrid g;
    struct zbitgrid_aabb box;
    uint32_t state = UINT32_C(777);
    zbt_open(&g, &pool, ZBT_LEAVES, 16, 16, 16, ZBITGRID_LEVELS_2);
    assert(zbitgrid_set(&g, 5, 9, 2) == ZBITGRID_OK);
    zbt_expect_box(&g, 5, 9, 2, 5, 9, 2);
    assert(zbitgrid_set(&g, 15, 0, 15) == ZBITGRID_OK);
    assert(zbitgrid_aabb(&g, &box));
    assert(box.min[0] == 5 && box.min[1] == 0 && box.min[2] == 2);
    assert(box.max[0] == 15 && box.max[1] == 9 && box.max[2] == 15);
    for (unsigned a = 0; a < 3; ++a) {
        zbt_mix(box.min[a]);
        zbt_mix(box.max[a]);
    }
    zbitgrid_clear_all(&g);
    zbt_scene(&m, &state);
    zbt_load(&g, &m);
    zbt_require_agree(&g, &m);
    assert(zbitgrid_aabb(&g, &box) && zbt_tight(&m, &box));
    assert(zbitgrid_aabb(&g, NULL));
    assert(!zbitgrid_aabb(NULL, &box) && box.min[0] == 0 && box.max[2] == 0);
}

/* Independent FNV-1a-64 over little-endian words: the definition in the header. */
static inline uint64_t zbt_fnv(uint64_t hash, uint64_t word, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash ^= word & 255u;
        hash *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static inline uint64_t zbt_expected(uint32_t dx, uint32_t dy, uint32_t dz,
                                    const uint32_t coarse[], const uint64_t mask[], uint32_t n)
{
    uint64_t hash = ZBT_BASIS;
    hash = zbt_fnv(hash, dx, 4);
    hash = zbt_fnv(hash, dy, 4);
    hash = zbt_fnv(hash, dz, 4);
    for (uint32_t i = 0; i < n; ++i) {
        hash = zbt_fnv(hash, coarse[i], 4);
        hash = zbt_fnv(hash, mask[i], 8);
    }
    return hash;
}

static inline void zbt_case_digest(void)
{
    static struct zbt_pool pools[3];
    struct zbitgrid a, b, c;
    const uint64_t low = UINT64_C(1) << 57, high = UINT64_C(1) << 53;
    const uint32_t coarse[2] = {0, 1};
    const uint64_t mask[2] = {low, high};
    uint64_t expected = zbt_expected(4, 8, 4, coarse, mask, 2);
    uint32_t state = UINT32_C(4242);
    zbt_open(&a, &pools[0], 8, 4, 8, 4, ZBITGRID_LEVELS_3);
    zbt_open(&b, &pools[1], 8, 4, 8, 4, ZBITGRID_LEVELS_2);
    zbt_open(&c, &pools[2], 8, 4, 8, 4, ZBITGRID_LEVELS_3);
    assert(zbitgrid_set(&a, 1, 2, 3) == ZBITGRID_OK && zbitgrid_set(&a, 1, 5, 3) == ZBITGRID_OK);
    assert(zbitgrid_digest(&a) == expected);
    /* the order of the edits and the traversal depth do not matter */
    assert(zbitgrid_set(&b, 1, 5, 3) == ZBITGRID_OK && zbitgrid_set(&b, 1, 2, 3) == ZBITGRID_OK);
    assert(zbitgrid_digest(&b) == expected);
    for (uint32_t i = 0; i < 60u; ++i) { /* other voxels come and go first */
        uint32_t x = zbt_rand(&state) % 4u;
        uint32_t y = zbt_rand(&state) % 8u;
        uint32_t z = zbt_rand(&state) % 4u;
        assert(zbitgrid_set(&c, x, y, z) == ZBITGRID_OK);
    }
    zbitgrid_clear_all(&c);
    assert(zbitgrid_set(&c, 1, 2, 3) == ZBITGRID_OK && zbitgrid_set(&c, 1, 5, 3) == ZBITGRID_OK);
    assert(zbitgrid_digest(&c) == expected);
    /* an empty grid digests to its extents alone; one voxel either way differs */
    zbitgrid_clear_all(&a);
    assert(zbitgrid_digest(&a) == zbt_expected(4, 8, 4, NULL, NULL, 0));
    assert(zbitgrid_digest(NULL) == ZBT_BASIS);
    assert(zbitgrid_clear(&b, 1, 5, 3) == ZBITGRID_OK);
    assert(zbitgrid_digest(&b) != expected);
    assert(zbitgrid_clear(&b, 1, 2, 3) == ZBITGRID_OK);
    assert(zbitgrid_digest(&b) != expected);
    zbt_mix(expected);
}

/* A refused init must leave the grid struct exactly as it was. */
static inline void zbt_refuse(const struct zbitgrid_store *st, uint32_t dx, uint32_t dy,
                              uint32_t dz, unsigned levels, enum zbitgrid_rc want)
{
    static uint8_t image[sizeof(struct zbitgrid)];
    struct zbitgrid g;
    memset(&g, 0x5A, sizeof g);
    memcpy(image, &g, sizeof image);
    assert(zbitgrid_init(&g, st, dx, dy, dz, levels) == want);
    assert(memcmp(image, &g, sizeof image) == 0);
}

/* Out-of-range coordinates are refused and the far corner is not. */
static inline void zbt_guards_coords(struct zbitgrid *g, uint32_t d)
{
    const uint32_t bad[4][3] = {{d, 0, 0}, {0, d, 0}, {0, 0, d}, {UINT32_MAX, 1, 1}};
    for (unsigned i = 0; i < 4; ++i) {
        assert(zbitgrid_set(g, bad[i][0], bad[i][1], bad[i][2]) == ZBITGRID_EARG);
        assert(zbitgrid_clear(g, bad[i][0], bad[i][1], bad[i][2]) == ZBITGRID_EARG);
        assert(!zbitgrid_test(g, bad[i][0], bad[i][1], bad[i][2]));
    }
    assert(zbitgrid_set(g, d - 1, d - 1, d - 1) == ZBITGRID_OK);
    assert(zbitgrid_test(g, d - 1, d - 1, d - 1));
}

/* Zero, not a multiple of four, too wide, or too many regions. */
static inline void zbt_guards_extents(const struct zbitgrid_store *st)
{
    const uint32_t wrong[][3] = {{0, 4, 4}, {4, 4, 2}, {6, 4, 4}, {4, 3, 8},
                                 {(UINT32_C(1) << 30) + 4u, 4, 4}, {UINT32_MAX - 3u, 4, 4},
                                 {UINT32_C(1) << 30, UINT32_C(1) << 30, 4}};
    for (unsigned i = 0; i < sizeof wrong / sizeof wrong[0]; ++i) {
        uint32_t dx = wrong[i][0], dy = wrong[i][1], dz = wrong[i][2];
        assert(!zbitgrid_extents_ok(dx, dy, dz));
        assert(zbitgrid_map_cap(dx, dy, dz) == 0 && zbitgrid_root_cap(dx, dy, dz) == 0);
        zbt_refuse(st, dx, dy, dz, ZBITGRID_LEVELS_2, ZBITGRID_EARG);
    }
    assert(zbitgrid_extents_ok(4, 4, 4) && zbitgrid_extents_ok(UINT32_C(1) << 30, 4, 4));
    assert(zbitgrid_map_cap(32, 32, 32) == 512 && zbitgrid_map_cap(4, 4, 4) == 1);
    assert(zbitgrid_root_cap(32, 32, 32) == 8 && zbitgrid_root_cap(64, 16, 8) == 4);
    assert(zbitgrid_root_cap(48, 48, 48) == 27 && zbitgrid_root_cap(4, 4, 4) == 1);
    assert(zbitgrid_alloc_cap(0) == 0 && zbitgrid_alloc_cap(1) == 1 && zbitgrid_alloc_cap(64) == 1);
    assert(zbitgrid_alloc_cap(65) == 2 && zbitgrid_alloc_cap(UINT32_MAX) == 67108864u);
}

/* Storage too small, then missing; a depth other than two or three. */
static inline void zbt_guards_storage(struct zbt_pool *pool)
{
    struct zbitgrid g;
    struct zbitgrid_store st = zbt_store(pool, 16);
    const uint32_t two = ZBITGRID_LEVELS_2;
    zbt_refuse(&st, 4, 4, 4, 1, ZBITGRID_EARG);
    zbt_refuse(&st, 4, 4, 4, 4, ZBITGRID_EARG);
    zbt_refuse(&st, 4, 4, 4, UINT32_MAX, ZBITGRID_EARG);
    st.map_cap = 511;
    zbt_refuse(&st, 32, 32, 32, two, ZBITGRID_ESTORAGE);
    st = zbt_store(pool, 16);
    st.root_cap = 7;
    zbt_refuse(&st, 32, 32, 32, two, ZBITGRID_ESTORAGE);
    st = zbt_store(pool, 16);
    st.alloc_cap = 0;
    zbt_refuse(&st, 32, 32, 32, two, ZBITGRID_ESTORAGE);
    st = zbt_store(pool, 16);
    st.map = NULL;
    zbt_refuse(&st, 4, 4, 4, two, ZBITGRID_EARG);
    st = zbt_store(pool, 16);
    st.root = NULL;
    zbt_refuse(&st, 4, 4, 4, two, ZBITGRID_EARG);
    st = zbt_store(pool, 16);
    st.leaves = NULL;
    zbt_refuse(&st, 4, 4, 4, two, ZBITGRID_EARG);
    st = zbt_store(pool, 16);
    st.alloc = NULL;
    zbt_refuse(&st, 4, 4, 4, two, ZBITGRID_EARG);
    st = zbt_store(pool, UINT32_MAX);
    zbt_refuse(&st, 4, 4, 4, two, ZBITGRID_EARG);
    assert(zbitgrid_init(NULL, &st, 4, 4, 4, two) == ZBITGRID_EARG);
    assert(zbitgrid_init(&g, NULL, 4, 4, 4, two) == ZBITGRID_EARG);
}

/* Null grids and outputs. */
static inline void zbt_guards_null(struct zbitgrid *g)
{
    struct zbitgrid_aabb box;
    struct zbitgrid_hit hit;
    struct zbitgrid_ray ray = {{0.5, 0.5, 0.5}, {1.0, 0.0, 0.0}};
    const uint32_t arg = ZBITGRID_EARG;
    assert(zbitgrid_set(NULL, 0, 0, 0) == arg && zbitgrid_clear(NULL, 0, 0, 0) == arg);
    assert(!zbitgrid_test(NULL, 0, 0, 0));
    assert(zbitgrid_count(NULL) == 0 && zbitgrid_recount(NULL) == 0 && zbitgrid_active_bricks(NULL) == 0);
    assert(zbitgrid_is_empty(NULL) && !zbitgrid_aabb(NULL, &box));
    assert(!zbitgrid_raycast(NULL, ray, &hit) && hit.voxel[0] == 0 && hit.t == 0.0 && hit.steps == 0);
    assert(!zbitgrid_raycast(g, ray, NULL));
    zbitgrid_clear_all(NULL);
    assert(zbitgrid_count(g) == 1); /* untouched */
}

static inline void zbt_case_guards_core(void)
{
    static struct zbt_pool pool;
    struct zbitgrid g;
    struct zbitgrid_store st;
    zbt_open(&g, &pool, 16, 8, 8, 8, ZBITGRID_LEVELS_2);
    zbt_guards_coords(&g, 8);
    st = zbt_store(&pool, 16);
    zbt_guards_extents(&st);
    zbt_guards_storage(&pool);
    zbt_guards_null(&g);
}
#endif

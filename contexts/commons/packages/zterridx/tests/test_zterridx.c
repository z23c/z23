/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Check connectivity, balance, stitch masks and queries against the independent
 * reference model after deterministic and pseudo-random split cascades. */
#undef NDEBUG
#include <assert.h>

#include "zterridx_ref.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define FNV_BASIS UINT64_C(14695981039346656037)
#define MAIN_LOD  6u /* deepest level of the large scenes */

/* Null arguments: every entry point refuses them. */
static void test_null(void)
{
    static const zterridx_config cfg = { 2u, 16u, 100.0, 0u };
    const zterridx_rect r = { 0.0, 0.0, 1.0, 1.0 };
    uint8_t mask = 0u, sector[ZTERRIDX_SECTORS + 1u];
    uint32_t out[4], n = 0u;
    int code;
    assert(zterridx_init(NULL, &cfg) == ZTERRIDX_E_ARGS);
    assert(zterridx_init(&T, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(zterridx_reset(NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_find(NULL, 0u, 0u, 0u) == ZTERRIDX_NONE);
    assert(zterridx_at(NULL, 0u) == NULL);
    assert(zterridx_set_payload(NULL, 0u, 1u) == ZTERRIDX_E_ARGS);
    assert(zterridx_split(NULL, 0u, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_edge(NULL, 0u, 0u, out, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_edge(&T, 0u, 0u, NULL, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_edge(&T, 0u, 0u, out, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_corner(NULL, 0u, 0u, out, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_corner(&T, 0u, 0u, NULL, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_corner(&T, 0u, 0u, out, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_ring(NULL, 0u, out, sector) == ZTERRIDX_E_ARGS);
    assert(zterridx_ring(&T, 0u, NULL, sector) == ZTERRIDX_E_ARGS);
    assert(zterridx_ring(&T, 0u, out, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_stitch(NULL, 0u, &mask) == ZTERRIDX_E_ARGS);
    assert(zterridx_stitch(&T, 0u, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_rect(NULL, &r, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_rect(&T, NULL, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_rect(&T, &r, 0u, NULL, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_rect(&T, &r, 0u, out, 4u, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(NULL, 0.0, 0.0, 1.0, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&T, 0.0, 0.0, 1.0, 0u, NULL, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&T, 0.0, 0.0, 1.0, 0u, out, 4u, NULL) == ZTERRIDX_E_ARGS);
    assert(zterridx_digest(NULL) == 0u);
    assert(zterridx_fnv1a(FNV_BASIS, NULL, 0u) == FNV_BASIS);
    assert(strcmp(zterridx_strerror(42), "unknown status") == 0);
    for (code = ZTERRIDX_E_ALIAS; code <= ZTERRIDX_OK; code++)
        assert(strcmp(zterridx_strerror(code), "unknown status") != 0);
}

/* Memory that never went through zterridx_init, all zeros or garbage: every
 * entry point refuses it and leaves the outputs alone. A bad configuration
 * never touches the store. */
static void test_empty(void)
{
    static const double bad[] = { 0.0, -1.0, NAN, INFINITY };
    zterridx_config cfg = { 2u, 0u, 100.0, 5u };
    const zterridx_rect r = { 0.0, 0.0, 1.0, 1.0 };
    uint32_t out[4] = { 9u, 9u, 9u, 9u };
    uint8_t mask = 77u, sector[ZTERRIDX_SECTORS + 1u];
    uint32_t n = 77u, added = 77u;
    memset(&T, 0xFF, sizeof T);
    assert(zterridx_split(&T, 0u, &added) == ZTERRIDX_E_STATE && T.count == UINT32_MAX);
    memset(&T, 0, sizeof T);
    assert(zterridx_find(&T, 0u, 0u, 0u) == ZTERRIDX_NONE);
    assert(zterridx_at(&T, 0u) == NULL);
    assert(zterridx_digest(&T) == 0u);
    assert(zterridx_reset(&T) == ZTERRIDX_E_STATE);
    assert(zterridx_set_payload(&T, 0u, 1u) == ZTERRIDX_E_STATE);
    assert(zterridx_split(&T, 0u, &added) == ZTERRIDX_E_STATE);
    assert(zterridx_edge(&T, 0u, 0u, out, &n) == ZTERRIDX_E_STATE);
    assert(zterridx_corner(&T, 0u, 0u, out, &n) == ZTERRIDX_E_STATE);
    assert(zterridx_ring(&T, 0u, out, sector) == ZTERRIDX_E_STATE);
    assert(zterridx_stitch(&T, 0u, &mask) == ZTERRIDX_E_STATE);
    assert(zterridx_query_rect(&T, &r, 0u, out, 4u, &n) == ZTERRIDX_E_STATE);
    assert(zterridx_query_radius(&T, 0.0, 0.0, 1.0, 0u, out, 4u, &n) == ZTERRIDX_E_STATE);
    assert(added == 77u && n == 77u && out[0] == 9u && out[3] == 9u && mask == 77u);
    cfg.max_lod = ZTERRIDX_MAX_LOD + 1u;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_E_ARGS);
    cfg.max_lod = 2u;
    cfg.capacity = ZTERRIDX_MAX_TILES + 1u;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_E_ARGS);
    cfg.capacity = 0u;
    for (unsigned i = 0u; i < 4u; i++) {
        cfg.extent = bad[i];
        assert(zterridx_init(&T, &cfg) == ZTERRIDX_E_ARGS);
    }
    assert(T.count == 0u);
    cfg.extent = 100.0;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(T.count == 1u && T.cfg.capacity == ZTERRIDX_MAX_TILES);
    assert(zterridx_at(&T, 0u)->leaf == 1u && zterridx_at(&T, 0u)->payload == 5u);
    assert(zterridx_init(&T, &T.cfg) == ZTERRIDX_E_ALIAS); /* cfg inside *s: cleared first */
    assert(T.count == 1u && zterridx_at(&T, 0u)->payload == 5u);
}

/* Keys and indices out of range, directions that do not exist, and splits
 * past the deepest level or of an already split tile. T keeps max_lod 2. */
static void test_range(void)
{
    uint8_t mask = 0u, sector[ZTERRIDX_SECTORS + 1u];
    uint32_t out[4], n = 0u, added = 77u;
    assert(zterridx_find(&T, 1u, 0u, 0u) == ZTERRIDX_NONE);
    assert(zterridx_find(&T, 3u, 0u, 0u) == ZTERRIDX_NONE);
    assert(zterridx_find(&T, 0u, 1u, 0u) == ZTERRIDX_NONE);
    assert(zterridx_find(&T, 0u, 0u, UINT32_MAX) == ZTERRIDX_NONE);
    assert(zterridx_find(&T, UINT32_MAX, UINT32_MAX, UINT32_MAX) == ZTERRIDX_NONE);
    assert(zterridx_at(&T, 1u) == NULL && zterridx_at(&T, UINT32_MAX) == NULL);
    assert(zterridx_set_payload(&T, 1u, 1u) == ZTERRIDX_E_RANGE);
    assert(zterridx_split(&T, 1u, &added) == ZTERRIDX_E_RANGE && added == 77u);
    assert(zterridx_split(&T, UINT32_MAX, NULL) == ZTERRIDX_E_RANGE);
    assert(zterridx_stitch_edge(0u, 4u) == 0xFFu);
    assert(zterridx_edge(&T, 1u, 0u, out, &n) == ZTERRIDX_E_RANGE);
    assert(zterridx_edge(&T, 0u, 4u, out, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_edge(&T, 0u, UINT32_MAX, out, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_corner(&T, 0u, 4u, out, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_corner(&T, UINT32_MAX, 0u, out, &n) == ZTERRIDX_E_RANGE);
    assert(zterridx_ring(&T, 1u, out, sector) == ZTERRIDX_E_RANGE);
    assert(zterridx_stitch(&T, UINT32_MAX, &mask) == ZTERRIDX_E_RANGE);
    assert(zterridx_split(&T, 0u, &added) == ZTERRIDX_OK);
    assert(zterridx_split(&T, 0u, NULL) == ZTERRIDX_E_STATE);
    assert(zterridx_stitch(&T, 0u, &mask) == ZTERRIDX_E_STATE);
    assert(zterridx_ring(&T, 0u, out, sector) == ZTERRIDX_E_STATE);
    assert(zterridx_edge(&T, 0u, 0u, out, &n) == ZTERRIDX_E_STATE);
    assert(zterridx_corner(&T, 0u, 0u, out, &n) == ZTERRIDX_E_STATE);
    assert(zterridx_split(&T, zterridx_find(&T, 1u, 0u, 0u), &added) == ZTERRIDX_OK);
    assert(zterridx_split(&T, zterridx_find(&T, 2u, 0u, 0u), &added) == ZTERRIDX_E_RANGE);
    assert(added == 4u && T.count == 9u);
}

/* Outputs inside the store, or inside each other, are refused before anything
 * is written; the store and the outputs stay as they were. */
static void test_alias(void)
{
    const uint32_t leaf = zterridx_find(&T, 1u, 1u, 1u);
    const uint64_t before = zterridx_digest(&T);
    const zterridx_rect r = { 0.0, 0.0, 50.0, 50.0 };
    uint32_t out[8] = { 9u, 9u, 9u, 9u, 9u, 9u, 9u, 9u };
    uint8_t sector[ZTERRIDX_SECTORS + 1u];
    uint32_t n = 77u, added = 77u;
    assert(leaf != ZTERRIDX_NONE);
    assert(zterridx_edge(&T, leaf, 0u, &T.count, &n) == ZTERRIDX_E_ALIAS);
    assert(zterridx_edge(&T, leaf, 0u, (uint32_t *)T.tiles, &n) == ZTERRIDX_E_ALIAS);
    assert(zterridx_edge(&T, leaf, 0u, out, &T.count) == ZTERRIDX_E_ALIAS);
    assert(zterridx_edge(&T, leaf, 0u, out, (uint32_t *)&T.cfg) == ZTERRIDX_E_ALIAS);
    assert(zterridx_edge(&T, leaf, 0u, out, out + 1u) == ZTERRIDX_E_ALIAS);
    assert(zterridx_corner(&T, leaf, 0u, (uint32_t *)&T.tiles[9].x, &n) == ZTERRIDX_E_ALIAS);
    assert(zterridx_ring(&T, leaf, (uint32_t *)&T.tiles[9], sector) == ZTERRIDX_E_ALIAS);
    assert(zterridx_ring(&T, leaf, out, (uint8_t *)&T.tiles[9]) == ZTERRIDX_E_ALIAS);
    assert(zterridx_ring(&T, leaf, out, (uint8_t *)out) == ZTERRIDX_E_ALIAS);
    assert(zterridx_stitch(&T, leaf, (uint8_t *)&T.tiles[9].lod) == ZTERRIDX_E_ALIAS);
    assert(zterridx_split(&T, leaf, &T.count) == ZTERRIDX_E_ALIAS);
    assert(zterridx_query_rect(&T, &r, 0u, (uint32_t *)&T.tiles[5], 4u, &n) == ZTERRIDX_E_ALIAS);
    assert(zterridx_query_rect(&T, &r, 0u, out, 4u, &T.count) == ZTERRIDX_E_ALIAS);
    assert(zterridx_query_radius(&T, 0.0, 0.0, 10.0, 0u, out, 4u, out + 2u) == ZTERRIDX_E_ALIAS);
    assert(zterridx_digest(&T) == before);
    assert(n == 77u && added == 77u && out[0] == 9u && out[7] == 9u);
    assert(zterridx_edge(&T, leaf, 0u, out, &n) == ZTERRIDX_OK); /* separate outputs pass */
    fold(n);
}

/* Capacity is all or nothing: a split that fits by itself but whose
 * balancing cascade does not is refused and leaves the store as it was. */
static void test_capacity(void)
{
    zterridx_config cfg = { MAIN_LOD, 9u, 1000.0, 0u };
    uint32_t added = 77u;
    uint64_t before;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(zterridx_split(&T, 0u, &added) == ZTERRIDX_OK && added == 4u && T.count == 5u);
    assert(zterridx_split(&T, zterridx_find(&T, 1u, 0u, 0u), &added) == ZTERRIDX_OK);
    assert(added == 4u && T.count == 9u);
    before = zterridx_digest(&T);
    assert(zterridx_split(&T, zterridx_find(&T, 1u, 1u, 1u), &added) == ZTERRIDX_E_CAPACITY);
    assert(T.count == 9u && added == 4u && zterridx_digest(&T) == before);
    check_all(&T);
    cfg.capacity = 17u;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(zterridx_split(&T, 0u, NULL) == ZTERRIDX_OK);
    assert(zterridx_split(&T, zterridx_find(&T, 1u, 1u, 1u), NULL) == ZTERRIDX_OK);
    before = zterridx_digest(&T);
    assert(zterridx_split(&T, zterridx_find(&T, 2u, 2u, 2u), &added) == ZTERRIDX_E_CAPACITY);
    assert(T.count == 9u && zterridx_digest(&T) == before);
    check_all(&T);
    cfg.capacity = 21u;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(zterridx_split(&T, 0u, NULL) == ZTERRIDX_OK);
    assert(zterridx_split(&T, zterridx_find(&T, 1u, 1u, 1u), NULL) == ZTERRIDX_OK);
    assert(zterridx_split(&T, zterridx_find(&T, 2u, 2u, 2u), &added) == ZTERRIDX_OK);
    assert(added == 12u && T.count == 21u);
    cfg.capacity = 1u;
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(zterridx_split(&T, 0u, &added) == ZTERRIDX_E_CAPACITY && T.count == 1u);
}

/* Known answers. Root, then the north-east child, then its south-west child:
 * the last split forces the north-west and the south-east leaf to split too. */
static void build_known(zterridx_store *s)
{
    const zterridx_config cfg = { 3u, 0u, 800.0, 0u };
    uint32_t added = 0u;
    assert(zterridx_init(s, &cfg) == ZTERRIDX_OK);
    assert(zterridx_split(s, 0u, &added) == ZTERRIDX_OK);
    assert(zterridx_split(s, zterridx_find(s, 1u, 1u, 1u), &added) == ZTERRIDX_OK);
    assert(zterridx_split(s, zterridx_find(s, 2u, 2u, 2u), &added) == ZTERRIDX_OK);
    assert(added == 12u && s->count == 21u);
}

static uint8_t mask_of(const zterridx_store *s, unsigned lod, uint32_t x, uint32_t y)
{
    uint8_t mask = 0u;
    assert(zterridx_stitch(s, zterridx_find(s, lod, x, y), &mask) == ZTERRIDX_OK);
    return mask;
}

static void test_known(void)
{
    uint32_t leaves = 0u;
    build_known(&S);
    for (uint32_t i = 0u; i < S.count; i++) leaves += S.tiles[i].leaf;
    assert(leaves == 16u);
    assert(zterridx_at(&S, zterridx_find(&S, 1u, 0u, 0u))->leaf == 1u);
    assert(zterridx_at(&S, zterridx_find(&S, 1u, 0u, 1u))->leaf == 0u);
    assert(zterridx_at(&S, zterridx_find(&S, 1u, 1u, 0u))->leaf == 0u);
    assert(zterridx_at(&S, zterridx_find(&S, 2u, 2u, 2u))->leaf == 0u);
    assert(zterridx_at(&S, zterridx_find(&S, 3u, 5u, 5u))->leaf == 1u);
    assert(zterridx_find(&S, 3u, 0u, 0u) == ZTERRIDX_NONE);
    assert(mask_of(&S, 1u, 0u, 0u) == 0xF5u); /* finer north and east; border south and west */
    assert(mask_of(&S, 2u, 1u, 2u) == 0x24u); /* finer east; coarser south */
    assert(mask_of(&S, 3u, 4u, 4u) == 0xA0u); /* coarser south and west */
    check_all(&S);
}

/* Frustum footprint and radius enumeration against the reference model, then
 * the argument guards. Level 3 tiles are 100 wide. */
static void test_queries(void)
{
    const zterridx_rect whole = { 0.0, 0.0, 800.0, 800.0 };
    const zterridx_rect inner = { 450.0, 450.0, 550.0, 550.0 };
    const zterridx_rect exact = { 0.0, 0.0, 400.0, 400.0 }; /* touching neighbors count */
    const zterridx_rect outside = { 5000.0, 5000.0, 6000.0, 6000.0 };
    const zterridx_rect huge = { -1e300, -1e300, 1e300, 1e300 };
    zterridx_rect bad = { 600.0, 450.0, 550.0, 550.0 };
    uint32_t out[4] = { 9u, 9u, 9u, 9u }, keep[4], n = 0u;
    build_known(&S);
    expect_rect(&S, &whole, 0u);
    expect_rect(&S, &whole, ZTERRIDX_LEAVES);
    expect_rect(&S, &inner, ZTERRIDX_LEAVES);
    expect_rect(&S, &exact, ZTERRIDX_LEAVES);
    expect_rect(&S, &outside, ZTERRIDX_LEAVES);
    expect_rect(&S, &huge, ZTERRIDX_LEAVES);
    expect_disk(&S, 0.0, 0.0, 250.0);
    expect_disk(&S, 400.0, 400.0, 0.0);
    expect_disk(&S, 500.0, 500.0, 150.0);
    expect_disk(&S, 1e300, -1e300, 1.0);
    assert(zterridx_query_rect(&S, &inner, ZTERRIDX_LEAVES, out, 3u, &n) == ZTERRIDX_E_CAPACITY);
    assert(zterridx_query_rect(&S, &inner, ZTERRIDX_LEAVES, out, 4u, &n) == ZTERRIDX_OK && n == 4u);
    memcpy(keep, out, sizeof out);
    assert(zterridx_query_rect(&S, &bad, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    bad.x0 = 450.0;
    bad.y0 = NAN;
    assert(zterridx_query_rect(&S, &bad, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_rect(&S, &whole, 0u, out, 4u, &n) == ZTERRIDX_E_CAPACITY);
    assert(zterridx_query_rect(&S, &inner, 2u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_rect(&S, &inner, 0u, NULL, 1u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&S, 0.0, 0.0, -1.0, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&S, NAN, 0.0, 1.0, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&S, 0.0, INFINITY, 1.0, 0u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&S, 0.0, 0.0, 1.0, 4u, out, 4u, &n) == ZTERRIDX_E_ARGS);
    assert(zterridx_query_radius(&S, 0.0, 0.0, 250.0, 0u, out, 0u, &n) == ZTERRIDX_E_CAPACITY);
    assert(n == 4u && memcmp(out, keep, sizeof out) == 0);
    /* Squaring both the gap and radius would compare two infinities. */
    const zterridx_config root = { 0u, 1u, 1000.0, 0u };
    assert(zterridx_init(&T, &root) == ZTERRIDX_OK);
    assert(zterridx_query_radius(&T, 1e170, 0.0, 1e160, ZTERRIDX_LEAVES, out, 4u, &n) == ZTERRIDX_OK);
    assert(n == 0u);
    assert(brute_disk(&T, 8e159, 8e159, 1e160, (uint32_t[REF_MAX_HITS]){0}) == 0u);
    assert(zterridx_query_radius(&T, 8e159, 8e159, 1e160, ZTERRIDX_LEAVES, out, 4u, &n) == ZTERRIDX_OK);
    assert(n == 0u);
}

static uint32_t next(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state;
}

/* Arbitrary splits: every round splits one pseudo-random leaf and proves
 * every invariant again on the whole store. */
static void test_random(void)
{
    const zterridx_config cfg = { MAIN_LOD, 0u, 1000.0, 0u };
    static uint32_t picks[ZTERRIDX_MAX_TILES];
    uint32_t state = 20261214u;
    assert(zterridx_init(&S, &cfg) == ZTERRIDX_OK);
    for (unsigned round = 0u; round < 48u; round++) {
        uint32_t m = 0u, added = 0u;
        for (uint32_t i = 0u; i < S.count; i++)
            if (S.tiles[i].leaf && S.tiles[i].lod < MAIN_LOD) picks[m++] = i;
        assert(m > 0u);
        assert(zterridx_split(&S, picks[next(&state) % m], &added) == ZTERRIDX_OK);
        check_all(&S);
        fold(added);
    }
    expect_rect(&S, &(const zterridx_rect){ 100.0, 100.0, 700.0, 700.0 }, ZTERRIDX_LEAVES);
    expect_rect(&S, &(const zterridx_rect){ 500.0, 500.0, 500.0, 500.0 }, 0u);
    expect_disk(&S, 500.0, 500.0, 300.0);
    expect_disk(&S, 250.0, 750.0, 100.0);
    fold(S.count);
}

/* Equal stores digest alike whatever path built them; a payload change shows.
 * The four children of the root are split in opposite orders. */
static void test_digest(void)
{
    const zterridx_config cfg = { MAIN_LOD, 0u, 1000.0, 7u };
    uint64_t a, b, empty, first;
    assert(zterridx_init(&S, &cfg) == ZTERRIDX_OK);
    empty = zterridx_digest(&S);
    assert(zterridx_split(&S, 0u, NULL) == ZTERRIDX_OK);
    first = zterridx_digest(&S);
    for (unsigned k = 0u; k < 4u; k++)
        assert(zterridx_split(&S, zterridx_find(&S, 1u, k & 1u, k >> 1), NULL) == ZTERRIDX_OK);
    a = zterridx_digest(&S);
    assert(zterridx_init(&T, &cfg) == ZTERRIDX_OK);
    assert(zterridx_split(&T, 0u, NULL) == ZTERRIDX_OK);
    for (unsigned k = 4u; k-- > 0u;)
        assert(zterridx_split(&T, zterridx_find(&T, 1u, k & 1u, k >> 1), NULL) == ZTERRIDX_OK);
    b = zterridx_digest(&T);
    assert(a == b && a != empty && a != first);
    assert(zterridx_reset(&T) == ZTERRIDX_OK && zterridx_digest(&T) == empty);
    assert(zterridx_set_payload(&T, 0u, 8u) == ZTERRIDX_OK && zterridx_digest(&T) != empty);
    assert(zterridx_reset(&T) == ZTERRIDX_OK && zterridx_digest(&T) == empty);
    fold64(a);
    fold64(empty);
}

int main(void)
{
    digest = FNV_BASIS;
    test_null();
    test_empty();
    test_range();
    test_alias();
    test_capacity();
    test_known();
    test_queries();
    test_random();
    test_digest();
    assert(digest == UINT64_C(0xd90f81b0c869d9dc)); /* pins the whole run */
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

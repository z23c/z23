/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* zquadtree demo and API contract check: walks each structure through a
 * small scenario, verifies the deterministic contract and exits nonzero on
 * any mismatch. */
#include "zquadtree/zquadtree.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_checks, g_fails;

static void expect(int ok, const char *what, int line)
{
    g_checks++;
    if (!ok) { g_fails++; printf("  FAIL line %d: %s\n", line, what); }
}
#define CHECK(c) expect((int)(c), #c, __LINE__)
#define NIL UINT32_MAX
static int same_tile(struct zqt_tile a, struct zqt_tile b) { return a.lod == b.lod && a.tx == b.tx && a.ty == b.ty; }
static int same_box(struct zqt_aabb a, struct zqt_aabb b) { return a.min_x == b.min_x && a.min_y == b.min_y && a.max_x == b.max_x && a.max_y == b.max_y; }
#define GOLD_EMPTY 0x9ca066f1a4ab2eeaULL /* digest of an empty tracker */
#define GOLD_ONE 0x39473888d946a0faULL /* digest of {id 7, 300 bytes, tick 1, unpinned, tier 2} */

static struct zqt_tile_node g_nodes[97];
static struct zqt_quad_index g_qi;
static struct zqt_cell g_cells[64];
static struct zqt_spatial_hash g_sh;
static struct zqt_it_node g_inodes[32];
static struct zqt_interval_tree g_it;
static struct zqt_evict_entry g_ent[8], g_ent2[4];
static struct zqt_evict_tracker g_tr, g_tr2;

static struct zqt_tile tl(uint32_t lod, uint32_t tx, uint32_t ty) { return (struct zqt_tile){ lod, tx, ty }; }
static struct zqt_aabb bx(double x0, double y0, double x1, double y1) { return (struct zqt_aabb){ x0, y0, x1, y1 }; }
static uint64_t victim_id(const uint32_t *v, uint32_t i) { return g_tr.entries[v[i]].asset_id; }

/* ---- terrain quadtree tile index ------------------------------------- */

static void check_quad_tiles(void)
{
    struct zqt_tile got[8];
    struct zqt_aabb b;
    uint32_t n = 0;
    CHECK(zqt_quad_init(&g_qi, bx(-8, -8, 8, 8), 4, g_nodes, 97) == ZQT_OK);
    CHECK(zqt_quad_split(&g_qi, tl(0, 0, 0)) == ZQT_OK && zqt_quad_split(&g_qi, tl(0, 0, 0)) == ZQT_ERR_STATE);
    CHECK(zqt_quad_split(&g_qi, tl(1, 1, 1)) == ZQT_OK && zqt_quad_split(&g_qi, tl(3, 0, 0)) == ZQT_ERR_ABSENT);
    CHECK(zqt_quad_find(&g_qi, tl(2, 3, 2)) != NIL && zqt_quad_find(&g_qi, tl(3, 0, 0)) == NIL);
    CHECK(zqt_quad_cover(&g_qi, tl(4, 13, 11)) == zqt_quad_find(&g_qi, tl(2, 3, 2)));
    CHECK(zqt_quad_cover(&g_qi, tl(2, 0, 0)) == zqt_quad_find(&g_qi, tl(1, 0, 0)));
    CHECK(zqt_quad_bounds(&g_qi, tl(2, 1, 1), &b) == ZQT_OK && same_box(b, (struct zqt_aabb){ -4, -4, 0, 0 }));
    CHECK(zqt_quad_bounds(&g_qi, tl(0, 0, 0), &b) == ZQT_OK && same_box(b, g_qi.world));
    CHECK(zqt_quad_query(&g_qi, bx(-1, -1, 1, 1), NULL, 0, &n) == ZQT_ERR_CAPACITY && n == 4);
    CHECK(zqt_quad_query(&g_qi, bx(-1, -1, 1, 1), got, 8, &n) == ZQT_OK && n == 4);
    CHECK(same_tile(got[0], tl(1, 0, 0)) && same_tile(got[3], tl(2, 2, 2))); /* root-first depth-first order */
    CHECK(zqt_quad_query(&g_qi, bx(20, 20, 30, 30), got, 8, &n) == ZQT_OK && n == 0);
    CHECK(zqt_quad_bounds(&g_qi, tl(0, 0, 0), NULL) == ZQT_ERR_ARG && zqt_quad_bounds(&g_qi, tl(0, 4, 0), &b) == ZQT_ERR_RANGE);
}

static void check_quad_neighbors(void)
{
    struct zqt_tile nb;
    CHECK(zqt_quad_neighbor(&g_qi, tl(2, 1, 1), ZQT_DIR_N, &nb) == ZQT_OK && same_tile(nb, tl(2, 1, 2)));
    CHECK(zqt_quad_neighbor(&g_qi, tl(2, 1, 1), ZQT_DIR_E, &nb) == ZQT_OK && same_tile(nb, tl(2, 2, 1)));
    CHECK(zqt_quad_neighbor(&g_qi, tl(2, 1, 1), ZQT_DIR_S, &nb) == ZQT_OK && same_tile(nb, tl(2, 1, 0)));
    CHECK(zqt_quad_neighbor(&g_qi, tl(2, 1, 1), ZQT_DIR_W, &nb) == ZQT_OK && same_tile(nb, tl(2, 0, 1)));
    CHECK(zqt_quad_neighbor(&g_qi, tl(2, 0, 0), ZQT_DIR_W, &nb) == ZQT_ERR_RANGE); /* no wrap */
    CHECK(zqt_quad_neighbor(&g_qi, tl(2, 3, 3), ZQT_DIR_N, &nb) == ZQT_ERR_RANGE);
    CHECK(zqt_quad_neighbor(&g_qi, tl(0, 0, 0), ZQT_DIR_E, &nb) == ZQT_ERR_RANGE);
    CHECK(zqt_quad_neighbor(&g_qi, tl(5, 0, 0), ZQT_DIR_E, &nb) == ZQT_ERR_RANGE); /* beyond max_lod */
    CHECK(zqt_quad_neighbor(&g_qi, tl(1, 0, 0), ZQT_DIR_N, NULL) == ZQT_ERR_ARG);
}

static void check_quad_merge(void)
{
    struct zqt_aabb b;
    CHECK(zqt_quad_init(&g_qi, bx(-8, -8, 8, 8), 4, g_nodes, 5) == ZQT_OK);
    CHECK(zqt_quad_split(&g_qi, tl(0, 0, 0)) == ZQT_OK && zqt_quad_split(&g_qi, tl(1, 0, 0)) == ZQT_ERR_CAPACITY);
    CHECK(zqt_quad_merge(&g_qi, tl(0, 0, 0)) == ZQT_OK && g_qi.node_count == 1);
    CHECK(zqt_quad_merge(&g_qi, tl(0, 0, 0)) == ZQT_ERR_STATE && zqt_quad_merge(&g_qi, tl(2, 0, 0)) == ZQT_ERR_ABSENT);
    CHECK(zqt_quad_init(&g_qi, bx(-8, -8, 8, 8), 4, g_nodes, 97) == ZQT_OK && zqt_quad_split(&g_qi, tl(0, 0, 0)) == ZQT_OK);
    CHECK(zqt_quad_split(&g_qi, tl(1, 0, 0)) == ZQT_OK && zqt_quad_split(&g_qi, tl(2, 0, 0)) == ZQT_OK);
    CHECK(zqt_quad_split(&g_qi, tl(3, 0, 0)) == ZQT_OK && zqt_quad_split(&g_qi, tl(4, 0, 0)) == ZQT_ERR_RANGE);
    CHECK(zqt_quad_bounds(&g_qi, tl(4, 0, 0), &b) == ZQT_OK && same_box(b, bx(-8, -8, -7, -7)));
    CHECK(zqt_quad_merge(&g_qi, tl(1, 0, 0)) == ZQT_OK && g_qi.node_count == 5); /* drops three levels */
    CHECK(zqt_quad_split(&g_qi, tl(1, 0, 0)) == ZQT_OK && zqt_quad_split(&g_qi, tl(1, 1, 1)) == ZQT_OK);
}

/* ---- fixed-bucket spatial hash --------------------------------------- */

static void check_hash(void)
{
    struct zqt_cell c;
    uint32_t h = 0, cursor = 0, reclaimed = 0;
    CHECK(zqt_hash_init(&g_sh, g_cells, 64) == ZQT_OK && g_sh.max_used == 56);
    CHECK(zqt_hash_insert(&g_sh, -1, 2, -3, 42) == ZQT_OK && zqt_hash_insert(&g_sh, -1, 2, -3, 43) == ZQT_ERR_STATE);
    CHECK(zqt_hash_find(&g_sh, -1, 2, -3, &h) == ZQT_OK && h == 42 && zqt_hash_find(&g_sh, -1, 2, -3, NULL) == ZQT_OK);
    CHECK(zqt_hash_remove(&g_sh, -1, 2, -3, &h) == ZQT_OK && h == 42 && g_sh.live == 0 && g_sh.tombstones == 1);
    CHECK(zqt_hash_remove(&g_sh, -1, 2, -3, &h) == ZQT_ERR_ABSENT && zqt_hash_find(&g_sh, -1, 2, -3, &h) == ZQT_ERR_ABSENT);
    CHECK(zqt_hash_compact(&g_sh, &reclaimed) == ZQT_OK && reclaimed == 1 && g_sh.used == 0);
    CHECK(zqt_hash_insert(&g_sh, 5, -5, 5, 7) == ZQT_OK && zqt_hash_insert(&g_sh, 6, -6, 6, 8) == ZQT_OK);
    CHECK(zqt_hash_next(&g_sh, &cursor, &c) == ZQT_OK && zqt_hash_next(&g_sh, &cursor, &c) == ZQT_OK);
    CHECK(zqt_hash_next(&g_sh, &cursor, &c) == ZQT_END && zqt_hash_clear(&g_sh) == ZQT_OK);
    CHECK(zqt_hash_next(&g_sh, &cursor, &c) == ZQT_END && g_sh.used == 0);
}

static void check_hash_null(void)
{
    struct zqt_spatial_hash zero;
    uint32_t h = 0;
    memset(&zero, 0, sizeof zero); /* a zeroed table is refused by every call */
    CHECK(zqt_hash_insert(&zero, 0, 0, 0, 1) == ZQT_ERR_ARG && zqt_hash_find(&zero, 0, 0, 0, &h) == ZQT_ERR_ARG);
    CHECK(zqt_hash_remove(&zero, 0, 0, 0, &h) == ZQT_ERR_ARG && zqt_hash_compact(&zero, NULL) == ZQT_ERR_ARG);
    CHECK(zqt_hash_clear(&zero) == ZQT_ERR_ARG && zqt_hash_next(&zero, &h, g_cells) == ZQT_ERR_ARG);
    CHECK(!zqt_aabb_overlaps(NULL, NULL) && zqt_aabb_overlaps(&(struct zqt_aabb){ 0, 0, 1, 1 }, &(struct zqt_aabb){ 1, 1, 2, 2 }));
    CHECK(!zqt_aabb_overlaps(&(struct zqt_aabb){ 0, 0, 1, 1 }, &(struct zqt_aabb){ 2, 0, 3, 1 }));
}

/* ---- 1D interval tree ------------------------------------------------ */

static void check_interval_query(void)
{
    uint32_t got[8], n = 0;
    CHECK(zqt_it_init(&g_it, g_inodes, 32) == ZQT_OK);
    CHECK(zqt_it_insert(&g_it, 1, 3, 5) == ZQT_OK && zqt_it_insert(&g_it, 3, 5, 6) == ZQT_OK);
    CHECK(zqt_it_insert(&g_it, 3, 5, 6) == ZQT_ERR_STATE && zqt_it_insert(&g_it, 3, 5, 7) == ZQT_OK);
    CHECK(zqt_it_query(&g_it, 3, 3, got, 8, &n) == ZQT_OK && n == 3); /* closed endpoints: all three hold 3 */
    CHECK(zqt_it_query(&g_it, 1, 1, got, 8, &n) == ZQT_OK && n == 1 && got[0] == 5);
    CHECK(zqt_it_query(&g_it, 5, 5, got, 8, &n) == ZQT_OK && n == 2); /* both [3, 5] spans */
    CHECK(zqt_it_query(&g_it, 0.5, 2.5, got, 8, &n) == ZQT_OK && n == 1 && got[0] == 5);
    CHECK(zqt_it_query(&g_it, 5.5, 9, got, 8, &n) == ZQT_OK && n == 0);
    CHECK(zqt_it_query(&g_it, 3, 3, got, 1, &n) == ZQT_ERR_CAPACITY && n == 3); /* count-only probe */
    CHECK(zqt_it_query(&g_it, 2, 1, NULL, 0, &n) == ZQT_ERR_ARG && zqt_it_query(&g_it, 3, 3, NULL, 0, NULL) == ZQT_ERR_ARG);
}

static void check_interval_remove(void)
{
    uint32_t got[8], n = 0;
    CHECK(zqt_it_remove(&g_it, 3, 5, 6) == ZQT_OK && zqt_it_query(&g_it, 3, 3, got, 8, &n) == ZQT_OK && n == 2);
    CHECK(zqt_it_remove(&g_it, 3, 5, 6) == ZQT_ERR_ABSENT && zqt_it_remove(&g_it, 3, 5, 7) == ZQT_OK);
    CHECK(zqt_it_query(&g_it, 3, 3, got, 8, &n) == ZQT_OK && n == 1 && got[0] == 5 && g_it.node_count == 1);
    CHECK(zqt_it_remove(&g_it, 1, 3, 5) == ZQT_OK && g_it.node_count == 0 && zqt_it_query(&g_it, 0, 9, got, 8, &n) == ZQT_OK && n == 0);
}

static void check_interval_null(void)
{
    struct zqt_interval_tree zero;
    uint32_t n = 0;
    memset(&zero, 0, sizeof zero); /* a zeroed tree is refused by every call */
    CHECK(zqt_it_insert(&zero, 0, 1, 0) == ZQT_ERR_ARG && zqt_it_remove(&zero, 0, 1, 0) == ZQT_ERR_ARG);
    CHECK(zqt_it_query(&zero, 0, 1, NULL, 0, &n) == ZQT_ERR_ARG && zqt_it_init(&zero, g_inodes, 0) == ZQT_ERR_ARG);
    CHECK(zqt_it_init(&zero, NULL, 32) == ZQT_ERR_ARG && zqt_it_init(NULL, g_inodes, 32) == ZQT_ERR_ARG);
    CHECK(zqt_it_init(&g_it, g_inodes, 32) == ZQT_OK && zqt_it_insert(&g_it, NAN, 1, 0) == ZQT_ERR_ARG);
    CHECK(zqt_it_insert(&g_it, 0, INFINITY, 0) == ZQT_ERR_ARG && zqt_it_insert(&g_it, 2, 1, 0) == ZQT_ERR_ARG);
    CHECK(zqt_it_query(&g_it, 0, NAN, NULL, 0, &n) == ZQT_ERR_ARG && zqt_it_query(&g_it, INFINITY, INFINITY, NULL, 0, &n) == ZQT_ERR_ARG);
    CHECK(zqt_it_query(&g_it, 2, 1, NULL, 0, &n) == ZQT_ERR_ARG && zqt_it_query(&g_it, 0, 1, NULL, 4, &n) == ZQT_ERR_ARG);
    CHECK(zqt_it_insert(&g_it, 4, 4, 9) == ZQT_OK && zqt_it_query(&g_it, 4, 4, NULL, 0, &n) == ZQT_ERR_CAPACITY && n == 1); /* an empty span is a point */
}

/* ---- eviction metadata ----------------------------------------------- */

static void check_evict_pins(void)
{
    struct zqt_evict_entry e;
    uint32_t v[4], n = 0, i;
    uint64_t gen = 0;
    CHECK(zqt_evict_init(&g_tr, g_ent, 4, 100) == ZQT_OK);
    for (i = 0; i < 4; i++) CHECK(zqt_evict_insert(&g_tr, i + 1, 25, 0) == ZQT_OK);
    CHECK(zqt_evict_insert(&g_tr, 5, 0, 0) == ZQT_ERR_CAPACITY); /* cap reached, even for an empty asset */
    CHECK(zqt_evict_find(&g_tr, 3, &e) == ZQT_OK && e.byte_size == 25 && e.priority_tier == 0 && e.pin_count == 0);
    for (i = 0; i < 3; i++) CHECK(zqt_evict_pin(&g_tr, 1) == ZQT_OK);
    CHECK(zqt_evict_find(&g_tr, 1, &e) == ZQT_OK && e.pin_count == 3);
    n = 99; /* must survive a rejected select */
    CHECK(zqt_evict_select(&g_tr, 100, v, 4, &n, &gen) == ZQT_ERR_BUDGET && n == 99); /* only 75 unpinned */
    CHECK(zqt_evict_select(&g_tr, 75, v, 4, &n, &gen) == ZQT_OK && n == 3 && victim_id(v, 0) == 2 && victim_id(v, 2) == 4);
    CHECK(zqt_evict_commit(&g_tr, v, 3, gen) == ZQT_OK && g_tr.count == 1 && g_tr.used_bytes == 25);
    CHECK(zqt_evict_select(&g_tr, 75, v, 4, &n, &gen) == ZQT_OK && n == 0); /* fits without touching the pinned asset */
}

static void check_evict_budget(void)
{
    uint32_t v[2], n = 0, i;
    uint64_t gen = 0;
    for (i = 0; i < 3; i++) CHECK(zqt_evict_unpin(&g_tr, 1) == ZQT_OK);
    CHECK(zqt_evict_unpin(&g_tr, 1) == ZQT_ERR_STATE); /* pin underflow */
    CHECK(zqt_evict_select(&g_tr, 100, v, 2, &n, &gen) == ZQT_OK && n == 1 && victim_id(v, 0) == 1);
    CHECK(zqt_evict_commit(&g_tr, v, 1, gen) == ZQT_OK && g_tr.count == 0 && zqt_digest(&g_tr) == GOLD_EMPTY);
    CHECK(zqt_evict_insert(&g_tr, 9, 101, 0) == ZQT_ERR_BUDGET && zqt_evict_insert(&g_tr, 9, 100, 0) == ZQT_OK);
    CHECK(zqt_evict_touch(&g_tr, 9) == ZQT_OK && zqt_evict_remove(&g_tr, 9) == ZQT_OK && zqt_evict_remove(&g_tr, 9) == ZQT_ERR_ABSENT);
}

/* Bit-exact digest: golden values, storage-order independence and
 * sensitivity to every entry field. */
static uint64_t g_digest;

static void check_digest_golden(void)
{
    CHECK(zqt_evict_init(&g_tr, g_ent, 8, 1000) == ZQT_OK && zqt_evict_init(&g_tr2, g_ent2, 4, 1000) == ZQT_OK);
    CHECK(zqt_digest(NULL) == 0 && zqt_digest(&g_tr) == GOLD_EMPTY);
    CHECK(zqt_evict_insert(&g_tr, 7, 300, 2) == ZQT_OK && zqt_digest(&g_tr) == GOLD_ONE);
    CHECK(zqt_evict_init(&g_tr, g_ent, 8, 1000) == ZQT_OK);
    CHECK(zqt_evict_insert(&g_tr, 1, 10, 1) == ZQT_OK && zqt_evict_insert(&g_tr, 2, 20, 0) == ZQT_OK && zqt_evict_insert(&g_tr, 3, 30, 7) == ZQT_OK);
    CHECK(zqt_evict_touch(&g_tr, 2) == ZQT_OK && zqt_evict_touch(&g_tr, 1) == ZQT_OK && zqt_evict_pin(&g_tr, 2) == ZQT_OK);
    CHECK(zqt_evict_pin(&g_tr, 2) == ZQT_OK);
    g_digest = zqt_digest(&g_tr);
}

static void check_digest_order(void)
{
    uint64_t e;
    CHECK(zqt_evict_insert(&g_tr2, 2, 20, 0) == ZQT_OK && zqt_evict_insert(&g_tr2, 1, 10, 1) == ZQT_OK && zqt_evict_insert(&g_tr2, 3, 30, 7) == ZQT_OK);
    CHECK(zqt_evict_touch(&g_tr2, 2) == ZQT_OK && zqt_evict_touch(&g_tr2, 1) == ZQT_OK && zqt_evict_pin(&g_tr2, 2) == ZQT_OK);
    CHECK(zqt_evict_pin(&g_tr2, 2) == ZQT_OK && g_digest == zqt_digest(&g_tr2)); /* same residents stored as 2, 1, 3 */
    CHECK(zqt_evict_unpin(&g_tr2, 2) == ZQT_OK && zqt_digest(&g_tr2) != g_digest); /* pin_count is covered */
    e = zqt_digest(&g_tr2);
    CHECK(zqt_evict_touch(&g_tr2, 3) == ZQT_OK && zqt_digest(&g_tr2) != e); /* tick is covered */
}

static void check_evict_null(void)
{
    struct zqt_evict_tracker zero;
    struct zqt_evict_entry e;
    uint32_t v[2] = { 7, 0 }, n = 0;
    uint64_t gen = 0;
    memset(&zero, 0, sizeof zero); /* a zeroed tracker is refused by every call */
    CHECK(zqt_evict_insert(&zero, 1, 1, 0) == ZQT_ERR_ARG && zqt_evict_touch(&zero, 1) == ZQT_ERR_ARG && zqt_evict_pin(&zero, 1) == ZQT_ERR_ARG);
    CHECK(zqt_evict_unpin(&zero, 1) == ZQT_ERR_ARG && zqt_evict_remove(&zero, 1) == ZQT_ERR_ARG && zqt_evict_find(&zero, 1, &e) == ZQT_ERR_ARG);
    CHECK(zqt_evict_select(&zero, 1, v, 2, &n, &gen) == ZQT_ERR_ARG && zqt_evict_commit(&zero, v, 0, gen) == ZQT_ERR_ARG);
    CHECK(zqt_evict_init(&zero, NULL, 4, 100) == ZQT_ERR_ARG && zqt_evict_init(NULL, g_ent, 4, 100) == ZQT_ERR_ARG);
    CHECK(zqt_evict_init(&zero, g_ent, 0, 100) == ZQT_ERR_ARG && zqt_evict_select(&zero, 1, NULL, 1, &n, &gen) == ZQT_ERR_ARG);
    CHECK(zqt_evict_commit(&zero, NULL, 1, gen) == ZQT_ERR_ARG && zqt_evict_find(&zero, 1, NULL) == ZQT_ERR_ARG);
}

/* A fresh tracker: requests beyond the budget fail closed, a request that
 * fits selects nothing, and a committed victim index goes stale. */
static void check_evict_fresh(void)
{
    struct zqt_evict_tracker fresh;
    uint32_t v[2] = { 7, 0 }, n = 99;
    uint64_t gen = 0;
    CHECK(zqt_evict_init(&fresh, g_ent, 4, 100) == ZQT_OK && zqt_evict_select(&fresh, 101, v, 2, &n, &gen) == ZQT_ERR_BUDGET && n == 99);
    CHECK(zqt_evict_select(&fresh, 100, v, 2, &n, &gen) == ZQT_OK && n == 0); /* nothing resident: the whole budget is free */
    CHECK(zqt_evict_insert(&fresh, 1, 50, 0) == ZQT_OK && zqt_evict_commit(&fresh, v, 1, gen) == ZQT_ERR_RANGE); /* stale index */
    CHECK(zqt_evict_select(&fresh, 60, v, 2, &n, &gen) == ZQT_OK && n == 1 && zqt_evict_commit(&fresh, v, 1, gen) == ZQT_OK);
    CHECK(zqt_evict_commit(&fresh, v, 1, gen) == ZQT_ERR_RANGE && fresh.count == 0 && fresh.used_bytes == 0); /* committed, then stale */
}

int main(void)
{
    check_quad_tiles();
    check_quad_neighbors();
    check_quad_merge();
    check_hash();
    check_hash_null();
    check_interval_query();
    check_interval_remove();
    check_interval_null();
    check_evict_pins();
    check_evict_budget();
    check_digest_golden();
    check_digest_order();
    check_evict_null();
    check_evict_fresh();
    printf("zquadtree demo: %d checks, %d failures\n", g_checks, g_fails);
    printf("  terrain quadtree: %u resident tiles, max lod %u\n", g_qi.node_count, (unsigned)g_qi.max_lod);
    printf("  spatial hash: %u live cells in a table of %u; interval tree: %u spans\n", g_sh.live, g_sh.cap, g_it.node_count);
    printf("  eviction digest: %016llx\n", (unsigned long long)zqt_digest(&g_tr));
    return g_fails != 0;
}

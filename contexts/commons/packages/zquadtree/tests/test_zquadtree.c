/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Qualification tests: brute-force oracles, invariants and rejection paths. */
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
static uint64_t g_seed = 0x5eed2026ULL;
static uint32_t rnd(void) { g_seed = g_seed * 6364136223846793005ULL + 1442695040888963407ULL; return (uint32_t)(g_seed >> 32); }
static int32_t rc(int32_t span) { return (int32_t)(rnd() % (uint32_t)(2 * span + 1)) - span; } /* uniform in [-span, span] */
static struct zqt_tile tl(uint32_t lod, uint32_t tx, uint32_t ty) { return (struct zqt_tile){ lod, tx, ty }; }
static struct zqt_aabb bx(double x0, double y0, double x1, double y1) { return (struct zqt_aabb){ x0, y0, x1, y1 }; }
static uint64_t tile_key(struct zqt_tile t) { return ((uint64_t)t.lod << 62) | ((uint64_t)t.tx << 31) | t.ty; }
static void u64_sort(uint64_t *v, uint32_t n)
{
    for (uint32_t i = 1; i < n; i++) for (uint32_t j = i; j > 0 && v[j - 1] > v[j]; j--) { uint64_t t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; }
}

/* True when a and b hold the same multiset of keys. */
static int same_set(uint64_t *a, uint32_t m, uint64_t *b, uint32_t n)
{
    u64_sort(a, m);
    u64_sort(b, n);
    return m == n && (m == 0 || memcmp(a, b, m * sizeof a[0]) == 0);
}

/* ---- quadtree: split/merge churn, then 500 rectangles vs brute force -- */
#define QCAP 97
static struct zqt_tile_node g_qnodes[QCAP];
static struct zqt_quad_index g_qi;
static struct zqt_tile got[QCAP];
static uint64_t keys[QCAP], want[QCAP];

/* Independent bounds: halve the world once per lod bit, leading bit first. */
static struct zqt_aabb oracle_bounds(struct zqt_tile t)
{
    struct zqt_aabb r = g_qi.world;
    for (uint32_t d = 0; d < t.lod; d++) {
        uint32_t bit = 1U << (t.lod - 1 - d);
        if (t.tx & bit) r.min_x = (r.min_x + r.max_x) / 2.0; else r.max_x = (r.min_x + r.max_x) / 2.0;
        if (t.ty & bit) r.min_y = (r.min_y + r.max_y) / 2.0; else r.max_y = (r.min_y + r.max_y) / 2.0;
    }
    return r;
}

/* A random leaf (mode 0), a random tile whose children are leaves (1), or
 * any tile below the root (2). */
static struct zqt_tile quad_pick(int mode)
{
    uint32_t s = 0;
    for (;;) {
        const struct zqt_tile_node *n = &g_qnodes[s];
        int stop = n->child[0] == NIL || (mode == 1 && g_qnodes[n->child[0]].child[0] == NIL)
                   || (mode == 2 && s != 0 && (rnd() & 1));
        if (stop) return tl(n->lod, n->tx, n->ty);
        s = n->child[rnd() % 4];
    }
}

/* Brute force over the live leaf slots (free-list membership says which slots
 * are live) with independent bounds and a centre/half-extent overlap test;
 * also checks that the live leaves tile the world. */
static uint32_t quad_oracle(struct zqt_aabb q)
{
    uint8_t live[QCAP];
    double area = 0.0;
    uint32_t n = 0, s, live_n = QCAP;
    memset(live, 1, sizeof live);
    for (s = g_qi.free_head; s < QCAP; s = g_qnodes[s].parent) { live[s] = 0; live_n--; }
    for (s = 0; s < QCAP; s++) {
        struct zqt_tile t = tl(g_qnodes[s].lod, g_qnodes[s].tx, g_qnodes[s].ty);
        struct zqt_aabb r;
        if (!live[s] || g_qnodes[s].child[0] != NIL) continue;
        r = oracle_bounds(t);
        area += (r.max_x - r.min_x) * (r.max_y - r.min_y);
        if (fabs((q.min_x + q.max_x) - (r.min_x + r.max_x)) <= (q.max_x - q.min_x) + (r.max_x - r.min_x)
            && fabs((q.min_y + q.max_y) - (r.min_y + r.max_y)) <= (q.max_y - q.min_y) + (r.max_y - r.min_y))
            want[n++] = tile_key(t);
    }
    CHECK(live_n == g_qi.node_count && area == 1048576.0);
    return n;
}

static void test_quadtree(void)
{
    struct zqt_aabb q = bx(0, 0, 1024, 1024); uint32_t n, m, full = 0, i, mode;
    CHECK(zqt_quad_init(&g_qi, q, 6, g_qnodes, QCAP) == ZQT_OK);
    for (i = 0; i < 800; i++) { /* split/merge churn; every 16th step is audited */
        struct zqt_tile t = quad_pick(mode = (rnd() % 5 == 0) ? 1 + (int)(rnd() & 1) : 0);
        enum zqt_status st = (mode == 0) ? zqt_quad_split(&g_qi, t) : zqt_quad_merge(&g_qi, t);
        CHECK(st == ZQT_OK || st == ZQT_ERR_STATE || st == ZQT_ERR_CAPACITY || st == ZQT_ERR_RANGE);
        full += st == ZQT_ERR_CAPACITY;
        if (i % 16 == 15) CHECK(quad_oracle(q) > 0);
    }
    CHECK(full > 0); /* the node array really filled up, so deep tiles were split */
    for (i = 0; i < 500; i++) { /* 500 random rectangles, inside and outside the world */
        double x0 = (double)rc(600) + 512.0, y0 = (double)rc(600) + 512.0;
        q = bx(x0, y0, x0 + (double)(rnd() % 300), y0 + (double)(rnd() % 300));
        n = quad_oracle(q);
        CHECK(zqt_quad_query(&g_qi, q, got, QCAP, &m) == ZQT_OK && m == n);
        for (m = 0; m < n; m++) keys[m] = tile_key(got[m]);
        CHECK(same_set(keys, m, want, n));
        if (n == 0) continue;
        CHECK(zqt_quad_query(&g_qi, q, NULL, 0, &m) == ZQT_ERR_CAPACITY && m == n); /* count-only probe */
    }
}

static void test_reject_quad(void)
{
    struct zqt_quad_index zero;
    const double nan = NAN, inf = INFINITY; uint32_t n = 7;
    CHECK(!zqt_aabb_valid(NULL) && zqt_aabb_valid(&(struct zqt_aabb){ 1, 2, 1, 5 }));
    CHECK(!zqt_aabb_valid(&(struct zqt_aabb){ 0, 0, nan, 1 }) && !zqt_aabb_valid(&(struct zqt_aabb){ 0, 0, inf, 1 }));
    CHECK(!zqt_aabb_valid(&(struct zqt_aabb){ 5, 0, 1, 1 }) && !zqt_aabb_valid(&(struct zqt_aabb){ -inf, 0, inf, 1 }));
    CHECK(zqt_quad_init(&g_qi, bx(0, 0, nan, 1), 2, g_qnodes, QCAP) == ZQT_ERR_ARG && zqt_quad_init(&g_qi, bx(4, 0, 1, 1), 2, g_qnodes, QCAP) == ZQT_ERR_ARG);
    CHECK(zqt_quad_init(&g_qi, bx(0, 0, 0, 1), 2, g_qnodes, QCAP) == ZQT_ERR_ARG && zqt_quad_init(&g_qi, bx(0, 0, 1, 1), 31, g_qnodes, QCAP) == ZQT_ERR_ARG);
    CHECK(zqt_quad_init(&g_qi, bx(0, 0, 1, 1), 2, g_qnodes, 0) == ZQT_ERR_ARG && zqt_quad_init(NULL, bx(0, 0, 1, 1), 2, g_qnodes, QCAP) == ZQT_ERR_ARG);
    memset(&zero, 0, sizeof zero); /* a zeroed index is refused by every call */
    CHECK(zqt_quad_split(&zero, tl(0, 0, 0)) == ZQT_ERR_ARG && zqt_quad_merge(&zero, tl(0, 0, 0)) == ZQT_ERR_ARG);
    CHECK(zqt_quad_find(&zero, tl(0, 0, 0)) == NIL && zqt_quad_cover(&zero, tl(0, 0, 0)) == NIL && zqt_quad_query(&zero, bx(0, 0, 1, 1), NULL, 0, &n) == ZQT_ERR_ARG);
    CHECK(zqt_quad_init(&g_qi, bx(0, 0, 8, 8), 3, g_qnodes, QCAP) == ZQT_OK && zqt_quad_query(&g_qi, bx(0, nan, 1, 1), NULL, 0, &n) == ZQT_ERR_ARG);
    CHECK(zqt_quad_query(&g_qi, bx(3, 0, 1, 1), NULL, 0, &n) == ZQT_ERR_ARG && zqt_quad_query(&g_qi, bx(0, 0, inf, inf), NULL, 0, &n) == ZQT_ERR_ARG);
}

/* ---- spatial hash: 2000 mirrored insert/find/remove cycles ------------ */
#define HCAP 64
static struct zqt_cell g_cells[HCAP];
static struct zqt_spatial_hash g_sh;
static struct ref_key { int32_t x, y, z; uint32_t h; } g_ref[HCAP];
static uint32_t g_ref_n;

static int32_t ref_slot(int32_t x, int32_t y, int32_t z)
{
    for (uint32_t i = 0; i < g_ref_n; i++)
        if (g_ref[i].x == x && g_ref[i].y == y && g_ref[i].z == z) return (int32_t)i;
    return -1;
}

/* Whole table against the reference, through the deterministic iterator. */
static void hash_compare(void)
{
    struct zqt_cell c; uint32_t cursor = 0, n = 0;
    while (zqt_hash_next(&g_sh, &cursor, &c) == ZQT_OK) {
        int32_t r = ref_slot(c.cx, c.cy, c.cz);
        CHECK(r >= 0 && g_ref[r].h == c.handle);
        n++;
    }
    CHECK(zqt_hash_next(&g_sh, &cursor, &c) == ZQT_END && n == g_ref_n && g_sh.live == n && g_sh.used == n + g_sh.tombstones);
}

/* One find (and, when remove, one remove) of a random key, mirrored. */
static void hash_step(int remove)
{
    int32_t x = rc(4), y = rc(4), z = rc(4), r = ref_slot(x, y, z);
    enum zqt_status expected = r >= 0 ? ZQT_OK : ZQT_ERR_ABSENT; uint32_t h = 0;
    CHECK(zqt_hash_find(&g_sh, x, y, z, &h) == expected && (r < 0 || g_ref[r].h == h));
    if (!remove) return;
    CHECK(zqt_hash_remove(&g_sh, x, y, z, &h) == expected && (r < 0 || g_ref[r].h == h));
    if (r >= 0) g_ref[r] = g_ref[--g_ref_n];
}

static void test_hash(void)
{
    uint32_t h, before, full = 0, reuse = 0;
    CHECK(zqt_hash_init(&g_sh, g_cells, HCAP) == ZQT_OK && g_sh.max_used == 56);
    for (uint32_t i = 0; i < 2000; i++) {
        int32_t x = rc(3), y = rc(3), z = rc(3); enum zqt_status st;
        before = g_sh.tombstones; st = zqt_hash_insert(&g_sh, x, y, z, h = rnd());
        if (ref_slot(x, y, z) >= 0) CHECK(st == ZQT_ERR_STATE);
        else if (st == ZQT_OK) { g_ref[g_ref_n++] = (struct ref_key){ x, y, z, h }; reuse += g_sh.tombstones + 1 == before; }
        else { CHECK(st == ZQT_ERR_CAPACITY && zqt_hash_compact(&g_sh, NULL) == ZQT_OK && g_sh.tombstones == 0); full++; }
        hash_step(0);
        hash_step(rnd() & 1);
        if (i % 40 == 39) { hash_compare(); zqt_hash_compact(&g_sh, NULL); hash_compare(); }
    }
    CHECK(full > 0 && reuse > 0); /* the load cap and tombstone reuse were both exercised */
    CHECK(zqt_hash_init(&g_sh, g_cells, 0) == ZQT_ERR_ARG && zqt_hash_init(&g_sh, g_cells, 12) == ZQT_ERR_ARG);
    CHECK(zqt_hash_init(&g_sh, NULL, HCAP) == ZQT_ERR_ARG && zqt_hash_init(NULL, g_cells, HCAP) == ZQT_ERR_ARG);
}

/* ---- interval tree: churn against a reference list, 500 ranges vs brute force */
#define ICAP 48
static struct zqt_it_node g_in[ICAP];
static struct zqt_interval_tree g_it;
static struct ref_span { double lo, hi; uint32_t h; } g_span[ICAP];
static uint32_t g_span_n;

static void span_churn(void)
{
    for (uint32_t i = 0; i < 700; i++) { /* inserts and removes, mirrored in the reference */
        double lo = (double)(rnd() % 100000), hi = lo + (double)(rnd() % 8);
        uint32_t k = 0, h = rnd(); enum zqt_status st;
        if (rnd() % 4 == 0 && g_span_n > 0) {
            k = rnd() % g_span_n;
            CHECK(zqt_it_remove(&g_it, g_span[k].lo, g_span[k].hi, g_span[k].h) == ZQT_OK);
            g_span[k] = g_span[--g_span_n];
        } else {
            st = zqt_it_insert(&g_it, lo, hi, h);
            CHECK(st == (g_span_n == ICAP ? ZQT_ERR_CAPACITY : ZQT_OK));
            if (st == ZQT_OK) g_span[g_span_n++] = (struct ref_span){ lo, hi, h };
        }
        CHECK(g_it.node_count == g_span_n);
    }
}

static void test_intervals(void)
{
    uint64_t a[ICAP], b[ICAP]; uint32_t hits[ICAP], n, m;
    CHECK(zqt_it_init(&g_it, g_in, ICAP) == ZQT_OK);
    span_churn();
    for (uint32_t i = 0; i < 500; i++) { /* 500 random ranges against the reference */
        double lo = (double)(rnd() % 100008) - 4.0, hi = lo + (double)(rnd() % 12);
        for (n = 0, m = 0; m < g_span_n; m++) if (g_span[m].lo <= hi && g_span[m].hi >= lo) b[n++] = g_span[m].h;
        CHECK(zqt_it_query(&g_it, lo, hi, hits, ICAP, &m) == ZQT_OK && m == n);
        for (m = 0; m < n; m++) a[m] = hits[m];
        CHECK(same_set(a, m, b, n));
        if (n == 0) continue;
        CHECK(zqt_it_query(&g_it, lo, hi, NULL, 0, &m) == ZQT_ERR_CAPACITY && m == n);
    }
}

/* ---- eviction metadata: pin, tier and LRU order, fail-closed budget ---- */
static struct zqt_evict_entry g_ent[16];
static struct zqt_evict_tracker g_tr;
static uint64_t victim_id(const uint32_t *v, uint32_t i) { return g_tr.entries[v[i]].asset_id; }

static void test_evict_select(void)
{
    uint32_t v[4], n = 0;
    uint64_t gen = 0;
    CHECK(zqt_evict_init(&g_tr, g_ent, 16, 1000) == ZQT_OK);
    CHECK(zqt_evict_insert(&g_tr, 1, 300, 2) == ZQT_OK && zqt_evict_insert(&g_tr, 2, 300, 0) == ZQT_OK);
    CHECK(zqt_evict_insert(&g_tr, 3, 200, 1) == ZQT_OK && zqt_evict_insert(&g_tr, 4, 100, 0) == ZQT_OK);
    CHECK(zqt_evict_touch(&g_tr, 2) == ZQT_OK && zqt_evict_pin(&g_tr, 4) == ZQT_OK && g_tr.used_bytes == 900);
    CHECK(zqt_evict_select(&g_tr, 250, v, 4, &n, &gen) == ZQT_OK && n == 1 && victim_id(v, 0) == 2); /* pinned 4 is skipped */
    n = 99;
    CHECK(zqt_evict_select(&g_tr, 250, NULL, 0, &n, &gen) == ZQT_ERR_CAPACITY && n == 99);
    CHECK(zqt_evict_select(&g_tr, 250, v, 0, &n, &gen) == ZQT_ERR_CAPACITY && n == 99);
    n = 1;
    CHECK(zqt_evict_pin(&g_tr, 1) == ZQT_OK && zqt_evict_pin(&g_tr, 3) == ZQT_OK);
    CHECK(zqt_evict_select(&g_tr, 900, v, 4, &n, &gen) == ZQT_ERR_BUDGET && n == 1); /* only 300 unpinned; outputs untouched */
    CHECK(zqt_evict_select(&g_tr, 1001, v, 4, &n, &gen) == ZQT_ERR_BUDGET); /* more than the whole budget */
    CHECK(zqt_evict_unpin(&g_tr, 4) == ZQT_OK && zqt_evict_select(&g_tr, 250, v, 4, &n, &gen) == ZQT_OK);
    CHECK(n == 2 && victim_id(v, 0) == 4 && victim_id(v, 1) == 2); /* tier 0 first, oldest tick first */
}

static void test_evict_commit(void)
{
    uint32_t v[2], bad = 4, n = 0;
    uint64_t gen = 0;
    CHECK(zqt_evict_select(&g_tr, 250, v, 2, &n, &gen) == ZQT_OK && n == 2 && victim_id(v, 1) == 2);
    CHECK(zqt_evict_commit(&g_tr, v, 2, gen) == ZQT_OK && g_tr.count == 2 && g_tr.used_bytes == 500);
    CHECK(zqt_evict_insert(&g_tr, 5, 500, 9) == ZQT_OK && zqt_evict_insert(&g_tr, 6, 1, 0) == ZQT_ERR_BUDGET);
    CHECK(zqt_evict_insert(&g_tr, 1, 1, 0) == ZQT_ERR_STATE && zqt_evict_unpin(&g_tr, 5) == ZQT_ERR_STATE);
    CHECK(zqt_evict_pin(&g_tr, 5) == ZQT_OK && zqt_evict_select(&g_tr, 1, v, 2, &n, &gen) == ZQT_ERR_BUDGET && n == 2);
    CHECK(zqt_evict_remove(&g_tr, 6) == ZQT_ERR_ABSENT && zqt_evict_commit(&g_tr, &bad, 1, gen) == ZQT_ERR_RANGE);
    CHECK(zqt_evict_remove(&g_tr, 1) == ZQT_OK && zqt_evict_select(&g_tr, 300, v, 2, &n, &gen) == ZQT_OK);
    CHECK(n == 0 && zqt_evict_unpin(&g_tr, 5) == ZQT_OK);
    CHECK(zqt_evict_select(&g_tr, 400, v, 2, &n, &gen) == ZQT_OK && victim_id(v, 0) == 5);
    CHECK(zqt_evict_commit(&g_tr, v, 1, gen) == ZQT_OK && g_tr.count == 1 && g_tr.used_bytes == 200);
}

/* A commit that must be refused leaves the resident set exactly as it was. */
static int refused(const uint32_t *v, uint32_t n, uint64_t gen)
{
    uint32_t count = g_tr.count;
    uint64_t used = g_tr.used_bytes, digest = zqt_digest(&g_tr);
    return zqt_evict_commit(&g_tr, v, n, gen) == ZQT_ERR_STATE && g_tr.count == count
        && g_tr.used_bytes == used && zqt_digest(&g_tr) == digest;
}

/* Assets 1 (oldest), 2, 3 of 100 bytes in a 300 byte budget; 100 needed. */
static void stale_setup(uint32_t *v, uint64_t *gen)
{
    uint32_t n = 0;
    CHECK(zqt_evict_init(&g_tr, g_ent, 16, 300) == ZQT_OK);
    for (uint64_t id = 1; id <= 3; id++) CHECK(zqt_evict_insert(&g_tr, id, 100, 0) == ZQT_OK);
    CHECK(zqt_evict_select(&g_tr, 100, v, 1, &n, gen) == ZQT_OK && n == 1 && victim_id(v, 0) == 1);
}

static void test_evict_stale_commit(void)
{
    uint32_t v[1], w[1], n = 0;
    uint64_t gen = 0, later = 0;
    stale_setup(v, &gen); /* the victim is pinned in between */
    CHECK(zqt_evict_pin(&g_tr, 1) == ZQT_OK && refused(v, 1, gen));
    stale_setup(v, &gen); /* pinned and released again: still a changed tracker */
    CHECK(zqt_evict_pin(&g_tr, 1) == ZQT_OK && zqt_evict_unpin(&g_tr, 1) == ZQT_OK && refused(v, 1, gen));
    stale_setup(v, &gen); /* the victim is no longer least recently used */
    CHECK(zqt_evict_touch(&g_tr, 1) == ZQT_OK && refused(v, 1, gen));
    stale_setup(v, &gen); /* index 0 now names asset 2 */
    CHECK(zqt_evict_remove(&g_tr, 1) == ZQT_OK && victim_id(v, 0) == 2 && refused(v, 1, gen));
    CHECK(zqt_evict_insert(&g_tr, 1, 100, 0) == ZQT_OK && refused(v, 1, gen));
    /* a later select does not revive the older token */
    CHECK(zqt_evict_select(&g_tr, 100, w, 1, &n, &later) == ZQT_OK && refused(v, 1, gen));
    CHECK(zqt_evict_commit(&g_tr, w, 1, later) == ZQT_OK && g_tr.count == 2 && refused(w, 1, later));
    CHECK(refused(v, 1, 0));
}

/* entries[] is caller-owned: a pin written directly is still honoured. */
static void test_evict_commit_pin_check(void)
{
    uint32_t v[2] = { 0, 1 };
    uint64_t gen = 0;
    stale_setup(v, &gen);
    v[1] = 1;
    g_tr.entries[1].pin_count = 1;
    CHECK(refused(v, 2, gen)); /* the unpinned first victim survives too */
    g_tr.entries[1].pin_count = 0;
    CHECK(zqt_evict_commit(&g_tr, v, 2, gen) == ZQT_OK && g_tr.count == 1);
}

static void test_evict_zero_bytes(void)
{
    uint32_t v[2], n = 0;
    uint64_t gen = 0;
    CHECK(zqt_evict_init(&g_tr, g_ent, 16, 100) == ZQT_OK);
    CHECK(zqt_evict_insert(&g_tr, 1, 0, 0) == ZQT_OK && zqt_evict_insert(&g_tr, 2, 100, 1) == ZQT_OK);
    CHECK(zqt_evict_select(&g_tr, 1, v, 2, &n, &gen) == ZQT_OK && n == 1 && victim_id(v, 0) == 2);
}

int main(void)
{
    test_quadtree();
    test_reject_quad();
    test_hash();
    test_intervals();
    test_evict_select();
    test_evict_commit();
    test_evict_stale_commit();
    test_evict_commit_pin_check();
    test_evict_zero_bytes();
    printf("zquadtree: %d checks, %d failures\n", g_checks, g_fails);
    return g_fails != 0;
}

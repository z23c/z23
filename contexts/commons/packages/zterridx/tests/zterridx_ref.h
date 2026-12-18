/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * Reference model for the zterridx test.
 *
 * It is written independently of the package: plain interval arithmetic on
 * integer cells of the finest grid for connectivity, and world units for
 * enumeration. It never uses the package's own anchor-and-descent search.
 * The check functions compare the package with this model and fail through
 * assert, so include <assert.h> with NDEBUG undefined before this file.
 */
#ifndef ZTERRIDX_REF_H
#define ZTERRIDX_REF_H

#include "zterridx/zterridx.h"

#include <math.h>
#include <stdint.h>

/* Every tile can match one query. */
#define REF_MAX_HITS ZTERRIDX_MAX_TILES

/* Scenes under test; too large for the stack. */
static zterridx_store S, T;
/* Running digest over every scenario. */
static uint64_t digest;

static void fold(uint32_t v)
{
    for (unsigned i = 0u; i < 4u; i++) {
        digest ^= (uint64_t)(uint8_t)(v >> (8u * i));
        digest *= UINT64_C(1099511628211);
    }
}

static void fold64(uint64_t v)
{
    fold((uint32_t)(v >> 32));
    fold((uint32_t)v);
}

static int among(const uint32_t *v, uint32_t n, uint32_t x)
{
    for (uint32_t i = 0u; i < n; i++)
        if (v[i] == x) return 1;
    return 0;
}

static uint64_t key_of(const zterridx_tile *t)
{
    return ((uint64_t)t->lod << 40) | ((uint64_t)t->y << 20) | t->x;
}

/* Half-open box of tile i in cells of the finest level: x0, y0, x1, y1. */
static void fine_box(const zterridx_store *s, uint32_t i, uint32_t b[4])
{
    const zterridx_tile *t = &s->tiles[i];
    const unsigned k = s->cfg.max_lod - t->lod;
    b[0] = t->x << k;
    b[1] = t->y << k;
    b[2] = b[0] + (1u << k);
    b[3] = b[1] + (1u << k);
}

/* Whether box b lies across edge d of box a, sharing a positive length. */
static int across(const uint32_t a[4], const uint32_t b[4], unsigned d)
{
    const int ox = b[0] < a[2] && a[0] < b[2], oy = b[1] < a[3] && a[1] < b[3];
    if (d == 0u) return b[1] == a[3] && ox;
    if (d == 1u) return b[0] == a[2] && oy;
    if (d == 2u) return b[3] == a[1] && ox;
    return b[2] == a[0] && oy;
}

/* Leaves across edge d of tile i, in store order. */
static uint32_t brute_edge(const zterridx_store *s, uint32_t i, unsigned d, uint32_t out[8])
{
    uint32_t a[4], b[4], n = 0u;
    fine_box(s, i, a);
    for (uint32_t j = 0u; j < s->count; j++) {
        fine_box(s, j, b);
        if (n < 8u && j != i && s->tiles[j].leaf && across(a, b, d)) out[n++] = j;
    }
    return n;
}

/* Leaves whose closed box contains corner k of tile i: all of them, or,
 * with edgeless set, only those that share no edge with tile i. */
static uint32_t brute_corner(const zterridx_store *s, uint32_t i, unsigned k, int edgeless,
                             uint32_t out[8])
{
    static const int8_t diag[4][2] = { { 1, 1 }, { 1, -1 }, { -1, -1 }, { -1, 1 } };
    uint32_t a[4], b[4], e0[8], e1[8], n = 0u;
    fine_box(s, i, a);
    const uint32_t px = diag[k][0] > 0 ? a[2] : a[0];
    const uint32_t py = diag[k][1] > 0 ? a[3] : a[1];
    const uint32_t m0 = brute_edge(s, i, k, e0);
    const uint32_t m1 = brute_edge(s, i, (k + 1u) & 3u, e1);
    for (uint32_t j = 0u; j < s->count; j++) {
        fine_box(s, j, b);
        if (j == i || !s->tiles[j].leaf || b[0] > px || px > b[2] || b[1] > py || py > b[3])
            continue;
        if (!edgeless || (!among(e0, m0, j) && !among(e1, m1, j))) out[n++] = j;
    }
    return n;
}

/* Structure: ascending keys, in-range coordinates, a split parent above
 * every tile but the root, four children per split tile, and leaves that
 * cover the domain exactly once. */
static void check_shape(const zterridx_store *s)
{
    uint64_t area = 0u;
    for (uint32_t i = 0u; i < s->count; i++) {
        const zterridx_tile *t = &s->tiles[i];
        const uint32_t parent = zterridx_find(s, t->lod - 1u, t->x / 2u, t->y / 2u);
        assert(i == 0u || key_of(&s->tiles[i - 1u]) < key_of(t));
        assert((uint32_t)t->x < (1u << t->lod) && (uint32_t)t->y < (1u << t->lod));
        assert(t->lod <= s->cfg.max_lod && t->leaf <= 1u);
        assert(t->reserved[0] == 0u && t->reserved[1] == 0u);
        if (i != 0u) assert(parent != ZTERRIDX_NONE && s->tiles[parent].leaf == 0u);
        if (t->leaf) {
            area += 1u << (2u * (s->cfg.max_lod - t->lod));
            continue;
        }
        for (unsigned c = 0u; c < 4u; c++) {
            const uint32_t k = zterridx_find(s, t->lod + 1u, 2u * t->x + (c & 1u),
                                             2u * t->y + (c >> 1));
            assert(k != ZTERRIDX_NONE && s->tiles[k].payload == t->payload);
        }
    }
    assert(s->count <= s->cfg.capacity);
    assert(area == (uint64_t)1u << (2u * s->cfg.max_lod));
}

/* Exact edge lookup, and the balance invariant: leaves that share an edge
 * never differ by more than one level. */
static void check_edges(const zterridx_store *s)
{
    uint32_t want[8], got[ZTERRIDX_EDGE_MAX];
    uint32_t n = 0u;
    for (uint32_t i = 0u; i < s->count; i++) {
        if (!s->tiles[i].leaf) continue;
        for (unsigned d = 0u; d < 4u; d++) {
            const uint32_t m = brute_edge(s, i, d, want);
            assert(zterridx_edge(s, i, d, got, &n) == ZTERRIDX_OK);
            assert(n == m);
            for (uint32_t k = 0u; k < m; k++) {
                const int step = (int)s->tiles[got[k]].lod - (int)s->tiles[i].lod;
                assert(got[k] == want[k]);
                assert(step >= -1 && step <= 1);
            }
        }
    }
}

/* One neighbor across edge d, of the same level or coarser: the stitch
 * codes of the two sides mirror each other and each lists the other. */
static void check_pair(const zterridx_store *s, uint32_t i, unsigned d, uint8_t mask, uint32_t nb)
{
    const unsigned back = (d + 2u) & 3u;
    const int same = s->tiles[nb].lod == s->tiles[i].lod;
    const unsigned here = same ? ZTERRIDX_STITCH_SAME : ZTERRIDX_STITCH_COARSER;
    const unsigned there = same ? ZTERRIDX_STITCH_SAME : ZTERRIDX_STITCH_FINER;
    uint32_t rev[ZTERRIDX_EDGE_MAX];
    uint8_t theirs = 0u;
    uint32_t m = 0u;
    assert(same || (unsigned)s->tiles[nb].lod + 1u == (unsigned)s->tiles[i].lod);
    assert(zterridx_stitch(s, nb, &theirs) == ZTERRIDX_OK);
    assert(zterridx_stitch_edge(mask, d) == here);
    assert(zterridx_stitch_edge(theirs, back) == there);
    assert(zterridx_edge(s, nb, back, rev, &m) == ZTERRIDX_OK);
    assert(m == (same ? 1u : 2u));
    assert(among(rev, m, i));
}

/* One of two finer neighbors across edge d: it sees exactly tile i. */
static void check_finer(const zterridx_store *s, uint32_t i, unsigned d, uint32_t nb)
{
    const unsigned back = (d + 2u) & 3u;
    uint32_t rev[ZTERRIDX_EDGE_MAX];
    uint8_t theirs = 0u;
    uint32_t m = 0u;
    assert((unsigned)s->tiles[nb].lod == (unsigned)s->tiles[i].lod + 1u);
    assert(zterridx_stitch(s, nb, &theirs) == ZTERRIDX_OK);
    assert(zterridx_stitch_edge(theirs, back) == ZTERRIDX_STITCH_COARSER);
    assert(zterridx_edge(s, nb, back, rev, &m) == ZTERRIDX_OK);
    assert(m == 1u && rev[0] == i);
}

/* Stitch-mask symmetry for every leaf and edge. */
static void check_stitch(const zterridx_store *s)
{
    for (uint32_t i = 0u; i < s->count; i++) {
        uint32_t nb[ZTERRIDX_EDGE_MAX];
        uint8_t mask = 0u;
        uint32_t n = 0u;
        if (!s->tiles[i].leaf) {
            assert(zterridx_stitch(s, i, &mask) == ZTERRIDX_E_STATE);
            continue;
        }
        assert(zterridx_stitch(s, i, &mask) == ZTERRIDX_OK);
        for (unsigned d = 0u; d < 4u; d++) {
            assert(zterridx_edge(s, i, d, nb, &n) == ZTERRIDX_OK);
            if (n == 0u) assert(zterridx_stitch_edge(mask, d) == ZTERRIDX_STITCH_BORDER);
            if (n == 1u) check_pair(s, i, d, mask, nb[0]);
            if (n != 2u) continue;
            assert(zterridx_stitch_edge(mask, d) == ZTERRIDX_STITCH_FINER);
            check_finer(s, i, d, nb[0]);
            check_finer(s, i, d, nb[1]);
        }
    }
}

/* The ring holds the edge lists, then exactly the leaves across each
 * corner that share no edge with the tile; nothing appears twice. The
 * corner list holds every leaf touching the corner. */
static void check_ring(const zterridx_store *s)
{
    for (uint32_t i = 0u; i < s->count; i++) {
        uint32_t out[ZTERRIDX_RING_MAX], edge[ZTERRIDX_EDGE_MAX], corner[8], all[8];
        uint32_t touch[ZTERRIDX_CORNER_MAX];
        uint8_t sector[ZTERRIDX_SECTORS + 1u];
        uint32_t n = 0u, m = 0u, c = 0u;
        if (!s->tiles[i].leaf) continue;
        assert(zterridx_ring(s, i, out, sector) == ZTERRIDX_OK);
        for (unsigned k = 0u; k < 4u; k++) {
            assert(zterridx_edge(s, i, k, edge, &n) == ZTERRIDX_OK);
            m = brute_corner(s, i, k, 1, corner);
            assert((uint32_t)(sector[2u * k + 1u] - sector[2u * k]) == n);
            assert((uint32_t)(sector[2u * k + 2u] - sector[2u * k + 1u]) == m);
            for (uint32_t q = 0u; q < n; q++) assert(out[sector[2u * k] + q] == edge[q]);
            for (uint32_t q = 0u; q < m; q++) assert(out[sector[2u * k + 1u] + q] == corner[q]);
            assert(zterridx_corner(s, i, k, touch, &c) == ZTERRIDX_OK);
            m = brute_corner(s, i, k, 0, all);
            assert(c == m);
            for (uint32_t q = 0u; q < c; q++) assert(among(all, m, touch[q]));
        }
        for (uint32_t q = 0u; q < sector[ZTERRIDX_SECTORS]; q++) assert(!among(out, q, out[q]));
    }
}

static void check_all(const zterridx_store *s)
{
    check_shape(s);
    check_edges(s);
    check_stitch(s);
    check_ring(s);
}

/* Tiles, or leaves only, whose closed world box meets the closed box r. */
static uint32_t brute_rect(const zterridx_store *s, const zterridx_rect *r, uint32_t flags,
                           uint32_t out[REF_MAX_HITS])
{
    uint32_t n = 0u;
    for (uint32_t j = 0u; j < s->count; j++) {
        const zterridx_tile *t = &s->tiles[j];
        const double w = s->cfg.extent / (double)(1u << t->lod);
        const double x0 = t->x * w, y0 = t->y * w;
        if ((flags & ZTERRIDX_LEAVES) != 0u && t->leaf == 0u) continue;
        if (r->x1 < x0 || r->x0 > x0 + w || r->y1 < y0 || r->y0 > y0 + w) continue;
        assert(n < REF_MAX_HITS);
        out[n++] = j;
    }
    return n;
}

/* Distance from c to the closed interval [lo, hi]. */
static double gap(double c, double lo, double hi)
{
    return c < lo ? lo - c : c > hi ? c - hi : 0.0;
}

/* Leaves whose closed world box meets the closed disk. */
static uint32_t brute_disk(const zterridx_store *s, double cx, double cy, double radius,
                           uint32_t out[REF_MAX_HITS])
{
    uint32_t n = 0u;
    for (uint32_t j = 0u; j < s->count; j++) {
        const zterridx_tile *t = &s->tiles[j];
        const double w = s->cfg.extent / (double)(1u << t->lod);
        const double x0 = t->x * w, y0 = t->y * w;
        const double dx = gap(cx, x0, x0 + w), dy = gap(cy, y0, y0 + w);
        if (t->leaf == 0u) continue;
        if (hypot(dx, dy) <= radius) {
            assert(n < REF_MAX_HITS);
            out[n++] = j;
        }
    }
    return n;
}

/* The package must list exactly the reference tiles, in the same order,
 * when it only counts and when it fills; one slot short is refused with the
 * outputs untouched. */
static void expect_same(const uint32_t *got, const uint32_t *want, uint32_t m, uint32_t n)
{
    assert(n == m);
    for (uint32_t q = 0u; q < m; q++) assert(got[q] == want[q]);
    fold(m);
}

static void expect_rect(const zterridx_store *s, const zterridx_rect *r, uint32_t flags)
{
    static uint32_t want[REF_MAX_HITS], got[REF_MAX_HITS];
    const uint32_t m = brute_rect(s, r, flags, want);
    uint32_t n = 0u;
    assert(zterridx_query_rect(s, r, flags, NULL, 0u, &n) == ZTERRIDX_OK);
    assert(n == m);
    assert(zterridx_query_rect(s, r, flags, got, REF_MAX_HITS, &n) == ZTERRIDX_OK);
    expect_same(got, want, m, n);
    if (m == 0u) return;
    got[0] = UINT32_MAX;
    assert(zterridx_query_rect(s, r, flags, got, m - 1u, &n) == ZTERRIDX_E_CAPACITY);
    assert(got[0] == UINT32_MAX && n == m);
}

static void expect_disk(const zterridx_store *s, double cx, double cy, double radius)
{
    static uint32_t want[REF_MAX_HITS], got[REF_MAX_HITS];
    const uint32_t m = brute_disk(s, cx, cy, radius, want);
    uint32_t n = 0u;
    assert(zterridx_query_radius(s, cx, cy, radius, ZTERRIDX_LEAVES, NULL, 0u, &n) == ZTERRIDX_OK);
    assert(n == m);
    assert(zterridx_query_radius(s, cx, cy, radius, ZTERRIDX_LEAVES, got, REF_MAX_HITS, &n)
           == ZTERRIDX_OK);
    expect_same(got, want, m, n);
    if (m == 0u) return;
    got[0] = UINT32_MAX;
    assert(zterridx_query_radius(s, cx, cy, radius, ZTERRIDX_LEAVES, got, m - 1u, &n)
           == ZTERRIDX_E_CAPACITY);
    assert(got[0] == UINT32_MAX && n == m);
}

#endif

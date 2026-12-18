/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Neighbor connectivity: exact leaf lookup across edges and corners of
 * tiles at different levels, the eight-sector ring and the stitch mask. */
#include "zterridx_internal.h"

/* Per direction: north, east, south, west. */
static const int8_t TER_STEP[4][2] = { { 0, 1 }, { 1, 0 }, { 0, -1 }, { -1, 0 } };
/* On the axis of a direction, the offset of the children of a tile that
 * face the edge it shares with a neighbor in that direction. */
static const uint8_t TER_FACING[4] = { 0u, 0u, 1u, 1u };
/* Per corner: north-east, south-east, south-west, north-west. */
static const int8_t TER_DIAG[4][2] = { { 1, 1 }, { 1, -1 }, { -1, -1 }, { -1, 1 } };
/* Whether the tile at a corner of a leaf, along the first and the second
 * edge meeting there, is the last (1) or the first (0) of that edge's
 * neighbors. */
static const uint8_t TER_LAST[4][2] = { { 1u, 1u }, { 0u, 1u }, { 0u, 0u }, { 1u, 0u } };

/* Deepest stored tile that is cell (lod, x, y) or contains it. */
uint32_t ter_anchor(const zterridx_store *s, unsigned lod, uint32_t x, uint32_t y)
{
    for (unsigned k = lod + 1u; k-- > 0u;) {
        const uint32_t found = ter_lookup(s, ter_key(k, x >> (lod - k), y >> (lod - k)));
        if (found != ZTERRIDX_NONE) return found;
    }
    return ZTERRIDX_NONE;
}

/* Whether the ranges of two tiles along one axis, given as cell indices at
 * their own levels, share a positive length. */
static int ter_shares(uint32_t a, unsigned la, uint32_t b, unsigned lb)
{
    if (la < lb) return (a << (lb - la)) < b + 1u && b < (a + 1u) << (lb - la);
    if (la > lb) return a < (b + 1u) << (la - lb) && (b << (la - lb)) < a + 1u;
    return a == b;
}

/* Leaves under node that touch the edge of leaf t in direction dir, in
 * ascending order along that edge. The edge lies on the boundary of node
 * on the side facing t, so only the two children on that side can touch. */
static void ter_descend(const zterridx_store *s, uint32_t node, const zterridx_tile *t,
                        unsigned dir, uint32_t *out, uint32_t *n)
{
    const zterridx_tile *v = &s->tiles[node];
    const uint32_t reach[2] = { t->x, t->y };
    /* Axis along the edge: x for north and south edges, y for east and west. */
    const unsigned along = (dir == ZTERRIDX_NORTH || dir == ZTERRIDX_SOUTH) ? 0u : 1u;
    if (v->leaf) {
        if (*n < ZTERRIDX_EDGE_MAX) out[(*n)++] = node;
        return;
    }
    for (uint32_t i = 0u; i < 2u; i++) {
        uint32_t c[2] = { 2u * v->x, 2u * v->y };
        c[1u - along] += TER_FACING[dir];
        c[along] += i;
        if (!ter_shares(c[along], v->lod + 1u, reach[along], t->lod)) continue;
        const uint32_t child = ter_lookup(s, ter_key(v->lod + 1u, c[0], c[1]));
        if (child != ZTERRIDX_NONE) ter_descend(s, child, t, dir, out, n);
    }
}

static int ter_inside(int32_t x, int32_t y, uint32_t span)
{
    return x >= 0 && y >= 0 && (uint32_t)x < span && (uint32_t)y < span;
}

uint32_t ter_edge_leaves(const zterridx_store *s, uint32_t tile, unsigned dir, uint32_t *out)
{
    const zterridx_tile *t = &s->tiles[tile];
    const int32_t nx = (int32_t)t->x + TER_STEP[dir][0];
    const int32_t ny = (int32_t)t->y + TER_STEP[dir][1];
    const uint32_t span = ter_span(t->lod);
    uint32_t n = 0u;
    if (!ter_inside(nx, ny, span)) return 0u; /* the edge lies on the border */
    const uint32_t node = ter_anchor(s, t->lod, (uint32_t)nx, (uint32_t)ny);
    if (node != ZTERRIDX_NONE) ter_descend(s, node, t, dir, out, &n);
    return n;
}

uint32_t ter_diagonal(const zterridx_store *s, uint32_t tile, unsigned corner)
{
    const zterridx_tile *t = &s->tiles[tile];
    const int32_t cx = (int32_t)t->x + TER_DIAG[corner][0];
    const int32_t cy = (int32_t)t->y + TER_DIAG[corner][1];
    const uint32_t span = ter_span(t->lod);
    uint32_t node;
    if (!ter_inside(cx, cy, span)) return ZTERRIDX_NONE;
    /* Walk from the cell across the corner down the branch on which its
     * corner point lies: inside a coarser tile towards the cell, inside
     * the cell itself towards the point. */
    node = ter_anchor(s, t->lod, (uint32_t)cx, (uint32_t)cy);
    while (node != ZTERRIDX_NONE && s->tiles[node].leaf == 0u) {
        const zterridx_tile *v = &s->tiles[node];
        uint32_t ox = TER_DIAG[corner][0] > 0 ? 0u : 1u;
        uint32_t oy = TER_DIAG[corner][1] > 0 ? 0u : 1u;
        if (v->lod < t->lod) {
            const unsigned shift = t->lod - v->lod - 1u;
            ox = ((uint32_t)cx >> shift) & 1u;
            oy = ((uint32_t)cy >> shift) & 1u;
        }
        node = ter_lookup(s, ter_key(v->lod + 1u, 2u * v->x + ox, 2u * v->y + oy));
    }
    return node;
}

static int ter_among(const uint32_t *v, uint32_t n, uint32_t x)
{
    for (uint32_t i = 0u; i < n; i++)
        if (v[i] == x) return 1;
    return 0;
}

int zterridx_edge(const zterridx_store *s, uint32_t tile, unsigned dir,
                  uint32_t *out, uint32_t *count)
{
    int rc = ter_check_leaf(s, tile);
    if (rc != ZTERRIDX_OK) return rc;
    if (dir > ZTERRIDX_WEST || out == NULL || count == NULL) return ZTERRIDX_E_ARGS;
    rc = ter_out_guard(s, out, ZTERRIDX_EDGE_MAX * sizeof *out, count, sizeof *count);
    if (rc != ZTERRIDX_OK) return rc;
    *count = ter_edge_leaves(s, tile, dir, out);
    return ZTERRIDX_OK;
}

int zterridx_corner(const zterridx_store *s, uint32_t tile, unsigned corner,
                    uint32_t *out, uint32_t *count)
{
    uint32_t edge[ZTERRIDX_EDGE_MAX];
    uint32_t n = 0u, diag;
    int rc = ter_check_leaf(s, tile);
    if (rc != ZTERRIDX_OK) return rc;
    if (corner > ZTERRIDX_NORTHWEST || out == NULL || count == NULL) return ZTERRIDX_E_ARGS;
    rc = ter_out_guard(s, out, ZTERRIDX_CORNER_MAX * sizeof *out, count, sizeof *count);
    if (rc != ZTERRIDX_OK) return rc;
    for (unsigned j = 0u; j < 2u; j++) {
        const uint32_t c = ter_edge_leaves(s, tile, (corner + j) & 3u, edge);
        if (c != 0u) out[n++] = edge[c == ZTERRIDX_EDGE_MAX ? TER_LAST[corner][j] : 0u];
    }
    diag = ter_diagonal(s, tile, corner);
    if (diag != ZTERRIDX_NONE && !ter_among(out, n, diag)) out[n++] = diag;
    *count = n;
    return ZTERRIDX_OK;
}

int zterridx_ring(const zterridx_store *s, uint32_t tile, uint32_t *out, uint8_t *sector)
{
    uint32_t n = 0u;
    int rc = ter_check_leaf(s, tile);
    if (rc != ZTERRIDX_OK) return rc;
    if (out == NULL || sector == NULL) return ZTERRIDX_E_ARGS;
    rc = ter_out_guard(s, out, ZTERRIDX_RING_MAX * sizeof *out, sector,
                       (ZTERRIDX_SECTORS + 1u) * sizeof *sector);
    if (rc != ZTERRIDX_OK) return rc;
    for (unsigned k = 0u; k < 4u; k++) {
        uint32_t first[ZTERRIDX_EDGE_MAX], second[ZTERRIDX_EDGE_MAX];
        const uint32_t c0 = ter_edge_leaves(s, tile, k, first);
        const uint32_t c1 = ter_edge_leaves(s, tile, (k + 1u) & 3u, second);
        const uint32_t diag = ter_diagonal(s, tile, k);
        sector[2u * k] = (uint8_t)n;
        for (uint32_t i = 0u; i < c0; i++) out[n++] = first[i];
        sector[2u * k + 1u] = (uint8_t)n;
        /* The leaf across the corner belongs to an edge sector when it
         * shares one of the two edges that meet at that corner. */
        if (diag != ZTERRIDX_NONE && !ter_among(first, c0, diag) && !ter_among(second, c1, diag))
            out[n++] = diag;
    }
    sector[ZTERRIDX_SECTORS] = (uint8_t)n;
    return ZTERRIDX_OK;
}

static uint8_t ter_edge_code(const zterridx_store *s, uint32_t tile, unsigned dir)
{
    uint32_t nb[ZTERRIDX_EDGE_MAX];
    const unsigned lod = s->tiles[tile].lod;
    const uint32_t n = ter_edge_leaves(s, tile, dir, nb);
    if (n == 0u) return ZTERRIDX_STITCH_BORDER;
    if (n == ZTERRIDX_EDGE_MAX) return ZTERRIDX_STITCH_FINER;
    if (s->tiles[nb[0]].lod == lod) return ZTERRIDX_STITCH_SAME;
    return s->tiles[nb[0]].lod > lod ? ZTERRIDX_STITCH_FINER : ZTERRIDX_STITCH_COARSER;
}

int zterridx_stitch(const zterridx_store *s, uint32_t tile, uint8_t *mask)
{
    int rc = ter_check_leaf(s, tile);
    if (rc != ZTERRIDX_OK) return rc;
    if (mask == NULL) return ZTERRIDX_E_ARGS;
    if (ter_overlaps(s, sizeof *s, mask, sizeof *mask)) return ZTERRIDX_E_ALIAS;
    *mask = 0u;
    for (unsigned dir = ZTERRIDX_NORTH; dir <= ZTERRIDX_WEST; dir++)
        *mask = (uint8_t)(*mask | (ter_edge_code(s, tile, dir) << (2u * dir)));
    return ZTERRIDX_OK;
}

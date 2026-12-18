/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Restricted-quadtree balancing. A split also splits every coarser leaf
 * that the new children would leave more than one level behind, so leaves
 * sharing an edge never differ by more than one level. */
#include "zterridx_internal.h"

#include <string.h>

struct ter_cascade {
    zterridx_store *s;
    uint8_t *seen; /* probe pass: one bit per slot; apply pass: NULL */
    uint32_t added;
};

static int ter_is_split(const struct ter_cascade *c, uint32_t tile)
{
    return c->seen ? (c->seen[tile >> 3] >> (tile & 7u)) & 1 : c->s->tiles[tile].leaf == 0u;
}

static int ter_apply_split(struct ter_cascade *c, uint32_t tile)
{
    int rc = ZTERRIDX_OK;
    if (c->seen) c->seen[tile >> 3] |= (uint8_t)(1u << (tile & 7u));
    else rc = ter_insert_children(c->s, tile);
    if (rc == ZTERRIDX_OK) c->added += 4u;
    return rc;
}

/* Split tile, then every leaf coarser than the children it gains. A leaf
 * coarser than tile shares a whole edge with it, so each edge contributes
 * at most one. Keys survive the insertions that move slots; indices do not. */
static int ter_force(struct ter_cascade *c, uint32_t tile)
{
    uint64_t coarse[4];
    uint32_t nb[ZTERRIDX_EDGE_MAX];
    uint32_t ncoarse = 0u;
    const unsigned lod = c->s->tiles[tile].lod;
    int rc;
    if (ter_is_split(c, tile)) return ZTERRIDX_OK;
    for (unsigned dir = 0u; dir < 4u; dir++) {
        const uint32_t n = ter_edge_leaves(c->s, tile, dir, nb);
        for (uint32_t i = 0u; i < n; i++)
            if (c->s->tiles[nb[i]].lod < lod) coarse[ncoarse++] = ter_key_of(&c->s->tiles[nb[i]]);
    }
    rc = ter_apply_split(c, tile);
    for (uint32_t i = 0u; i < ncoarse && rc == ZTERRIDX_OK; i++) {
        const uint32_t next = ter_lookup(c->s, coarse[i]);
        if (next != ZTERRIDX_NONE) rc = ter_force(c, next);
    }
    return rc;
}

int zterridx_split(zterridx_store *s, uint32_t tile, uint32_t *added)
{
    uint8_t seen[ZTERRIDX_MAX_TILES / 8u];
    struct ter_cascade c;
    int rc = ter_check_leaf(s, tile);
    if (rc != ZTERRIDX_OK) return rc;
    if (s->tiles[tile].lod >= s->cfg.max_lod) return ZTERRIDX_E_RANGE;
    if (added != NULL && ter_overlaps(s, sizeof *s, added, sizeof *added)) return ZTERRIDX_E_ALIAS;
    /* Probe pass: count the tiles the cascade would insert. */
    memset(seen, 0, sizeof seen);
    c.s = s;
    c.seen = seen;
    c.added = 0u;
    rc = ter_force(&c, tile);
    if (rc != ZTERRIDX_OK || s->count + c.added > s->cfg.capacity) return ZTERRIDX_E_CAPACITY;
    /* Apply pass: the same cascade, now on the store. */
    c.seen = NULL;
    c.added = 0u;
    rc = ter_force(&c, tile);
    if (rc == ZTERRIDX_OK && added != NULL) *added = c.added;
    return rc;
}

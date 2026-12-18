/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Shared internals of the terrain tile index. Not installed. */
#ifndef ZTERRIDX_INTERNAL_H
#define ZTERRIDX_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <zterridx/zterridx.h>

constexpr uint64_t TER_FNV_BASIS = UINT64_C(14695981039346656037);
constexpr uint64_t TER_FNV_PRIME = UINT64_C(1099511628211);

/* Sort key: level, then row, then column, so the root is always slot 0.
 * A level is at most 15, so 20 bits hold every coordinate of a level. */
static inline uint64_t ter_key(unsigned lod, uint32_t x, uint32_t y)
{
    return ((uint64_t)lod << 40) | ((uint64_t)y << 20) | (uint64_t)x;
}

static inline uint64_t ter_key_of(const zterridx_tile *t)
{
    return ter_key(t->lod, t->x, t->y);
}

/* Cells per axis at a level. */
static inline uint32_t ter_span(unsigned lod)
{
    return 1u << lod;
}

/* First slot whose key is not below key; it may equal count. */
uint32_t ter_lower_bound(const zterridx_store *s, uint64_t key);

/* Exact keyed lookup without argument checks. */
static inline uint32_t ter_lookup(const zterridx_store *s, uint64_t key)
{
    const uint32_t pos = ter_lower_bound(s, key);
    return pos < s->count && ter_key_of(&s->tiles[pos]) == key ? pos : ZTERRIDX_NONE;
}

/* Checks shared by every entry point. */
int ter_check_store(const zterridx_store *s);
int ter_check_leaf(const zterridx_store *s, uint32_t tile);
int ter_overlaps(const void *a, size_t an, const void *b, size_t bn);
int ter_out_guard(const zterridx_store *s, const void *a, size_t an,
                  const void *b, size_t bn);

/* Replace the leaf at slot leaf by four leaf children that inherit its
 * payload. All four are inserted or none. */
int ter_insert_children(zterridx_store *s, uint32_t leaf);

/* Geometry. Every tile argument must be a leaf of a balanced store. */
uint32_t ter_anchor(const zterridx_store *s, unsigned lod, uint32_t x, uint32_t y);
uint32_t ter_edge_leaves(const zterridx_store *s, uint32_t tile, unsigned dir, uint32_t *out);

/* Leaf lying in the cell across corner `corner` of leaf `tile` whose closed
 * range touches that corner, or ZTERRIDX_NONE at the border. It may also be
 * an edge neighbor of the tile. */
uint32_t ter_diagonal(const zterridx_store *s, uint32_t tile, unsigned corner);

/* Fold the four bytes of v, lowest first. */
uint64_t ter_fnv1a_u32(uint64_t h, uint32_t v);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* One in-use bit per leaf. Bits past the pool in the last word stay set so
   they are never handed out. */
void zbitgridi_alloc_reset(struct zbitgrid *g)
{
    uint32_t words = zbitgrid_alloc_cap(g->leaf_cap);
    uint32_t rest = g->leaf_cap & 63u;
    for (uint32_t w = 0; w < words; ++w)
        g->alloc[w] = 0;
    if (rest != 0)
        g->alloc[words - 1u] = ~((UINT64_C(1) << rest) - 1u);
}

/* Take the lowest unused leaf. hint is the first word that may hold one: it
   moves on when a word fills and back when a word gains a clear bit. */
uint32_t zbitgridi_leaf_take(struct zbitgrid *g)
{
    uint32_t words = zbitgrid_alloc_cap(g->leaf_cap);
    for (uint32_t w = g->hint; w < words; ++w) {
        unsigned first = stdc_first_trailing_zero_ull(g->alloc[w]);
        if (first == 0)
            continue;
        unsigned bit = first - 1u;
        g->alloc[w] |= UINT64_C(1) << bit;
        g->hint = (g->alloc[w] == UINT64_MAX) ? w + 1u : w;
        ++g->active_bricks;
        return w * 64u + bit;
    }
    return ZBITGRID_EMPTY;
}

void zbitgridi_leaf_give(struct zbitgrid *g, uint32_t leaf)
{
    uint32_t w = leaf >> 6;
    g->alloc[w] &= ~(UINT64_C(1) << (leaf & 63u));
    if (w < g->hint)
        g->hint = w;
    --g->active_bricks;
}

/* Root cell (coarse / 4) holds bit (coarse & 3) of each axis, z major. */
static uint32_t zbg_root_word(const struct zbitgrid *g, uint32_t coarse, uint32_t *bit)
{
    uint32_t bx = coarse % g->cdim[0];
    uint32_t row = coarse / g->cdim[0];
    uint32_t by = row % g->cdim[1];
    uint32_t bz = row / g->cdim[1];
    *bit = (bx & 3u) | ((by & 3u) << 2) | ((bz & 3u) << 4);
    return (bx >> 2) + g->rdim[0] * ((by >> 2) + g->rdim[1] * (bz >> 2));
}

void zbitgridi_root_set(struct zbitgrid *g, uint32_t coarse)
{
    uint32_t bit;
    uint32_t word = zbg_root_word(g, coarse, &bit);
    g->root[word] |= UINT64_C(1) << bit;
}

void zbitgridi_root_clear(struct zbitgrid *g, uint32_t coarse)
{
    uint32_t bit;
    uint32_t word = zbg_root_word(g, coarse, &bit);
    g->root[word] &= ~(UINT64_C(1) << bit);
}

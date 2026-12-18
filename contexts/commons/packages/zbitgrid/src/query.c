/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

void zbitgridi_walk_start(struct zbitgridi_walk *w, const struct zbitgrid *g)
{
    w->g = g;
    w->word = 0;
    w->bits = 0;
    w->cell[0] = w->cell[1] = w->cell[2] = 0;
}

/* Root word w lies in cell (w % rdim0, (w / rdim0) % rdim1, w / (rdim0 rdim1)). */
static void zbg_word_cell(const struct zbitgrid *g, uint32_t word, uint32_t cell[3])
{
    cell[0] = word % g->rdim[0];
    cell[1] = (word / g->rdim[0]) % g->rdim[1];
    cell[2] = word / (g->rdim[0] * g->rdim[1]);
}

uint32_t zbitgridi_walk_next(struct zbitgridi_walk *w, uint32_t brick[3])
{
    while (w->bits == 0) {
        if (w->word == w->g->root_words)
            return ZBITGRID_EMPTY;
        zbg_word_cell(w->g, w->word, w->cell);
        w->bits = w->g->root[w->word];
        ++w->word;
    }
    uint32_t bit = stdc_first_trailing_one_ull(w->bits) - 1u;
    w->bits &= w->bits - 1u;
    brick[0] = ZBITGRID_BRICK * w->cell[0] + (bit & 3u);
    brick[1] = ZBITGRID_BRICK * w->cell[1] + ((bit >> 2) & 3u);
    brick[2] = ZBITGRID_BRICK * w->cell[2] + (bit >> 4);
    return w->g->map[zbg_brick_coarse(w->g, brick)];
}

/* Fold every occupied voxel of one leaf into the bounds. */
static void zbg_grow(struct zbitgrid_aabb *box, const uint32_t brick[3], uint64_t mask)
{
    while (mask != 0) {
        uint32_t bit = stdc_first_trailing_one_ull(mask) - 1u;
        mask &= mask - 1u;
        uint32_t voxel[3] = {ZBITGRID_BRICK * brick[0] + (bit & 3u),
                             ZBITGRID_BRICK * brick[1] + ((bit >> 2) & 3u),
                             ZBITGRID_BRICK * brick[2] + (bit >> 4)};
        for (unsigned a = 0; a < 3; ++a) {
            box->min[a] = zbg_min(box->min[a], voxel[a]);
            box->max[a] = zbg_max(box->max[a], voxel[a]);
        }
    }
}

bool zbitgrid_aabb(const struct zbitgrid *g, struct zbitgrid_aabb *out)
{
    struct zbitgrid_aabb box = {{0, 0, 0}, {0, 0, 0}};
    struct zbitgrid_aabb tight = {{UINT32_MAX, UINT32_MAX, UINT32_MAX}, {0, 0, 0}};
    bool any = false;
    if (g) {
        struct zbitgridi_walk walk;
        uint32_t brick[3], leaf;
        zbitgridi_walk_start(&walk, g);
        while ((leaf = zbitgridi_walk_next(&walk, brick)) != ZBITGRID_EMPTY) {
            zbg_grow(&tight, brick, g->leaves[leaf]);
            any = true;
        }
    }
    if (any)
        box = tight;
    if (out)
        *out = box;
    return any;
}

static uint64_t zbg_mix32(uint64_t hash, uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        hash ^= word & 255u;
        hash *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static uint64_t zbg_mix64(uint64_t hash, uint64_t word)
{
    return zbg_mix32(zbg_mix32(hash, (uint32_t)word), (uint32_t)(word >> 32));
}

uint64_t zbitgrid_digest(const struct zbitgrid *g)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    struct zbitgridi_walk walk;
    uint32_t brick[3], leaf;
    if (!g)
        return hash;
    for (unsigned a = 0; a < 3; ++a)
        hash = zbg_mix32(hash, g->dim[a]);
    zbitgridi_walk_start(&walk, g);
    while ((leaf = zbitgridi_walk_next(&walk, brick)) != ZBITGRID_EMPTY) {
        hash = zbg_mix32(hash, zbg_brick_coarse(g, brick));
        hash = zbg_mix64(hash, g->leaves[leaf]);
    }
    return hash;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Store core: value-type lifecycle, exact keyed lookup, sorted insertion
 * and the canonical digest. */
#include "zterridx_internal.h"

#include <math.h>
#include <string.h>

static_assert(sizeof(double) == sizeof(uint64_t), "the digest needs a 64-bit double");

uint32_t ter_lower_bound(const zterridx_store *s, uint64_t key)
{
    uint32_t lo = 0u, hi = s->count;
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2u;
        if (ter_key_of(&s->tiles[mid]) < key) lo = mid + 1u;
        else hi = mid;
    }
    return lo;
}

int ter_check_store(const zterridx_store *s)
{
    const zterridx_tile *root;
    if (s == NULL) return ZTERRIDX_E_ARGS;
    root = &s->tiles[0];
    /* Any memory that never went through zterridx_init is refused. */
    if (s->magic != ZTERRIDX_MAGIC || s->count == 0u) return ZTERRIDX_E_STATE;
    if (s->count > s->cfg.capacity || s->cfg.capacity > ZTERRIDX_MAX_TILES) return ZTERRIDX_E_STATE;
    if (s->cfg.max_lod > ZTERRIDX_MAX_LOD || root->lod != 0u || root->x != 0u || root->y != 0u)
        return ZTERRIDX_E_STATE;
    return ZTERRIDX_OK;
}

int ter_check_leaf(const zterridx_store *s, uint32_t tile)
{
    const int rc = ter_check_store(s);
    if (rc != ZTERRIDX_OK) return rc;
    if (tile >= s->count) return ZTERRIDX_E_RANGE;
    return s->tiles[tile].leaf == 0u ? ZTERRIDX_E_STATE : ZTERRIDX_OK;
}

/* Byte ranges [a, a + an) and [b, b + bn) share at least one byte. A null
 * pointer has no range and overlaps nothing. */
int ter_overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    const uintptr_t pa = (uintptr_t)a, pb = (uintptr_t)b;
    return a != NULL && b != NULL && pa < pb + bn && pb < pa + an;
}

/* Two outputs of one call: neither may lie inside the store, and they may
 * not lie inside each other. */
int ter_out_guard(const zterridx_store *s, const void *a, size_t an,
                  const void *b, size_t bn)
{
    if (ter_overlaps(s, sizeof *s, a, an) || ter_overlaps(s, sizeof *s, b, bn))
        return ZTERRIDX_E_ALIAS;
    return ter_overlaps(a, an, b, bn) ? ZTERRIDX_E_ALIAS : ZTERRIDX_OK;
}

static void ter_insert_one(zterridx_store *s, const zterridx_tile *t)
{
    const uint32_t pos = ter_lower_bound(s, ter_key_of(t));
    if (pos < s->count)
        memmove(&s->tiles[pos + 1u], &s->tiles[pos],
                (size_t)(s->count - pos) * sizeof *s->tiles);
    s->tiles[pos] = *t;
    s->count++;
}

int ter_insert_children(zterridx_store *s, uint32_t leaf)
{
    const zterridx_tile parent = s->tiles[leaf];
    if (s->count + 4u > s->cfg.capacity) return ZTERRIDX_E_CAPACITY;
    for (unsigned i = 0u; i < 4u; i++) {
        zterridx_tile child = parent;
        child.lod = (uint8_t)(parent.lod + 1u);
        child.x = 2u * parent.x + (i & 1u);
        child.y = 2u * parent.y + (i >> 1);
        child.leaf = 1u;
        ter_insert_one(s, &child);
    }
    /* Children sort after their parent, so its slot did not move. */
    s->tiles[leaf].leaf = 0u;
    return ZTERRIDX_OK;
}

int zterridx_init(zterridx_store *s, const zterridx_config *cfg)
{
    if (s == NULL || cfg == NULL) return ZTERRIDX_E_ARGS;
    if (ter_overlaps(s, sizeof *s, cfg, sizeof *cfg)) return ZTERRIDX_E_ALIAS;
    if (cfg->max_lod > ZTERRIDX_MAX_LOD || cfg->capacity > ZTERRIDX_MAX_TILES)
        return ZTERRIDX_E_ARGS;
    if (!isfinite(cfg->extent) || cfg->extent <= 0.0) return ZTERRIDX_E_ARGS;
    memset(s, 0, sizeof *s);
    s->magic = ZTERRIDX_MAGIC;
    s->cfg = *cfg;
    if (s->cfg.capacity == 0u) s->cfg.capacity = ZTERRIDX_MAX_TILES;
    s->count = 1u;
    s->tiles[0].leaf = 1u;
    s->tiles[0].payload = cfg->root_payload;
    return ZTERRIDX_OK;
}

int zterridx_reset(zterridx_store *s)
{
    const int rc = ter_check_store(s);
    if (rc != ZTERRIDX_OK) return rc;
    memset(s->tiles, 0, (size_t)s->count * sizeof s->tiles[0]);
    s->count = 1u;
    s->tiles[0].leaf = 1u;
    s->tiles[0].payload = s->cfg.root_payload;
    return ZTERRIDX_OK;
}

uint32_t zterridx_find(const zterridx_store *s, unsigned lod, uint32_t tx, uint32_t ty)
{
    if (ter_check_store(s) != ZTERRIDX_OK || lod > s->cfg.max_lod) return ZTERRIDX_NONE;
    if (tx >= ter_span(lod) || ty >= ter_span(lod)) return ZTERRIDX_NONE;
    return ter_lookup(s, ter_key(lod, tx, ty));
}

const zterridx_tile *zterridx_at(const zterridx_store *s, uint32_t tile)
{
    if (ter_check_store(s) != ZTERRIDX_OK || tile >= s->count) return NULL;
    return &s->tiles[tile];
}

int zterridx_set_payload(zterridx_store *s, uint32_t tile, uint32_t payload)
{
    const int rc = ter_check_store(s);
    if (rc != ZTERRIDX_OK) return rc;
    if (tile >= s->count) return ZTERRIDX_E_RANGE;
    s->tiles[tile].payload = payload;
    return ZTERRIDX_OK;
}

uint64_t zterridx_fnv1a(uint64_t h, const void *data, size_t len)
{
    const uint8_t *p = data;
    for (size_t i = 0u; i < len; i++) {
        h ^= p[i];
        h *= TER_FNV_PRIME;
    }
    return h;
}

uint64_t ter_fnv1a_u32(uint64_t h, uint32_t v)
{
    const uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16),
                           (uint8_t)(v >> 24) };
    return zterridx_fnv1a(h, b, sizeof b);
}

uint64_t zterridx_digest(const zterridx_store *s)
{
    uint64_t h = TER_FNV_BASIS, bits = 0u;
    if (ter_check_store(s) != ZTERRIDX_OK) return 0u;
    memcpy(&bits, &s->cfg.extent, sizeof bits);
    h = ter_fnv1a_u32(h, 1u); /* layout tag */
    h = ter_fnv1a_u32(h, s->cfg.max_lod);
    h = ter_fnv1a_u32(h, s->cfg.capacity);
    h = ter_fnv1a_u32(h, s->cfg.root_payload);
    h = ter_fnv1a_u32(h, (uint32_t)bits);
    h = ter_fnv1a_u32(h, (uint32_t)(bits >> 32));
    h = ter_fnv1a_u32(h, s->count);
    for (uint32_t i = 0u; i < s->count; i++) {
        const zterridx_tile *t = &s->tiles[i];
        h = ter_fnv1a_u32(h, (uint32_t)t->lod | ((uint32_t)t->leaf << 8));
        h = ter_fnv1a_u32(h, t->x);
        h = ter_fnv1a_u32(h, t->y);
        h = ter_fnv1a_u32(h, t->payload);
    }
    return h;
}

uint8_t zterridx_stitch_edge(uint8_t mask, unsigned dir)
{
    return dir <= ZTERRIDX_WEST ? (uint8_t)((mask >> (2u * dir)) & 3u) : 0xFFu;
}

const char *zterridx_strerror(int code)
{
    switch (code) {
    case ZTERRIDX_OK: return "success";
    case ZTERRIDX_E_ARGS: return "invalid argument";
    case ZTERRIDX_E_STATE: return "store not initialized or tile not a leaf";
    case ZTERRIDX_E_RANGE: return "tile index out of range or deepest level";
    case ZTERRIDX_E_CAPACITY: return "store or output capacity exceeded";
    case ZTERRIDX_E_ALIAS: return "output overlaps another object";
    default: return "unknown status";
    }
}

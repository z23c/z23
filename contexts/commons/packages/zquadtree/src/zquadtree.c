/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Shared box predicates and the resident-set digest. */
#include "zquadtree/zquadtree.h"

#include <math.h>
#include <stddef.h>

bool zqt_aabb_valid(const struct zqt_aabb *box)
{
    double w, h;
    if (box == NULL) return false;
    w = box->max_x - box->min_x;
    h = box->max_y - box->min_y;
    return isfinite(w) && isfinite(h) && w >= 0.0 && h >= 0.0;
}

bool zqt_aabb_overlaps(const struct zqt_aabb *a, const struct zqt_aabb *b)
{
    if (a == NULL || b == NULL) return false;
    return a->min_x <= b->max_x && a->max_x >= b->min_x
        && a->min_y <= b->max_y && a->max_y >= b->min_y;
}

static uint64_t digest_avalanche(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

/* Prime-offset byte hash over the entry's five canonical little-endian words. */
static uint64_t digest_entry(const struct zqt_evict_entry *e)
{
    uint64_t words[5];
    uint64_t h = 0xcbf29ce484222325ULL;
    words[0] = e->asset_id;
    words[1] = e->byte_size;
    words[2] = e->last_used_tick;
    words[3] = e->pin_count;
    words[4] = e->priority_tier;
    for (uint32_t w = 0; w < 5; w++) {
        for (uint32_t b = 0; b < 8; b++) {
            h = (h ^ (words[w] & 0xffU)) * 0x100000001b3ULL;
            words[w] >>= 8;
        }
    }
    return h;
}

uint64_t zqt_digest(const struct zqt_evict_tracker *tr)
{
    uint64_t sum = 0;
    uint64_t fold = 0;
    if (tr == NULL || tr->entries == NULL) return 0;
    for (uint32_t i = 0; i < tr->count; i++) {
        uint64_t h = digest_entry(&tr->entries[i]);
        sum += h;
        fold ^= (h << 23) | (h >> 41);
    }
    fold ^= (uint64_t)tr->count * 0x9e3779b97f4a7c15ULL;
    /* The fixed offset keeps an empty tracker from digesting to 0, the value
     * reserved for a NULL tracker. */
    return digest_avalanche((sum ^ fold) + 0x9e3779b97f4a7c15ULL);
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zres/zres.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zres_slot slots[3];
    zres_store cache;
    if (!zres_init(&cache, slots, 3, 96))
        return 1;
    zres_handle preview = zres_insert(&cache, 1, 10, 100, 32);
    zres_handle image = zres_insert(&cache, 1, 11, 101, 48);
    zres_handle material = zres_insert(&cache, 2, 12, 102, 16);
    if (!preview || !zres_add_dep(&cache, material, image) ||
        !zres_pin(&cache, material) || !zres_acquire(&cache, image) ||
        !zres_reload(&cache, image, 103, 80) || !zres_evict_to_budget(&cache))
        return 1;
    printf("image revision %" PRIu64 ", material %s, preview %s, %zu bytes resident\n",
           zres_get(&cache, image)->revision,
           zres_get(&cache, material)->state == ZRES_STALE ? "stale" : "ready",
           zres_get(&cache, preview) ? "resident" : "evicted", cache.bytes);
    return zres_release(&cache, image) && zres_unpin(&cache, material) ? 0 : 1;
}

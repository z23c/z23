/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zalloc/zalloc.h"

#include <stdio.h>

static void report(const char *name, zalloc_stats stats)
{
    printf("%s live=%zu/%zu peak=%zu allocations=%zu failed=%zu duplicate=%zu\n",
           name, stats.live_bytes, stats.capacity, stats.peak_bytes, stats.alloc_count,
           stats.failed_count, stats.double_free_rejects);
}

int main(void)
{
    alignas(16) unsigned char storage[384], bitmap[1];
    zalloc_arena arena;
    zalloc_slab slab;
    zalloc_ring ring;
    if (!zalloc_arena_init(&arena, storage, 128)
        || !zalloc_slab_init(&slab, storage + 128, 128, 16, bitmap, sizeof bitmap)
        || !zalloc_ring_init(&ring, storage + 256, 128))
        return 1;

    if (!zalloc_arena_alloc(&arena, 24, 8, true))
        return 1;
    size_t mark = zalloc_mark(&arena);
    if (!zalloc_arena_alloc(&arena, 32, 16, false) || !zalloc_rewind(&arena, mark))
        return 1;
    void *block = zalloc_slab_alloc(&slab);
    if (!block || !zalloc_slab_release(&slab, block))
        return 1;
    if (!zalloc_ring_alloc(&ring, 96, 8))
        return 1;
    zalloc_ring_next_frame(&ring);
    if (!zalloc_ring_alloc(&ring, 64, 8))
        return 1;
    report("arena", arena.stats);
    report("slab", slab.stats);
    report("ring", ring.stats);
    return 0;
}

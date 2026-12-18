/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZALLOC_H
#define ZALLOC_H

#include <stddef.h>

typedef struct {
    size_t capacity, live_bytes, peak_bytes;
    size_t alloc_count, failed_count, double_free_rejects;
} zalloc_stats;

typedef struct {
    zalloc_stats stats;
    unsigned char *data;
} zalloc_arena;

typedef struct {
    zalloc_stats stats;
    unsigned char *data, *bitmap;
    size_t block_size, head;
} zalloc_slab;

typedef struct {
    zalloc_stats stats;
    unsigned char *data;
    size_t next;
} zalloc_ring;

/* Copy the allocator's stats member for a point-in-time snapshot. */
bool zalloc_arena_init(zalloc_arena *arena, void *buffer, size_t capacity);
void *zalloc_arena_alloc(zalloc_arena *arena, size_t bytes, size_t alignment, bool zero);
size_t zalloc_mark(const zalloc_arena *arena);
bool zalloc_rewind(zalloc_arena *arena, size_t mark);

/* Block size includes space for a size_t link while the block is idle. */
bool zalloc_slab_init(zalloc_slab *slab, void *buffer, size_t capacity,
                      size_t block_size, unsigned char *bitmap, size_t bitmap_bytes);
void *zalloc_slab_alloc(zalloc_slab *slab);
bool zalloc_slab_release(zalloc_slab *slab, void *block);

bool zalloc_ring_init(zalloc_ring *ring, void *buffer, size_t capacity);
void *zalloc_ring_alloc(zalloc_ring *ring, size_t bytes, size_t alignment);
void zalloc_ring_next_frame(zalloc_ring *ring);

#endif

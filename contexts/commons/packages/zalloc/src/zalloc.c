/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zalloc/zalloc.h"

#include <limits.h>
#include <stdint.h>
#include <string.h>

static void increment(size_t *count)
{
    if (*count != SIZE_MAX)
        ++*count;
}

static void *reject(zalloc_stats *stats)
{
    increment(&stats->failed_count);
    return NULL;
}

static void charge(zalloc_stats *stats, size_t bytes)
{
    stats->live_bytes += bytes;
    if (stats->peak_bytes < stats->live_bytes)
        stats->peak_bytes = stats->live_bytes;
    increment(&stats->alloc_count);
}

static bool valid_buffer(void *buffer, size_t capacity)
{
    return buffer && capacity && capacity - 1 <= UINTPTR_MAX - (uintptr_t)buffer;
}

/* Check each term against the remaining budget before adding it. */
static bool fits(unsigned char *start, size_t available, size_t bytes,
                 size_t alignment, size_t *padding)
{
    if (!bytes || !alignment || (alignment & (alignment - 1)))
        return false;
    *padding = (0 - (uintptr_t)start) & (alignment - 1);
    return *padding <= available && bytes <= available - *padding;
}

bool zalloc_arena_init(zalloc_arena *arena, void *buffer, size_t capacity)
{
    if (!arena || !valid_buffer(buffer, capacity))
        return false;
    *arena = (zalloc_arena){.stats.capacity = capacity, .data = buffer};
    return true;
}

void *zalloc_arena_alloc(zalloc_arena *arena, size_t bytes, size_t alignment, bool zero)
{
    if (!arena)
        return NULL;
    zalloc_stats *stats = &arena->stats;
    size_t padding;
    if (!arena->data || !fits(arena->data + stats->live_bytes,
                              stats->capacity - stats->live_bytes, bytes, alignment, &padding))
        return reject(stats);
    unsigned char *result = arena->data + stats->live_bytes + padding;
    charge(stats, padding + bytes);
    if (zero)
        memset(result, 0, bytes);
    return result;
}

size_t zalloc_mark(const zalloc_arena *arena)
{
    return arena ? arena->stats.live_bytes : 0;
}

bool zalloc_rewind(zalloc_arena *arena, size_t mark)
{
    if (!arena || !arena->data || mark > arena->stats.live_bytes)
        return false;
    arena->stats.live_bytes = mark;
    return true;
}

static bool overlaps(void *buffer, size_t bytes, void *bitmap, size_t used)
{
    uintptr_t a = (uintptr_t)buffer, b = (uintptr_t)bitmap;
    return a <= b ? b - a < bytes : a - b < used;
}

bool zalloc_slab_init(zalloc_slab *slab, void *buffer, size_t capacity,
                      size_t block_size, unsigned char *bitmap, size_t bitmap_bytes)
{
    if (!slab || !valid_buffer(buffer, capacity) || block_size < sizeof(size_t)
        || block_size > capacity)
        return false;
    size_t count = capacity / block_size;
    size_t used = 1 + (count - 1) / CHAR_BIT;
    if (bitmap_bytes < used || !valid_buffer(bitmap, used)
        || overlaps(buffer, capacity, bitmap, used))
        return false;
    *slab = (zalloc_slab){.stats.capacity = count * block_size, .data = buffer,
                          .bitmap = bitmap, .block_size = block_size};
    memset(bitmap, 0, used);
    /* The index just past the last block terminates the list. */
    for (size_t i = 0; i < count; ++i) {
        size_t next = i + 1;
        memcpy(slab->data + i * block_size, &next, sizeof next);
    }
    return true;
}

static unsigned char bit(size_t index)
{
    return (unsigned char)(1u << (index % CHAR_BIT));
}

void *zalloc_slab_alloc(zalloc_slab *slab)
{
    if (!slab)
        return NULL;
    if (!slab->data || slab->stats.live_bytes == slab->stats.capacity)
        return reject(&slab->stats);
    size_t index = slab->head;
    unsigned char *block = slab->data + index * slab->block_size;
    memcpy(&slab->head, block, sizeof slab->head);
    slab->bitmap[index / CHAR_BIT] |= bit(index);
    charge(&slab->stats, slab->block_size);
    return block;
}

bool zalloc_slab_release(zalloc_slab *slab, void *block)
{
    if (!slab || !slab->data || !block || (uintptr_t)block < (uintptr_t)slab->data)
        return false;
    uintptr_t offset = (uintptr_t)block - (uintptr_t)slab->data;
    if (offset >= slab->stats.capacity || offset % slab->block_size)
        return false;
    size_t index = offset / slab->block_size;
    unsigned char *entry = &slab->bitmap[index / CHAR_BIT];
    if (!(*entry & bit(index))) {
        increment(&slab->stats.double_free_rejects);
        return false;
    }
    *entry &= (unsigned char)~bit(index);
    memcpy(slab->data + offset, &slab->head, sizeof slab->head);
    slab->head = index;
    slab->stats.live_bytes -= slab->block_size;
    return true;
}

bool zalloc_ring_init(zalloc_ring *ring, void *buffer, size_t capacity)
{
    if (!ring || !valid_buffer(buffer, capacity))
        return false;
    *ring = (zalloc_ring){.stats.capacity = capacity, .data = buffer};
    return true;
}

void *zalloc_ring_alloc(zalloc_ring *ring, size_t bytes, size_t alignment)
{
    if (!ring)
        return NULL;
    zalloc_stats *stats = &ring->stats;
    size_t remaining = stats->capacity - stats->live_bytes;
    size_t tail = stats->capacity - ring->next;
    size_t start = ring->next, skip = 0, padding;
    if (!ring->data || !remaining)
        return reject(stats);
    if (!fits(ring->data + start, tail < remaining ? tail : remaining,
              bytes, alignment, &padding)) {
        /* An empty frame may restart at zero without reserving the tail. */
        skip = stats->live_bytes ? tail : 0;
        if (skip >= remaining || !fits(ring->data, remaining - skip, bytes, alignment, &padding))
            return reject(stats);
        start = 0;
    }
    charge(stats, skip + padding + bytes);
    ring->next = start + padding + bytes;
    if (ring->next == stats->capacity)
        ring->next = 0;
    return ring->data + start + padding;
}

void zalloc_ring_next_frame(zalloc_ring *ring)
{
    if (ring)
        ring->stats.live_bytes = 0;
}

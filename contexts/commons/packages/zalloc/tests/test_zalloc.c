/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zalloc/zalloc.h"

#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>

static void test_arena(void)
{
    alignas(32) unsigned char data[64];
    memset(data, 0xaa, sizeof data);
    zalloc_arena a;
    assert(!zalloc_arena_init(&a, NULL, 1));
    assert(!zalloc_arena_init(&a, data, SIZE_MAX));
    assert(zalloc_arena_init(&a, data + 1, 63));
    size_t outer = zalloc_mark(&a);
    assert(zalloc_arena_alloc(&a, 3, 8, true) == data + 8);
    assert(data[7] == 0xaa && data[8] == 0 && data[9] == 0 && data[10] == 0);
    assert(data[11] == 0xaa);
    size_t inner = zalloc_mark(&a);
    assert(inner == 10);
    assert(zalloc_arena_alloc(&a, 32, 32, false) == data + 32);
    assert(data[32] == 0xaa);
    assert(!zalloc_arena_alloc(&a, 1, 1, false));
    assert(zalloc_rewind(&a, inner));
    assert(!zalloc_rewind(&a, inner + 1));
    assert(!zalloc_arena_alloc(&a, SIZE_MAX, 16, true));
    assert(!zalloc_arena_alloc(&a, 0, 8, false));
    assert(!zalloc_arena_alloc(&a, 1, 0, false));
    assert(!zalloc_arena_alloc(&a, 1, 3, false));
    assert(zalloc_arena_alloc(&a, 1, 1, false) == data + 11);
    assert(zalloc_rewind(&a, outer));
    assert(a.stats.live_bytes == 0 && a.stats.peak_bytes == 63);
    assert(a.stats.alloc_count == 3 && a.stats.failed_count == 5);
}

static void test_slab(void)
{
    enum { stride = sizeof(size_t) + 1, count = CHAR_BIT + 1 };
    unsigned char data[stride * count + 2], bits[2], foreign;
    zalloc_slab s;
    size_t capacity = sizeof data - 1;
    assert(!zalloc_slab_init(&s, data + 1, capacity, 0, bits, sizeof bits));
    assert(!zalloc_slab_init(&s, data + 1, capacity, stride, bits, 1));
    assert(!zalloc_slab_init(&s, data + 1, capacity, stride, data + 2, 2));
    assert(zalloc_slab_init(&s, data + 1, capacity, stride, bits, sizeof bits));
    assert(s.stats.capacity == stride * count);
    void *blocks[count];
    for (size_t i = 0; i < count; ++i) {
        blocks[i] = zalloc_slab_alloc(&s);
        assert(blocks[i] == data + 1 + i * stride);
        memset(blocks[i], 0xab, stride);
    }
    assert(!zalloc_slab_alloc(&s));
    assert(!zalloc_slab_release(&s, &foreign));
    assert(!zalloc_slab_release(&s, data));
    assert(!zalloc_slab_release(&s, data + 2));
    assert(!zalloc_slab_release(&s, data + 1 + count * stride));
    assert(zalloc_slab_release(&s, blocks[0]));
    assert(zalloc_slab_release(&s, blocks[CHAR_BIT]));
    assert(!zalloc_slab_release(&s, blocks[0]));
    assert(s.stats.live_bytes == (count - 2) * stride);
    assert(zalloc_slab_alloc(&s) == blocks[CHAR_BIT]);
    assert(zalloc_slab_alloc(&s) == blocks[0]);
    assert(!zalloc_slab_alloc(&s));
    for (size_t i = 0; i < count; ++i)
        assert(zalloc_slab_release(&s, blocks[i]));
    assert(s.stats.double_free_rejects == 1 && s.stats.failed_count == 2);
    assert(s.stats.live_bytes == 0 && s.stats.peak_bytes == s.stats.capacity);
    assert(s.stats.alloc_count == count + 2);
}

static void test_ring(void)
{
    alignas(16) unsigned char data[32];
    zalloc_ring r;
    assert(!zalloc_ring_init(&r, data, 0));
    assert(zalloc_ring_init(&r, data, sizeof data));
    assert(zalloc_ring_alloc(&r, 20, 1) == data);
    zalloc_ring_next_frame(&r);
    assert(zalloc_ring_alloc(&r, 5, 8) == data + 24);
    memset(data + 24, 42, 5);
    assert(!zalloc_ring_alloc(&r, 21, 1));
    assert(!zalloc_ring_alloc(&r, SIZE_MAX, 8));
    assert(!zalloc_ring_alloc(&r, 1, 6));
    assert(r.stats.live_bytes == 9 && r.stats.failed_count == 3);
    assert(zalloc_ring_alloc(&r, 16, 16) == data);
    assert(r.stats.live_bytes == 28);
    assert(!zalloc_ring_alloc(&r, 5, 1));
    assert(zalloc_ring_alloc(&r, 4, 1) == data + 16);
    assert(!zalloc_ring_alloc(&r, 1, 1));
    assert(data[24] == 42 && data[28] == 42);
    zalloc_ring_next_frame(&r);
    assert(r.stats.live_bytes == 0 && r.stats.peak_bytes == 32);
    assert(zalloc_ring_alloc(&r, 32, 16) == data);
    assert(r.stats.alloc_count == 5 && r.stats.failed_count == 5);
}

int main(void)
{
    test_arena();
    test_slab();
    test_ring();
    return 0;
}

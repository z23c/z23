/* SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic qualification and stress tests for zvram. */
#include "zvram/zvram.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t random_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t next_random(void)
{
    random_state ^= random_state >> 12;
    random_state ^= random_state << 25;
    random_state ^= random_state >> 27;
    return random_state * UINT64_C(2685821657736338717);
}

static void check_allocator(const struct zvram_allocator *a)
{
    uint64_t cursor = 0, used = 0, retiring = 0, free_bytes = 0, largest = 0;
    for (size_t i = 0; i < a->block_count; ++i) {
        const struct zvram_block *b = &a->blocks[i];
        assert(b->offset == cursor && b->bytes);
        cursor += b->bytes;
        if (b->state == ZVRAM_BLOCK_LIVE) used += b->bytes;
        if (b->state == ZVRAM_BLOCK_RETIRING) retiring += b->bytes;
        if (b->state == ZVRAM_BLOCK_FREE) {
            free_bytes += b->bytes;
            if (b->bytes > largest) largest = b->bytes;
        }
    }
    assert(cursor == a->heap_bytes && used == a->used_bytes);
    assert(retiring == a->retiring_bytes && free_bytes == a->free_bytes);
    assert(largest == a->largest_free_block);
}

static void check_live(const struct zvram_allocation *live, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        assert(live[i].offset % live[i].alignment == 0);
        for (size_t j = i + 1; j < count; ++j)
            assert(live[i].offset + live[i].bytes <= live[j].offset ||
                   live[j].offset + live[j].bytes <= live[i].offset);
    }
}

static void deferred_reclamation(void)
{
    struct zvram_block blocks[8];
    struct zvram_allocator a;
    struct zvram_allocation first, second, third;
    assert(zvram_allocator_init(&a, blocks, 8, 512) == ZVR_OK);
    assert(zvram_alloc(&a, 256, 256, &first) == ZVR_OK);
    assert(zvram_alloc(&a, 256, 256, &second) == ZVR_OK);
    assert(zvram_free(&a, first.handle, 7) == ZVR_OK);
    assert(zvram_allocator_advance(&a, 6) == ZVR_OK);
    assert(zvram_alloc(&a, 256, 256, &third) == ZVR_ERR_NO_SPACE);
    assert(a.retiring_bytes == 256 && a.largest_free_block == 0);
    assert(zvram_allocator_advance(&a, 7) == ZVR_OK);
    assert(zvram_alloc(&a, 256, 256, &third) == ZVR_OK);
    assert(third.offset == first.offset);
    assert(zvram_free(&a, second.handle, 8) == ZVR_OK);
    assert(zvram_free(&a, third.handle, 8) == ZVR_OK);
    assert(zvram_free(&a, third.handle, 8) == ZVR_ERR_NOT_FOUND);
    assert(a.largest_free_block == 0);
    assert(zvram_allocator_advance(&a, 8) == ZVR_OK);
    assert(a.largest_free_block == 512 && a.block_count == 1);
    check_allocator(&a);
    assert(zvram_allocator_advance(&a, 7) == ZVR_ERR_INVALID);
}

static void random_allocations(void)
{
    static const uint64_t alignments[] = {256, 1024, 4096, 16384, 65536};
    static struct zvram_block blocks[257];
    struct zvram_allocation live[64];
    struct zvram_allocator a;
    size_t live_count = 0;
    unsigned allocations = 0, frees = 0;
    uint64_t fence = 0;
    assert(zvram_allocator_init(&a, blocks, 257, 16 * 1024 * 1024) == ZVR_OK);
    for (unsigned step = 0; step < 2000; ++step) {
        bool allocate = live_count < 64 && (!live_count || next_random() % 100 < 65);
        if (allocate) {
            struct zvram_allocation allocation;
            uint64_t alignment = alignments[next_random() % 5];
            uint64_t bytes = 1 + next_random() % 131072;
            enum zvram_status status = zvram_alloc(&a, bytes, alignment, &allocation);
            assert(status == ZVR_OK || status == ZVR_ERR_NO_SPACE);
            if (status == ZVR_OK) {
                live[live_count++] = allocation;
                ++allocations;
                check_live(live, live_count);
            }
        } else {
            size_t index = next_random() % live_count;
            uint64_t retire = fence + next_random() % 3;
            assert(zvram_free(&a, live[index].handle, retire) == ZVR_OK);
            live[index] = live[--live_count];
            ++frees;
        }
        if (step % 11 == 0)
            assert(zvram_allocator_advance(&a, ++fence) == ZVR_OK);
        check_allocator(&a);
    }
    for (size_t i = 0; i < live_count; ++i)
        assert(zvram_free(&a, live[i].handle, fence + 1) == ZVR_OK);
    frees += (unsigned)live_count;
    assert(zvram_allocator_advance(&a, fence + 1) == ZVR_OK);
    assert(a.used_bytes == 0 && a.retiring_bytes == 0);
    assert(a.free_bytes == a.heap_bytes && a.largest_free_block == a.heap_bytes);
    assert(a.block_count == 1 && allocations == frees && allocations > 500);
    assert(printf("allocator: 2000 operations, %u allocations, zero overlap\n",
                  allocations) > 0);
}

static void fill_bytes(unsigned char *bytes, size_t count, unsigned value)
{
    for (size_t i = 0; i < count; ++i) bytes[i] = (unsigned char)(value + i);
}

static void staging_ring(void)
{
    alignas(65536) static unsigned char storage[1024];
    struct zvram_staging_slice metadata[4], slice;
    struct zvram_staging ring;
    unsigned char a[300], b[400], c[200];
    fill_bytes(a, sizeof(a), 1);
    fill_bytes(b, sizeof(b), 2);
    fill_bytes(c, sizeof(c), 3);
    assert(zvram_staging_init(&ring, storage, sizeof(storage), metadata, 4) == ZVR_OK);
    assert(zvram_staging_push(&ring, a, sizeof(a), 256, 1, &slice) == ZVR_OK);
    assert(slice.offset == 0);
    assert(zvram_staging_push(&ring, b, sizeof(b), 256, 2, &slice) == ZVR_OK);
    assert(slice.offset == 512);
    assert(zvram_staging_push(&ring, c, sizeof(c), 64, 3, &slice) == ZVR_ERR_RING_FULL);
    assert(zvram_staging_advance(&ring, 1) == ZVR_OK);
    assert(zvram_staging_front(&ring, &slice) && slice.offset == 512);
    assert(zvram_staging_push(&ring, c, sizeof(c), 64, 3, &slice) == ZVR_OK);
    assert(slice.offset == 0 && !memcmp(storage, c, sizeof(c)));
    assert(!memcmp(storage + 512, b, sizeof(b)));
    assert(zvram_staging_advance(&ring, 2) == ZVR_OK);
    assert(zvram_staging_front(&ring, &slice) && slice.offset == 0);
    assert(zvram_staging_advance(&ring, 3) == ZVR_OK);
    assert(ring.used_bytes == 0 && !zvram_staging_front(&ring, &slice));
    assert(zvram_staging_push(&ring, c, 1025, 1, 4, &slice) == ZVR_ERR_RING_FULL);
    assert(zvram_staging_push(&ring, c, sizeof(c), 3, 4, &slice) == ZVR_ERR_INVALID);
    assert(zvram_staging_push(&ring, c, sizeof(c), 64, 3, &slice) == ZVR_ERR_INVALID);
    assert(zvram_staging_init(&ring, storage, sizeof(storage), metadata, 4) == ZVR_OK);
    for (unsigned i = 0; i < 4; ++i)
        assert(zvram_staging_push(&ring, c, 1, 1, i + 1, &slice) == ZVR_OK);
    assert(zvram_staging_push(&ring, c, 1, 1, 5, &slice) == ZVR_ERR_RING_FULL);
    assert(zvram_staging_advance(&ring, 4) == ZVR_OK && ring.used_bytes == 0);
    assert(zvram_staging_init(&ring, storage, 256, metadata, 4) == ZVR_OK);
    unsigned wraps = 0;
    for (unsigned i = 0; i < 32; ++i) {
        fill_bytes(c, 96, i);
        assert(zvram_staging_push(&ring, c, 96, 64, i + 1, &slice) == ZVR_OK);
        assert(slice.offset % 64 == 0 && !memcmp(storage + slice.offset, c, 96));
        wraps += i != 0 && slice.offset == 0;
        assert(zvram_staging_advance(&ring, i + 1) == ZVR_OK);
        assert(ring.used_bytes == 0 && ring.head_offset == ring.tail_offset);
    }
    assert(wraps == 31); /* each drained ring restarts at offset 0 */
    assert(printf("staging: 32 streamed slices, %u wraparounds\n", wraps) > 0);
}

/* A drained ring must accept a full-ring push regardless of the old tail. */
static void staging_drained_full_push(void)
{
    alignas(256) static unsigned char storage[512];
    struct zvram_staging_slice metadata[2], slice;
    struct zvram_staging ring;
    unsigned char first[300], full[512];
    fill_bytes(first, sizeof(first), 4);
    fill_bytes(full, sizeof(full), 5);
    assert(zvram_staging_init(&ring, storage, sizeof(storage), metadata, 2) == ZVR_OK);
    assert(zvram_staging_push(&ring, first, sizeof(first), 256, 1, &slice) == ZVR_OK);
    assert(zvram_staging_advance(&ring, 1) == ZVR_OK);
    assert(ring.used_bytes == 0 && ring.slice_count == 0);
    assert(zvram_staging_push(&ring, full, sizeof(full), 256, 2, &slice) == ZVR_OK);
    assert(slice.offset == 0 && slice.span == sizeof(full));
    assert(!memcmp(storage, full, sizeof(full)));
}

static struct zvram_resource_desc resource_desc(zvram_handle_t handle, uint64_t bytes,
                                                 uint64_t frame, uint32_t pins,
                                                 const uint8_t *hash)
{
    return (struct zvram_resource_desc){
        .handle = handle, .generation = 1, .pin_count = pins, .kind = ZVRAM_BUFFER,
        .byte_size = bytes, .last_used_frame = frame, .content_hash = hash
    };
}

static uint64_t residency_ledger(void)
{
    struct zvram_resource resources[8], copy_resources[8];
    struct zvram_residency ledger, copy;
    struct zvram_resource_ref victims[3];
    size_t victim_count = 99;
    uint8_t h1[32], h2[32], h3[32], wrong[32];
    memset(h1, 0x11, sizeof(h1));
    memset(h2, 0x22, sizeof(h2));
    memset(h3, 0x33, sizeof(h3));
    memset(wrong, 0xff, sizeof(wrong));
    assert(zvram_residency_init(&ledger, resources, 8, 1000) == ZVR_OK);
    struct zvram_resource_desc d2 = resource_desc(2, 400, 10, 1, h2);
    struct zvram_resource_desc d1 = resource_desc(1, 300, 20, 0, h1);
    struct zvram_resource_desc d3 = resource_desc(3, 300, 30, 0, h3);
    d2.kind = ZVRAM_TEXTURE;
    d3.kind = ZVRAM_MESHLET_PAGE;
    assert(zvram_residency_add(&ledger, &d2) == ZVR_OK);
    assert(zvram_residency_add(&ledger, &d1) == ZVR_OK);
    assert(zvram_residency_add(&ledger, &d3) == ZVR_OK);
    assert(zvram_residency_add(&ledger, &d3) == ZVR_ERR_STATE);
    assert(resources[0].handle == 1 && resources[1].handle == 2);
    assert(zvram_residency_touch(&ledger, 2, 1, 12) == ZVR_OK);
    assert(zvram_residency_evict(&ledger, 200, victims, 3, &victim_count) == ZVR_OK);
    assert(victim_count == 1 && victims[0].handle == 1 && ledger.resident_bytes == 700);
    assert(zvram_residency_find(&ledger, 1, 1)->state == ZVRAM_EVICTED);
    assert(zvram_residency_pin(&ledger, 3, 1, true) == ZVR_OK);
    uint64_t before_failure = zvram_digest(&ledger);
    assert(zvram_residency_evict(&ledger, 400, victims, 3, &victim_count) == ZVR_ERR_BUDGET);
    assert(victim_count == 0 && zvram_digest(&ledger) == before_failure);
    assert(zvram_mark_device_lost(&ledger) == ZVR_OK);
    assert(ledger.device_lost && ledger.device_epoch == 2 && ledger.resident_bytes == 0);
    assert(resources[0].state == ZVRAM_EVICTED);
    assert(resources[1].state == ZVRAM_NEEDS_REUPLOAD && resources[1].pin_count == 1);
    assert(resources[2].state == ZVRAM_NEEDS_REUPLOAD && resources[2].pin_count == 1);
    assert(!memcmp(resources[1].content_hash, h2, 32));
    assert(!memcmp(resources[2].content_hash, h3, 32));
    assert(zvram_residency_add(&ledger, &d1) == ZVR_ERR_STATE);
    memcpy(copy_resources, resources, sizeof(resources));
    copy = ledger;
    copy.resources = copy_resources;
    assert(zvram_digest(&copy) == zvram_digest(&ledger));
    assert(zvram_residency_begin_recovery(&ledger) == ZVR_OK);
    assert(zvram_mark_reuploaded(&ledger, 2, 1, wrong) == ZVR_ERR_CONTENT);
    assert(zvram_mark_reuploaded(&ledger, 2, 1, h2) == ZVR_OK);
    assert(zvram_mark_reuploaded(&ledger, 3, 1, h3) == ZVR_OK);
    assert(resources[1].handle == 2 && resources[2].handle == 3);
    assert(ledger.resident_bytes == 700);
    assert(zvram_residency_forget(&ledger, 1, 1) == ZVR_OK);
    assert(ledger.resource_count == 2 && zvram_digest(&ledger) == zvram_digest(&ledger));
    return zvram_digest(&ledger);
}

int main(void)
{
    deferred_reclamation();
    random_allocations();
    staging_ring();
    staging_drained_full_push();
    uint64_t digest = residency_ledger();
    assert(!strcmp(zvram_status_string(ZVR_ERR_RING_FULL), "staging ring full"));
    assert(printf("zvram tests: ok, ledger digest %016" PRIx64 "\n", digest) > 0);
    return 0;
}

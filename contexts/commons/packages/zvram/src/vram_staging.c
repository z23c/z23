/* SPDX-License-Identifier: Apache-2.0
 * Purpose: aligned asynchronous staging slices with bounded backpressure. */
#include "zvram_internal.h"

#include <string.h>

static bool valid_ring(const struct zvram_staging *r)
{
    if (!r || !r->storage || !r->slices || !r->slice_capacity || !r->ring_bytes)
        return false;
    if (r->slice_head >= r->slice_capacity || r->slice_count > r->slice_capacity)
        return false;
    if (r->head_offset >= r->ring_bytes || r->tail_offset >= r->ring_bytes)
        return false;
    return r->used_bytes <= r->ring_bytes;
}

static size_t next_index(size_t index, size_t capacity)
{
    return index + 1 == capacity ? 0 : index + 1;
}

static bool base_aligned(const struct zvram_staging *r, size_t alignment)
{
    uintptr_t base = (uintptr_t)(void *)r->storage;
    return (base & (uintptr_t)(alignment - 1)) == 0;
}

static enum zvram_status reserve_slice(const struct zvram_staging *r, size_t bytes,
                                       size_t alignment, uint64_t fence,
                                       struct zvram_staging_slice *slice)
{
    if (r->slice_count == r->slice_capacity || bytes > r->ring_bytes)
        return ZVR_ERR_RING_FULL;
    size_t aligned;
    if (!zvr_align_size(r->tail_offset, alignment, &aligned))
        return ZVR_ERR_RING_FULL;
    size_t span;
    if (aligned < r->ring_bytes && bytes <= r->ring_bytes - aligned) {
        slice->offset = aligned;
        span = aligned - r->tail_offset + bytes;
    } else {
        size_t wrap = r->ring_bytes - r->tail_offset;
        if (wrap > r->ring_bytes - bytes) return ZVR_ERR_RING_FULL;
        slice->offset = 0;
        span = wrap + bytes;
    }
    if (span > r->ring_bytes - r->used_bytes) return ZVR_ERR_RING_FULL;
    slice->bytes = bytes;
    slice->span = span;
    slice->transfer_fence = fence;
    return ZVR_OK;
}

enum zvram_status zvram_staging_init(struct zvram_staging *r, void *storage,
                                     size_t ring_bytes, struct zvram_staging_slice *slices,
                                     size_t slice_capacity)
{
    if (!r) return ZVR_ERR_INVALID;
    memset(r, 0, sizeof(*r));
    if (!storage || !ring_bytes || !slices || !slice_capacity) return ZVR_ERR_INVALID;
    r->storage = storage;
    r->slices = slices;
    r->slice_capacity = slice_capacity;
    r->ring_bytes = ring_bytes;
    return ZVR_OK;
}

enum zvram_status zvram_staging_push(struct zvram_staging *r, const void *source,
                                     size_t bytes, size_t alignment, uint64_t fence,
                                     struct zvram_staging_slice *out)
{
    if (!out) return ZVR_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    if (!valid_ring(r) || !source || !bytes || !zvr_power_of_two_size(alignment) ||
        !base_aligned(r, alignment)) return ZVR_ERR_INVALID;
    if (fence <= r->gpu_transfer_fence || fence < r->last_transfer_fence)
        return ZVR_ERR_INVALID;
    struct zvram_staging_slice slice = {0};
    enum zvram_status status = reserve_slice(r, bytes, alignment, fence, &slice);
    if (status != ZVR_OK) return status;
    memcpy(r->storage + slice.offset, source, bytes);
    size_t slot = r->slice_count >= r->slice_capacity - r->slice_head
        ? r->slice_count - (r->slice_capacity - r->slice_head)
        : r->slice_head + r->slice_count;
    r->slices[slot] = slice;
    ++r->slice_count;
    r->used_bytes += slice.span;
    size_t end = slice.offset + slice.bytes;
    r->tail_offset = end == r->ring_bytes ? 0 : end;
    r->last_transfer_fence = fence;
    *out = slice;
    return ZVR_OK;
}

static void reclaim_slices(struct zvram_staging *r)
{
    while (r->slice_count &&
           r->slices[r->slice_head].transfer_fence <= r->gpu_transfer_fence) {
        size_t span = r->slices[r->slice_head].span;
        size_t to_end = r->ring_bytes - r->head_offset;
        r->head_offset = span >= to_end ? span - to_end : r->head_offset + span;
        r->used_bytes -= span;
        r->slice_head = next_index(r->slice_head, r->slice_capacity);
        --r->slice_count;
    }
    if (!r->slice_count) {
        r->head_offset = 0;
        r->tail_offset = 0;
    }
}

enum zvram_status zvram_staging_advance(struct zvram_staging *r, uint64_t fence)
{
    if (!valid_ring(r)) return ZVR_ERR_INVALID;
    if (fence < r->gpu_transfer_fence) return ZVR_ERR_INVALID;
    r->gpu_transfer_fence = fence;
    reclaim_slices(r);
    return ZVR_OK;
}

bool zvram_staging_front(const struct zvram_staging *r,
                         struct zvram_staging_slice *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!valid_ring(r) || !r->slice_count) return false;
    *out = r->slices[r->slice_head];
    return true;
}

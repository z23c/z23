/* SPDX-License-Identifier: Apache-2.0
 * Purpose: aligned free-list sub-allocation with fence-deferred coalescing. */
#include "zvram_internal.h"

#include <string.h>

struct fit {
    size_t index, extras;
    uint64_t offset, padding, remainder;
};

static bool valid_allocator(const struct zvram_allocator *a)
{
    if (!a || !a->blocks || !a->block_capacity || !a->heap_bytes) return false;
    if (!a->block_count || a->block_count > a->block_capacity) return false;
    if (a->used_bytes > a->heap_bytes ||
        a->retiring_bytes > a->heap_bytes - a->used_bytes) return false;
    return a->free_bytes == a->heap_bytes - a->used_bytes - a->retiring_bytes;
}

static struct zvram_block make_block(uint64_t offset, uint64_t bytes,
                                     enum zvram_block_state state)
{
    struct zvram_block b = {
        .offset = offset, .bytes = bytes, .state = state,
        .next_free = SIZE_MAX, .next_retire = SIZE_MAX
    };
    return b;
}

static void inserted_index(size_t *index, size_t at)
{
    if (*index != SIZE_MAX && *index >= at) ++*index;
}

static void removed_index(size_t *index, size_t at)
{
    if (*index == at) *index = SIZE_MAX;
    else if (*index != SIZE_MAX && *index > at) --*index;
}

static void insert_block(struct zvram_allocator *a, size_t at)
{
    for (size_t i = 0; i < a->block_count; ++i) {
        inserted_index(&a->blocks[i].next_free, at);
        inserted_index(&a->blocks[i].next_retire, at);
    }
    inserted_index(&a->free_head, at);
    inserted_index(&a->retire_head, at);
    memmove(a->blocks + at + 1, a->blocks + at,
            (a->block_count - at) * sizeof(*a->blocks));
    ++a->block_count;
}

static void remove_block(struct zvram_allocator *a, size_t at)
{
    for (size_t i = 0; i < a->block_count; ++i) {
        removed_index(&a->blocks[i].next_free, at);
        removed_index(&a->blocks[i].next_retire, at);
    }
    removed_index(&a->free_head, at);
    removed_index(&a->retire_head, at);
    --a->block_count;
    memmove(a->blocks + at, a->blocks + at + 1,
            (a->block_count - at) * sizeof(*a->blocks));
}

static void rebuild_free_list(struct zvram_allocator *a)
{
    size_t previous = SIZE_MAX;
    a->free_head = SIZE_MAX;
    a->largest_free_block = 0;
    for (size_t i = 0; i < a->block_count; ++i) {
        struct zvram_block *b = &a->blocks[i];
        b->next_free = SIZE_MAX;
        if (b->state != ZVRAM_BLOCK_FREE) continue;
        if (previous == SIZE_MAX) a->free_head = i;
        else a->blocks[previous].next_free = i;
        previous = i;
        if (b->bytes > a->largest_free_block) a->largest_free_block = b->bytes;
    }
}

static bool consider_fit(const struct zvram_allocator *a, size_t index,
                         uint64_t bytes, uint64_t alignment, struct fit *best)
{
    const struct zvram_block *b = &a->blocks[index];
    struct fit candidate = {.index = index};
    if (!zvr_align_u64(b->offset, alignment, &candidate.offset)) return false;
    candidate.padding = candidate.offset - b->offset;
    if (candidate.padding > b->bytes || bytes > b->bytes - candidate.padding)
        return false;
    candidate.remainder = b->bytes - candidate.padding - bytes;
    candidate.extras = (candidate.padding != 0) + (candidate.remainder != 0);
    if (candidate.extras > a->block_capacity - a->block_count) return false;
    if (best->index != SIZE_MAX &&
        (candidate.remainder > best->remainder ||
         (candidate.remainder == best->remainder && candidate.offset >= best->offset)))
        return false;
    *best = candidate;
    return true;
}

static struct fit choose_fit(const struct zvram_allocator *a, uint64_t bytes,
                             uint64_t alignment)
{
    struct fit best = {.index = SIZE_MAX};
    size_t index = a->free_head;
    while (index != SIZE_MAX) {
        (void)consider_fit(a, index, bytes, alignment, &best);
        index = a->blocks[index].next_free;
    }
    return best;
}

enum zvram_status zvram_allocator_init(struct zvram_allocator *a,
                                       struct zvram_block *blocks, size_t capacity,
                                       uint64_t heap_bytes)
{
    if (!a) return ZVR_ERR_INVALID;
    memset(a, 0, sizeof(*a));
    if (!blocks || !capacity || !heap_bytes) return ZVR_ERR_INVALID;
    a->blocks = blocks;
    a->block_capacity = capacity;
    a->block_count = 1;
    a->free_head = 0;
    a->retire_head = SIZE_MAX;
    a->heap_bytes = heap_bytes;
    a->free_bytes = heap_bytes;
    a->largest_free_block = heap_bytes;
    a->next_handle = 1;
    a->blocks[0] = make_block(0, heap_bytes, ZVRAM_BLOCK_FREE);
    return ZVR_OK;
}

enum zvram_status zvram_alloc(struct zvram_allocator *a, uint64_t bytes,
                              uint64_t alignment, struct zvram_allocation *out)
{
    if (!out) return ZVR_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    if (!valid_allocator(a) || !bytes || !zvr_power_of_two_u64(alignment))
        return ZVR_ERR_INVALID;
    if (!a->next_handle) return ZVR_ERR_STATE;
    struct fit fit = choose_fit(a, bytes, alignment);
    if (fit.index == SIZE_MAX) return ZVR_ERR_NO_SPACE;
    zvram_handle_t handle = a->next_handle++;
    struct zvram_block live = make_block(fit.offset, bytes, ZVRAM_BLOCK_LIVE);
    live.handle = handle;
    uint64_t end = fit.offset + bytes;
    a->blocks[fit.index] = live;
    if (fit.remainder)
        insert_block(a, fit.index + 1);
    if (fit.remainder)
        a->blocks[fit.index + 1] = make_block(end, fit.remainder, ZVRAM_BLOCK_FREE);
    if (fit.padding) insert_block(a, fit.index);
    if (fit.padding)
        a->blocks[fit.index] = make_block(fit.offset - fit.padding, fit.padding,
                                          ZVRAM_BLOCK_FREE);
    a->used_bytes += bytes;
    a->free_bytes -= bytes;
    rebuild_free_list(a);
    *out = (struct zvram_allocation){
        .handle = handle, .offset = fit.offset, .bytes = bytes, .alignment = alignment
    };
    return ZVR_OK;
}

static size_t find_live(const struct zvram_allocator *a, zvram_handle_t handle)
{
    for (size_t i = 0; i < a->block_count; ++i)
        if (a->blocks[i].state == ZVRAM_BLOCK_LIVE && a->blocks[i].handle == handle)
            return i;
    return SIZE_MAX;
}

static void queue_retirement(struct zvram_allocator *a, size_t index,
                             uint64_t retire_fence)
{
    size_t previous = SIZE_MAX, current = a->retire_head;
    struct zvram_block *b = &a->blocks[index];
    b->state = ZVRAM_BLOCK_RETIRING;
    b->retire_fence = retire_fence;
    while (current != SIZE_MAX) {
        const struct zvram_block *c = &a->blocks[current];
        if (c->retire_fence > retire_fence ||
            (c->retire_fence == retire_fence && c->handle > b->handle)) break;
        previous = current;
        current = c->next_retire;
    }
    b->next_retire = current;
    if (previous == SIZE_MAX) a->retire_head = index;
    else a->blocks[previous].next_retire = index;
}

static void coalesce_at(struct zvram_allocator *a, size_t index)
{
    if (index + 1 < a->block_count &&
        a->blocks[index + 1].state == ZVRAM_BLOCK_FREE &&
        a->blocks[index].offset + a->blocks[index].bytes == a->blocks[index + 1].offset) {
        a->blocks[index].bytes += a->blocks[index + 1].bytes;
        remove_block(a, index + 1);
    }
    if (index && a->blocks[index - 1].state == ZVRAM_BLOCK_FREE &&
        a->blocks[index - 1].offset + a->blocks[index - 1].bytes == a->blocks[index].offset) {
        a->blocks[index - 1].bytes += a->blocks[index].bytes;
        remove_block(a, index);
    }
}

static void reclaim_ready(struct zvram_allocator *a)
{
    bool changed = false;
    while (a->retire_head != SIZE_MAX &&
           a->blocks[a->retire_head].retire_fence <= a->completed_fence) {
        size_t index = a->retire_head;
        struct zvram_block *b = &a->blocks[index];
        a->retire_head = b->next_retire;
        b->next_retire = SIZE_MAX;
        b->state = ZVRAM_BLOCK_FREE;
        b->handle = 0;
        b->retire_fence = 0;
        a->retiring_bytes -= b->bytes;
        a->free_bytes += b->bytes;
        coalesce_at(a, index);
        changed = true;
    }
    if (changed) rebuild_free_list(a);
}

enum zvram_status zvram_free(struct zvram_allocator *a, zvram_handle_t handle,
                             uint64_t retire_fence)
{
    if (!valid_allocator(a) || !handle) return ZVR_ERR_INVALID;
    size_t index = find_live(a, handle);
    if (index == SIZE_MAX) return ZVR_ERR_NOT_FOUND;
    a->used_bytes -= a->blocks[index].bytes;
    a->retiring_bytes += a->blocks[index].bytes;
    queue_retirement(a, index, retire_fence);
    if (retire_fence <= a->completed_fence) reclaim_ready(a);
    return ZVR_OK;
}

enum zvram_status zvram_allocator_advance(struct zvram_allocator *a,
                                          uint64_t completed_fence)
{
    if (!valid_allocator(a)) return ZVR_ERR_INVALID;
    if (completed_fence < a->completed_fence) return ZVR_ERR_INVALID;
    a->completed_fence = completed_fence;
    reclaim_ready(a);
    return ZVR_OK;
}

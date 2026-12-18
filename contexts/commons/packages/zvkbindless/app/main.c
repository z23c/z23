/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkbindless/zvkbindless.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

enum {
    FRAME_COUNT = 100,
    FLIGHT_COUNT = 3,
    POOL_COUNT = 2,
    ACTIVE_PER_POOL = 512,
    CHURN_PER_POOL = 32,
    /* A retirement becomes reusable after three more submitted frames and
     * three more frames for its fence to signal. */
    POOL_CAPACITY = ACTIVE_PER_POOL + 2 * FLIGHT_COUNT * CHURN_PER_POOL,
    PHYSICAL_COUNT = POOL_COUNT * POOL_CAPACITY
};

typedef struct {
    zvb_handle handle;
    zvb_descriptor descriptor;
} binding;

typedef struct {
    zvb_descriptor visible;
    uint64_t safe_after;
    bool active;
    bool awaiting_write;
    bool visible_valid;
} physical_slot;

typedef struct {
    uint64_t frame;
    binding bindings[POOL_COUNT][ACTIVE_PER_POOL];
} submission;

typedef struct {
    zvb_table table;
    zvb_slot slots[POOL_COUNT][POOL_CAPACITY];
    zvb_descriptor descriptors[POOL_COUNT][POOL_CAPACITY];
    uint64_t dirty[POOL_COUNT][(POOL_CAPACITY + ZVB_DIRTY_WORD_BITS - 1u) / ZVB_DIRTY_WORD_BITS];
    zvb_retirement retirements[PHYSICAL_COUNT - POOL_COUNT * ACTIVE_PER_POOL];
    physical_slot physical[PHYSICAL_COUNT];
    binding active[POOL_COUNT][ACTIVE_PER_POOL];
    submission flights[FLIGHT_COUNT];
    uint64_t completed;
    uint64_t digest;
    size_t writes;
    size_t batches;
    size_t reused;
    bool has_completed;
} world;

static const zvb_kind kinds[POOL_COUNT] = {ZVB_SAMPLED_IMAGE, ZVB_STORAGE_BUFFER};

static void digest_bytes(world *state, uint64_t word, unsigned bytes)
{
    /* FNV-1a over the low bytes in little-endian order. */
    for (unsigned byte = 0; byte < bytes; ++byte) {
        state->digest ^= word & UINT64_C(0xff);
        state->digest *= UINT64_C(1099511628211);
        word >>= 8;
    }
}

static bool init_world(world *state)
{
    zvb_pool_config pools[ZVB_KIND_COUNT] = {0};

    for (unsigned pool = 0; pool < POOL_COUNT; ++pool) {
        pools[kinds[pool]] = (zvb_pool_config){
            .first_index = pool * POOL_CAPACITY,
            .count = POOL_CAPACITY,
            .slots = state->slots[pool],
            .descriptors = state->descriptors[pool],
            .dirty_words = state->dirty[pool]
        };
    }
    state->digest = UINT64_C(14695981039346656037);
    return zvb_init(&state->table, pools, state->retirements,
                    sizeof(state->retirements) / sizeof(state->retirements[0]),
                    FLIGHT_COUNT) == ZVB_OK;
}

static bool same_descriptor(zvb_descriptor left, zvb_descriptor right)
{
    return left.resource == right.resource && left.auxiliary == right.auxiliary;
}

static bool fence_signaled(world *state, uint64_t frame)
{
    const submission *flight = &state->flights[frame % FLIGHT_COUNT];

    if (flight->frame != frame) {
        return false;
    }
    for (unsigned pool = 0; pool < POOL_COUNT; ++pool) {
        for (unsigned entry = 0; entry < ACTIVE_PER_POOL; ++entry) {
            const binding *bound = &flight->bindings[pool][entry];
            uint32_t index = zvb_handle_index(bound->handle);
            const physical_slot *slot = &state->physical[index];

            if (!slot->visible_valid || !same_descriptor(slot->visible, bound->descriptor)) {
                fprintf(stderr, "descriptor %u changed before frame %" PRIu64 " signaled\n",
                        (unsigned)index, frame);
                return false;
            }
        }
    }
    state->completed = frame;
    state->has_completed = true;
    return true;
}

static bool can_reuse(const world *state, const physical_slot *slot)
{
    return slot->safe_after == 0 ||
           (state->has_completed && state->completed >= slot->safe_after);
}

static bool stream_in(world *state, uint64_t frame, unsigned pool, unsigned entry)
{
    binding next = {
        .descriptor = {
            .resource = (frame * POOL_COUNT + pool) * ACTIVE_PER_POOL + entry + 1,
            .auxiliary = ((uint64_t)kinds[pool] << 32) | entry
        }
    };

    if (zvb_acquire(&state->table, kinds[pool], next.descriptor, &next.handle) != ZVB_OK) {
        return false;
    }
    uint32_t index = zvb_handle_index(next.handle);
    if (index < pool * POOL_CAPACITY || index >= (pool + 1) * POOL_CAPACITY) {
        return false;
    }
    physical_slot *slot = &state->physical[index];

    if (slot->active || !can_reuse(state, slot)) {
        fprintf(stderr, "early reuse of descriptor %u in frame %" PRIu64 "\n",
                (unsigned)index, frame);
        return false;
    }
    if (slot->safe_after != 0) {
        ++state->reused;
    }
    slot->active = true;
    slot->awaiting_write = true;
    state->active[pool][entry] = next;
    return true;
}

static bool stream_out(world *state, uint64_t frame, unsigned pool, unsigned entry)
{
    zvb_handle handle = state->active[pool][entry].handle;
    physical_slot *slot = &state->physical[zvb_handle_index(handle)];

    if (zvb_release(&state->table, handle) != ZVB_OK) {
        return false;
    }
    slot->active = false;
    slot->safe_after = frame + FLIGHT_COUNT;
    return true;
}

static bool stream_frame(world *state, uint64_t frame)
{
    unsigned count = frame == 0 ? ACTIVE_PER_POOL : CHURN_PER_POOL;
    unsigned start = frame == 0 ? 0 :
        (unsigned)(((frame - 1) * CHURN_PER_POOL) % ACTIVE_PER_POOL);

    for (unsigned pool = 0; pool < POOL_COUNT; ++pool) {
        for (unsigned entry = start; entry < start + count; ++entry) {
            if (frame != 0 && !stream_out(state, frame, pool, entry)) {
                return false;
            }
            if (!stream_in(state, frame, pool, entry)) {
                return false;
            }
        }
    }
    return true;
}

static bool write_descriptors(void *context, const zvb_descriptor_write *write)
{
    world *state = context;
    uint32_t pool = write->first_index / POOL_CAPACITY;

    if (pool >= POOL_COUNT || write->kind != kinds[pool] || write->count == 0 ||
        write->count > (pool + 1) * POOL_CAPACITY - write->first_index) {
        return false;
    }
    for (uint32_t item = 0; item < write->count; ++item) {
        const physical_slot *slot = &state->physical[write->first_index + item];

        if (!slot->active || !slot->awaiting_write || !can_reuse(state, slot)) {
            return false;
        }
    }
    digest_bytes(state, (uint32_t)write->kind, 4);
    digest_bytes(state, write->first_index, 4);
    digest_bytes(state, write->count, 4);
    for (uint32_t item = 0; item < write->count; ++item) {
        physical_slot *slot = &state->physical[write->first_index + item];
        zvb_descriptor descriptor = write->descriptors[item];

        slot->visible = descriptor;
        slot->awaiting_write = false;
        slot->visible_valid = true;
        digest_bytes(state, descriptor.resource, 8);
        digest_bytes(state, descriptor.auxiliary, 8);
    }
    state->writes += write->count;
    ++state->batches;
    return true;
}

static bool submit_frame(world *state, uint64_t frame)
{
    submission *flight = &state->flights[frame % FLIGHT_COUNT];

    flight->frame = frame;
    for (unsigned pool = 0; pool < POOL_COUNT; ++pool) {
        for (unsigned entry = 0; entry < ACTIVE_PER_POOL; ++entry) {
            const binding *bound = &state->active[pool][entry];
            const physical_slot *slot = &state->physical[zvb_handle_index(bound->handle)];

            if (slot->awaiting_write || !slot->visible_valid ||
                !same_descriptor(slot->visible, bound->descriptor) ||
                zvb_mark_used(&state->table, bound->handle) != ZVB_OK) {
                return false;
            }
            flight->bindings[pool][entry] = *bound;
            digest_bytes(state, bound->handle, 4);
        }
    }
    return true;
}

static bool run_frame(world *state, uint64_t frame)
{
    size_t batches = 0;
    size_t prior_batches = state->batches;

    if (frame != 0 && zvb_begin_frame(&state->table, frame) != ZVB_OK) {
        return false;
    }
    if (frame >= FLIGHT_COUNT) {
        uint64_t completed = frame - FLIGHT_COUNT;

        if (!fence_signaled(state, completed) ||
            zvb_advance_frame(&state->table, completed) != ZVB_OK) {
            return false;
        }
    }
    digest_bytes(state, frame, 8);
    return stream_frame(state, frame) &&
           zvb_flush_updates(&state->table, write_descriptors, state, &batches) == ZVB_OK &&
           batches == state->batches - prior_batches && submit_frame(state, frame);
}

int main(void)
{
    static world state;

    if (!init_world(&state)) {
        fputs("could not initialize the bindless benchmark\n", stderr);
        return EXIT_FAILURE;
    }
    for (uint64_t frame = 0; frame < FRAME_COUNT; ++frame) {
        if (!run_frame(&state, frame)) {
            fprintf(stderr, "bindless benchmark failed in frame %" PRIu64 "\n", frame);
            return EXIT_FAILURE;
        }
    }
    for (uint64_t frame = FRAME_COUNT - FLIGHT_COUNT; frame < FRAME_COUNT; ++frame) {
        if (!fence_signaled(&state, frame)) {
            return EXIT_FAILURE;
        }
    }
    if (state.writes != POOL_COUNT * (ACTIVE_PER_POOL + (FRAME_COUNT - 1) * CHURN_PER_POOL) ||
        state.batches != FRAME_COUNT * POOL_COUNT ||
        state.reused != POOL_COUNT * CHURN_PER_POOL * (FRAME_COUNT - 1 - 2 * FLIGHT_COUNT)) {
        fputs("unexpected bindless write, batch or reuse count\n", stderr);
        return EXIT_FAILURE;
    }
    if (state.digest != UINT64_C(0x8254bbcd662412de)) {
        fprintf(stderr, "unexpected bindless digest %016" PRIx64 "\n", state.digest);
        return EXIT_FAILURE;
    }
    printf("frames=%u active=%u in_flight=%u writes=%zu batches=%zu reused=%zu digest=%016" PRIx64 "\n",
           (unsigned)FRAME_COUNT, (unsigned)(POOL_COUNT * ACTIVE_PER_POOL), (unsigned)FLIGHT_COUNT,
           state.writes, state.batches, state.reused, state.digest);
    return EXIT_SUCCESS;
}

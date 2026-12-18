/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVS_FAKE_H
#define ZVS_FAKE_H
#include "zvkswap/zvkswap.h"

#include <assert.h>

enum { FAKE_LIMIT = 2048, FAKE_CHAIN = 1, FAKE_SEMAPHORE, FAKE_FENCE };
typedef struct {
    unsigned kind[FAKE_LIMIT];
    bool busy[FAKE_LIMIT], retired[FAKE_LIMIT];
    unsigned next, live, acquires, submits, presents, drains, handoffs, recoveries, retires;
    uint32_t image;
    zvs_handle active, last_done;
    zvs_result create_result, sync_result, wait_result, drain_result, acquire_result;
    zvs_result submit_result, present_result, recovery_result, reason;
    uint64_t now;
} zvs_fake;

static inline zvs_result fake_take(zvs_result *value)
{
    zvs_result result = *value;
    *value = ZVS_SUCCESS;
    return result;
}

static inline zvs_handle fake_make(zvs_fake *fake, unsigned kind)
{
    assert(fake->next + 1 < FAKE_LIMIT);
    unsigned handle = ++fake->next;
    ++fake->live;
    fake->kind[handle] = kind;
    return handle;
}

static inline void fake_destroy(zvs_fake *fake, zvs_handle handle, unsigned kind)
{
    assert(handle && handle <= fake->next && fake->kind[handle] == kind && !fake->busy[handle]);
    fake->kind[handle] = 0;
    --fake->live;
}

static inline zvs_result fake_create_chain(void *context, zvs_extent extent, zvs_preferences prefs,
                                         zvs_handle old, bool *handed_off, zvs_chain *chain)
{
    zvs_fake *fake = context;
    assert(old == fake->active);
    *handed_off = old != 0;
    if (old) {
        assert(!fake->retired[old]);
        fake->retired[old] = true;
        ++fake->handoffs;
        fake->active = 0;
    }
    zvs_result result = fake_take(&fake->create_result);
    if (result != ZVS_SUCCESS) return result;
    chain->chain = fake_make(fake, FAKE_CHAIN);
    fake->active = chain->chain;
    chain->extent = extent;
    chain->count = 3;
    chain->format = (zvs_format){ZVS_FORMAT_BGRA8_SRGB, ZVS_COLOR_SRGB};
    chain->present_mode = prefs.mailbox ? ZVS_PRESENT_MAILBOX : ZVS_PRESENT_FIFO;
    for (uint32_t i = 0; i < chain->count; ++i) chain->images[i] = 10000 + chain->chain * 3 + i;
    return ZVS_SUCCESS;
}

static inline void fake_destroy_chain(void *context, zvs_handle handle)
{
    zvs_fake *fake = context;
    if (fake->active == handle) fake->active = 0;
    fake_destroy(fake, handle, FAKE_CHAIN);
}

static inline zvs_result fake_create_sem(void *context, zvs_handle *handle)
{
    zvs_fake *fake = context;
    zvs_result result = fake_take(&fake->sync_result);
    if (result == ZVS_SUCCESS) *handle = fake_make(fake, FAKE_SEMAPHORE);
    return result;
}

static inline void fake_destroy_sem(void *context, zvs_handle handle)
{
    fake_destroy(context, handle, FAKE_SEMAPHORE);
}

static inline zvs_result fake_create_fence(void *context, zvs_handle *handle)
{
    *handle = fake_make(context, FAKE_FENCE);
    return ZVS_SUCCESS;
}

static inline void fake_destroy_fence(void *context, zvs_handle handle)
{
    fake_destroy(context, handle, FAKE_FENCE);
}

static inline zvs_result fake_wait_fence(void *context, zvs_handle fence)
{
    zvs_fake *fake = context;
    assert(fake->kind[fence] == FAKE_FENCE);
    zvs_result result = fake_take(&fake->wait_result);
    if (result == ZVS_SUCCESS) fake->busy[fence] = false;
    return result;
}

static inline zvs_result fake_drain(void *context)
{
    zvs_fake *fake = context;
    ++fake->drains;
    zvs_result result = fake_take(&fake->drain_result);
    if (result == ZVS_SUCCESS || result == ZVS_DEVICE_LOST) {
        for (unsigned i = 0; i <= fake->next; ++i) fake->busy[i] = false;
    }
    return result;
}

static inline zvs_result fake_acquire(void *context, zvs_handle chain, zvs_handle ready, uint32_t *index)
{
    zvs_fake *fake = context;
    ++fake->acquires;
    fake->now += 250000;
    assert(fake->active == chain && !fake->retired[chain]);
    assert(fake->kind[ready] == FAKE_SEMAPHORE && !fake->busy[ready]);
    zvs_result result = fake_take(&fake->acquire_result);
    if (result == ZVS_SUCCESS || result == ZVS_SUBOPTIMAL) {
        fake->busy[ready] = true;
        *index = fake->image;
    }
    return result;
}

static inline zvs_result fake_submit(void *context, void *command, zvs_handle ready,
                                    zvs_handle done, zvs_handle fence)
{
    zvs_fake *fake = context;
    (void)command;
    assert(fake->kind[ready] == FAKE_SEMAPHORE && fake->busy[ready]);
    assert(fake->kind[done] == FAKE_SEMAPHORE && !fake->busy[done]);
    assert(fake->kind[fence] == FAKE_FENCE && !fake->busy[fence]);
    zvs_result result = fake_take(&fake->submit_result);
    if (result == ZVS_SUCCESS) {
        ++fake->submits;
        fake->busy[ready] = false;
        fake->busy[done] = true;
        fake->busy[fence] = true;
    }
    return result;
}

static inline zvs_result fake_present(void *context, zvs_handle chain, uint32_t image, zvs_handle done)
{
    zvs_fake *fake = context;
    assert(fake->active == chain && image == fake->image && fake->busy[done]);
    ++fake->presents;
    fake->last_done = done;
    fake->busy[done] = false;
    fake->now += 1250000;
    return fake_take(&fake->present_result);
}

static inline uint64_t fake_clock(void *context)
{
    return ((zvs_fake *)context)->now;
}

static inline bool fake_gpu(void *context, uint32_t slot, uint64_t *ns)
{
    (void)context;
    return zvs_timestamp_elapsed(250, 24 + slot, 8, 100000.0, ns);
}

static inline void fake_retire(void *context, uint64_t generation)
{
    zvs_fake *fake = context;
    assert(generation);
    ++fake->retires;
}

static inline zvs_result fake_recover(void *context, zvs_result reason)
{
    zvs_fake *fake = context;
    assert(fake->live == 0);
    ++fake->recoveries;
    fake->reason = reason;
    return fake->recovery_result;
}

static inline void fake_init(zvs_fake *fake, zvs_swap *swap)
{
    static const zvs_backend ops = {
        fake_create_chain, fake_destroy_chain, fake_create_sem, fake_destroy_sem, fake_create_fence,
        fake_destroy_fence, fake_wait_fence, fake_drain, fake_acquire, fake_submit, fake_present,
    };
    zvs_callbacks callbacks = {fake, fake_clock, fake_gpu, fake_retire, fake_recover};
    zvs_result result = zvs_init(swap, &ops, fake, callbacks, (zvs_preferences){.mailbox = true});
    assert(result == ZVS_SUCCESS);
    (void)result;
    zvs_resize(swap, (zvs_extent){800, 600});
}
#endif

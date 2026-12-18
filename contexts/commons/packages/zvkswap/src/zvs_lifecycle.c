/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkswap/zvkswap.h"

static bool frame_ops(const zvs_backend *ops)
{
    return ops && ops->acquire && ops->submit && ops->present && ops->wait_fence;
}

static bool resource_ops(const zvs_backend *ops)
{
    return ops->create_chain && ops->destroy_chain && ops->drain &&
        ops->create_semaphore && ops->destroy_semaphore && ops->create_fence &&
        ops->destroy_fence;
}

zvs_result zvs_init(zvs_swap *swap, const zvs_backend *ops, void *backend,
                    zvs_callbacks callbacks, zvs_preferences preferences)
{
    if (!swap || !frame_ops(ops) || !resource_ops(ops)) return ZVS_INVALID;
    *swap = (zvs_swap){.ops = *ops, .backend = backend, .cb = callbacks,
                      .preferences = preferences, .initialized = true, .recreate = true};
    return ZVS_SUCCESS;
}

void zvs_resize(zvs_swap *swap, zvs_extent requested)
{
    if (!swap) return;
    if (requested.width == swap->requested.width && requested.height == swap->requested.height)
        return;
    swap->requested = requested;
    swap->recreate = true;
    swap->have_present_time = false;
}

static void destroy_resources(zvs_swap *swap, zvs_resources *resources)
{
    for (unsigned i = 0; i < ZVS_MAX_FRAMES_IN_FLIGHT; ++i) {
        zvs_slot slot = resources->slots[i];
        if (slot.ready) swap->ops.destroy_semaphore(swap->backend, slot.ready);
        if (slot.fence) swap->ops.destroy_fence(swap->backend, slot.fence);
    }
    for (unsigned i = 0; i < ZVS_MAX_IMAGES; ++i)
        if (resources->done[i]) swap->ops.destroy_semaphore(swap->backend, resources->done[i]);
    if (resources->chain.chain) swap->ops.destroy_chain(swap->backend, resources->chain.chain);
    *resources = (zvs_resources){0};
}

static void retire(zvs_swap *swap)
{
    if (swap->live.chain.chain && swap->cb.retire)
        swap->cb.retire(swap->cb.user, swap->generation);
    destroy_resources(swap, &swap->live);
}

static zvs_result create_sync(zvs_swap *swap, zvs_resources *resources)
{
    if (!resources->chain.chain || !resources->chain.count ||
        resources->chain.count > ZVS_MAX_IMAGES) return ZVS_CAPACITY;
    for (unsigned i = 0; i < ZVS_MAX_FRAMES_IN_FLIGHT; ++i) {
        zvs_slot *slot = &resources->slots[i];
        zvs_result result = swap->ops.create_semaphore(swap->backend, &slot->ready);
        if (result != ZVS_SUCCESS) return result;
        result = swap->ops.create_fence(swap->backend, &slot->fence);
        if (result != ZVS_SUCCESS) return result;
    }
    for (uint32_t i = 0; i < resources->chain.count; ++i) {
        zvs_result result = swap->ops.create_semaphore(swap->backend, &resources->done[i]);
        if (result != ZVS_SUCCESS) return result;
    }
    return ZVS_SUCCESS;
}

static void complete_slot(zvs_swap *swap, unsigned index)
{
    zvs_slot *slot = &swap->live.slots[index];
    if (!slot->pending) return;
    slot->pending = false;
    if (swap->live.owner[slot->image] == index + 1) swap->live.owner[slot->image] = 0;
    uint64_t ns = 0;
    if (swap->cb.gpu_ns && swap->cb.gpu_ns(swap->cb.user, index, &ns))
        zvs_pacing_add(&swap->pacing, ZVS_GPU, ns);
}

static zvs_result wait_slot(zvs_swap *swap, unsigned index)
{
    if (!swap->live.slots[index].pending) return ZVS_SUCCESS;
    zvs_result result = swap->ops.wait_fence(swap->backend, swap->live.slots[index].fence);
    if (result == ZVS_SUCCESS) complete_slot(swap, index);
    return result;
}

static zvs_result drain(zvs_swap *swap)
{
    if (!swap->live.chain.chain) return ZVS_SUCCESS;
    zvs_result result = swap->ops.drain(swap->backend);
    if (result == ZVS_SUCCESS) {
        for (unsigned i = 0; i < ZVS_MAX_FRAMES_IN_FLIGHT; ++i)
            complete_slot(swap, (swap->slot + i) % ZVS_MAX_FRAMES_IN_FLIGHT);
    }
    return result;
}

static zvs_result replace_chain(zvs_swap *swap)
{
    zvs_result result = drain(swap);
    if (result != ZVS_SUCCESS) return result;
    zvs_resources candidate = {0};
    bool handed_off = false;
    result = swap->ops.create_chain(swap->backend, swap->requested, swap->preferences,
                                    swap->live.chain.chain, &handed_off, &candidate.chain);
    if (result == ZVS_SUCCESS) result = create_sync(swap, &candidate);
    if (handed_off || result == ZVS_SUCCESS) retire(swap);
    if (result != ZVS_SUCCESS) {
        destroy_resources(swap, &candidate);
        return result;
    }
    swap->live = candidate;
    ++swap->generation;
    swap->slot = 0;
    swap->recreate = false;
    return ZVS_SUCCESS;
}

static void schedule_retry(zvs_swap *swap, uint64_t now)
{
    uint64_t delay = (50 * ZVS_NS_PER_MS) << swap->attempts;
    swap->retry_at_ns = now > UINT64_MAX - delay ? UINT64_MAX : now + delay;
}

static void mark_lost(zvs_swap *swap, zvs_result reason, uint64_t now)
{
    if (!swap->loss) schedule_retry(swap, now);
    if (swap->loss != ZVS_DEVICE_LOST) swap->loss = reason;
    swap->recreate = true;
    swap->have_present_time = false;
}

zvs_result zvs_handle_result(zvs_swap *swap, zvs_result result, uint64_t now_ns)
{
    if (!swap || !swap->initialized) return ZVS_INVALID;
    switch (result) {
    case ZVS_SUCCESS: return result;
    case ZVS_SUBOPTIMAL: swap->recreate = true; return result;
    case ZVS_SURFACE_LOST:
    case ZVS_DEVICE_LOST: mark_lost(swap, result, now_ns); break;
    case ZVS_TIMEOUT:
    case ZVS_NOT_READY:
    case ZVS_RETRY:
    case ZVS_SUSPENDED: swap->recreate |= swap->acquired; break;
    case ZVS_OUT_OF_DATE: swap->recreate = true; break;
    default: swap->fatal = result; break;
    }
    swap->acquired = false;
    return result;
}

static zvs_result recover(zvs_swap *swap, uint64_t now)
{
    if (!swap->cb.recover || swap->attempts >= ZVS_RECOVERY_ATTEMPTS) return ZVS_EXHAUSTED;
    if (now < swap->retry_at_ns) return ZVS_RETRY;
    ++swap->attempts;
    zvs_result result = drain(swap);
    if (result == ZVS_SUCCESS || result == ZVS_DEVICE_LOST) {
        if (result == ZVS_DEVICE_LOST) swap->loss = result;
        retire(swap);
        result = swap->cb.recover(swap->cb.user, swap->loss);
    }
    if (result == ZVS_SUCCESS) {
        swap->loss = ZVS_SUCCESS;
        return ZVS_SUCCESS;
    }
    if (result == ZVS_DEVICE_LOST) swap->loss = result;
    schedule_retry(swap, now);
    return swap->attempts == ZVS_RECOVERY_ATTEMPTS ? ZVS_EXHAUSTED : ZVS_RETRY;
}

static uint64_t clock_ns(const zvs_swap *swap, uint64_t fallback)
{
    return swap->cb.clock_ns ? swap->cb.clock_ns(swap->cb.user) : fallback;
}

static void sample(zvs_swap *swap, zvs_metric metric, uint64_t first, uint64_t last)
{
    if (last >= first) zvs_pacing_add(&swap->pacing, metric, last - first);
}

static zvs_result acquire(zvs_swap *swap, uint64_t now, zvs_frame *frame)
{
    zvs_result result = wait_slot(swap, swap->slot);
    if (result != ZVS_SUCCESS) return zvs_handle_result(swap, result, now);
    uint32_t index = 0;
    uint64_t start = clock_ns(swap, now);
    result = swap->ops.acquire(swap->backend, swap->live.chain.chain,
                               swap->live.slots[swap->slot].ready, &index);
    uint64_t end = clock_ns(swap, now);
    if (result != ZVS_SUCCESS && result != ZVS_SUBOPTIMAL)
        return zvs_handle_result(swap, result, end);
    swap->acquired = true;
    zvs_handle_result(swap, result, end);
    if (index >= swap->live.chain.count) return zvs_handle_result(swap, ZVS_INVALID, end);
    unsigned owner = swap->live.owner[index];
    if (owner) {
        zvs_result waited = wait_slot(swap, owner - 1);
        if (waited != ZVS_SUCCESS) return zvs_handle_result(swap, waited, clock_ns(swap, end));
    }
    if (swap->cb.clock_ns) sample(swap, ZVS_ACQUIRE, start, end);
    swap->frame = (zvs_frame){swap->generation, swap->slot, index, swap->live.chain.images[index],
                              swap->live.chain.format, swap->live.chain.extent};
    *frame = swap->frame;
    return result;
}

zvs_result zvs_begin_frame(zvs_swap *swap, uint64_t now_ns, zvs_frame *frame)
{
    if (!swap || !swap->initialized || !frame || swap->acquired) return ZVS_INVALID;
    if (swap->fatal) return swap->fatal;
    if (!swap->requested.width || !swap->requested.height) return ZVS_SUSPENDED;
    swap->frame_start_ns = clock_ns(swap, now_ns);
    if (swap->loss) {
        zvs_result result = recover(swap, now_ns);
        if (result != ZVS_SUCCESS) return result;
    }
    if (swap->recreate) {
        zvs_result result = replace_chain(swap);
        if (result != ZVS_SUCCESS) return zvs_handle_result(swap, result, clock_ns(swap, now_ns));
    }
    return acquire(swap, now_ns, frame);
}

static void record_present(zvs_swap *swap, uint64_t end)
{
    sample(swap, ZVS_CPU, swap->frame_start_ns, end);
    if (swap->have_present_time) sample(swap, ZVS_PRESENT, swap->last_present_ns, end);
    swap->last_present_ns = end;
    swap->have_present_time = true;
    swap->attempts = 0;
}

zvs_result zvs_end_frame(zvs_swap *swap, void *command, uint64_t now_ns)
{
    if (!swap || !swap->acquired) return ZVS_INVALID;
    zvs_slot *slot = &swap->live.slots[swap->slot];
    uint32_t index = swap->frame.index;
    zvs_handle done = swap->live.done[index];
    zvs_result result = swap->ops.submit(swap->backend, command, slot->ready, done, slot->fence);
    if (result != ZVS_SUCCESS) return zvs_handle_result(swap, result, clock_ns(swap, now_ns));
    slot->pending = true;
    slot->image = index;
    swap->live.owner[index] = swap->slot + 1;
    result = swap->ops.present(swap->backend, swap->live.chain.chain, index, done);
    uint64_t end = clock_ns(swap, now_ns);
    if (result == ZVS_SUCCESS || result == ZVS_SUBOPTIMAL) record_present(swap, end);
    if (result != ZVS_SUCCESS) zvs_handle_result(swap, result, end);
    swap->acquired = false;
    swap->slot = (swap->slot + 1) % ZVS_MAX_FRAMES_IN_FLIGHT;
    return result;
}

zvs_result zvs_shutdown(zvs_swap *swap)
{
    if (!swap || !swap->initialized) return ZVS_INVALID;
    zvs_result result = drain(swap);
    if (result != ZVS_SUCCESS && result != ZVS_DEVICE_LOST) return result;
    retire(swap);
    swap->initialized = false;
    swap->acquired = false;
    return result;
}

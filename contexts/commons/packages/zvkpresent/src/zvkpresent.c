/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static bool valid_graphics(const struct zvp_graphics *g)
{
    return g->begin && g->end && g->viewport && g->scissor && g->pipeline &&
           g->set && g->vertex && g->index && g->draw;
}

static bool valid_dispatch(const struct zvp_dispatch *d)
{
    return d && d->caps && d->formats && d->modes && d->create && d->destroy &&
           d->images && d->view && d->drop_view && d->acquire && d->present &&
           d->idle && valid_graphics(&d->graphics);
}

static bool valid_device(const struct zvp_device *d)
{
    return d && d->frames && d->device && d->queue &&
           d->family != VK_QUEUE_FAMILY_IGNORED && d->timestamp_bits > 0 &&
           d->timestamp_bits <= 64 && isfinite(d->timestamp_period) &&
           d->timestamp_period > 0 && valid_dispatch(d->dispatch);
}

enum zvp_status zvp_ring_status(struct zvp_presenter *p, enum zvk_status status)
{
    switch (status) {
    case ZVK_OK: return ZVP_OK;
    case ZVK_ERR_INVALID: return ZVP_INVALID;
    case ZVK_ERR_CAPACITY: return ZVP_CAPACITY;
    case ZVK_ERR_STATE: return ZVP_STATE;
    case ZVK_ERR_DEVICE_LOST:
        p->lost = true;
        p->dirty = true;
        zvk_frame_note_result(&p->ring, VK_ERROR_DEVICE_LOST);
        return ZVP_DEVICE_LOST;
    default: return ZVP_DRIVER_ERROR;
    }
}

enum zvp_status zvp_vk(struct zvp_presenter *p, VkResult result)
{
    if (result == ZVP_OUT_OF_DATE || result == ZVP_SUBOPTIMAL) {
        p->dirty = true;
        return ZVP_OUTDATED;
    }
    if (result == VK_INCOMPLETE) return ZVP_CAPACITY;
    return zvp_ring_status(p, zvk_status_from_vk(result));
}

enum zvp_status zvp_init(struct zvp_presenter *p, const struct zvp_device *d)
{
    if (!p || !valid_device(d)) return ZVP_INVALID;
    struct zvp_device device = *d;
    *p = (struct zvp_presenter){.device = device, .dirty = true};
    return zvp_ring_status(p, zvk_frame_ring_init(&p->ring, device.frames, device.device,
        device.queue, device.family, p->slots, sizeof p->slots / sizeof p->slots[0], false));
}

/* A lost device still owns its objects. Destroy them before the caller retires it. */
static void drop_ring_slots(struct zvk_frame_ring ring)
{
    ring.state = ZVK_DEVICE_READY;
    zvk_frame_ring_destroy(&ring);
}

enum zvp_status zvp_recover(struct zvp_presenter *p, const struct zvp_device *d)
{
    if (!p || !valid_device(d)) return ZVP_INVALID;
    if (!p->lost) return ZVP_STATE;
    if (p->device.device == d->device) return ZVP_INVALID;
    struct zvp_device device = *d;
    zvp_drop_chain(p);
    drop_ring_slots(p->ring);
    p->device = device;
    bool can_recover = p->ring.slots && p->ring.epoch < UINT32_MAX;
    p->ring.dispatch = device.frames;
    enum zvk_status status;
    if (can_recover) {
        status = zvk_frame_recover(&p->ring, device.device, device.queue, device.family, false);
    } else {
        status = zvk_frame_ring_init(&p->ring, device.frames, device.device, device.queue,
                                     device.family, p->slots,
                                     sizeof p->slots / sizeof p->slots[0], false);
    }
    if (status != ZVK_OK) {
        p->ring.state = ZVK_DEVICE_LOST;
        return ZVP_DEVICE_LOST;
    }
    p->lost = false;
    p->ring.submitted = p->ring.completed = 0;
    return p->requested.width ? zvp_refresh(p) : ZVP_OK;
}

enum zvp_status zvp_destroy(struct zvp_presenter *p)
{
    if (!p || !p->device.dispatch) return ZVP_INVALID;
    enum zvp_status first = ZVP_OK;
    if (!p->lost) {
        enum zvp_status status = zvp_idle(p);
        if (status != ZVP_OK && status != ZVP_DEVICE_LOST) first = status;
    }
    zvp_drop_chain(p);
    drop_ring_slots(p->ring);
    *p = (struct zvp_presenter){0};
    return first;
}

static enum zvp_status record_frame(struct zvp_presenter *p, const struct zvp_frame *frame,
                                    uint32_t image, struct zvp_result *result)
{
    size_t slot;
    enum zvp_status status = zvp_ring_status(p, zvk_frame_begin(&p->ring, &slot));
    if (status != ZVP_OK) return status;
    status = zvp_record(p, frame, image, result);
    if (status != ZVP_OK) {
        p->ring.recording = false;
        return status;
    }
    status = zvp_ring_status(p, zvk_frame_end(&p->ring));
    if (status != ZVP_OK) return status;
    uint64_t begin, end;
    status = zvp_ring_status(p, zvk_frame_timestamps(&p->ring, slot, &begin, &end));
    if (status != ZVP_OK) return status;
    uint64_t mask = UINT64_MAX >> (64 - p->device.timestamp_bits);
    result->gpu.ticks = (end - begin) & mask;
    double ns = (double)result->gpu.ticks * p->device.timestamp_period;
    result->gpu.us = ns / 1000.0;
    result->gpu.ms = ns / 1000000.0;
    return ZVP_OK;
}

static enum zvp_status report_resize(struct zvp_presenter *p)
{
    p->dirty = true;
    enum zvp_status status = zvp_refresh(p);
    return status == ZVP_OK ? ZVP_OUTDATED : status;
}

static enum zvp_status execute_frame(struct zvp_presenter *p, const struct zvp_frame *frame,
                                      struct zvp_result *result)
{
    uint32_t image;
    bool suboptimal;
    enum zvp_status status = zvp_acquire(p, &image, &suboptimal);
    if (status == ZVP_OUTDATED) return report_resize(p);
    if (status != ZVP_OK) return status;
    struct zvp_result recorded = {0};
    status = record_frame(p, frame, image, &recorded);
    if (status == ZVP_OK) {
        *result = recorded;
        status = zvp_present(p, image);
    }
    if (status == ZVP_OUTDATED || (status == ZVP_OK && suboptimal)) return report_resize(p);
    if (status != ZVP_OK) p->dirty = true;
    return status;
}

enum zvp_status zvp_execute(struct zvp_presenter *p, const struct zvp_frame *frame,
                            struct zvp_result *result)
{
    if (!p || !frame || !result || !p->device.dispatch) return ZVP_INVALID;
    *result = (struct zvp_result){0};
    if (p->lost) return ZVP_DEVICE_LOST;
    if (p->dirty) return report_resize(p);
    if (frame->generation != p->generation) return ZVP_OUTDATED;
    enum zvp_status status = zvp_preflight(p, frame);
    if (status != ZVP_OK) return status;
    return execute_frame(p, frame, result);
}

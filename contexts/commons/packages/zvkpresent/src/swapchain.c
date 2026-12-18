/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint32_t clamp(uint32_t value, uint32_t min, uint32_t max)
{
    if (value < min) return min;
    return value > max ? max : value;
}

static enum zvp_status choose_extent(struct zvp_swapchain_desc *desc,
                                     const struct zvp_surface_caps *caps,
                                     struct zvp_extent requested)
{
    if (caps->min.width > caps->max.width || caps->min.height > caps->max.height)
        return ZVP_DRIVER_ERROR;
    desc->extent = caps->current;
    if (caps->current.width == UINT32_MAX) {
        desc->extent.width = clamp(requested.width, caps->min.width, caps->max.width);
        desc->extent.height = clamp(requested.height, caps->min.height, caps->max.height);
    }
    if (!desc->extent.width || !desc->extent.height) return ZVP_OUTDATED;
    if (desc->extent.width > INT32_MAX || desc->extent.height > INT32_MAX)
        return ZVP_INVALID;
    return ZVP_OK;
}

static enum zvp_status choose_format(struct zvp_presenter *p, struct zvp_format *format)
{
    struct zvp_format formats[ZVP_MAX_SURFACE_OPTIONS];
    uint32_t count = ZVP_MAX_SURFACE_OPTIONS;
    enum zvp_status status = zvp_vk(p, p->device.dispatch->formats(p->device.context,
                                                                  &count, formats));
    if (status != ZVP_OK) return status;
    if (!count || count > ZVP_MAX_SURFACE_OPTIONS) return ZVP_UNSUPPORTED;
    *format = formats[0];
    if (count == 1 && !format->format) format->format = ZVP_FORMAT_BGRA8_SRGB;
    for (uint32_t i = 0; i < count; ++i) {
        if (formats[i].format == ZVP_FORMAT_BGRA8_SRGB &&
            formats[i].colorspace == ZVP_COLORSPACE_SRGB) {
            *format = formats[i];
            break;
        }
    }
    return format->format ? ZVP_OK : ZVP_UNSUPPORTED;
}

static enum zvp_status choose_mode(struct zvp_presenter *p, int32_t *mode)
{
    int32_t modes[ZVP_MAX_SURFACE_OPTIONS];
    uint32_t count = ZVP_MAX_SURFACE_OPTIONS;
    enum zvp_status status = zvp_vk(p, p->device.dispatch->modes(p->device.context,
                                                                &count, modes));
    if (status != ZVP_OK) return status;
    if (!count || count > ZVP_MAX_SURFACE_OPTIONS) return ZVP_UNSUPPORTED;
    *mode = -1;
    for (uint32_t i = 0; i < count; ++i) {
        if (modes[i] == ZVP_PRESENT_MAILBOX) {
            *mode = modes[i];
            return ZVP_OK;
        }
        if (modes[i] == ZVP_PRESENT_FIFO) *mode = modes[i];
    }
    return *mode == -1 ? ZVP_UNSUPPORTED : ZVP_OK;
}

static enum zvp_status choose_chain(struct zvp_presenter *p, struct zvp_swapchain_desc *desc)
{
    struct zvp_surface_caps caps = {0};
    enum zvp_status status = zvp_vk(p, p->device.dispatch->caps(p->device.context, &caps));
    if (status != ZVP_OK) return status;
    if (!caps.min_images || !caps.alpha) return ZVP_UNSUPPORTED;
    if (caps.min_images > ZVP_MAX_IMAGES) return ZVP_CAPACITY;
    if (caps.max_images && caps.max_images < caps.min_images) return ZVP_DRIVER_ERROR;
    desc->count = caps.min_images;
    if (desc->count < ZVP_MAX_IMAGES && desc->count != caps.max_images) ++desc->count;
    desc->transform = caps.transform;
    desc->alpha = caps.alpha & (0u - caps.alpha);
    status = choose_extent(desc, &caps, p->requested);
    if (status == ZVP_OK) status = choose_format(p, &desc->format);
    if (status == ZVP_OK) status = choose_mode(p, &desc->mode);
    return status;
}

void zvp_drop_chain(struct zvp_presenter *p)
{
    const struct zvp_device *d = &p->device;
    for (uint32_t i = 0; i < p->image_count; ++i) {
        struct zvp_image *image = &p->images[i];
        if (image->ready) d->frames->vkDestroySemaphore(d->device, image->ready, NULL);
        if (image->view) d->dispatch->drop_view(d->context, image->view);
        *image = (struct zvp_image){0};
    }
    if (p->acquire_fence) d->frames->vkDestroyFence(d->device, p->acquire_fence, NULL);
    if (p->swapchain) d->dispatch->destroy(d->context, p->swapchain);
    p->swapchain = 0;
    p->acquire_fence = 0;
    p->acquire_pending = false;
    p->image_count = 0;
    p->chain = (struct zvp_swapchain_desc){0};
    p->dirty = true;
}

static enum zvp_status open_image(struct zvp_presenter *p, struct zvp_image *image)
{
    const struct zvp_device *d = &p->device;
    if (!image->image) return ZVP_DRIVER_ERROR;
    VkResult result = d->dispatch->view(d->context, image->image, p->chain.format.format,
                                        &image->view);
    if (result != VK_SUCCESS) return zvp_vk(p, result);
    const struct VkSemaphoreCreateInfo info = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
    return zvp_vk(p, d->frames->vkCreateSemaphore(d->device, &info, NULL, &image->ready));
}

static enum zvp_status open_images(struct zvp_presenter *p)
{
    const struct zvp_device *d = &p->device;
    VkImage images[ZVP_MAX_IMAGES];
    uint32_t count = ZVP_MAX_IMAGES;
    enum zvp_status status = zvp_vk(p, d->dispatch->images(d->context, p->swapchain,
                                                         &count, images));
    if (status != ZVP_OK) return status;
    if (!count) return ZVP_DRIVER_ERROR;
    if (count > ZVP_MAX_IMAGES) return ZVP_CAPACITY;
    for (uint32_t i = 0; i < count; ++i) {
        struct zvp_image *image = &p->images[p->image_count++];
        image->image = images[i];
        status = open_image(p, image);
        if (status != ZVP_OK) return status;
    }
    const struct VkFenceCreateInfo fence = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    return zvp_vk(p, d->frames->vkCreateFence(d->device, &fence, NULL, &p->acquire_fence));
}

static enum zvp_status wait_acquire(struct zvp_presenter *p)
{
    const struct zvp_device *d = &p->device;
    enum zvp_status status = zvp_vk(p, d->frames->vkWaitForFences(d->device, 1,
        &p->acquire_fence, 1, UINT64_MAX));
    if (status == ZVP_OK) p->acquire_pending = false;
    return status;
}

enum zvp_status zvp_idle(struct zvp_presenter *p)
{
    if (p->acquire_pending) {
        enum zvp_status status = wait_acquire(p);
        if (status != ZVP_OK) return status;
    }
    return zvp_vk(p, p->device.dispatch->idle(p->device.context));
}

enum zvp_status zvp_refresh(struct zvp_presenter *p)
{
    if (p->lost) return ZVP_DEVICE_LOST;
    if (!p->ring.slots || !p->requested.width || !p->requested.height) return ZVP_STATE;
    if (p->generation == UINT64_MAX) return ZVP_CAPACITY;
    struct zvp_swapchain_desc desc = {0};
    enum zvp_status status = choose_chain(p, &desc);
    if (status != ZVP_OK) return status;
    const struct zvp_device *d = &p->device;
    if (p->swapchain) {
        status = zvp_idle(p);
        if (status != ZVP_OK) return status;
        zvp_drop_chain(p);
    }
    status = zvp_vk(p, d->dispatch->create(d->context, &desc, &p->swapchain));
    if (status == ZVP_OK) {
        p->chain = desc;
        status = open_images(p);
    }
    if (status != ZVP_OK) {
        zvp_drop_chain(p);
        return status;
    }
    ++p->generation;
    p->dirty = false;
    return ZVP_OK;
}

enum zvp_status zvp_resize(struct zvp_presenter *p, struct zvp_extent extent)
{
    if (!p || !p->device.dispatch || !extent.width || !extent.height ||
        extent.width > INT32_MAX || extent.height > INT32_MAX) return ZVP_INVALID;
    if (p->lost) return ZVP_DEVICE_LOST;
    if (!p->dirty && extent.width == p->requested.width &&
        extent.height == p->requested.height) return ZVP_OK;
    p->requested = extent;
    p->dirty = true;
    return zvp_refresh(p);
}

enum zvp_status zvp_acquire(struct zvp_presenter *p, uint32_t *index, bool *suboptimal)
{
    const struct zvp_device *d = &p->device;
    *index = UINT32_MAX;
    VkResult result = d->dispatch->acquire(d->context, p->swapchain, p->acquire_fence, index);
    *suboptimal = result == ZVP_SUBOPTIMAL;
    if (result != VK_SUCCESS && !*suboptimal) return zvp_vk(p, result);
    p->acquire_pending = true;
    enum zvp_status status = wait_acquire(p);
    if (status == ZVP_OK)
        status = zvp_vk(p, d->frames->vkResetFences(d->device, 1, &p->acquire_fence));
    if (status == ZVP_OK && *index >= p->image_count) status = ZVP_DRIVER_ERROR;
    if (status != ZVP_OK) p->dirty = true;
    return status;
}

enum zvp_status zvp_present(struct zvp_presenter *p, uint32_t index)
{
    const struct zvp_device *d = &p->device;
    const struct VkSemaphoreSubmitInfo signal = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
        .semaphore = p->images[index].ready,
        .stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT
    };
    const struct VkSubmitInfo2 submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2,
        .signalSemaphoreInfoCount = 1, .pSignalSemaphoreInfos = &signal
    };
    PFN_vkQueueSubmit2 queue_submit = d->frames->vkQueueSubmit2;
    if (!queue_submit) queue_submit = d->frames->vkQueueSubmit2KHR;
    enum zvp_status status = zvp_vk(p, queue_submit(d->queue, 1, &submit, 0));
    if (status != ZVP_OK) return status;
    return zvp_vk(p, d->dispatch->present(d->context, p->swapchain, index, signal.semaphore));
}

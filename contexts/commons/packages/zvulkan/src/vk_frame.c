/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvulkan/zvulkan.h"
#include <string.h>
struct zvk_state_mask { VkPipelineStageFlags2 stage; VkAccessFlags2 access; VkImageLayout layout; };
static bool state_mask(enum zvk_resource_state state, struct zvk_state_mask *mask)
{
    static const struct zvk_state_mask masks[] = {
        {VK_PIPELINE_STAGE_2_NONE, VK_ACCESS_2_NONE, VK_IMAGE_LAYOUT_UNDEFINED},
        {VK_PIPELINE_STAGE_2_COPY_BIT, VK_ACCESS_2_TRANSFER_WRITE, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL},
        {VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT | VK_PIPELINE_STAGE_2_FRAGMENT_SHADER_BIT,
         VK_ACCESS_2_SHADER_READ, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL},
        {VK_PIPELINE_STAGE_2_COMPUTE_SHADER_BIT, VK_ACCESS_2_SHADER_WRITE, VK_IMAGE_LAYOUT_GENERAL},
        {VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT, VK_ACCESS_2_COLOR_ATTACHMENT_READ |
         VK_ACCESS_2_COLOR_ATTACHMENT_WRITE, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL},
        {VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT,
         VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_READ | VK_ACCESS_2_DEPTH_STENCIL_ATTACHMENT_WRITE,
         VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL},
        {VK_PIPELINE_STAGE_2_NONE, VK_ACCESS_2_NONE, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR}
    };
    if (!mask || (unsigned)state >= sizeof masks / sizeof masks[0]) return false;
    *mask = masks[state];
    return true;
}
bool zvk_translate_memory_barrier(enum zvk_resource_state before, enum zvk_resource_state after,
                                  struct VkMemoryBarrier2 *barrier)
{
    struct zvk_state_mask source, destination;
    if (!barrier || !state_mask(before, &source) || !state_mask(after, &destination)) return false;
    *barrier = (struct VkMemoryBarrier2){
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_2,
        .srcStageMask = source.stage, .srcAccessMask = source.access,
        .dstStageMask = destination.stage, .dstAccessMask = destination.access
    };
    return true;
}
bool zvk_translate_image_barrier(const struct zvk_barrier *transition,
                                 struct VkImageMemoryBarrier2 *barrier)
{
    struct zvk_state_mask source, destination;
    if (!transition || !barrier || !state_mask(transition->before, &source) ||
        !state_mask(transition->after, &destination)) return false;
    *barrier = (struct VkImageMemoryBarrier2){
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
        .srcStageMask = source.stage, .srcAccessMask = source.access,
        .dstStageMask = destination.stage, .dstAccessMask = destination.access,
        .oldLayout = source.layout, .newLayout = destination.layout,
        .srcQueueFamilyIndex = transition->src_queue_family,
        .dstQueueFamilyIndex = transition->dst_queue_family,
        .image = transition->image, .subresourceRange = transition->subresource
    };
    return true;
}
static void destroy_slot(const struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    const struct zvk_dispatch *d = ring->dispatch;
    if (slot->timestamp_pool) d->vkDestroyQueryPool(ring->device, slot->timestamp_pool, NULL);
    if (slot->timeline) d->vkDestroySemaphore(ring->device, slot->timeline, NULL);
    if (slot->fence) d->vkDestroyFence(ring->device, slot->fence, NULL);
    if (slot->command_pool) d->vkDestroyCommandPool(ring->device, slot->command_pool, NULL);
    memset(slot, 0, sizeof(*slot));
}
static void destroy_slots(struct zvk_frame_ring *ring)
{
    for (size_t i = 0; i < ring->slot_count; ++i) destroy_slot(ring, &ring->slots[i]);
}
static enum zvk_status create_commands(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    const struct VkCommandPoolCreateInfo pool = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .flags = VK_COMMAND_POOL_CREATE_TRANSIENT_BIT | VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
        .queueFamilyIndex = ring->queue_family
    };
    VkResult result = ring->dispatch->vkCreateCommandPool(ring->device, &pool, NULL,
                                                          &slot->command_pool);
    if (result != VK_SUCCESS) return zvk_status_from_vk(result);
    const struct VkCommandBufferAllocateInfo allocate = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = slot->command_pool, .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1
    };
    result = ring->dispatch->vkAllocateCommandBuffers(ring->device, &allocate,
                                                      &slot->command_buffer);
    return zvk_status_from_vk(result);
}
static enum zvk_status create_sync(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    const struct VkFenceCreateInfo fence = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    VkResult result = ring->dispatch->vkCreateFence(ring->device, &fence, NULL, &slot->fence);
    if (result != VK_SUCCESS) return zvk_status_from_vk(result);
    const struct VkSemaphoreTypeCreateInfo timeline = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO,
        .semaphoreType = VK_SEMAPHORE_TYPE_TIMELINE
    };
    const struct VkSemaphoreCreateInfo semaphore = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
        .pNext = ring->use_timeline ? &timeline : NULL
    };
    result = ring->dispatch->vkCreateSemaphore(ring->device, &semaphore, NULL, &slot->timeline);
    return zvk_status_from_vk(result);
}
static enum zvk_status create_queries(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    const struct VkQueryPoolCreateInfo query = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_TIMESTAMP, .queryCount = 2
    };
    return zvk_status_from_vk(ring->dispatch->vkCreateQueryPool(ring->device, &query, NULL,
                                                                &slot->timestamp_pool));
}
static enum zvk_status create_slot(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    enum zvk_status status = create_commands(ring, slot);
    if (status == ZVK_OK) status = create_sync(ring, slot);
    if (status == ZVK_OK) status = create_queries(ring, slot);
    if (status != ZVK_OK) destroy_slot(ring, slot);
    return status;
}
static enum zvk_status create_slots(struct zvk_frame_ring *ring)
{
    for (size_t i = 0; i < ring->slot_count; ++i) {
        enum zvk_status status = create_slot(ring, &ring->slots[i]);
        if (status != ZVK_OK) {
            destroy_slots(ring);
            return status;
        }
    }
    return ZVK_OK;
}
static bool command_dispatch(const struct zvk_dispatch *d)
{
    return d->vkCreateCommandPool && d->vkDestroyCommandPool && d->vkResetCommandPool &&
           d->vkAllocateCommandBuffers && d->vkBeginCommandBuffer && d->vkEndCommandBuffer;
}
static bool sync_dispatch(const struct zvk_dispatch *d)
{
    return d->vkCreateFence && d->vkDestroyFence && d->vkResetFences && d->vkWaitForFences &&
           d->vkCreateSemaphore && d->vkDestroySemaphore && d->vkWaitSemaphores;
}
static bool query_dispatch(const struct zvk_dispatch *d)
{
    return d->vkCreateQueryPool && d->vkDestroyQueryPool && d->vkGetQueryPoolResults &&
           d->vkCmdResetQueryPool && d->vkCmdWriteTimestamp;
}
static bool valid_dispatch(const struct zvk_dispatch *d)
{
    return d && command_dispatch(d) && sync_dispatch(d) && query_dispatch(d) &&
           (d->vkCmdPipelineBarrier2 || d->vkCmdPipelineBarrier2KHR) &&
           (d->vkQueueSubmit2 || d->vkQueueSubmit2KHR);
}
enum zvk_status zvk_frame_ring_init(struct zvk_frame_ring *ring,
                                    const struct zvk_dispatch *dispatch, VkDevice device,
                                    VkQueue queue, uint32_t queue_family,
                                    struct zvk_frame_slot *slots, size_t slot_count,
                                    bool use_timeline)
{
    if (!ring) return ZVK_ERR_INVALID;
    memset(ring, 0, sizeof(*ring));
    if (!device || !queue || !slots || (slot_count != 2 && slot_count != 3) ||
        queue_family == VK_QUEUE_FAMILY_IGNORED || !valid_dispatch(dispatch)) return ZVK_ERR_INVALID;
    *ring = (struct zvk_frame_ring){
        .dispatch = dispatch, .slots = slots, .device = device, .queue = queue,
        .slot_count = slot_count, .queue_family = queue_family, .epoch = 1,
        .state = ZVK_DEVICE_READY, .use_timeline = use_timeline
    };
    memset(slots, 0, slot_count * sizeof(*slots));
    enum zvk_status status = create_slots(ring);
    if (status != ZVK_OK) memset(ring, 0, sizeof(*ring));
    return status;
}
void zvk_frame_ring_destroy(struct zvk_frame_ring *ring)
{
    if (!ring) return;
    if (ring->dispatch && ring->slots && ring->state != ZVK_DEVICE_LOST &&
        ring->state != ZVK_DEVICE_RECOVERING) destroy_slots(ring);
    memset(ring, 0, sizeof(*ring));
}
enum zvk_status zvk_frame_note_result(struct zvk_frame_ring *ring, VkResult result)
{
    if (!ring) return ZVK_ERR_INVALID;
    if (result != VK_ERROR_DEVICE_LOST) return zvk_status_from_vk(result);
    if (ring->state == ZVK_DEVICE_READY) ring->state = ZVK_DEVICE_LOST;
    ring->recording = false;
    for (size_t i = 0; i < ring->slot_count; ++i) ring->slots[i].pending = false;
    return ZVK_ERR_DEVICE_LOST;
}
static enum zvk_status wait_slot(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    if (!slot->pending) return ZVK_OK;
    VkResult result;
    if (ring->use_timeline) {
        const struct VkSemaphoreWaitInfo wait = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO, .semaphoreCount = 1,
            .pSemaphores = &slot->timeline, .pValues = &slot->timeline_value
        };
        result = ring->dispatch->vkWaitSemaphores(ring->device, &wait, UINT64_MAX);
    } else {
        result = ring->dispatch->vkWaitForFences(ring->device, 1, &slot->fence, 1, UINT64_MAX);
    }
    if (result != VK_SUCCESS) return zvk_frame_note_result(ring, result);
    slot->pending = false;
    slot->completed_value = slot->timeline_value;
    ++ring->completed;
    return ZVK_OK;
}
static enum zvk_status reset_slot(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    VkResult result = ring->dispatch->vkResetCommandPool(ring->device, slot->command_pool, 0);
    if (result == VK_SUCCESS)
        result = ring->dispatch->vkResetFences(ring->device, 1, &slot->fence);
    return result == VK_SUCCESS ? ZVK_OK : zvk_frame_note_result(ring, result);
}
enum zvk_status zvk_frame_begin(struct zvk_frame_ring *ring, size_t *frame_index)
{
    if (!ring || !frame_index) return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_READY || ring->recording) return ZVK_ERR_STATE;
    size_t index = ring->next;
    struct zvk_frame_slot *slot = &ring->slots[index];
    enum zvk_status status = wait_slot(ring, slot);
    if (status == ZVK_OK) status = reset_slot(ring, slot);
    if (status != ZVK_OK) return status;
    const struct VkCommandBufferBeginInfo begin = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT
    };
    VkResult result = ring->dispatch->vkBeginCommandBuffer(slot->command_buffer, &begin);
    if (result != VK_SUCCESS) return zvk_frame_note_result(ring, result);
    ring->current = index;
    ring->recording = true;
    *frame_index = index;
    ring->dispatch->vkCmdResetQueryPool(slot->command_buffer, slot->timestamp_pool, 0, 2);
    ring->dispatch->vkCmdWriteTimestamp(slot->command_buffer, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
                                        slot->timestamp_pool, 0);
    return ZVK_OK;
}
static PFN_vkCmdPipelineBarrier2 barrier_function(const struct zvk_frame_ring *ring)
{
    return ring->dispatch->vkCmdPipelineBarrier2 ? ring->dispatch->vkCmdPipelineBarrier2
                                                 : ring->dispatch->vkCmdPipelineBarrier2KHR;
}
enum zvk_status zvk_frame_record_barrier(struct zvk_frame_ring *ring,
                                         const struct zvk_barrier *transition)
{
    struct VkImageMemoryBarrier2 barrier;
    if (!ring || !zvk_translate_image_barrier(transition, &barrier)) return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_READY || !ring->recording) return ZVK_ERR_STATE;
    const struct VkDependencyInfo dependency = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .imageMemoryBarrierCount = 1, .pImageMemoryBarriers = &barrier
    };
    barrier_function(ring)(ring->slots[ring->current].command_buffer, &dependency);
    return ZVK_OK;
}
enum zvk_status zvk_frame_record_memory_barrier(struct zvk_frame_ring *ring,
                                                enum zvk_resource_state before,
                                                enum zvk_resource_state after)
{
    struct VkMemoryBarrier2 barrier;
    if (!ring || !zvk_translate_memory_barrier(before, after, &barrier)) return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_READY || !ring->recording) return ZVK_ERR_STATE;
    const struct VkDependencyInfo dependency = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .memoryBarrierCount = 1, .pMemoryBarriers = &barrier
    };
    barrier_function(ring)(ring->slots[ring->current].command_buffer, &dependency);
    return ZVK_OK;
}
static PFN_vkQueueSubmit2 submit_function(const struct zvk_frame_ring *ring)
{
    return ring->dispatch->vkQueueSubmit2 ? ring->dispatch->vkQueueSubmit2
                                          : ring->dispatch->vkQueueSubmit2KHR;
}
static enum zvk_status submit_slot(struct zvk_frame_ring *ring, struct zvk_frame_slot *slot)
{
    const struct VkCommandBufferSubmitInfo command = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO,
        .commandBuffer = slot->command_buffer
    };
    const struct VkSemaphoreSubmitInfo signal = {
        .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO, .semaphore = slot->timeline,
        .value = slot->timeline_value,
        .stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT
    };
    const struct VkSubmitInfo2 submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2,
        .commandBufferInfoCount = 1, .pCommandBufferInfos = &command,
        .signalSemaphoreInfoCount = ring->use_timeline ? 1U : 0U,
        .pSignalSemaphoreInfos = ring->use_timeline ? &signal : NULL
    };
    VkResult result = submit_function(ring)(ring->queue, 1, &submit, slot->fence);
    if (result != VK_SUCCESS) return zvk_frame_note_result(ring, result);
    slot->pending = true;
    ++ring->submitted;
    ring->next = (ring->current + 1) % ring->slot_count;
    return ZVK_OK;
}
enum zvk_status zvk_frame_end(struct zvk_frame_ring *ring)
{
    if (!ring) return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_READY || !ring->recording) return ZVK_ERR_STATE;
    struct zvk_frame_slot *slot = &ring->slots[ring->current];
    if (ring->use_timeline && slot->timeline_value == UINT64_MAX) {
        ring->recording = false;
        return ZVK_ERR_STATE;
    }
    ++slot->timeline_value;
    ring->dispatch->vkCmdWriteTimestamp(slot->command_buffer,
                                        VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                                        slot->timestamp_pool, 1);
    VkResult result = ring->dispatch->vkEndCommandBuffer(slot->command_buffer);
    ring->recording = false;
    if (result != VK_SUCCESS) return zvk_frame_note_result(ring, result);
    return submit_slot(ring, slot);
}
enum zvk_status zvk_frame_timestamps(struct zvk_frame_ring *ring, size_t frame_index,
                                     uint64_t *begin, uint64_t *end)
{
    if (!ring || !begin || !end || frame_index >= ring->slot_count) return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_READY || ring->recording) return ZVK_ERR_STATE;
    *begin = *end = 0;
    struct zvk_frame_slot *slot = &ring->slots[frame_index];
    enum zvk_status status = wait_slot(ring, slot);
    if (status != ZVK_OK) return status;
    uint64_t values[2];
    VkResult result = ring->dispatch->vkGetQueryPoolResults(ring->device, slot->timestamp_pool,
        0, 2, sizeof values, values, sizeof values[0], VK_QUERY_RESULT_64_BIT);
    if (result != VK_SUCCESS) return zvk_frame_note_result(ring, result);
    *begin = values[0];
    *end = values[1];
    return ZVK_OK;
}
enum zvk_status zvk_frame_wait_all(struct zvk_frame_ring *ring)
{
    if (!ring) return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_READY || ring->recording) return ZVK_ERR_STATE;
    for (size_t i = 0; i < ring->slot_count; ++i) {
        enum zvk_status status = wait_slot(ring, &ring->slots[i]);
        if (status != ZVK_OK) return status;
    }
    return ZVK_OK;
}
enum zvk_status zvk_frame_recover(struct zvk_frame_ring *ring, VkDevice device,
                                  VkQueue queue, uint32_t queue_family, bool use_timeline)
{
    if (!ring || !device || !queue || queue_family == VK_QUEUE_FAMILY_IGNORED)
        return ZVK_ERR_INVALID;
    if (ring->state != ZVK_DEVICE_LOST) return ZVK_ERR_STATE;
    memset(ring->slots, 0, ring->slot_count * sizeof(*ring->slots));
    if (ring->epoch == UINT32_MAX) { ring->state = ZVK_DEVICE_FAILED; return ZVK_ERR_RECOVERY; }
    ring->state = ZVK_DEVICE_RECOVERING;
    ring->device = device; ring->queue = queue;
    ring->queue_family = queue_family; ring->use_timeline = use_timeline;
    ring->next = ring->current = 0;
    if (create_slots(ring) != ZVK_OK || ++ring->epoch == 0) {
        ring->state = ZVK_DEVICE_FAILED;
        return ZVK_ERR_RECOVERY;
    }
    ring->state = ZVK_DEVICE_READY;
    return ZVK_OK;
}

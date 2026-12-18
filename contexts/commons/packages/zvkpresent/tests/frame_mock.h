/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_FRAME_MOCK_H
#define ZVP_FRAME_MOCK_H
#include <assert.h>
#include <string.h>
struct mock_state {
    int device, queue, commands[128];
    uint64_t next_handle, signal_value, present_signal;
    unsigned creates, destroys, submits, waits, barriers, resets, semaphore_signals;
    unsigned begins, ends, draws, pipelines, sets, vertices, indices, presents;
    unsigned views, drops, chains, chain_drops, viewports, scissors, uploads, releases;
    unsigned acquires, pipeline_creates, pipeline_drops;
    unsigned discard_barriers, clear_begins;
    bool lost, fail_create, last_image, zero_images, gpu_live, pipeline_live;
    VkResult acquire_result, present_result;
    struct zvp_extent extent;
    struct VkImageMemoryBarrier2 image;
    struct VkMemoryBarrier2 memory;
};
static struct mock_state m;
static VkDevice device_handle(void) { return (VkDevice)(void *)&m.device; }
static VkQueue queue_handle(void) { return (VkQueue)(void *)&m.queue; }
static VkResult resource(VkCommandPool *handle)
{
    if (m.fail_create) return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    *handle = ++m.next_handle; ++m.creates; return VK_SUCCESS;
}
static VkResult create_pool(VkDevice device, const struct VkCommandPoolCreateInfo *info,
                            const void *allocator, VkCommandPool *pool)
{ (void)device; (void)info; (void)allocator; return resource(pool); }
static VkResult allocate_commands(VkDevice device, const struct VkCommandBufferAllocateInfo *info,
                                  VkCommandBuffer *commands)
{
    (void)device; assert(info->commandBufferCount == 1 && info->commandPool < 128);
    if (m.fail_create) return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    *commands = (VkCommandBuffer)(void *)&m.commands[info->commandPool]; return VK_SUCCESS;
}
static VkResult create_fence(VkDevice device, const struct VkFenceCreateInfo *info,
                             const void *allocator, VkFence *fence)
{ (void)device; (void)info; (void)allocator; return resource(fence); }
static VkResult create_semaphore(VkDevice device, const struct VkSemaphoreCreateInfo *info,
                                 const void *allocator, VkSemaphore *semaphore)
{
    (void)device; (void)allocator;
    const struct VkSemaphoreTypeCreateInfo *timeline = info->pNext;
    assert(!timeline || timeline->semaphoreType == VK_SEMAPHORE_TYPE_TIMELINE);
    return resource(semaphore);
}
static VkResult create_query(VkDevice device, const struct VkQueryPoolCreateInfo *info,
                             const void *allocator, VkQueryPool *pool)
{ (void)device; (void)allocator; assert(info->queryCount == 2); return resource(pool); }
static void destroy_resource(VkDevice device, VkCommandPool resource, const void *allocator)
{ (void)device; (void)resource; (void)allocator; ++m.destroys; }
static VkResult reset_pool(VkDevice device, VkCommandPool pool, VkCommandPoolResetFlags flags)
{ (void)device; (void)pool; (void)flags; ++m.resets; return VK_SUCCESS; }
static VkResult reset_fences(VkDevice device, uint32_t count, const VkFence *fences)
{ (void)device; (void)fences; assert(count == 1); return VK_SUCCESS; }
static VkResult wait_semaphores(VkDevice device, const struct VkSemaphoreWaitInfo *info, uint64_t timeout)
{
    (void)device; (void)timeout; assert(info->semaphoreCount == 1 && *info->pValues != 0);
    ++m.waits; return m.lost ? VK_ERROR_DEVICE_LOST : VK_SUCCESS;
}
static VkResult wait_fences(VkDevice device, uint32_t count, const VkFence *fences,
                            VkBool32 all, uint64_t timeout)
{
    (void)device; (void)fences; (void)timeout; assert(count == 1 && all);
    ++m.waits; return m.lost ? VK_ERROR_DEVICE_LOST : VK_SUCCESS;
}
static VkResult begin_command(VkCommandBuffer command, const struct VkCommandBufferBeginInfo *info)
{ (void)command; assert(info->flags == VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT); return VK_SUCCESS; }
static VkResult end_command(VkCommandBuffer command) { (void)command; return VK_SUCCESS; }
static void command_noop(VkCommandBuffer command, VkQueryPool pool, uint32_t first, uint32_t count)
{ (void)command; (void)pool; (void)first; (void)count; }
static void write_timestamp(VkCommandBuffer command, VkPipelineStageFlagBits stage,
                            VkQueryPool pool, uint32_t query)
{ (void)command; (void)stage; (void)pool; assert(query < 2); }
static void pipeline_barrier(VkCommandBuffer command, const struct VkDependencyInfo *dependency)
{
    (void)command; ++m.barriers; m.last_image = dependency->imageMemoryBarrierCount != 0;
    if (m.last_image) {
        m.image = *dependency->pImageMemoryBarriers;
        if (m.image.oldLayout == VK_IMAGE_LAYOUT_UNDEFINED &&
            (m.image.srcAccessMask & VK_ACCESS_2_COLOR_ATTACHMENT_WRITE)) {
            assert(m.image.srcStageMask & VK_PIPELINE_STAGE_2_COLOR_ATTACHMENT_OUTPUT_BIT);
            ++m.discard_barriers;
        }
    }
    else m.memory = *dependency->pMemoryBarriers;
}
static VkResult queue_submit(VkQueue queue, uint32_t count, const struct VkSubmitInfo2 *submit,
                             VkFence fence)
{
    (void)queue; assert(count == 1);
    assert(submit->signalSemaphoreInfoCount <= 1);
    assert(!submit->signalSemaphoreInfoCount == !submit->pSignalSemaphoreInfos);
    if (m.lost) return VK_ERROR_DEVICE_LOST;
    if (!submit->commandBufferInfoCount) {
        assert(!fence && !submit->pCommandBufferInfos);
        assert(submit->signalSemaphoreInfoCount == 1);
        assert(submit->pSignalSemaphoreInfos[0].semaphore);
        m.present_signal = submit->pSignalSemaphoreInfos[0].semaphore;
        ++m.semaphore_signals; return VK_SUCCESS;
    }
    assert(fence && submit->commandBufferInfoCount == 1 && submit->pCommandBufferInfos);
    if (submit->signalSemaphoreInfoCount) m.signal_value = submit->pSignalSemaphoreInfos[0].value;
    ++m.submits; return VK_SUCCESS;
}
static VkResult query_results(VkDevice device, VkQueryPool pool, uint32_t first, uint32_t count,
                              size_t bytes, void *data, VkDeviceSize stride, VkQueryResultFlags flags)
{
    (void)device; (void)pool; assert(first == 0 && count == 2 && bytes == 2 * sizeof(uint64_t));
    assert(stride == sizeof(uint64_t) && flags == VK_QUERY_RESULT_64_BIT);
    memcpy(data, (uint64_t[]){1000, 476}, sizeof(uint64_t[2])); return VK_SUCCESS;
}
static struct zvk_dispatch frame_dispatch(void)
{
    return (struct zvk_dispatch){
        .vkCreateCommandPool = create_pool, .vkDestroyCommandPool = destroy_resource,
        .vkResetCommandPool = reset_pool, .vkAllocateCommandBuffers = allocate_commands,
        .vkBeginCommandBuffer = begin_command, .vkEndCommandBuffer = end_command,
        .vkCreateFence = create_fence, .vkDestroyFence = destroy_resource,
        .vkResetFences = reset_fences, .vkWaitForFences = wait_fences,
        .vkCreateSemaphore = create_semaphore, .vkDestroySemaphore = destroy_resource,
        .vkWaitSemaphores = wait_semaphores, .vkCreateQueryPool = create_query,
        .vkDestroyQueryPool = destroy_resource, .vkGetQueryPoolResults = query_results,
        .vkCmdResetQueryPool = command_noop, .vkCmdWriteTimestamp = write_timestamp,
        .vkCmdPipelineBarrier2 = pipeline_barrier, .vkQueueSubmit2 = queue_submit
    };
}
#endif

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvulkan/zvulkan.h"
#if defined(ZVK_TEST_ZGPU_COEXIST)
#include "zgpu/zgpu.h"
static_assert((int)ZVK_BACKEND_CPU_REF == (int)ZGPU_BACKEND_CPU_REF);
static_assert((int)ZVK_BACKEND_VULKAN == (int)ZGPU_BACKEND_VULKAN);
static_assert((int)ZVK_BACKEND_ROCM == (int)ZGPU_BACKEND_ROCM);
static_assert((int)ZVK_VENDOR_ARM == (int)ZGPU_VENDOR_ARM);
static_assert(sizeof(struct zvk_caps) == sizeof(struct zgpu_caps));
static_assert(offsetof(struct zvk_caps, unified_memory) == offsetof(struct zgpu_caps, unified_memory));
static_assert(offsetof(struct zvk_caps, max_workgroup_z) == offsetof(struct zgpu_caps, max_workgroup_z));
#endif
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
struct mock_state {
    int instance, device, queue, physical[3], commands[32];
    uint64_t next_handle, signal_value;
    unsigned creates, destroys, submits, waits, barriers, resets, semaphore_signals;
    bool lost, fail_create, last_image;
    struct VkImageMemoryBarrier2 image;
    struct VkMemoryBarrier2 memory;
};
static struct mock_state m;
static VkInstance instance_handle(void) { return (VkInstance)(void *)&m.instance; }
static VkDevice device_handle(void) { return (VkDevice)(void *)&m.device; }
static VkQueue queue_handle(void) { return (VkQueue)(void *)&m.queue; }
static VkPhysicalDevice physical(unsigned i) { return (VkPhysicalDevice)(void *)&m.physical[i]; }
static unsigned device_index(VkPhysicalDevice device) {
    for (unsigned i = 0; i < 3; ++i) if (device == physical(i)) return i;
    return 2; }
static VkResult enumerate_version(uint32_t *version) { *version = VK_API_VERSION_1_3; return VK_SUCCESS; }
static VkResult create_instance(const struct VkInstanceCreateInfo *info, const void *allocator,
                                VkInstance *instance)
{
    (void)allocator;
    assert(info->sType == VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO);
    assert(info->pApplicationInfo->apiVersion == VK_API_VERSION_1_3);
    *instance = instance_handle();
    return VK_SUCCESS;
}
static void destroy_instance(VkInstance instance, const void *allocator)
{ (void)allocator; assert(instance == instance_handle()); ++m.destroys; }
static VkResult enumerate_devices(VkInstance instance, uint32_t *count, VkPhysicalDevice *devices)
{
    assert(instance == instance_handle());
    if (!devices) { *count = 3; return VK_SUCCESS; }
    uint32_t provided = *count, written = provided < 3 ? provided : 3;
    for (uint32_t i = 0; i < written; ++i) devices[i] = physical(i);
    *count = 3;
    return written < 3 ? VK_INCOMPLETE : VK_SUCCESS;
}
static void get_properties(VkPhysicalDevice device, struct VkPhysicalDeviceProperties *properties)
{
    static const char *const names[] = { "Software CPU", "Integrated GPU", "Discrete GPU" };
    unsigned index = device_index(device);
    memset(properties, 0, sizeof(*properties));
    properties->apiVersion = VK_API_VERSION_1_3;
    properties->vendorID = (uint32_t[]){ 0x10005, 0x8086, 0x10de }[index];
    properties->deviceType = (VkPhysicalDeviceType[]){ VK_PHYSICAL_DEVICE_TYPE_CPU,
        VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU, VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU }[index];
    memcpy(properties->deviceName, names[index], strlen(names[index]) + 1);
    properties->limits.maxStorageBufferRange = 1024U * 1024U * 1024U;
    properties->limits.maxComputeWorkGroupSize[0] = 1024;
    properties->limits.maxComputeWorkGroupSize[1] = 1024;
    properties->limits.maxComputeWorkGroupSize[2] = 64;
}
static void get_features(VkPhysicalDevice device, struct VkPhysicalDeviceFeatures2 *features)
{
    (void)device;
    assert(features->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2);
    struct VkPhysicalDeviceVulkan12Features *v12 = features->pNext;
    assert(v12 && v12->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES);
    v12->timelineSemaphore = v12->descriptorIndexing = v12->shaderFloat16 = 1;
    struct VkPhysicalDeviceVulkan13Features *v13 = v12->pNext;
    assert(v13 && v13->sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES);
    v13->synchronization2 = v13->dynamicRendering = v13->shaderIntegerDotProduct = 1;
}
static void get_queues(VkPhysicalDevice device, uint32_t *count,
                       struct VkQueueFamilyProperties *queues)
{
    unsigned index = device_index(device), total = index == 2 ? 3 : (index == 1 ? 2 : 1);
    if (!queues) { *count = total; return; }
    assert(*count >= total);
    memset(queues, 0, total * sizeof(*queues));
    queues[0].queueFlags = VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT |
                           VK_QUEUE_VIDEO_DECODE_BIT_KHR | VK_QUEUE_VIDEO_ENCODE_BIT_KHR;
    queues[0].queueCount = 1; queues[0].timestampValidBits = 64;
    if (total > 1) {
        queues[1].queueFlags = VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT;
        queues[1].queueCount = 2; queues[1].timestampValidBits = 64;
    }
    if (total > 2) { queues[2].queueFlags = VK_QUEUE_TRANSFER_BIT; queues[2].queueCount = 2; }
    *count = total;
}
static void get_memory(VkPhysicalDevice device, struct VkPhysicalDeviceMemoryProperties *memory)
{
    unsigned index = device_index(device);
    memset(memory, 0, sizeof(*memory));
    memory->memoryTypeCount = memory->memoryHeapCount = 2;
    memory->memoryHeaps[0].size = (uint64_t[]){ 16, 4, 8 }[index] * 1024 * 1024 * 1024;
    memory->memoryHeaps[0].flags = VK_MEMORY_HEAP_DEVICE_LOCAL_BIT;
    memory->memoryHeaps[1].size = UINT64_C(16) * 1024 * 1024 * 1024;
    memory->memoryTypes[0] = (struct VkMemoryType){VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT, 0};
    memory->memoryTypes[1] = (struct VkMemoryType){VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT, 1};
    memory->memoryTypes[2] = (struct VkMemoryType){VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT, 0};
    memory->memoryTypeCount = 3;
}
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
    (void)device; assert(info->commandBufferCount == 1 && info->commandPool < 32);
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
    if (m.last_image) m.image = *dependency->pImageMemoryBarriers;
    else m.memory = *dependency->pMemoryBarriers;
}
static VkResult queue_submit(VkQueue queue, uint32_t count, const struct VkSubmitInfo2 *submit,
                             VkFence fence)
{
    (void)queue; (void)fence; assert(count == 1 && submit->commandBufferInfoCount == 1);
    assert(submit->signalSemaphoreInfoCount <= 1);
    assert(!submit->signalSemaphoreInfoCount == !submit->pSignalSemaphoreInfos);
    m.semaphore_signals += submit->signalSemaphoreInfoCount;
    if (submit->signalSemaphoreInfoCount) m.signal_value = submit->pSignalSemaphoreInfos[0].value;
    if (m.lost) return VK_ERROR_DEVICE_LOST;
    ++m.submits; return VK_SUCCESS;
}
static VkResult query_results(VkDevice device, VkQueryPool pool, uint32_t first, uint32_t count,
                              size_t bytes, void *data, VkDeviceSize stride, VkQueryResultFlags flags)
{
    (void)device; (void)pool; assert(first == 0 && count == 2 && bytes == 2 * sizeof(uint64_t));
    assert(stride == sizeof(uint64_t) && flags == VK_QUERY_RESULT_64_BIT);
    memcpy(data, (uint64_t[]){1000, 1500}, sizeof(uint64_t[2])); return VK_SUCCESS;
}
static struct zvk_dispatch mock_dispatch(void)
{
    return (struct zvk_dispatch){
        .vkEnumerateInstanceVersion = enumerate_version, .vkCreateInstance = create_instance,
        .vkDestroyInstance = destroy_instance, .vkEnumeratePhysicalDevices = enumerate_devices,
        .vkGetPhysicalDeviceProperties = get_properties, .vkGetPhysicalDeviceFeatures2 = get_features,
        .vkGetPhysicalDeviceQueueFamilyProperties = get_queues,
        .vkGetPhysicalDeviceMemoryProperties = get_memory, .vkCreateCommandPool = create_pool,
        .vkDestroyCommandPool = destroy_resource, .vkResetCommandPool = reset_pool,
        .vkAllocateCommandBuffers = allocate_commands, .vkBeginCommandBuffer = begin_command,
        .vkEndCommandBuffer = end_command, .vkCreateFence = create_fence,
        .vkDestroyFence = (PFN_vkDestroyFence)destroy_resource, .vkResetFences = reset_fences,
        .vkWaitForFences = wait_fences, .vkCreateSemaphore = create_semaphore,
        .vkDestroySemaphore = (PFN_vkDestroySemaphore)destroy_resource,
        .vkWaitSemaphores = wait_semaphores, .vkCreateQueryPool = create_query,
        .vkDestroyQueryPool = (PFN_vkDestroyQueryPool)destroy_resource,
        .vkGetQueryPoolResults = query_results, .vkCmdResetQueryPool = command_noop,
        .vkCmdWriteTimestamp = write_timestamp, .vkCmdPipelineBarrier2 = pipeline_barrier,
        .vkQueueSubmit2 = queue_submit
    };
}
static void check_selection(const struct zvk_device_selection *chosen)
{
    assert(chosen->queues.graphics_family == 0 && chosen->queues.compute_family == 1);
    assert(chosen->queues.transfer_family == 2 && chosen->queues.dedicated_compute);
    assert(chosen->queues.dedicated_transfer && chosen->memory.resizable_bar);
    assert(chosen->memory.device_local_type == 0 && chosen->memory.host_visible_type == 1);
    assert(chosen->memory.bar_type == 2 && chosen->caps.hardware_qualified);
    assert(chosen->caps.backend == ZVK_BACKEND_VULKAN && chosen->caps.vendor == ZVK_VENDOR_NVIDIA);
    assert(chosen->caps.vram_bytes == UINT64_C(8) * 1024 * 1024 * 1024);
    assert(chosen->caps.supports_compute && chosen->caps.supports_f16);
    assert(chosen->caps.supports_int8_dp4a && chosen->caps.supports_video_decode);
    assert(chosen->caps.supports_video_encode && !chosen->caps.unified_memory);
}
static void selection_flow(void)
{
    memset(&m, 0, sizeof m);
    struct zvk_dispatch dispatch = mock_dispatch();
    struct zvk_loader loader;
    assert(zvk_loader_bind_mock(&loader, &dispatch) == ZVK_OK && loader.mock);
    VkInstance instance = NULL;
    assert(zvk_loader_create_instance(&loader, &instance) == ZVK_OK && instance == instance_handle());
    struct zvk_device_info devices[3]; size_t count = 0;
    assert(zvk_device_load(&loader.dispatch, instance, devices, 2, &count) == ZVK_ERR_CAPACITY);
    assert(count == 3);
    assert(zvk_device_load(&loader.dispatch, instance, devices, 3, &count) == ZVK_OK && count == 3);
    assert(zvk_device_score(&devices[2]) > zvk_device_score(&devices[1]));
    assert(zvk_device_score(&devices[1]) > zvk_device_score(&devices[0]));
    struct zvk_device_selection selected;
    assert(zvk_select_device(devices, 3, &selected) && selected.device_index == 2);
    check_selection(&selected);
    struct zvk_device_info split = devices[2]; struct zvk_queue_plan split_plan;
    split.queues[0].queueFlags &= ~VK_QUEUE_COMPUTE_BIT;
    assert(zvk_plan_queues(&split, &split_plan) && split_plan.graphics_family == 0);
    assert(split_plan.compute_family == 1 && split_plan.dedicated_compute);
    struct zvk_memory_plan integrated;
    assert(zvk_classify_memory(&devices[1], &integrated));
    assert(integrated.unified_memory && !integrated.resizable_bar);
    assert(zvk_loader_load_device(&loader, device_handle()) == ZVK_OK);
    loader.dispatch.vkDestroyInstance(instance, NULL); zvk_loader_close(&loader);
    struct zvk_host_report report;
    assert(zvk_probe_mock(&dispatch, &report) == ZVK_OK && report.mock);
    assert(report.device_count == 3 && report.selection.device_index == 2);
}
static void digest_byte(uint64_t *digest, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        *digest ^= (value >> (i * 8)) & 255;
        *digest *= UINT64_C(1099511628211);
    }
}
static uint64_t barrier_digest(void)
{
    uint64_t digest = UINT64_C(1469598103934665603);
    for (unsigned before = 0; before <= ZVK_RESOURCE_PRESENT; ++before) {
        for (unsigned after = 0; after <= ZVK_RESOURCE_PRESENT; ++after) {
            const struct zvk_barrier transition = {
                .before = (enum zvk_resource_state)before, .after = (enum zvk_resource_state)after,
                .image = 77, .src_queue_family = 0, .dst_queue_family = 1,
                .subresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}
            };
            struct VkImageMemoryBarrier2 barrier;
            assert(zvk_translate_image_barrier(&transition, &barrier));
            digest_byte(&digest, before); digest_byte(&digest, after);
            digest_byte(&digest, barrier.srcStageMask); digest_byte(&digest, barrier.srcAccessMask);
            digest_byte(&digest, barrier.dstStageMask); digest_byte(&digest, barrier.dstAccessMask);
            digest_byte(&digest, (uint32_t)barrier.oldLayout);
            digest_byte(&digest, (uint32_t)barrier.newLayout);
        }
    }
    return digest;
}
static void barriers(void)
{
    const struct zvk_barrier transition = {.before = ZVK_RESOURCE_UNDEFINED,
        .after = ZVK_RESOURCE_TRANSFER_DST, .image = 9,
        .src_queue_family = VK_QUEUE_FAMILY_IGNORED, .dst_queue_family = VK_QUEUE_FAMILY_IGNORED,
        .subresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
    struct VkImageMemoryBarrier2 image;
    assert(zvk_translate_image_barrier(&transition, &image));
    assert(image.oldLayout == VK_IMAGE_LAYOUT_UNDEFINED);
    assert(image.newLayout == VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL);
    assert(image.srcStageMask == VK_PIPELINE_STAGE_2_NONE && image.srcAccessMask == 0);
    assert(image.dstStageMask == VK_PIPELINE_STAGE_2_COPY_BIT);
    assert(image.dstAccessMask == VK_ACCESS_2_TRANSFER_WRITE && image.image == 9);
    struct VkMemoryBarrier2 memory;
    assert(zvk_translate_memory_barrier(ZVK_RESOURCE_DEPTH_WRITE, ZVK_RESOURCE_SHADER_READ, &memory));
    assert(memory.srcStageMask == (VK_PIPELINE_STAGE_2_EARLY_FRAGMENT_TESTS_BIT |
                                  VK_PIPELINE_STAGE_2_LATE_FRAGMENT_TESTS_BIT));
    assert(!zvk_translate_memory_barrier(ZVK_RESOURCE_PRESENT, 99, &memory));
    uint64_t digest = barrier_digest();
    assert(printf("zvulkan deterministic barrier digest: %016" PRIx64 "\n", digest) > 0);
    assert(digest == UINT64_C(0x92f0574417e06e6b));
}
static struct zvk_barrier frame_transition(void)
{
    return (struct zvk_barrier){.before = ZVK_RESOURCE_UNDEFINED, .after = ZVK_RESOURCE_TRANSFER_DST,
        .image = 11, .src_queue_family = 0, .dst_queue_family = 0,
        .subresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
}
static void drain_lose_recover(struct zvk_frame_ring *ring)
{
    uint64_t begin = 0, end = 0;
    assert(zvk_frame_timestamps(ring, 0, &begin, &end) == ZVK_OK);
    assert(begin == 1000 && end == 1500 && zvk_frame_wait_all(ring) == ZVK_OK);
    assert(ring->completed == 6 && m.waits == 6);
    m.lost = true; size_t index = 0;
    assert(zvk_frame_begin(ring, &index) == ZVK_OK);
    assert(zvk_frame_end(ring) == ZVK_ERR_DEVICE_LOST && ring->state == ZVK_DEVICE_LOST);
    assert(!ring->recording && zvk_frame_wait_all(ring) == ZVK_ERR_STATE);
    m.lost = false;
    assert(zvk_frame_recover(ring, device_handle(), queue_handle(), 0, true) == ZVK_OK);
    assert(ring->state == ZVK_DEVICE_READY && ring->epoch == 2 && m.creates == 24);
    assert(zvk_frame_begin(ring, &index) == ZVK_OK && zvk_frame_end(ring) == ZVK_OK);
    assert(zvk_frame_wait_all(ring) == ZVK_OK);
}
static void frames(void)
{
    memset(&m, 0, sizeof m);
    struct zvk_dispatch dispatch = mock_dispatch();
    struct zvk_frame_slot slots[3]; struct zvk_frame_ring ring;
    assert(zvk_frame_ring_init(&ring, &dispatch, device_handle(), queue_handle(), 0,
                               slots, 3, true) == ZVK_OK);
    assert(ring.state == ZVK_DEVICE_READY && ring.epoch == 1 && m.creates == 12);
    for (size_t i = 0, index = 0; i < 6; ++i) {
        assert(zvk_frame_begin(&ring, &index) == ZVK_OK && index == i % 3);
        if (i == 0) {
            struct zvk_barrier transition = frame_transition();
            assert(zvk_frame_record_barrier(&ring, &transition) == ZVK_OK);
            assert(zvk_frame_record_memory_barrier(&ring, ZVK_RESOURCE_TRANSFER_DST,
                                                  ZVK_RESOURCE_SHADER_READ) == ZVK_OK);
            assert(m.barriers == 2 && !m.last_image && m.image.image == 11);
            assert(m.memory.dstAccessMask == VK_ACCESS_2_SHADER_READ);
        }
        assert(zvk_frame_end(&ring) == ZVK_OK);
    }
    assert(m.submits == 6 && m.waits == 3 && ring.completed == 3 && ring.next == 0);
    assert(m.semaphore_signals == 6);
    assert(m.signal_value == 2 && slots[0].timeline_value == 2);
    drain_lose_recover(&ring);
    zvk_frame_ring_destroy(&ring); assert(ring.epoch == 0);
}
static void fence_only_pacing(void)
{
    memset(&m, 0, sizeof m);
    struct zvk_dispatch dispatch = mock_dispatch();
    struct zvk_frame_slot slots[3]; struct zvk_frame_ring ring;
    assert(zvk_frame_ring_init(&ring, &dispatch, device_handle(), queue_handle(), 0,
                               slots, 3, false) == ZVK_OK);
    for (size_t i = 0, index = 0; i < 6; ++i) {
        assert(zvk_frame_begin(&ring, &index) == ZVK_OK && index == i % 3);
        assert(zvk_frame_end(&ring) == ZVK_OK);
        assert(m.semaphore_signals == 0);
    }
    assert(m.submits == 6 && m.waits == 3 && ring.completed == 3 && ring.next == 0);
    assert(zvk_frame_wait_all(&ring) == ZVK_OK && ring.completed == 6);
    zvk_frame_ring_destroy(&ring);
}
static void unified_memory_is_not_vram(void)
{
    memset(&m, 0, sizeof m);
    struct zvk_dispatch dispatch = mock_dispatch();
    struct zvk_device_info devices[3]; size_t count = 0;
    assert(zvk_device_load(&dispatch, instance_handle(), devices, 3, &count) == ZVK_OK);
    struct zvk_device_info pair[2] = { devices[1], devices[2] };
    const uint64_t gib = UINT64_C(1024) * 1024 * 1024;
    pair[0].memory.memoryHeaps[0].size = 16 * gib;
    struct zvk_memory_plan shared;
    assert(zvk_classify_memory(&pair[0], &shared));
    assert(shared.dedicated_vram_bytes == 0);
    assert(shared.unified_memory && !shared.resizable_bar && shared.bar_bytes == 16 * gib);
    struct zvk_device_selection selected;
    assert(zvk_select_device(pair, 1, &selected) && selected.caps.vram_bytes == 0);
    assert(zvk_select_device(pair, 2, &selected) && selected.device_index == 1);
    assert(selected.caps.vram_bytes == 8 * gib);
}
static void failed_recovery_and_fences(void)
{
    memset(&m, 0, sizeof m);
    struct zvk_dispatch dispatch = mock_dispatch();
    struct zvk_frame_slot slots[2]; struct zvk_frame_ring ring; size_t index = 0;
    assert(zvk_frame_ring_init(&ring, &dispatch, device_handle(), queue_handle(), 0,
                               slots, 2, false) == ZVK_OK);
    assert(zvk_frame_begin(&ring, &index) == ZVK_OK && zvk_frame_end(&ring) == ZVK_OK);
    assert(zvk_frame_begin(&ring, &index) == ZVK_OK && zvk_frame_end(&ring) == ZVK_OK);
    assert(zvk_frame_begin(&ring, &index) == ZVK_OK && m.waits == 1);
    m.lost = true; assert(zvk_frame_end(&ring) == ZVK_ERR_DEVICE_LOST);
    m.lost = false; m.fail_create = true;
    assert(zvk_frame_recover(&ring, device_handle(), queue_handle(), 0, false) == ZVK_ERR_RECOVERY);
    assert(ring.state == ZVK_DEVICE_FAILED && ring.epoch == 1);
    ring.state = ZVK_DEVICE_LOST; ring.epoch = UINT32_MAX;
    assert(zvk_frame_recover(&ring, device_handle(), queue_handle(), 0, false) == ZVK_ERR_RECOVERY);
    assert(ring.state == ZVK_DEVICE_FAILED); zvk_frame_ring_destroy(&ring); assert(ring.epoch == 0);
}
static const struct { const char *name; PFN_vkVoidFunction function; } injected[] = {
#define ENTRY(symbol, function) { #symbol, (PFN_vkVoidFunction)function }
    ENTRY(vkEnumerateInstanceVersion, enumerate_version), ENTRY(vkCreateInstance, create_instance),
    ENTRY(vkDestroyInstance, destroy_instance), ENTRY(vkEnumeratePhysicalDevices, enumerate_devices),
    ENTRY(vkGetPhysicalDeviceProperties, get_properties),
    ENTRY(vkGetPhysicalDeviceFeatures2, get_features),
    ENTRY(vkGetPhysicalDeviceQueueFamilyProperties, get_queues),
    ENTRY(vkGetPhysicalDeviceMemoryProperties, get_memory)
#undef ENTRY
};
static PFN_vkVoidFunction injected_proc(VkInstance instance, const char *name)
{
    (void)instance;
    for (size_t i = 0; i < sizeof injected / sizeof injected[0]; ++i)
        if (strcmp(name, injected[i].name) == 0) return injected[i].function;
    return NULL;
}
static PFN_vkVoidFunction empty_proc(VkInstance instance, const char *name)
{ (void)instance; (void)name; return NULL; }
static void injected_loader(void)
{
    memset(&m, 0, sizeof m);
    struct zvk_loader loader;
    struct zvk_host_report report;
    assert(zvk_loader_open(NULL, injected_proc) == ZVK_ERR_INVALID);
    assert(zvk_loader_open(&loader, NULL) == ZVK_ERR_NO_LOADER);
    assert(zvk_loader_open(&loader, empty_proc) == ZVK_ERR_NO_LOADER);
    assert(!loader.dispatch.vkGetInstanceProcAddr);
    assert(zvk_probe_host(NULL, &report) == ZVK_ERR_NO_LOADER);
    assert(report.status == ZVK_ERR_NO_LOADER && report.device_count == 0);
    assert(zvk_probe_host(injected_proc, &report) == ZVK_OK && !report.mock);
    assert(report.device_count == 3 && report.selection.device_index == 2 && m.destroys == 1);
}
int main(void) { selection_flow(); barriers(); frames(); fence_only_pacing();
    unified_memory_is_not_vram(); failed_recovery_and_fences(); injected_loader();
    return puts("zvulkan tests: ok") < 0 || fflush(stdout) != 0; }

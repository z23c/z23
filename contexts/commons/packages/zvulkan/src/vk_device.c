/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvulkan/zvulkan.h"

#include <string.h>

#define ZVK_DEVICE_LIMIT 16U
#define ZVK_CLASS_STEP UINT64_C(1000000000000)
#define ZVK_VRAM_CAP UINT64_C(1000000000)

static bool valid_device_api(const struct zvk_dispatch *dispatch)
{
    return dispatch && dispatch->vkEnumeratePhysicalDevices &&
           dispatch->vkGetPhysicalDeviceProperties &&
           dispatch->vkGetPhysicalDeviceFeatures2 &&
           dispatch->vkGetPhysicalDeviceQueueFamilyProperties &&
           dispatch->vkGetPhysicalDeviceMemoryProperties;
}

static bool capacity_ok(uint32_t count, size_t capacity)
{
    return count <= capacity && count <= ZVK_DEVICE_LIMIT;
}

static void get_features(const struct zvk_dispatch *dispatch, struct zvk_device_info *device)
{
    device->features12.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES;
    device->features13.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES;
    device->features12.pNext = device->properties.apiVersion >= VK_API_VERSION_1_3
                             ? &device->features13 : NULL;
    struct VkPhysicalDeviceFeatures2 features = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
        .pNext = device->properties.apiVersion >= VK_API_VERSION_1_2 ? &device->features12 : NULL
    };
    dispatch->vkGetPhysicalDeviceFeatures2(device->handle, &features);
}

static enum zvk_status load_queues(const struct zvk_dispatch *dispatch,
                                   struct zvk_device_info *device)
{
    uint32_t count = 0;
    dispatch->vkGetPhysicalDeviceQueueFamilyProperties(device->handle, &count, NULL);
    device->queue_count = count;
    if (count > ZVK_MAX_QUEUE_FAMILIES) return ZVK_ERR_CAPACITY;
    if (count)
        dispatch->vkGetPhysicalDeviceQueueFamilyProperties(device->handle, &count, device->queues);
    device->queue_count = count;
    return ZVK_OK;
}

static void load_device(const struct zvk_dispatch *dispatch, struct zvk_device_info *device,
                        VkPhysicalDevice handle)
{
    memset(device, 0, sizeof(*device));
    device->handle = handle;
    dispatch->vkGetPhysicalDeviceProperties(handle, &device->properties);
    dispatch->vkGetPhysicalDeviceMemoryProperties(handle, &device->memory);
    get_features(dispatch, device);
}

enum zvk_status zvk_device_load(const struct zvk_dispatch *dispatch, VkInstance instance,
                                struct zvk_device_info *devices, size_t capacity, size_t *count)
{
    VkPhysicalDevice handles[ZVK_DEVICE_LIMIT];
    uint32_t native_count = 0;
    if (!count || !instance || (capacity && !devices) || !valid_device_api(dispatch))
        return ZVK_ERR_INVALID;
    *count = 0;
    VkResult result = dispatch->vkEnumeratePhysicalDevices(instance, &native_count, NULL);
    if (result < 0) return zvk_status_from_vk(result);
    *count = native_count;
    if (!native_count) return ZVK_ERR_NO_DEVICE;
    if (!capacity_ok(native_count, capacity)) return ZVK_ERR_CAPACITY;
    result = dispatch->vkEnumeratePhysicalDevices(instance, &native_count, handles);
    if (result < 0) return zvk_status_from_vk(result);
    if (result == VK_INCOMPLETE || !capacity_ok(native_count, capacity)) return ZVK_ERR_CAPACITY;
    for (uint32_t i = 0; i < native_count; ++i) {
        load_device(dispatch, &devices[i], handles[i]);
        enum zvk_status status = load_queues(dispatch, &devices[i]);
        if (status != ZVK_OK) return status;
    }
    *count = native_count;
    return ZVK_OK;
}

static bool family_flags(const struct zvk_device_info *device, size_t index, VkQueueFlags flags)
{
    return index < device->queue_count &&
           (device->queues[index].queueFlags & flags) == flags && device->queues[index].queueCount;
}

static uint32_t find_dedicated(const struct zvk_device_info *device, VkQueueFlags require,
                               VkQueueFlags exclude)
{
    uint32_t best = VK_QUEUE_FAMILY_IGNORED;
    for (size_t i = 0; i < device->queue_count; ++i) {
        VkQueueFlags flags = device->queues[i].queueFlags;
        if (!family_flags(device, i, require) || (flags & exclude) || !device->queues[i].queueCount)
            continue;
        if (best == VK_QUEUE_FAMILY_IGNORED ||
            device->queues[i].timestampValidBits > device->queues[best].timestampValidBits)
            best = (uint32_t)i;
    }
    return best;
}

static uint32_t find_graphics(const struct zvk_device_info *device)
{
    uint32_t best = VK_QUEUE_FAMILY_IGNORED;
    for (size_t i = 0; i < device->queue_count; ++i) {
        if (!family_flags(device, i, VK_QUEUE_GRAPHICS_BIT)) continue;
        if (best == VK_QUEUE_FAMILY_IGNORED ||
            device->queues[i].timestampValidBits > device->queues[best].timestampValidBits)
            best = (uint32_t)i;
    }
    return best;
}

bool zvk_plan_queues(const struct zvk_device_info *device, struct zvk_queue_plan *plan)
{
    if (!device || !plan) return false;
    *plan = (struct zvk_queue_plan){
        .graphics_family = VK_QUEUE_FAMILY_IGNORED,
        .compute_family = VK_QUEUE_FAMILY_IGNORED,
        .transfer_family = VK_QUEUE_FAMILY_IGNORED
    };
    uint32_t graphics = find_graphics(device);
    if (graphics == VK_QUEUE_FAMILY_IGNORED) return false;
    uint32_t dedicated = find_dedicated(device, VK_QUEUE_COMPUTE_BIT, VK_QUEUE_GRAPHICS_BIT);
    uint32_t compute = dedicated;
    if (compute == VK_QUEUE_FAMILY_IGNORED) compute = find_dedicated(device, VK_QUEUE_COMPUTE_BIT, 0);
    if (compute == VK_QUEUE_FAMILY_IGNORED) return false;
    uint32_t transfer = find_dedicated(device, VK_QUEUE_TRANSFER_BIT,
                                       VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT);
    plan->graphics_family = graphics;
    plan->compute_family = compute;
    plan->dedicated_compute = dedicated != VK_QUEUE_FAMILY_IGNORED;
    plan->transfer_family = transfer == VK_QUEUE_FAMILY_IGNORED ? plan->compute_family : transfer;
    plan->dedicated_transfer = transfer != VK_QUEUE_FAMILY_IGNORED;
    return true;
}

static uint64_t saturated_add(uint64_t a, uint64_t b)
{
    return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

static bool usable_heap(const struct zvk_device_info *device, uint32_t type)
{
    return type < device->memory.memoryTypeCount && type < VK_MAX_MEMORY_TYPES &&
           device->memory.memoryTypes[type].heapIndex < device->memory.memoryHeapCount &&
           device->memory.memoryTypes[type].heapIndex < VK_MAX_MEMORY_HEAPS;
}

static uint64_t heap_bytes(const struct zvk_device_info *device, uint32_t type)
{
    return usable_heap(device, type)
         ? device->memory.memoryHeaps[device->memory.memoryTypes[type].heapIndex].size : 0;
}

static uint32_t best_memory_type(const struct zvk_device_info *device, VkMemoryPropertyFlags flags)
{
    uint32_t best = VK_QUEUE_FAMILY_IGNORED;
    for (uint32_t i = 0; i < device->memory.memoryTypeCount && i < VK_MAX_MEMORY_TYPES; ++i) {
        if (!usable_heap(device, i) ||
            (device->memory.memoryTypes[i].propertyFlags & flags) != flags) continue;
        if (best == VK_QUEUE_FAMILY_IGNORED || heap_bytes(device, i) > heap_bytes(device, best))
            best = i;
    }
    return best;
}

static uint64_t dedicated_bytes(const struct zvk_device_info *device)
{
    uint64_t bytes = 0;
    /* Elsewhere a DEVICE_LOCAL heap is shared system RAM, not VRAM. */
    if (device->properties.deviceType != VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return 0;
    for (uint32_t i = 0; i < device->memory.memoryHeapCount && i < VK_MAX_MEMORY_HEAPS; ++i)
        if (device->memory.memoryHeaps[i].flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT)
            bytes = saturated_add(bytes, device->memory.memoryHeaps[i].size);
    return bytes;
}

bool zvk_classify_memory(const struct zvk_device_info *device, struct zvk_memory_plan *plan)
{
    if (!device || !plan) return false;
    *plan = (struct zvk_memory_plan){
        .device_local_type = best_memory_type(device, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT),
        .host_visible_type = best_memory_type(device, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                                       VK_MEMORY_PROPERTY_HOST_COHERENT_BIT),
        .bar_type = best_memory_type(device, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                             VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
    };
    plan->dedicated_vram_bytes = dedicated_bytes(device);
    plan->host_visible_bytes = heap_bytes(device, plan->host_visible_type);
    plan->bar_bytes = heap_bytes(device, plan->bar_type);
    plan->unified_memory = device->properties.deviceType != VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU &&
                           plan->bar_type != VK_QUEUE_FAMILY_IGNORED;
    plan->resizable_bar = device->properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU &&
                          plan->dedicated_vram_bytes && plan->bar_bytes >= plan->dedicated_vram_bytes;
    return plan->device_local_type != VK_QUEUE_FAMILY_IGNORED ||
           plan->host_visible_type != VK_QUEUE_FAMILY_IGNORED;
}

static uint64_t class_score(VkPhysicalDeviceType type)
{
    switch (type) {
    case VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU: return 4 * ZVK_CLASS_STEP;
    case VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU: return 3 * ZVK_CLASS_STEP;
    case VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU: return 2 * ZVK_CLASS_STEP;
    case VK_PHYSICAL_DEVICE_TYPE_CPU: return ZVK_CLASS_STEP;
    default: return ZVK_CLASS_STEP / 2;
    }
}

static unsigned feature_score(const struct zvk_device_info *device)
{
    return 100000U * (unsigned)device->features12.timelineSemaphore +
           100000U * (unsigned)device->features13.dynamicRendering +
           100000U * (unsigned)device->features13.synchronization2 +
           100000U * (unsigned)device->features12.descriptorIndexing +
           50000U * (unsigned)device->features12.shaderFloat16 +
           50000U * (unsigned)device->features13.shaderIntegerDotProduct;
}

uint64_t zvk_device_score(const struct zvk_device_info *device)
{
    struct zvk_queue_plan queues;
    struct zvk_memory_plan memory;
    if (!device || device->properties.apiVersion < VK_API_VERSION_1_2 ||
        !zvk_plan_queues(device, &queues) || !zvk_classify_memory(device, &memory)) return 0;
    uint64_t vram = memory.dedicated_vram_bytes / (1024U * 1024U);
    if (vram > ZVK_VRAM_CAP) vram = ZVK_VRAM_CAP;
    uint64_t score = class_score(device->properties.deviceType) + vram + feature_score(device);
    score += 20000U * (unsigned)queues.dedicated_compute;
    score += 20000U * (unsigned)queues.dedicated_transfer;
    score += 10000U * (unsigned)(memory.bar_type != VK_QUEUE_FAMILY_IGNORED);
    return score;
}

static enum zvk_vendor vendor(uint32_t id, VkPhysicalDeviceType type)
{
    if (type == VK_PHYSICAL_DEVICE_TYPE_CPU) return ZVK_VENDOR_CPU;
    switch (id) {
    case 0x10de: return ZVK_VENDOR_NVIDIA;
    case 0x1002: return ZVK_VENDOR_AMD;
    case 0x8086: return ZVK_VENDOR_INTEL;
    case 0x106b: return ZVK_VENDOR_APPLE;
    case 0x5143: return ZVK_VENDOR_QUALCOMM;
    case 0x13b5: return ZVK_VENDOR_ARM;
    default: return ZVK_VENDOR_UNKNOWN;
    }
}

static void copy_name(char output[64], const char input[VK_MAX_PHYSICAL_DEVICE_NAME_SIZE])
{
    size_t i = 0;
    while (i < 63 && input[i]) {
        output[i] = input[i];
        ++i;
    }
    output[i] = '\0';
}

static bool video_support(const struct zvk_device_info *device, VkQueueFlags flag)
{
    for (size_t i = 0; i < device->queue_count; ++i)
        if (device->queues[i].queueFlags & flag) return true;
    return false;
}

static struct zvk_caps make_caps(const struct zvk_device_info *device,
                                 const struct zvk_queue_plan *queues,
                                 const struct zvk_memory_plan *memory)
{
    struct zvk_caps caps = {
        .backend = ZVK_BACKEND_VULKAN, .vendor = vendor(device->properties.vendorID,
                                                        device->properties.deviceType),
        .vram_bytes = memory->dedicated_vram_bytes,
        .max_buffer_bytes = device->properties.limits.maxStorageBufferRange,
        .max_workgroup_x = device->properties.limits.maxComputeWorkGroupSize[0],
        .max_workgroup_y = device->properties.limits.maxComputeWorkGroupSize[1],
        .max_workgroup_z = device->properties.limits.maxComputeWorkGroupSize[2],
        .available = true, .supports_compute = true,
        .supports_f16 = device->features12.shaderFloat16 != 0,
        .supports_int8_dp4a = device->features13.shaderIntegerDotProduct != 0,
        .supports_video_decode = video_support(device, VK_QUEUE_VIDEO_DECODE_BIT_KHR),
        .supports_video_encode = video_support(device, VK_QUEUE_VIDEO_ENCODE_BIT_KHR),
        .unified_memory = memory->unified_memory
    };
    (void)queues;
    copy_name(caps.device_name, device->properties.deviceName);
    caps.hardware_qualified = device->properties.deviceType != VK_PHYSICAL_DEVICE_TYPE_CPU &&
                              device->features12.timelineSemaphore &&
                              device->features12.descriptorIndexing &&
                              device->features13.dynamicRendering && device->features13.synchronization2;
    return caps;
}

bool zvk_select_device(const struct zvk_device_info *devices, size_t count,
                       struct zvk_device_selection *selection)
{
    if (!selection || (count && !devices)) return false;
    memset(selection, 0, sizeof(*selection));
    const struct zvk_device_info *best = NULL;
    uint64_t best_score = 0;
    size_t best_index = 0;
    for (size_t i = 0; i < count; ++i) {
        uint64_t score = zvk_device_score(&devices[i]);
        if (score && (!best || score > best_score)) {
            best = &devices[i];
            best_score = score;
            best_index = i;
        }
    }
    if (!best) return false;
    selection->device_index = best_index;
    selection->score = best_score;
    return zvk_plan_queues(best, &selection->queues) &&
           zvk_classify_memory(best, &selection->memory) &&
           (selection->caps = make_caps(best, &selection->queues, &selection->memory), true);
}

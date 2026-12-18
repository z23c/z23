/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Report Vulkan device features, limits and vendor tuning defaults.
 */
#include "zgpu_vulkan_session.h"

#include <string.h>

void zgpu_vk_recommend(uint32_t vendor, uint32_t max_workgroup_x,
    struct zgpu_adapter_caps *caps)
{
    static const struct { uint32_t vendor, lanes, tile; } tuning[] = {
        {0x10de, 128, 16}, /* NVIDIA: four warps. */
        {0x1002,  64, 16}, /* AMD: one wave64 or two wave32s. */
        {0x8086,  64, 16}, /* Intel: several SIMD subgroups. */
        {0x106b, 128, 32}, /* Apple: wider initial tile for tile-based rendering. */
        {0x10005, 32,  8}  /* Mesa software ICD: small batches. */
    };
    uint32_t lanes = 64, tile = 16;
    for (size_t i = 0; i < sizeof(tuning) / sizeof(*tuning); ++i) {
        if (tuning[i].vendor == vendor) {
            lanes = tuning[i].lanes;
            tile = tuning[i].tile;
            break;
        }
    }
    if (lanes > max_workgroup_x)
        lanes = max_workgroup_x;
    if (caps->subgroup_size && caps->subgroup_size <= lanes)
        lanes -= lanes % caps->subgroup_size;
    caps->recommended_workgroup_x = caps->supports_compute ? lanes : 0;
    caps->recommended_tile_px = caps->supports_graphics ? tile : 0;
}

#ifdef ZGPU_NATIVE_VULKAN
#include "base/safe_alloc.h"
#include <stdlib.h>

struct extension_features {
    bool timeline, descriptors, mesh, ray;
};

static int discover_extensions(const struct zgpu_vk_session *vk, struct extension_features *ext)
{
    uint32_t count = 0;
    if (vk->EnumerateDeviceExtensionProperties(vk->physical, NULL, &count, NULL) != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;
    if (!count)
        return ZGPU_PROBE_OK;
    if (count > 4096)
        return ZGPU_PROBE_ERROR;
    VkExtensionProperties *list = zcl_calloc(count, sizeof(*list), "Vulkan device extensions");
    if (!list)
        return ZGPU_PROBE_ERROR;
    VkResult result = vk->EnumerateDeviceExtensionProperties(vk->physical, NULL, &count, list);
    if (result == VK_SUCCESS) {
        for (uint32_t i = 0; i < count; ++i) {
            const char *name = list[i].extensionName;
            ext->timeline |= strcmp(name, "VK_KHR_timeline_semaphore") == 0;
            ext->descriptors |= strcmp(name, "VK_EXT_descriptor_indexing") == 0;
            ext->mesh |= strcmp(name, "VK_EXT_mesh_shader") == 0;
            ext->ray |= strcmp(name, "VK_KHR_ray_query") == 0;
        }
    }
    free(list);
    return result == VK_SUCCESS ? ZGPU_PROBE_OK : ZGPU_PROBE_ERROR;
}

static void query_features(const struct zgpu_vk_session *vk, struct extension_features ext,
    struct zgpu_adapter_caps *caps)
{
    VkPhysicalDeviceFeatures2 features = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2};
    VkPhysicalDeviceVulkan12Features core12 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_FEATURES
    };
    VkPhysicalDeviceTimelineSemaphoreFeatures timeline = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES
    };
    VkPhysicalDeviceDescriptorIndexingFeatures descriptors = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_INDEXING_FEATURES
    };
    VkPhysicalDeviceMeshShaderFeaturesEXT mesh = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MESH_SHADER_FEATURES_EXT
    };
    VkPhysicalDeviceRayQueryFeaturesKHR ray = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_QUERY_FEATURES_KHR
    };
#define CHAIN(node) do { (node).pNext = features.pNext; features.pNext = &(node); } while (0)
    if (zgpu_vk_core(vk, VK_API_VERSION_1_2)) {
        CHAIN(core12);
    } else {
        if (ext.timeline) CHAIN(timeline);
        if (ext.descriptors) CHAIN(descriptors);
    }
    if (ext.mesh) CHAIN(mesh);
    if (ext.ray) CHAIN(ray);
#undef CHAIN
    vk->GetPhysicalDeviceFeatures2(vk->physical, &features);
    caps->supports_dynamic_rendering = zgpu_vk_dynamic_rendering(vk);
    caps->supports_timeline_semaphore = core12.timelineSemaphore || timeline.timelineSemaphore;
    caps->supports_descriptor_indexing = core12.descriptorIndexing || descriptors.runtimeDescriptorArray;
    caps->supports_mesh_shader = mesh.meshShader;
    caps->supports_ray_query = ray.rayQuery;
}

static bool large_visible_vram(const struct zgpu_vk_session *vk)
{
    if (vk->properties.deviceType != VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU)
        return false;
    const VkMemoryPropertyFlags required =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
    for (uint32_t i = 0; i < vk->memory.memoryTypeCount; ++i) {
        VkMemoryType type = vk->memory.memoryTypes[i];
        VkMemoryHeap heap = vk->memory.memoryHeaps[type.heapIndex];
        if ((type.propertyFlags & required) == required &&
            heap.size > (UINT64_C(256) << 20))
            return true;
    }
    return false;
}

static void query_limits(const struct zgpu_vk_session *vk, struct zgpu_adapter_caps *caps)
{
    VkPhysicalDeviceSubgroupProperties subgroup = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES
    };
    VkPhysicalDeviceProperties2 props = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, .pNext = &subgroup
    };
    vk->GetPhysicalDeviceProperties2(vk->physical, &props);
    VkQueueFlags queue_flags = 0;
    for (uint32_t i = 0; i < vk->family_count; ++i) {
        const VkQueueFamilyProperties *p = &vk->families[i];
        if (!p->queueCount)
            continue;
        queue_flags |= p->queueFlags;
        if (p->timestampValidBits && (p->queueFlags & (VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT)))
            caps->timestamp_period_ns = props.properties.limits.timestampPeriod;
    }
    caps->supports_graphics = (queue_flags & VK_QUEUE_GRAPHICS_BIT) != 0;
    caps->supports_compute = (queue_flags & VK_QUEUE_COMPUTE_BIT) != 0;
    caps->subgroup_size = subgroup.subgroupSize;
    const VkPhysicalDeviceLimits *limits = &props.properties.limits;
    caps->max_push_constant_bytes = limits->maxPushConstantsSize;
    caps->supports_rebar_vram = large_visible_vram(vk);
    uint32_t max_x = limits->maxComputeWorkGroupSize[0];
    if (max_x > limits->maxComputeWorkGroupInvocations)
        max_x = limits->maxComputeWorkGroupInvocations;
    zgpu_vk_recommend(props.properties.vendorID, max_x, caps);
}

static int query_caps(const struct zgpu_vk_session *vk, struct zgpu_adapter_caps *caps)
{
    if (!zgpu_vk_core(vk, VK_API_VERSION_1_1))
        return ZGPU_PROBE_UNSUPPORTED;
    struct extension_features ext = {0};
    int status = discover_extensions(vk, &ext);
    if (status == ZGPU_PROBE_OK) {
        query_features(vk, ext, caps);
        query_limits(vk, caps);
    }
    return status;
}
#endif

int zgpu_port_query_caps(size_t adapter_index, struct zgpu_adapter_caps *caps_out)
{
    if (!caps_out)
        return ZGPU_PROBE_INVALID;
    *caps_out = (struct zgpu_adapter_caps){0};
#if defined(ZGPU_NATIVE_VULKAN)
    struct zgpu_vk_session vk = {0};
    int status = zgpu_vk_session_open(&vk, adapter_index, VK_API_VERSION_1_3);
    if (status == ZGPU_PROBE_OK)
        status = query_caps(&vk, caps_out);
    zgpu_vk_session_close(&vk);
    return status;
#else
    (void)adapter_index;
    return ZGPU_PROBE_UNAVAILABLE;
#endif
}

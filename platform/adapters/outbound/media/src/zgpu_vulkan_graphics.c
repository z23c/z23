/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Qualify a live headless Vulkan graphics device against a CPU reference.
 */
#include "zgpu_vulkan_graphics.h"

#ifdef ZGPU_NATIVE_VULKAN
#include "platform/clock.h"

#include <string.h>

static bool load_device_functions(const struct zgpu_vk_session *vk, struct zgpu_vk_graphics *g)
{
#define LOAD(name) g->name = (PFN_vk##name)vk->GetDeviceProcAddr(g->device, "vk" #name);
#define MISSING(name) || !g->name
    ZGPU_GRAPHICS_FUNCTIONS(LOAD)
    if (false ZGPU_GRAPHICS_FUNCTIONS(MISSING))
        return false;
    if (g->dynamic) {
        ZGPU_DYNAMIC_FUNCTIONS(LOAD)
        if (false ZGPU_DYNAMIC_FUNCTIONS(MISSING))
            return false;
    } else {
        ZGPU_CLASSIC_FUNCTIONS(LOAD)
        if (false ZGPU_CLASSIC_FUNCTIONS(MISSING))
            return false;
    }
    if (g->timestamp_bits) {
        ZGPU_TIMING_FUNCTIONS(LOAD)
        if (false ZGPU_TIMING_FUNCTIONS(MISSING))
            return false;
    }
#undef MISSING
#undef LOAD
    return true;
}

static bool open_device(const struct zgpu_vk_session *vk, struct zgpu_vk_graphics *g)
{
    const float priority = 1.0f;
    const VkDeviceQueueCreateInfo queue = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = g->family,
        .queueCount = 1, .pQueuePriorities = &priority
    };
    VkPhysicalDeviceDynamicRenderingFeatures dynamic = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES, .dynamicRendering = 1
    };
    const VkDeviceCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .pNext = g->dynamic ? &dynamic : NULL,
        .queueCreateInfoCount = 1, .pQueueCreateInfos = &queue
    };
    if (vk->CreateDevice(vk->physical, &info, NULL, &g->device) != VK_SUCCESS)
        return false;
    if (!load_device_functions(vk, g))
        return false;
    g->GetDeviceQueue(g->device, g->family, 0, &g->queue);
    return true;
}

static void close_device(struct zgpu_vk_session *vk, const struct zgpu_vk_graphics *g)
{
    if (!g->device)
        return;
    if (g->submission_pending) {
        /* Neither wait established completion. Keep in-flight objects and
         * their parent loader resident, as in the compute qualification. */
        vk->instance = NULL;
        vk->library = NULL;
        return;
    }
    if (g->fence) g->DestroyFence(g->device, g->fence, NULL);
    if (g->pool) g->DestroyCommandPool(g->device, g->pool, NULL);
    if (g->queries) g->DestroyQueryPool(g->device, g->queries, NULL);
    zgpu_vk_destroy_pipeline(g);
    zgpu_vk_destroy_targets(g);
    vk->DestroyDevice(g->device, NULL);
}

static bool timestamp_ns(const struct zgpu_vk_graphics *g, uint64_t *ns)
{
    if (!g->queries)
        return true;
    uint64_t ticks[2];
    if (g->GetQueryPoolResults(g->device, g->queries, 0, 2, sizeof(ticks), ticks,
            sizeof(*ticks), VK_QUERY_RESULT_64_BIT) != VK_SUCCESS)
        return false;
    uint64_t elapsed = ticks[1] - ticks[0];
    if (g->timestamp_bits < 64)
        elapsed &= (UINT64_C(1) << g->timestamp_bits) - 1;
    double duration = (double)elapsed * (double)g->timestamp_period;
    if (!(duration >= 0.0 && duration < 0x1p64))
        return false;
    *ns = (uint64_t)duration;
    return true;
}

static bool submit_and_wait(struct zgpu_vk_graphics *g)
{
    const VkSubmitInfo submit = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &g->cmd
    };
    VkResult submitted = g->QueueSubmit(g->queue, 1, &submit, g->fence);
    if (submitted != VK_SUCCESS && submitted != VK_ERROR_DEVICE_LOST)
        return false;
    VkResult result = g->WaitForFences(g->device, 1, &g->fence, 1, UINT64_MAX);
    if (result != VK_SUCCESS && result != VK_ERROR_DEVICE_LOST) {
        VkResult idle = g->QueueWaitIdle(g->queue);
        g->submission_pending = idle != VK_SUCCESS && idle != VK_ERROR_DEVICE_LOST;
    }
    return submitted == VK_SUCCESS && result == VK_SUCCESS;
}

static int execute(struct zgpu_vk_graphics *g, uint8_t *rgba, size_t bytes,
    uint64_t *host_us, uint64_t *gpu_ns)
{
    const VkFenceCreateInfo fence = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
    if (g->CreateFence(g->device, &fence, NULL, &g->fence) != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;
    int64_t start = clock_now_monotonic_ns();
    if (!submit_and_wait(g))
        return ZGPU_PROBE_ERROR;
    int64_t end = clock_now_monotonic_ns();
    if (start <= 0 || end < start || !zgpu_vk_invalidate_readback(g))
        return ZGPU_PROBE_ERROR;
    if (!zgpu_vk_pixels_match(g))
        return ZGPU_PROBE_MISMATCH;
    if (!timestamp_ns(g, gpu_ns))
        return ZGPU_PROBE_ERROR;
    memcpy(rgba, g->readback.mapped, bytes);
    *host_us = (uint64_t)(end - start) / 1000;
    return ZGPU_PROBE_OK;
}

static bool attachment_supported(const struct zgpu_vk_session *vk, VkExtent2D extent,
    VkFormat format, VkImageUsageFlags usage)
{
    VkImageFormatProperties props;
    return vk->GetPhysicalDeviceImageFormatProperties(vk->physical, format, VK_IMAGE_TYPE_2D,
               VK_IMAGE_TILING_OPTIMAL, usage, 0, &props) == VK_SUCCESS &&
        extent.width <= props.maxExtent.width && extent.height <= props.maxExtent.height &&
        (props.sampleCounts & VK_SAMPLE_COUNT_1_BIT);
}

static VkFormat choose_depth_format(const struct zgpu_vk_session *vk, VkExtent2D extent)
{
    static const VkFormat formats[] = {VK_FORMAT_D32_SFLOAT, VK_FORMAT_X8_D24_UNORM_PACK32};
    for (size_t i = 0; i < sizeof(formats) / sizeof(*formats); ++i) {
        if (attachment_supported(vk, extent, formats[i], VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT))
            return formats[i];
    }
    return VK_FORMAT_UNDEFINED;
}

static VkViewport pixel_viewport(VkExtent2D extent)
{
    /* Even viewport lengths place the near face boundaries between samples.
     * A one-pixel target clips the two-pixel viewport via the scissor. */
    uint32_t x = extent.width >= 4, y = extent.height >= 4;
    uint32_t w = (extent.width - 2 * x) & ~UINT32_C(1);
    uint32_t h = (extent.height - 2 * y) & ~UINT32_C(1);
    return (VkViewport){(float)x, (float)y, w ? (float)w : 2.0f, h ? (float)h : 2.0f, 0, 1};
}

static int render(const struct zgpu_vk_session *vk, struct zgpu_vk_graphics *g,
    uint8_t *rgba, size_t bytes, uint64_t *host_us, uint64_t *gpu_ns)
{
    g->family = zgpu_vk_graphics_family(vk);
    if (!zgpu_vk_core(vk, VK_API_VERSION_1_1) || g->family == UINT32_MAX)
        return ZGPU_PROBE_UNSUPPORTED;
    const VkPhysicalDeviceLimits *limits = &vk->properties.limits;
    if (g->extent.width > limits->maxFramebufferWidth || g->extent.height > limits->maxFramebufferHeight ||
        g->viewport.width > (float)limits->maxViewportDimensions[0] ||
        g->viewport.height > (float)limits->maxViewportDimensions[1])
        return ZGPU_PROBE_UNSUPPORTED;
    g->depth_format = choose_depth_format(vk, g->extent);
    if (g->depth_format == VK_FORMAT_UNDEFINED ||
        !attachment_supported(vk, g->extent, ZGPU_COLOR_FORMAT, ZGPU_COLOR_USAGE))
        return ZGPU_PROBE_UNSUPPORTED;

    g->dynamic = zgpu_vk_dynamic_rendering(vk);
    g->timestamp_period = limits->timestampPeriod;
    if (g->timestamp_period > 0)
        g->timestamp_bits = vk->families[g->family].timestampValidBits;
    if (!open_device(vk, g) || !zgpu_vk_create_targets(g, vk, bytes) ||
        !zgpu_vk_create_pipeline(g) || !zgpu_vk_record_graphics(g))
        return ZGPU_PROBE_ERROR;
    return execute(g, rgba, bytes, host_us, gpu_ns);
}

int zgpu_vk_qualify_graphics(size_t index, VkExtent2D extent, uint8_t *rgba, size_t bytes,
    uint64_t *host_us, uint64_t *gpu_ns, uint32_t api_ceiling)
{
    struct zgpu_vk_session vk = {0};
    struct zgpu_vk_graphics g = {.extent = extent, .viewport = pixel_viewport(extent)};
    int status = zgpu_vk_session_open(&vk, index, api_ceiling);
    if (status == ZGPU_PROBE_OK)
        status = render(&vk, &g, rgba, bytes, host_us, gpu_ns);
    close_device(&vk, &g);
    zgpu_vk_session_close(&vk);
    return status;
}
#endif

int zgpu_port_qualify_graphics(size_t adapter_index, uint32_t width, uint32_t height,
    uint8_t *rgba_out, size_t rgba_cap, uint64_t *host_us_out, uint64_t *gpu_ns_out)
{
    if (host_us_out) *host_us_out = 0;
    if (gpu_ns_out) *gpu_ns_out = 0;
    if (!rgba_out || !host_us_out || !gpu_ns_out || host_us_out == gpu_ns_out ||
        !width || !height || rgba_cap / 4 / width < height)
        return ZGPU_PROBE_INVALID;
#ifdef ZGPU_NATIVE_VULKAN
    return zgpu_vk_qualify_graphics(adapter_index, (VkExtent2D){width, height}, rgba_out,
        (size_t)width * height * 4, host_us_out, gpu_ns_out, VK_API_VERSION_1_3);
#else
    (void)adapter_index;
    return ZGPU_PROBE_UNAVAILABLE;
#endif
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkpresent/zvkpresent.h"

struct surface_caps {
    uint32_t min_images, max_images;
    struct zvp_extent current, min, max;
    uint32_t layers, transforms, transform, alpha, usage;
};
struct swapchain_info {
    VkStructureType type;
    const void *next;
    VkFlags flags;
    uint64_t surface;
    uint32_t count;
    int32_t format, colorspace;
    struct zvp_extent extent;
    uint32_t layers, usage;
    int32_t sharing;
    uint32_t family_count;
    const uint32_t *families;
    uint32_t transform, alpha;
    int32_t mode;
    VkBool32 clipped;
    uint64_t old;
};
struct image_view_info {
    VkStructureType type;
    const void *next;
    VkFlags flags;
    VkImage image;
    int32_t view_type, format;
    int32_t components[4];
    struct VkImageSubresourceRange range;
};
struct present_fence_info {
    VkStructureType type;
    const void *next;
    uint32_t count;
    const VkFence *fences;
};
struct present_info {
    VkStructureType type;
    const void *next;
    uint32_t wait_count;
    const VkSemaphore *waits;
    uint32_t count;
    const uint64_t *chains;
    const uint32_t *indices;
    VkResult *results;
};

enum {
    SWAPCHAIN_CREATE = 1000001000, PRESENT_INFO = 1000001001, IMAGE_VIEW_CREATE = 15,
    SWAPCHAIN_PRESENT_FENCE_INFO = 1000275001, SURFACE_LOST = -1000000000,
    IMAGE_COLOR_ATTACHMENT = 0x10, VIEW_2D = 1
};

typedef VkResult (ZVK_CALL *surface_support_fn)(VkPhysicalDevice, uint32_t, uint64_t, VkBool32 *);
typedef VkResult (ZVK_CALL *caps_fn)(VkPhysicalDevice, uint64_t, struct surface_caps *);
typedef VkResult (ZVK_CALL *formats_fn)(VkPhysicalDevice, uint64_t, uint32_t *, struct zvp_format *);
typedef VkResult (ZVK_CALL *modes_fn)(VkPhysicalDevice, uint64_t, uint32_t *, int32_t *);
typedef VkResult (ZVK_CALL *create_fn)(VkDevice, const struct swapchain_info *, const void *,
                                      uint64_t *);
typedef void (ZVK_CALL *destroy_fn)(VkDevice, uint64_t, const void *);
typedef VkResult (ZVK_CALL *images_fn)(VkDevice, uint64_t, uint32_t *, VkImage *);
typedef VkResult (ZVK_CALL *view_fn)(VkDevice, const struct image_view_info *, const void *,
                                    uint64_t *);
typedef VkResult (ZVK_CALL *acquire_fn)(VkDevice, uint64_t, uint64_t, VkSemaphore, VkFence,
                                       uint32_t *);
typedef VkResult (ZVK_CALL *present_fn)(VkQueue, const struct present_info *);
typedef VkResult (ZVK_CALL *idle_fn)(VkQueue);

static VkResult surface_capabilities(void *context, struct zvp_surface_caps *out)
{
    struct zvp_native *n = context;
    struct surface_caps caps;
    VkResult result = ((caps_fn)n->caps)(n->physical, n->surface, &caps);
    if (result != VK_SUCCESS) return result;
    if (!(caps.usage & IMAGE_COLOR_ATTACHMENT)) return VK_ERROR_FEATURE_NOT_PRESENT;
    *out = (struct zvp_surface_caps){
        .current = caps.current, .min = caps.min, .max = caps.max,
        .min_images = caps.min_images, .max_images = caps.max_images,
        .transform = caps.transform, .alpha = caps.alpha
    };
    return VK_SUCCESS;
}

static VkResult surface_formats(void *context, uint32_t *count, struct zvp_format *formats)
{
    struct zvp_native *n = context;
    return ((formats_fn)n->formats)(n->physical, n->surface, count, formats);
}

static VkResult surface_modes(void *context, uint32_t *count, int32_t *modes)
{
    struct zvp_native *n = context;
    return ((modes_fn)n->modes)(n->physical, n->surface, count, modes);
}

static VkResult create_swapchain(void *context, const struct zvp_swapchain_desc *d, uint64_t *out)
{
    struct zvp_native *n = context;
    struct swapchain_info info = {
        .type = SWAPCHAIN_CREATE, .surface = n->surface, .count = d->count,
        .format = d->format.format, .colorspace = d->format.colorspace,
        .extent = d->extent, .layers = 1, .usage = IMAGE_COLOR_ATTACHMENT,
        .transform = d->transform, .alpha = d->alpha, .mode = d->mode, .clipped = 1
    };
    return ((create_fn)n->create)(n->graphics.device, &info, NULL, out);
}

static void destroy_swapchain(void *context, uint64_t swapchain)
{
    struct zvp_native *n = context;
    for (size_t i = 0; i < ZVP_MAX_IMAGES; ++i) {
        if (n->present_fences[i])
            n->frames->vkDestroyFence(n->graphics.device, n->present_fences[i], NULL);
        n->present_fences[i] = 0;
        n->pending[i] = false;
    }
    ((destroy_fn)n->destroy)(n->graphics.device, swapchain, NULL);
}

static VkResult swapchain_images(void *context, uint64_t swapchain, uint32_t *count, VkImage *images)
{
    struct zvp_native *n = context;
    return ((images_fn)n->images)(n->graphics.device, swapchain, count, images);
}

static VkResult image_view(void *context, VkImage image, int32_t format, uint64_t *out)
{
    struct zvp_native *n = context;
    struct image_view_info info = {
        .type = IMAGE_VIEW_CREATE, .image = image, .view_type = VIEW_2D, .format = format,
        .range = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .levelCount = 1, .layerCount = 1}
    };
    return ((view_fn)n->view)(n->graphics.device, &info, NULL, out);
}

static void destroy_view(void *context, uint64_t view)
{
    struct zvp_native *n = context;
    ((destroy_fn)n->drop_view)(n->graphics.device, view, NULL);
}

static VkResult acquire_image(void *context, uint64_t swapchain, VkFence fence, uint32_t *index)
{
    struct zvp_native *n = context;
    return ((acquire_fn)n->acquire)(n->graphics.device, swapchain, UINT64_C(1000000000), 0,
                                    fence, index);
}

static VkResult wait_present(struct zvp_native *n, uint32_t index)
{
    if (!n->pending[index]) return VK_SUCCESS;
    VkResult result = n->frames->vkWaitForFences(n->graphics.device, 1,
        &n->present_fences[index], 1, UINT64_MAX);
    if (result == VK_SUCCESS) n->pending[index] = false;
    return result;
}

static VkResult prepare_present(struct zvp_native *n, uint32_t index)
{
    VkFence *fence = &n->present_fences[index];
    if (!*fence) {
        const struct VkFenceCreateInfo info = {.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};
        return n->frames->vkCreateFence(n->graphics.device, &info, NULL, fence);
    }
    VkResult result = wait_present(n, index);
    if (result != VK_SUCCESS) return result;
    return n->frames->vkResetFences(n->graphics.device, 1, fence);
}

static VkResult present_image(void *context, uint64_t chain, uint32_t index, VkSemaphore wait)
{
    struct zvp_native *n = context;
    if (index >= ZVP_MAX_IMAGES) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult result = prepare_present(n, index);
    if (result != VK_SUCCESS) return result;
    struct present_fence_info fence = {
        .type = SWAPCHAIN_PRESENT_FENCE_INFO, .count = 1, .fences = &n->present_fences[index]
    };
    struct present_info info = {
        .type = PRESENT_INFO, .next = &fence, .wait_count = 1, .waits = &wait,
        .count = 1, .chains = &chain, .indices = &index
    };
    result = ((present_fn)n->present)(n->queue, &info);
    n->pending[index] = result == VK_SUCCESS || result == ZVP_SUBOPTIMAL;
    return result;
}

static VkResult queue_idle(void *context)
{
    struct zvp_native *n = context;
    for (uint32_t i = 0; i < ZVP_MAX_IMAGES; ++i) {
        VkResult result = wait_present(n, i);
        if (result != VK_SUCCESS) return result;
    }
    return ((idle_fn)n->idle)(n->queue);
}

static bool load_wsi(struct zvp_native *n, const struct zvk_dispatch *vk, VkInstance instance)
{
    const struct {
        PFN_vkVoidFunction *slot;
        const char *name;
        bool instance_scope;
    } names[] = {
        {&n->caps, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR", true},
        {&n->formats, "vkGetPhysicalDeviceSurfaceFormatsKHR", true},
        {&n->modes, "vkGetPhysicalDeviceSurfacePresentModesKHR", true},
        {&n->create, "vkCreateSwapchainKHR", false}, {&n->destroy, "vkDestroySwapchainKHR", false},
        {&n->images, "vkGetSwapchainImagesKHR", false},
        {&n->view, "vkCreateImageView", false}, {&n->drop_view, "vkDestroyImageView", false},
        {&n->acquire, "vkAcquireNextImageKHR", false}, {&n->present, "vkQueuePresentKHR", false},
        {&n->idle, "vkQueueWaitIdle", false}
    };
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i) {
        *names[i].slot = names[i].instance_scope
            ? vk->vkGetInstanceProcAddr(instance, names[i].name)
            : vk->vkGetDeviceProcAddr(n->graphics.device, names[i].name);
        if (!*names[i].slot) return false;
    }
    return true;
}

static bool valid_loader(const struct zvk_dispatch *vk)
{
    return vk->vkGetInstanceProcAddr && vk->vkGetDeviceProcAddr && vk->vkCreateFence &&
           vk->vkDestroyFence && vk->vkWaitForFences && vk->vkResetFences;
}

static enum zvp_status check_surface(const struct zvk_dispatch *vk, VkInstance instance,
                                      VkPhysicalDevice physical, uint32_t family, uint64_t surface)
{
    surface_support_fn support = (surface_support_fn)vk->vkGetInstanceProcAddr(
        instance, "vkGetPhysicalDeviceSurfaceSupportKHR");
    if (!support) return ZVP_UNSUPPORTED;
    VkBool32 supported = 0;
    VkResult result = support(physical, family, surface, &supported);
    if (result == VK_ERROR_DEVICE_LOST) return ZVP_DEVICE_LOST;
    if (result != VK_SUCCESS) return ZVP_DRIVER_ERROR;
    return supported ? ZVP_OK : ZVP_UNSUPPORTED;
}

enum zvp_status zvp_native_load(struct zvp_native *n, const struct zvk_loader *loader,
                                 VkInstance instance, VkPhysicalDevice physical, VkDevice device,
                                 VkQueue queue, uint32_t family, uint64_t surface)
{
    if (!n || !loader || !instance || !physical || !device || !queue || !surface ||
        family == VK_QUEUE_FAMILY_IGNORED) return ZVP_INVALID;
    *n = (struct zvp_native){0};
    const struct zvk_dispatch *vk = &loader->dispatch;
    if (!valid_loader(vk)) return ZVP_UNSUPPORTED;
    enum zvp_status status = check_surface(vk, instance, physical, family, surface);
    if (status != ZVP_OK) return status;
    struct zvp_native loaded = {.physical = physical, .queue = queue, .surface = surface, .frames = vk};
    if (!zvp_graphics_load(&loaded.graphics, vk->vkGetDeviceProcAddr, device) ||
        !load_wsi(&loaded, vk, instance)) return ZVP_UNSUPPORTED;
    loaded.dispatch = (struct zvp_dispatch){
        .caps = surface_capabilities, .formats = surface_formats, .modes = surface_modes,
        .create = create_swapchain, .destroy = destroy_swapchain, .images = swapchain_images,
        .view = image_view, .drop_view = destroy_view, .acquire = acquire_image,
        .present = present_image, .idle = queue_idle, .graphics = zvp_native_graphics
    };
    *n = loaded;
    return ZVP_OK;
}

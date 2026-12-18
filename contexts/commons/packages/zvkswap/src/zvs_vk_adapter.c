/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvs_vk_internal.h"

typedef struct {
    uint32_t type;
    const void *next;
    uint32_t flags;
    vk_handle surface;
    uint32_t min_images;
    zvs_format format;
    zvs_extent extent;
    uint32_t layers, usage, sharing, family_count;
    const uint32_t *families;
    uint32_t transform, alpha;
    int32_t mode;
    uint32_t clipped;
    vk_handle old;
} vk_swapchain_info;

typedef struct {
    uint32_t type;
    const void *next;
    uint32_t count;
    const vk_handle *fences;
} vk_present_fence;

typedef struct {
    uint32_t type;
    const void *next;
    uint32_t wait_count;
    const vk_handle *wait;
    uint32_t count;
    const vk_handle *chains;
    const uint32_t *indices;
    zvs_result *results;
} vk_present_info;

VK_FN(vk_support, zvs_result, void *, uint32_t, vk_handle, uint32_t *);
VK_FN(vk_caps, zvs_result, void *, vk_handle, zvs_caps *);
VK_FN(vk_formats, zvs_result, void *, vk_handle, uint32_t *, zvs_format *);
VK_FN(vk_modes, zvs_result, void *, vk_handle, uint32_t *, int32_t *);
VK_FN(vk_create_chain, zvs_result, void *, const vk_swapchain_info *, const void *, vk_handle *);
VK_FN(vk_images, zvs_result, void *, vk_handle, uint32_t *, vk_handle *);
VK_FN(vk_acquire, zvs_result, void *, vk_handle, uint64_t, vk_handle, vk_handle, uint32_t *);
VK_FN(vk_present, zvs_result, void *, const vk_present_info *);

enum {
    SUPPORT, CAPS, FORMATS, MODES, CREATE, DESTROY, IMAGES, ACQUIRE, PRESENT, SUBMIT,
    CREATE_SEM, DESTROY_SEM, CREATE_FENCE, DESTROY_FENCE, WAIT, RESET, IDLE, DISPATCH_COUNT,
};
static_assert(DISPATCH_COUNT <= sizeof(((zvs_vk_adapter *)0)->dispatch) / sizeof(zvs_proc));
#define VK(adapter, type, symbol) ((type)(adapter)->dispatch[(symbol)])

static bool valid_config(zvs_vk_config c)
{
    return c.instance && c.physical && c.device && c.graphics_queue && c.present_queue &&
        c.surface && c.timeout_ns != UINT64_MAX;
}

static zvs_result load_dispatch(zvs_vk_adapter *a, const zvs_loader *loader)
{
    static const char *const names[DISPATCH_COUNT] = {
        "vkGetPhysicalDeviceSurfaceSupportKHR", "vkGetPhysicalDeviceSurfaceCapabilitiesKHR",
        "vkGetPhysicalDeviceSurfaceFormatsKHR", "vkGetPhysicalDeviceSurfacePresentModesKHR",
        "vkCreateSwapchainKHR", "vkDestroySwapchainKHR", "vkGetSwapchainImagesKHR",
        "vkAcquireNextImageKHR", "vkQueuePresentKHR", "vkQueueSubmit",
        "vkCreateSemaphore", "vkDestroySemaphore", "vkCreateFence", "vkDestroyFence",
        "vkWaitForFences", "vkResetFences", "vkDeviceWaitIdle",
    };
    zvs_vk_config c = a->config;
    zvs_resolver device_proc = (zvs_resolver)loader->instance_proc(c.instance, "vkGetDeviceProcAddr");
    if (!device_proc) return ZVS_UNSUPPORTED;
    for (unsigned i = 0; i < DISPATCH_COUNT; ++i) {
        a->dispatch[i] = i < CREATE ? loader->instance_proc(c.instance, names[i]) :
                                    device_proc(c.device, names[i]);
        if (!a->dispatch[i]) return ZVS_UNSUPPORTED;
    }
    uint32_t supported = 0;
    zvs_result result = VK(a, vk_support, SUPPORT)(c.physical, c.present_family,
                                                  vk_in(c.surface), &supported);
    if (result != ZVS_SUCCESS) return result;
    return supported ? ZVS_SUCCESS : ZVS_UNSUPPORTED;
}

zvs_result zvs_vk_bind(zvs_vk_adapter *adapter, const zvs_loader *loader, zvs_vk_config config)
{
    if (!adapter || !loader || !loader->instance_proc || !valid_config(config)) return ZVS_INVALID;
    zvs_vk_adapter candidate = {.config = config};
    if (!candidate.config.image_usage) candidate.config.image_usage = 0x10u;
    zvs_result result = load_dispatch(&candidate, loader);
    if (result == ZVS_SUCCESS) *adapter = candidate;
    return result;
}

static zvs_result query_choices(zvs_vk_adapter *a, zvs_preferences prefs, zvs_chain *chain)
{
    zvs_format formats[128];
    int32_t modes[32];
    uint32_t nf = sizeof(formats) / sizeof(*formats), nm = sizeof(modes) / sizeof(*modes);
    void *physical = a->config.physical;
    vk_handle surface = vk_in(a->config.surface);
    zvs_result result = VK(a, vk_formats, FORMATS)(physical, surface, &nf, formats);
    if (result != ZVS_SUCCESS) return result == ZVS_INCOMPLETE ? ZVS_CAPACITY : result;
    result = VK(a, vk_modes, MODES)(physical, surface, &nm, modes);
    if (result != ZVS_SUCCESS) return result == ZVS_INCOMPLETE ? ZVS_CAPACITY : result;
    if (!nf || !nm) return ZVS_UNSUPPORTED;
    chain->format = zvs_choose_surface_format(formats, nf, prefs.hdr);
    chain->present_mode = zvs_choose_present_mode(modes, nm, prefs);
    return ZVS_SUCCESS;
}

static zvs_result get_images(zvs_vk_adapter *a, vk_handle handle, zvs_chain *chain)
{
    vk_handle images[ZVS_MAX_IMAGES];
    chain->count = ZVS_MAX_IMAGES;
    zvs_result result = VK(a, vk_images, IMAGES)(a->config.device, handle, &chain->count, images);
    if (result != ZVS_SUCCESS) return result == ZVS_INCOMPLETE ? ZVS_CAPACITY : result;
    for (uint32_t i = 0; i < chain->count; ++i) chain->images[i] = vk_out(images[i]);
    return ZVS_SUCCESS;
}

static zvs_result create_chain(void *context, zvs_extent size, zvs_preferences prefs,
                               zvs_handle old, bool *handed_off, zvs_chain *chain)
{
    zvs_vk_adapter *a = context;
    zvs_vk_config c = a->config;
    zvs_caps caps;
    zvs_result result = VK(a, vk_caps, CAPS)(c.physical, vk_in(c.surface), &caps);
    if (result != ZVS_SUCCESS) return result;
    chain->extent = zvs_choose_extent(caps, size);
    if (!chain->extent.width || !chain->extent.height) return ZVS_SUSPENDED;
    if ((caps.usage & c.image_usage) != c.image_usage || !caps.alpha) return ZVS_UNSUPPORTED;
    uint32_t count = zvs_choose_image_count(caps);
    if (count > ZVS_MAX_IMAGES) return ZVS_CAPACITY;
    result = query_choices(a, prefs, chain);
    if (result != ZVS_SUCCESS) return result;
    bool shared = c.graphics_family != c.present_family;
    uint32_t families[] = {c.graphics_family, c.present_family};
    vk_swapchain_info info = {
        .type = VK_SWAPCHAIN, .surface = vk_in(c.surface), .min_images = count,
        .format = chain->format, .extent = chain->extent, .layers = 1, .usage = c.image_usage,
        .sharing = shared, .family_count = shared ? 2u : 0u, .families = shared ? families : NULL,
        .transform = caps.transform, .alpha = caps.alpha & (0u - caps.alpha),
        .mode = chain->present_mode, .clipped = 1, .old = vk_in(old),
    };
    vk_handle created = 0;
    *handed_off = old != 0;
    result = VK(a, vk_create_chain, CREATE)(c.device, &info, NULL, &created);
    if (result != ZVS_SUCCESS) return result;
    chain->chain = vk_out(created);
    return get_images(a, created, chain);
}

static zvs_result make_sync(zvs_vk_adapter *a, unsigned fn, uint32_t type, zvs_handle *out)
{
    vk_handle native = 0;
    zvs_result result = VK(a, vk_create_sync, fn)(a->config.device, &(vk_info){.type = type},
                                                  NULL, &native);
    if (result == ZVS_SUCCESS) *out = vk_out(native);
    return result;
}

static zvs_result create_sem(void *context, zvs_handle *out)
{
    return make_sync(context, CREATE_SEM, VK_SEMAPHORE, out);
}

static zvs_result create_fence(void *context, zvs_handle *out)
{
    return make_sync(context, CREATE_FENCE, VK_FENCE, out);
}

static void destroy_sem(void *context, zvs_handle handle)
{
    zvs_vk_adapter *a = context;
    VK(a, vk_destroy_handle, DESTROY_SEM)(a->config.device, vk_in(handle), NULL);
}

static void destroy_fence(void *context, zvs_handle handle)
{
    zvs_vk_adapter *a = context;
    VK(a, vk_destroy_handle, DESTROY_FENCE)(a->config.device, vk_in(handle), NULL);
}

static void destroy_chain(void *context, zvs_handle handle)
{
    zvs_vk_adapter *a = context;
    if (a->acquire_fence) destroy_fence(a, a->acquire_fence);
    a->acquire_fence = 0;
    a->acquire_pending = false;
    for (unsigned i = 0; i < ZVS_MAX_IMAGES; ++i) {
        if (a->present_fences[i]) destroy_fence(a, a->present_fences[i]);
        a->present_fences[i] = 0;
        a->present_pending[i] = false;
    }
    VK(a, vk_destroy_handle, DESTROY)(a->config.device, vk_in(handle), NULL);
}

static zvs_result wait_for(zvs_vk_adapter *a, zvs_handle handle, uint64_t timeout)
{
    vk_handle fence = vk_in(handle);
    return VK(a, vk_wait, WAIT)(a->config.device, 1, &fence, 1, timeout);
}

static zvs_result wait_fence(void *context, zvs_handle handle)
{
    zvs_vk_adapter *a = context;
    return wait_for(a, handle, a->config.timeout_ns);
}

static zvs_result drain(void *context)
{
    zvs_vk_adapter *a = context;
    zvs_result result = VK(a, vk_idle, IDLE)(a->config.device);
    if (result != ZVS_SUCCESS) return result;
    if (a->acquire_pending) {
        result = wait_for(a, a->acquire_fence, UINT64_MAX);
        if (result != ZVS_SUCCESS) return result;
    }
    for (unsigned i = 0; i < ZVS_MAX_IMAGES; ++i) {
        if (!a->present_pending[i]) continue;
        result = wait_for(a, a->present_fences[i], UINT64_MAX);
        if (result != ZVS_SUCCESS) return result;
    }
    return ZVS_SUCCESS;
}

static zvs_result recycle_fence(zvs_vk_adapter *a, zvs_handle *handle, bool *pending)
{
    if (!*handle) return create_fence(a, handle);
    if (!*pending) return ZVS_SUCCESS;
    zvs_result result = wait_fence(a, *handle);
    if (result != ZVS_SUCCESS) return result;
    vk_handle fence = vk_in(*handle);
    result = VK(a, vk_reset, RESET)(a->config.device, 1, &fence);
    if (result == ZVS_SUCCESS) *pending = false;
    return result;
}

static zvs_result acquire(void *context, zvs_handle chain, zvs_handle ready, uint32_t *index)
{
    zvs_vk_adapter *a = context;
    zvs_result result = recycle_fence(a, &a->acquire_fence, &a->acquire_pending);
    if (result != ZVS_SUCCESS) return result;
    result = VK(a, vk_acquire, ACQUIRE)(a->config.device, vk_in(chain), a->config.timeout_ns,
                                       vk_in(ready), vk_in(a->acquire_fence), index);
    a->acquire_pending = result == ZVS_SUCCESS || result == ZVS_SUBOPTIMAL;
    return result;
}

static zvs_result submit(void *context, void *command, zvs_handle ready,
                         zvs_handle done, zvs_handle fence)
{
    zvs_vk_adapter *a = context;
    if (!command) return ZVS_INVALID;
    vk_handle signal = vk_in(done), wait = vk_in(ready), completion = vk_in(fence);
    zvs_result result = VK(a, vk_reset, RESET)(a->config.device, 1, &completion);
    if (result != ZVS_SUCCESS) return result;
    uint32_t stage = 0x10000u; /* VK_PIPELINE_STAGE_ALL_COMMANDS_BIT */
    const vk_submit info = {VK_SUBMIT, NULL, 1, &wait, &stage, 1, &command, 1, &signal};
    return VK(a, vk_queue_submit, SUBMIT)(a->config.graphics_queue, 1, &info, completion);
}

static zvs_result present(void *context, zvs_handle chain, uint32_t index, zvs_handle done)
{
    zvs_vk_adapter *a = context;
    vk_handle wait = vk_in(done), native = vk_in(chain), fence = 0;
    vk_present_fence extension = {VK_PRESENT_FENCE, NULL, 1, &fence};
    vk_present_info info = {VK_PRESENT, NULL, 1, &wait, 1, &native, &index, NULL};
    if (a->config.present_fences) {
        zvs_result result = recycle_fence(a, &a->present_fences[index], &a->present_pending[index]);
        /* This submission already signaled done. Force retirement if a timed wait fails. */
        if (result == ZVS_TIMEOUT || result == ZVS_NOT_READY) return ZVS_OUT_OF_DATE;
        if (result != ZVS_SUCCESS) return result;
        fence = vk_in(a->present_fences[index]);
        info.next = &extension;
    }
    zvs_result result = VK(a, vk_present, PRESENT)(a->config.present_queue, &info);
    if (info.next) a->present_pending[index] = result == ZVS_SUCCESS || result == ZVS_SUBOPTIMAL;
    return result;
}

const zvs_backend *zvs_vk_backend(void)
{
    static const zvs_backend ops = {
        create_chain, destroy_chain, create_sem, destroy_sem, create_fence, destroy_fence,
        wait_fence, drain, acquire, submit, present,
    };
    return &ops;
}

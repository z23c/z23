/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvs_vk_internal.h"

#include <string.h>

enum { EXTENSIONS_MAX = 256, DEVICES_MAX = 32, FAMILIES_MAX = 64 };

typedef struct {
    uint32_t type;
    const void *next;
    const char *app;
    uint32_t app_version;
    const char *engine;
    uint32_t engine_version, api;
} vk_app_info;
typedef struct {
    uint32_t type;
    const void *next;
    uint32_t flags;
    const vk_app_info *app;
    uint32_t layer_count;
    const char *const *layers;
    uint32_t extension_count;
    const char *const *extensions;
} vk_instance_info;
typedef struct {
    uint32_t type;
    const void *next;
    uint32_t flags, family, count;
    const float *priorities;
} vk_queue_info;
typedef struct {
    uint32_t type;
    const void *next;
    uint32_t flags, queue_count;
    const vk_queue_info *queues;
    uint32_t layer_count;
    const char *const *layers;
    uint32_t extension_count;
    const char *const *extensions;
    const void *features;
} vk_device_info;
typedef struct { uint32_t flags, count, timestamp_bits, granularity[3]; } vk_family;
typedef struct { uint32_t type; const void *next; uint32_t flags, family; } vk_pool_info;
typedef struct {
    uint32_t type;
    const void *next;
    vk_handle pool;
    int32_t level;
    uint32_t count;
} vk_alloc_info;
typedef struct {
    uint32_t type;
    const void *next;
    uint32_t flags;
    const void *inheritance;
} vk_begin_info;

VK_FN(vk_instance_extensions, zvs_result, const char *, uint32_t *, vk_extension *);
VK_FN(vk_device_extensions, zvs_result, void *, const char *, uint32_t *, vk_extension *);
VK_FN(vk_version, zvs_result, uint32_t *);
VK_FN(vk_make_instance, zvs_result, const vk_instance_info *, const void *, void **);
VK_FN(vk_destroy, void, void *, const void *);
VK_FN(vk_devices, zvs_result, void *, uint32_t *, void **);
VK_FN(vk_families, void, void *, uint32_t *, vk_family *);
VK_FN(vk_make_device, zvs_result, void *, const vk_device_info *, const void *, void **);
VK_FN(vk_queue, void, void *, uint32_t, uint32_t, void **);
VK_FN(vk_make_pool, zvs_result, void *, const vk_pool_info *, const void *, vk_handle *);
VK_FN(vk_alloc, zvs_result, void *, const vk_alloc_info *, void **);
VK_FN(vk_begin, zvs_result, void *, const vk_begin_info *);
VK_FN(vk_end, zvs_result, void *);

typedef struct {
    vk_destroy destroy;
    vk_queue queue;
    vk_make_pool make_pool;
    vk_destroy_handle destroy_pool;
    vk_alloc allocate;
    vk_begin begin;
    vk_end end;
    vk_create_sync make_fence;
    vk_destroy_handle destroy_fence;
    vk_queue_submit submit;
    vk_wait wait;
    vk_idle idle;
} probe_dispatch;

static bool has_extension(const vk_extension *extensions, uint32_t count, const char *name)
{
    for (uint32_t i = 0; i < count; ++i)
        if (strcmp(extensions[i].name, name) == 0) return true;
    return false;
}

static zvs_result discover_wsi(zvs_resolver resolve, zvs_probe *report)
{
    static const char *const names[] = {
        "VK_KHR_surface", "VK_KHR_xlib_surface", "VK_KHR_wayland_surface",
        "VK_KHR_win32_surface", "VK_EXT_headless_surface", "VK_EXT_metal_surface",
        "VK_KHR_portability_enumeration", "VK_EXT_swapchain_colorspace",
    };
    vk_instance_extensions list =
        (vk_instance_extensions)resolve(NULL, "vkEnumerateInstanceExtensionProperties");
    if (!list) return ZVS_UNSUPPORTED;
    vk_extension extensions[EXTENSIONS_MAX];
    uint32_t count = EXTENSIONS_MAX;
    zvs_result result = list(NULL, &count, extensions);
    if (result != ZVS_SUCCESS) return result == ZVS_INCOMPLETE ? ZVS_CAPACITY : result;
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); ++i)
        if (has_extension(extensions, count, names[i])) report->extensions |= 1u << i;
    return ZVS_SUCCESS;
}

static zvs_result make_instance(zvs_resolver resolve, zvs_probe *report, void **instance)
{
    vk_version version = (vk_version)resolve(NULL, "vkEnumerateInstanceVersion");
    vk_make_instance create = (vk_make_instance)resolve(NULL, "vkCreateInstance");
    if (!create) return ZVS_UNSUPPORTED;
    report->api_version = 1u << 22;
    zvs_result result = version ? version(&report->api_version) : ZVS_SUCCESS;
    if (result != ZVS_SUCCESS) return result;
    bool portability = (report->extensions & ZVS_WSI_PORTABILITY) != 0;
    const char *extension = "VK_KHR_portability_enumeration";
    uint32_t api = report->api_version >= VK_API_1_3 ? VK_API_1_3 : report->api_version;
    vk_app_info app = {VK_APPLICATION, NULL, "zvkswap probe", 1, NULL, 0, api};
    vk_instance_info info = {
        .type = VK_INSTANCE, .flags = portability, .app = &app,
        .extension_count = portability, .extensions = portability ? &extension : NULL,
    };
    result = create(&info, NULL, instance);
    return result == VK_INCOMPATIBLE_DRIVER ? ZVS_NO_ICD : result;
}

static zvs_result find_family(vk_families list, void *physical, uint32_t *family)
{
    uint32_t count = 0;
    list(physical, &count, NULL);
    if (count > FAMILIES_MAX) return ZVS_CAPACITY;
    vk_family families[FAMILIES_MAX];
    list(physical, &count, families);
    for (uint32_t i = 0; i < count; ++i) {
        if (families[i].count && (families[i].flags & 7u)) {
            *family = i;
            return ZVS_SUCCESS;
        }
    }
    return ZVS_UNSUPPORTED;
}

static zvs_result make_device(zvs_resolver resolve, void *instance, void *physical,
                              uint32_t family, void **device)
{
    vk_make_device create = (vk_make_device)resolve(instance, "vkCreateDevice");
    vk_device_extensions list =
        (vk_device_extensions)resolve(instance, "vkEnumerateDeviceExtensionProperties");
    if (!list || !create) return ZVS_UNSUPPORTED;
    vk_extension extensions[EXTENSIONS_MAX];
    uint32_t count = EXTENSIONS_MAX;
    zvs_result result = list(physical, NULL, &count, extensions);
    if (result != ZVS_SUCCESS) return result == ZVS_INCOMPLETE ? ZVS_CAPACITY : result;
    const char *name = "VK_KHR_portability_subset";
    bool portability = has_extension(extensions, count, name);
    const float priority = 1.0f;
    vk_queue_info queue = {VK_DEVICE_QUEUE, NULL, 0, family, 1, &priority};
    vk_device_info info = {
        .type = VK_DEVICE, .queue_count = 1, .queues = &queue,
        .extension_count = portability, .extensions = portability ? &name : NULL,
    };
    return create(physical, &info, NULL, device);
}

static probe_dispatch load_device(zvs_resolver resolve, void *device)
{
    return (probe_dispatch){
        .destroy = (vk_destroy)resolve(device, "vkDestroyDevice"),
        .queue = (vk_queue)resolve(device, "vkGetDeviceQueue"),
        .make_pool = (vk_make_pool)resolve(device, "vkCreateCommandPool"),
        .destroy_pool = (vk_destroy_handle)resolve(device, "vkDestroyCommandPool"),
        .allocate = (vk_alloc)resolve(device, "vkAllocateCommandBuffers"),
        .begin = (vk_begin)resolve(device, "vkBeginCommandBuffer"),
        .end = (vk_end)resolve(device, "vkEndCommandBuffer"),
        .make_fence = (vk_create_sync)resolve(device, "vkCreateFence"),
        .destroy_fence = (vk_destroy_handle)resolve(device, "vkDestroyFence"),
        .submit = (vk_queue_submit)resolve(device, "vkQueueSubmit"),
        .wait = (vk_wait)resolve(device, "vkWaitForFences"),
        .idle = (vk_idle)resolve(device, "vkDeviceWaitIdle"),
    };
}

static bool probe_ready(probe_dispatch d)
{
    return d.destroy && d.queue && d.make_pool && d.destroy_pool && d.allocate && d.begin &&
        d.end && d.make_fence && d.destroy_fence && d.submit && d.wait && d.idle;
}

static zvs_result submit_command(probe_dispatch d, void *device, uint32_t family, void *command)
{
    void *queue = NULL;
    d.queue(device, family, 0, &queue);
    if (!queue) return ZVS_UNSUPPORTED;
    vk_handle fence = 0;
    zvs_result result = d.make_fence(device, &(vk_info){.type = VK_FENCE}, NULL, &fence);
    if (result != ZVS_SUCCESS) return result;
    vk_submit submit = {.type = VK_SUBMIT, .command_count = 1, .commands = &command};
    result = d.submit(queue, 1, &submit, fence);
    if (result == ZVS_SUCCESS) {
        result = d.wait(device, 1, &fence, 1, UINT64_C(5000000000));
        if (result != ZVS_SUCCESS) d.idle(device);
    }
    d.destroy_fence(device, fence, NULL);
    return result;
}

static zvs_result run_command(probe_dispatch d, void *device, uint32_t family)
{
    vk_handle pool = 0;
    vk_pool_info info = {.type = VK_POOL, .family = family};
    zvs_result result = d.make_pool(device, &info, NULL, &pool);
    if (result != ZVS_SUCCESS) return result;
    void *command = NULL;
    vk_alloc_info allocate = {.type = VK_ALLOC_COMMAND, .pool = pool, .count = 1};
    result = d.allocate(device, &allocate, &command);
    if (result == ZVS_SUCCESS) result = d.begin(command, &(vk_begin_info){.type = VK_BEGIN_COMMAND});
    if (result == ZVS_SUCCESS) result = d.end(command);
    if (result == ZVS_SUCCESS) result = submit_command(d, device, family, command);
    d.destroy_pool(device, pool, NULL);
    return result;
}

static zvs_result probe_device(zvs_resolver resolve, void *instance, void *physical)
{
    zvs_resolver device_proc = (zvs_resolver)resolve(instance, "vkGetDeviceProcAddr");
    vk_destroy fallback = (vk_destroy)resolve(instance, "vkDestroyDevice");
    vk_families list = (vk_families)resolve(instance, "vkGetPhysicalDeviceQueueFamilyProperties");
    if (!list || !device_proc || !fallback) return ZVS_UNSUPPORTED;
    uint32_t family = 0;
    zvs_result result = find_family(list, physical, &family);
    if (result != ZVS_SUCCESS) return result;
    void *device = NULL;
    result = make_device(resolve, instance, physical, family, &device);
    if (result != ZVS_SUCCESS) return result;
    probe_dispatch dispatch = load_device(device_proc, device);
    result = probe_ready(dispatch) ? run_command(dispatch, device, family) : ZVS_UNSUPPORTED;
    fallback(device, NULL);
    return result;
}

static zvs_result probe_devices(zvs_resolver resolve, void *instance, zvs_probe *report)
{
    vk_devices list = (vk_devices)resolve(instance, "vkEnumeratePhysicalDevices");
    if (!list) return ZVS_UNSUPPORTED;
    void *devices[DEVICES_MAX];
    uint32_t count = DEVICES_MAX;
    zvs_result result = list(instance, &count, devices);
    if (result != ZVS_SUCCESS) return result == ZVS_INCOMPLETE ? ZVS_CAPACITY : result;
    report->physical_devices = count;
    if (!count) return ZVS_NO_ICD;
    for (uint32_t i = 0; i < count; ++i) {
        result = probe_device(resolve, instance, devices[i]);
        if (result == ZVS_SUCCESS) {
            report->submitted = true;
            return ZVS_SUCCESS;
        }
    }
    return result;
}

zvs_result zvs_probe_runtime(zvs_resolver instance_proc, zvs_probe *report)
{
    if (!report) return ZVS_INVALID;
    *report = (zvs_probe){0};
    zvs_loader loader;
    zvs_result result = zvs_loader_open(&loader, instance_proc);
    if (result != ZVS_SUCCESS) return result;
    report->loader_found = true;
    zvs_resolver resolve = loader.instance_proc;
    void *instance = NULL;
    result = discover_wsi(resolve, report);
    if (result == ZVS_SUCCESS) result = make_instance(resolve, report, &instance);
    if (result == ZVS_SUCCESS) {
        vk_destroy destroy = (vk_destroy)resolve(instance, "vkDestroyInstance");
        if (destroy) {
            result = probe_devices(resolve, instance, report);
            destroy(instance, NULL);
        } else {
            result = ZVS_UNSUPPORTED;
        }
    }
    zvs_loader_close(&loader);
    return result;
}

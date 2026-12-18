/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvulkan/zvulkan.h"

#include <string.h>

static PFN_vkVoidFunction global_symbol(const struct zvk_loader *loader, const char *name)
{
    return loader->dispatch.vkGetInstanceProcAddr(NULL, name);
}

static bool load_globals(struct zvk_loader *loader, PFN_vkGetInstanceProcAddr get_proc)
{
    struct zvk_dispatch *dispatch = &loader->dispatch;
    dispatch->vkGetInstanceProcAddr = get_proc;
    dispatch->vkEnumerateInstanceVersion =
        (PFN_vkEnumerateInstanceVersion)global_symbol(loader, "vkEnumerateInstanceVersion");
    dispatch->vkCreateInstance = (PFN_vkCreateInstance)global_symbol(loader, "vkCreateInstance");
    return dispatch->vkCreateInstance != NULL;
}

enum zvk_status zvk_loader_open(struct zvk_loader *loader, PFN_vkGetInstanceProcAddr get_proc)
{
    if (!loader) return ZVK_ERR_INVALID;
    memset(loader, 0, sizeof(*loader));
    if (!get_proc) return ZVK_ERR_NO_LOADER;
    if (!load_globals(loader, get_proc)) {
        zvk_loader_close(loader);
        return ZVK_ERR_NO_LOADER;
    }
    return ZVK_OK;
}

enum zvk_status zvk_loader_bind_mock(struct zvk_loader *loader,
                                     const struct zvk_dispatch *dispatch)
{
    if (!loader) return ZVK_ERR_INVALID;
    memset(loader, 0, sizeof(*loader));
    if (!dispatch || !dispatch->vkCreateInstance) return ZVK_ERR_INVALID;
    loader->dispatch = *dispatch;
    loader->mock = true;
    return ZVK_OK;
}

void zvk_loader_close(struct zvk_loader *loader)
{
    if (!loader) return;
    memset(loader, 0, sizeof(*loader));
}

static enum zvk_status select_version(struct zvk_loader *loader)
{
    uint32_t version = 0;
    if (!loader->dispatch.vkEnumerateInstanceVersion) return ZVK_ERR_UNSUPPORTED;
    VkResult result = loader->dispatch.vkEnumerateInstanceVersion(&version);
    if (result != VK_SUCCESS) return zvk_status_from_vk(result);
    if (version < VK_API_VERSION_1_2) return ZVK_ERR_UNSUPPORTED;
    loader->api_version = version >= VK_API_VERSION_1_3 ? VK_API_VERSION_1_3 : VK_API_VERSION_1_2;
    return ZVK_OK;
}

#define ZVK_INSTANCE_SYMBOL(name) \
    dispatch->name = (PFN_##name)dispatch->vkGetInstanceProcAddr(instance, #name)

static void load_instance_symbols(struct zvk_loader *loader, VkInstance instance)
{
    struct zvk_dispatch *dispatch = &loader->dispatch;
    ZVK_INSTANCE_SYMBOL(vkDestroyInstance);
    ZVK_INSTANCE_SYMBOL(vkGetDeviceProcAddr);
    ZVK_INSTANCE_SYMBOL(vkEnumeratePhysicalDevices);
    ZVK_INSTANCE_SYMBOL(vkGetPhysicalDeviceProperties);
    ZVK_INSTANCE_SYMBOL(vkGetPhysicalDeviceFeatures2);
    ZVK_INSTANCE_SYMBOL(vkGetPhysicalDeviceQueueFamilyProperties);
    ZVK_INSTANCE_SYMBOL(vkGetPhysicalDeviceMemoryProperties);
}

enum zvk_status zvk_loader_create_instance(struct zvk_loader *loader, VkInstance *instance)
{
    if (!loader || !instance || !loader->dispatch.vkCreateInstance) return ZVK_ERR_INVALID;
    *instance = NULL;
    enum zvk_status status = select_version(loader);
    if (status != ZVK_OK) return status;
    const struct VkApplicationInfo application = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .pApplicationName = "zvulkan", .applicationVersion = 1,
        .pEngineName = "z23", .engineVersion = 1, .apiVersion = loader->api_version
    };
#if defined(__APPLE__)
    const char *const extensions[] = { "VK_KHR_portability_enumeration" };
#endif
    const struct VkInstanceCreateInfo create = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
#if defined(__APPLE__)
        .flags = VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR,
        .enabledExtensionCount = 1, .ppEnabledExtensionNames = extensions,
#endif
        .pApplicationInfo = &application
    };
    VkResult result = loader->dispatch.vkCreateInstance(&create, NULL, instance);
    if (result != VK_SUCCESS) return zvk_status_from_vk(result);
    if (!loader->mock) load_instance_symbols(loader, *instance);
    return ZVK_OK;
}

#define ZVK_DEVICE_SYMBOL(name) \
    dispatch->name = (PFN_##name)dispatch->vkGetDeviceProcAddr(device, #name)

static void load_device_symbols(struct zvk_dispatch *dispatch, VkDevice device)
{
    ZVK_DEVICE_SYMBOL(vkCreateCommandPool);
    ZVK_DEVICE_SYMBOL(vkDestroyCommandPool);
    ZVK_DEVICE_SYMBOL(vkResetCommandPool);
    ZVK_DEVICE_SYMBOL(vkAllocateCommandBuffers);
    ZVK_DEVICE_SYMBOL(vkBeginCommandBuffer);
    ZVK_DEVICE_SYMBOL(vkEndCommandBuffer);
    ZVK_DEVICE_SYMBOL(vkCreateFence);
    ZVK_DEVICE_SYMBOL(vkDestroyFence);
    ZVK_DEVICE_SYMBOL(vkResetFences);
    ZVK_DEVICE_SYMBOL(vkWaitForFences);
    ZVK_DEVICE_SYMBOL(vkCreateSemaphore);
    ZVK_DEVICE_SYMBOL(vkDestroySemaphore);
    ZVK_DEVICE_SYMBOL(vkWaitSemaphores);
    ZVK_DEVICE_SYMBOL(vkCreateQueryPool);
    ZVK_DEVICE_SYMBOL(vkDestroyQueryPool);
    ZVK_DEVICE_SYMBOL(vkGetQueryPoolResults);
    ZVK_DEVICE_SYMBOL(vkCmdResetQueryPool);
    ZVK_DEVICE_SYMBOL(vkCmdWriteTimestamp);
    ZVK_DEVICE_SYMBOL(vkCmdPipelineBarrier2);
    ZVK_DEVICE_SYMBOL(vkCmdPipelineBarrier2KHR);
    ZVK_DEVICE_SYMBOL(vkQueueSubmit2);
    ZVK_DEVICE_SYMBOL(vkQueueSubmit2KHR);
}

static bool command_symbols(const struct zvk_dispatch *d)
{
    return d->vkCreateCommandPool && d->vkDestroyCommandPool && d->vkResetCommandPool &&
           d->vkAllocateCommandBuffers && d->vkBeginCommandBuffer && d->vkEndCommandBuffer;
}

static bool sync_symbols(const struct zvk_dispatch *d)
{
    return d->vkCreateFence && d->vkDestroyFence && d->vkResetFences && d->vkWaitForFences &&
           d->vkCreateSemaphore && d->vkDestroySemaphore && d->vkWaitSemaphores;
}

static bool query_symbols(const struct zvk_dispatch *d)
{
    return d->vkCreateQueryPool && d->vkDestroyQueryPool && d->vkGetQueryPoolResults &&
           d->vkCmdResetQueryPool && d->vkCmdWriteTimestamp;
}

static bool submit_device_symbols(const struct zvk_dispatch *d)
{
    return (d->vkCmdPipelineBarrier2 || d->vkCmdPipelineBarrier2KHR) &&
           (d->vkQueueSubmit2 || d->vkQueueSubmit2KHR);
}

enum zvk_status zvk_loader_load_device(struct zvk_loader *loader, VkDevice device)
{
    if (!loader || !device) return ZVK_ERR_INVALID;
    struct zvk_dispatch *dispatch = &loader->dispatch;
    if (!loader->mock) {
        if (!dispatch->vkGetDeviceProcAddr) return ZVK_ERR_UNSUPPORTED;
        load_device_symbols(dispatch, device);
    }
    return command_symbols(dispatch) && sync_symbols(dispatch) && query_symbols(dispatch) &&
           submit_device_symbols(dispatch) ? ZVK_OK : ZVK_ERR_UNSUPPORTED;
}

static enum zvk_status probe_loader(struct zvk_loader *loader, struct zvk_host_report *report)
{
    struct zvk_device_info devices[16];
    VkInstance instance = NULL;
    size_t count = 0;
    enum zvk_status status = zvk_loader_create_instance(loader, &instance);
    if (status != ZVK_OK) return status;
    status = zvk_device_load(&loader->dispatch, instance, devices, 16, &count);
    if (status == ZVK_OK && !zvk_select_device(devices, count, &report->selection))
        status = ZVK_ERR_NO_DEVICE;
    report->device_count = count;
    report->api_version = loader->api_version;
    report->mock = loader->mock;
    if (loader->dispatch.vkDestroyInstance)
        loader->dispatch.vkDestroyInstance(instance, NULL);
    return status;
}

enum zvk_status zvk_probe_host(PFN_vkGetInstanceProcAddr get_proc, struct zvk_host_report *report)
{
    if (!report) return ZVK_ERR_INVALID;
    memset(report, 0, sizeof(*report));
    struct zvk_loader loader;
    enum zvk_status status = zvk_loader_open(&loader, get_proc);
    if (status == ZVK_OK) status = probe_loader(&loader, report);
    zvk_loader_close(&loader);
    report->status = status;
    return status;
}

enum zvk_status zvk_probe_mock(const struct zvk_dispatch *dispatch,
                               struct zvk_host_report *report)
{
    if (!report) return ZVK_ERR_INVALID;
    memset(report, 0, sizeof(*report));
    struct zvk_loader loader;
    enum zvk_status status = zvk_loader_bind_mock(&loader, dispatch);
    if (status == ZVK_OK) status = probe_loader(&loader, report);
    zvk_loader_close(&loader);
    report->status = status;
    return status;
}

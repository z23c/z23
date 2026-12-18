/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Own instance discovery and dispatch for Vulkan graphics and capabilities.
 */
#include "zgpu_vulkan_session.h"

#ifdef ZGPU_NATIVE_VULKAN
#include "zgpu_loader_internal.h"
#include <string.h>

#if defined(_WIN32)
#include <windows.h>

/* Search System32 so a local DLL cannot replace the system loader. */
void *zgpu_windows_loader_open(PFN_vkGetInstanceProcAddr *proc)
{
    HMODULE library = LoadLibraryExW(L"vulkan-1.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    FARPROC entry = library ? GetProcAddress(library, "vkGetInstanceProcAddr") : NULL;
    static_assert(sizeof(*proc) == sizeof(entry));
    memcpy(proc, &entry, sizeof(*proc));
    return library;
}

void zgpu_windows_loader_close(void *library)
{
    (void)FreeLibrary(library);
}
#endif

static PFN_vkGetInstanceProcAddr open_loader(struct zgpu_vk_session *vk)
{
    PFN_vkGetInstanceProcAddr proc;
#if defined(_WIN32)
    vk->library = zgpu_windows_loader_open(&proc);
#else
    void *entry = NULL;
    vk->library = zgpu_linux_loader_open(&entry);
    static_assert(sizeof(proc) == sizeof(entry));
    memcpy(&proc, &entry, sizeof(proc));
#endif
    return proc;
}

void zgpu_vk_session_close(struct zgpu_vk_session *vk)
{
    if (vk->instance && vk->DestroyInstance)
        vk->DestroyInstance(vk->instance, NULL);
    if (!vk->library)
        return;
#if defined(_WIN32)
    zgpu_windows_loader_close(vk->library);
#else
    zgpu_linux_loader_close(vk->library);
#endif
}

static int open_instance(struct zgpu_vk_session *vk, PFN_vkGetInstanceProcAddr proc,
    uint32_t api_ceiling)
{
    if (!proc)
        return ZGPU_PROBE_UNAVAILABLE;
    PFN_vkEnumerateInstanceVersion version =
        (PFN_vkEnumerateInstanceVersion)proc(NULL, "vkEnumerateInstanceVersion");
    PFN_vkCreateInstance create = (PFN_vkCreateInstance)proc(NULL, "vkCreateInstance");
    uint32_t api = 0;
    if (!version || !create || version(&api) != VK_SUCCESS ||
        api >> 29 || api < VK_API_VERSION_1_1)
        return ZGPU_PROBE_UNAVAILABLE;

    vk->api_version = api >= api_ceiling ? api_ceiling : api;
    const VkApplicationInfo app = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .pApplicationName = "Z23 GPU qualification", .apiVersion = vk->api_version
    };
    const VkInstanceCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app
    };
    VkResult result = create(&info, NULL, &vk->instance);
    if (result == VK_ERROR_INCOMPATIBLE_DRIVER)
        return ZGPU_PROBE_UNAVAILABLE;
    if (result != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;
    vk->DestroyInstance = (PFN_vkDestroyInstance)proc(vk->instance, "vkDestroyInstance");
    if (!vk->DestroyInstance) {
        /* A malformed loader left a live instance without its destructor. */
        vk->library = NULL;
        return ZGPU_PROBE_ERROR;
    }
    return ZGPU_PROBE_OK;
}

static int select_adapter(struct zgpu_vk_session *vk, size_t index)
{
    VkPhysicalDevice adapters[256];
    uint32_t count = sizeof(adapters) / sizeof(*adapters);
    if (vk->EnumeratePhysicalDevices(vk->instance, &count, adapters) != VK_SUCCESS)
        return ZGPU_PROBE_ERROR;
    if (!count)
        return ZGPU_PROBE_UNAVAILABLE;
    if (index >= count)
        return ZGPU_PROBE_INVALID;
    vk->physical = adapters[index];
    vk->GetPhysicalDeviceProperties(vk->physical, &vk->properties);
    vk->GetPhysicalDeviceMemoryProperties(vk->physical, &vk->memory);
    vk->GetPhysicalDeviceQueueFamilyProperties(vk->physical, &vk->family_count, NULL);
    if (vk->family_count > sizeof(vk->families) / sizeof(*vk->families))
        return ZGPU_PROBE_ERROR;
    vk->GetPhysicalDeviceQueueFamilyProperties(vk->physical, &vk->family_count, vk->families);
    return ZGPU_PROBE_OK;
}

int zgpu_vk_session_open(struct zgpu_vk_session *vk, size_t index, uint32_t api_ceiling)
{
    PFN_vkGetInstanceProcAddr proc = open_loader(vk);
    int status = open_instance(vk, proc, api_ceiling);
    if (status != ZGPU_PROBE_OK)
        return status;
#define LOAD(name) \
    vk->name = (PFN_vk##name)proc(vk->instance, "vk" #name); \
    if (!vk->name) return ZGPU_PROBE_ERROR;
    ZGPU_INSTANCE_FUNCTIONS(LOAD)
#undef LOAD
    return select_adapter(vk, index);
}

bool zgpu_vk_core(const struct zgpu_vk_session *vk, uint32_t version)
{
    uint32_t device = vk->properties.apiVersion;
    return (device >> 29) == 0 && device >= version && vk->api_version >= version;
}

bool zgpu_vk_dynamic_rendering(const struct zgpu_vk_session *vk)
{
    if (!zgpu_vk_core(vk, VK_API_VERSION_1_3))
        return false;
    VkPhysicalDeviceDynamicRenderingFeatures dynamic = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DYNAMIC_RENDERING_FEATURES
    };
    VkPhysicalDeviceFeatures2 features = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, .pNext = &dynamic
    };
    vk->GetPhysicalDeviceFeatures2(vk->physical, &features);
    return dynamic.dynamicRendering;
}

uint32_t zgpu_vk_graphics_family(const struct zgpu_vk_session *vk)
{
    uint32_t family = UINT32_MAX;
    for (uint32_t i = 0; i < vk->family_count; ++i) {
        const VkQueueFamilyProperties *p = &vk->families[i];
        if (!p->queueCount || !(p->queueFlags & VK_QUEUE_GRAPHICS_BIT))
            continue;
        if (p->timestampValidBits)
            return i;
        if (family == UINT32_MAX)
            family = i;
    }
    return family;
}
#endif

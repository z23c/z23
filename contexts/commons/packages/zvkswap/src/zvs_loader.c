/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvs_vk_internal.h"

zvs_result zvs_loader_open(zvs_loader *loader, zvs_resolver instance_proc)
{
    if (!loader) return ZVS_INVALID;
    *loader = (zvs_loader){0};
    if (!instance_proc) return ZVS_NO_ICD;
    loader->instance_proc = instance_proc;
    return ZVS_SUCCESS;
}

void zvs_loader_close(zvs_loader *loader)
{
    if (!loader) return;
    *loader = (zvs_loader){0};
}

typedef struct { vk_info info; void *display; unsigned long window; } vk_xlib_info;
typedef struct { vk_info info; void *display, *object; } vk_window_info;
typedef struct { vk_info info; const void *layer; } vk_metal_info;
VK_FN(vk_create_surface, zvs_result, void *, const void *, const void *, vk_handle *);

static zvs_result create_surface(const zvs_loader *loader, void *instance, const char *name,
                                 const void *info, zvs_handle *out)
{
    vk_create_surface create = (vk_create_surface)loader->instance_proc(instance, name);
    if (!create) return ZVS_UNSUPPORTED;
    vk_handle surface = 0;
    zvs_result result = create(instance, info, NULL, &surface);
    if (result == ZVS_SUCCESS) *out = vk_out(surface);
    return result;
}

static zvs_result create_native_surface(const zvs_loader *loader, void *instance,
                                        zvs_window window, zvs_handle *out)
{
    switch (window.kind) {
    case ZVS_WSI_HEADLESS:
        return create_surface(loader, instance, "vkCreateHeadlessSurfaceEXT",
                              &(vk_info){.type = VK_HEADLESS}, out);
    case ZVS_WSI_XLIB:
        if (!window.display || !window.window) return ZVS_INVALID;
        return create_surface(loader, instance, "vkCreateXlibSurfaceKHR",
                              &(vk_xlib_info){{.type = VK_XLIB}, window.display, window.window}, out);
    case ZVS_WSI_WAYLAND:
        if (!window.display || !window.object) return ZVS_INVALID;
        return create_surface(loader, instance, "vkCreateWaylandSurfaceKHR",
                              &(vk_window_info){{.type = VK_WAYLAND}, window.display, window.object}, out);
    case ZVS_WSI_WIN32:
        if (!window.display || !window.object) return ZVS_INVALID;
        return create_surface(loader, instance, "vkCreateWin32SurfaceKHR",
                              &(vk_window_info){{.type = VK_WIN32}, window.display, window.object}, out);
    case ZVS_WSI_METAL:
        if (!window.object) return ZVS_INVALID;
        return create_surface(loader, instance, "vkCreateMetalSurfaceEXT",
                              &(vk_metal_info){{.type = VK_METAL}, window.object}, out);
    default:
        return ZVS_INVALID;
    }
}

zvs_result zvs_vk_create_surface(const zvs_loader *loader, void *instance,
                                 zvs_window window, zvs_handle *out)
{
    if (!loader || !loader->instance_proc || !instance || !out) return ZVS_INVALID;
    *out = 0;
    return create_native_surface(loader, instance, window, out);
}

void zvs_vk_destroy_surface(const zvs_loader *loader, void *instance, zvs_handle surface)
{
    if (!loader || !loader->instance_proc || !instance || !surface) return;
    vk_destroy_handle destroy =
        (vk_destroy_handle)loader->instance_proc(instance, "vkDestroySurfaceKHR");
    if (destroy) destroy(instance, vk_in(surface), NULL);
}

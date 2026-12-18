/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * purpose: standalone Linux Vulkan dynamic loader shim for z23-openworld when
 * linking platform/adapters/outbound/media/src/zgpu_vulkan.c without the full
 * media_hw_linux adapter.
 */
#if defined(__linux__) && !defined(__ANDROID__)
#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include <dlfcn.h>
#include <stddef.h>

void *zgpu_linux_loader_open(void **entry);
void zgpu_linux_loader_close(void *library);

void *zgpu_linux_loader_open(void **entry)
{
    void *library = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (entry) *entry = library ? dlsym(library, "vkGetInstanceProcAddr") : NULL;
    return library;
}

void zgpu_linux_loader_close(void *library)
{
    if (library) (void)dlclose(library);
}
#else
typedef int sky_openworld_zgpu_loader_unused_t;
#endif

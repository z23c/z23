/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVS_VK_INTERNAL_H
#define ZVS_VK_INTERNAL_H
#include "zvkswap/zvkswap.h"

#if UINTPTR_MAX == UINT64_MAX
typedef void *vk_handle;
static inline vk_handle vk_in(zvs_handle h) { return (void *)(uintptr_t)h; }
static inline zvs_handle vk_out(vk_handle h) { return (uintptr_t)h; }
#else
typedef uint64_t vk_handle;
static inline vk_handle vk_in(zvs_handle h) { return h; }
static inline zvs_handle vk_out(vk_handle h) { return h; }
#endif

#define VK_FN(name, result, ...) typedef result (ZVS_VK_CALL *name)(__VA_ARGS__)
#define VK_API_1_3 ((1u << 22) | (3u << 12))
enum {
    VK_INCOMPATIBLE_DRIVER = -9,
    VK_APPLICATION = 0, VK_INSTANCE = 1, VK_DEVICE_QUEUE = 2, VK_DEVICE = 3,
    VK_SUBMIT = 4, VK_FENCE = 8, VK_SEMAPHORE = 9, VK_POOL = 39,
    VK_ALLOC_COMMAND = 40, VK_BEGIN_COMMAND = 42,
    VK_SWAPCHAIN = 1000001000, VK_PRESENT = 1000001001,
    VK_XLIB = 1000004000, VK_WAYLAND = 1000006000, VK_WIN32 = 1000009000,
    VK_METAL = 1000217000, VK_HEADLESS = 1000256000, VK_PRESENT_FENCE = 1000275001,
};
typedef struct { uint32_t type; const void *next; uint32_t flags; } vk_info;
typedef struct { char name[256]; uint32_t version; } vk_extension;
typedef struct {
    uint32_t type;
    const void *next;
    uint32_t wait_count;
    const vk_handle *wait;
    const uint32_t *stages;
    uint32_t command_count;
    void *const *commands;
    uint32_t signal_count;
    const vk_handle *signals;
} vk_submit;

VK_FN(vk_create_sync, zvs_result, void *, const vk_info *, const void *, vk_handle *);
VK_FN(vk_destroy_handle, void, void *, vk_handle, const void *);
VK_FN(vk_wait, zvs_result, void *, uint32_t, const vk_handle *, uint32_t, uint64_t);
VK_FN(vk_reset, zvs_result, void *, uint32_t, const vk_handle *);
VK_FN(vk_queue_submit, zvs_result, void *, uint32_t, const vk_submit *, vk_handle);
VK_FN(vk_idle, zvs_result, void *);

#endif

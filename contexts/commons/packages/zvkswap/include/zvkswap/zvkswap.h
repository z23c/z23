/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKSWAP_H
#define ZVKSWAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZVS_MAX_FRAMES_IN_FLIGHT 3u
#define ZVS_MAX_IMAGES 32u
#define ZVS_PACING_SAMPLES 120u
#define ZVS_RECOVERY_ATTEMPTS 5u
#define ZVS_NS_PER_MS UINT64_C(1000000)

/* Values shared with Vulkan use the Vulkan numeric ABI. */
typedef int32_t zvs_result;
enum {
    ZVS_SUCCESS = 0, ZVS_NOT_READY = 1, ZVS_TIMEOUT = 2, ZVS_INCOMPLETE = 5,
    ZVS_SUBOPTIMAL = 1000001003, ZVS_OUT_OF_DATE = -1000001004,
    ZVS_SURFACE_LOST = -1000000000, ZVS_DEVICE_LOST = -4,
    ZVS_SUSPENDED = 1100000000, ZVS_RETRY = 1100000001, ZVS_NO_ICD = 1100000002,
    ZVS_INVALID = -1100000000, ZVS_UNSUPPORTED = -1100000001,
    ZVS_CAPACITY = -1100000002, ZVS_EXHAUSTED = -1100000003,
};
enum {
    ZVS_FORMAT_UNDEFINED = 0, ZVS_FORMAT_RGBA8_SRGB = 43, ZVS_FORMAT_BGRA8_SRGB = 50,
    ZVS_FORMAT_A2B10G10R10 = 64, ZVS_COLOR_SRGB = 0, ZVS_COLOR_HDR10 = 1000104008,
    ZVS_PRESENT_IMMEDIATE = 0, ZVS_PRESENT_MAILBOX = 1, ZVS_PRESENT_FIFO = 2,
};
typedef struct { uint32_t width, height; } zvs_extent;
typedef struct { int32_t format, color_space; } zvs_format;
typedef struct {
    uint32_t min_images, max_images;
    zvs_extent current, min_extent, max_extent;
    uint32_t max_layers, transforms, transform, alpha, usage;
} zvs_caps;
typedef struct { bool hdr, mailbox, immediate; } zvs_preferences;

zvs_format zvs_choose_surface_format(const zvs_format *formats, size_t count, bool hdr);
int32_t zvs_choose_present_mode(const int32_t *modes, size_t count, zvs_preferences preferences);
zvs_extent zvs_choose_extent(zvs_caps caps, zvs_extent requested);
uint32_t zvs_choose_image_count(zvs_caps caps);

typedef enum { ZVS_CPU, ZVS_GPU, ZVS_ACQUIRE, ZVS_PRESENT, ZVS_METRICS } zvs_metric;
typedef struct {
    uint64_t samples[ZVS_METRICS][ZVS_PACING_SAMPLES];
    unsigned next[ZVS_METRICS], count[ZVS_METRICS];
} zvs_pacing_tracker;
typedef struct {
    unsigned count, over_16_7_ms, over_25_ms;
    uint64_t p50_ns, p95_ns, p99_ns;
} zvs_pacing_stats;
void zvs_pacing_add(zvs_pacing_tracker *tracker, zvs_metric metric, uint64_t ns);
zvs_pacing_stats zvs_pacing_get(const zvs_pacing_tracker *tracker, zvs_metric metric);
bool zvs_timestamp_elapsed(uint64_t start, uint64_t end, unsigned valid_bits,
                           double period_ns, uint64_t *elapsed_ns);

typedef uint64_t zvs_handle;
typedef struct {
    zvs_handle chain;
    zvs_extent extent;
    zvs_format format;
    int32_t present_mode;
    uint32_t count;
    zvs_handle images[ZVS_MAX_IMAGES];
} zvs_chain;

typedef struct {
    uint64_t generation;
    uint32_t slot, index;
    zvs_handle image;
    zvs_format format;
    zvs_extent extent;
} zvs_frame;

/* create_chain sets handed_off as soon as the backend passes old to Vulkan.
 * Any returned chain handle belongs to the engine, even on an error. */
typedef struct {
    zvs_result (*create_chain)(void *, zvs_extent, zvs_preferences, zvs_handle old,
                               bool *handed_off, zvs_chain *);
    void (*destroy_chain)(void *, zvs_handle);
    zvs_result (*create_semaphore)(void *, zvs_handle *);
    void (*destroy_semaphore)(void *, zvs_handle);
    zvs_result (*create_fence)(void *, zvs_handle *);
    void (*destroy_fence)(void *, zvs_handle);
    zvs_result (*wait_fence)(void *, zvs_handle);
    zvs_result (*drain)(void *);
    zvs_result (*acquire)(void *, zvs_handle chain, zvs_handle ready, uint32_t *);
    zvs_result (*submit)(void *, void *command, zvs_handle ready, zvs_handle done, zvs_handle fence);
    zvs_result (*present)(void *, zvs_handle chain, uint32_t index, zvs_handle done);
} zvs_backend;

typedef struct {
    void *user;
    uint64_t (*clock_ns)(void *);
    /* Optional, called once after a submitted slot's fence completes. */
    bool (*gpu_ns)(void *, uint32_t slot, uint64_t *);
    /* Optional, releases renderer image views/resources before chain destruction. */
    void (*retire)(void *, uint64_t generation);
    /* Rebinds backend in place. Engine resources have already been released. */
    zvs_result (*recover)(void *, zvs_result reason);
} zvs_callbacks;

typedef struct { zvs_handle ready, fence; uint32_t image; bool pending; } zvs_slot;
typedef struct {
    zvs_chain chain;
    zvs_slot slots[ZVS_MAX_FRAMES_IN_FLIGHT];
    zvs_handle done[ZVS_MAX_IMAGES];
    unsigned owner[ZVS_MAX_IMAGES];
} zvs_resources;
typedef struct {
    zvs_backend ops;
    void *backend;
    zvs_callbacks cb;
    zvs_resources live;
    zvs_pacing_tracker pacing;
    zvs_extent requested;
    zvs_preferences preferences;
    zvs_frame frame;
    uint64_t generation, frame_start_ns, last_present_ns, retry_at_ns;
    unsigned slot, attempts;
    zvs_result loss, fatal;
    bool recreate, acquired, have_present_time, initialized;
} zvs_swap;

zvs_result zvs_init(zvs_swap *swap, const zvs_backend *ops, void *backend,
                    zvs_callbacks callbacks, zvs_preferences preferences);
void zvs_resize(zvs_swap *swap, zvs_extent requested);
zvs_result zvs_begin_frame(zvs_swap *swap, uint64_t now_ns, zvs_frame *frame);
zvs_result zvs_end_frame(zvs_swap *swap, void *command, uint64_t now_ns);
zvs_result zvs_handle_result(zvs_swap *swap, zvs_result result, uint64_t now_ns);
zvs_result zvs_shutdown(zvs_swap *swap);

#if defined(_WIN32) && !defined(_WIN64)
#define ZVS_VK_CALL __stdcall
#else
#define ZVS_VK_CALL
#endif
typedef void (ZVS_VK_CALL *zvs_proc)(void);
typedef zvs_proc (ZVS_VK_CALL *zvs_resolver)(void *, const char *);
typedef struct { zvs_resolver instance_proc; } zvs_loader;

enum {
    ZVS_WSI_SURFACE = 1u, ZVS_WSI_XLIB = 2u, ZVS_WSI_WAYLAND = 4u,
    ZVS_WSI_WIN32 = 8u, ZVS_WSI_HEADLESS = 16u, ZVS_WSI_METAL = 32u,
    ZVS_WSI_PORTABILITY = 64u, ZVS_WSI_COLORSPACE = 128u,
};
typedef struct {
    uint32_t api_version, extensions, physical_devices;
    bool loader_found, submitted;
} zvs_probe;

/* The package never opens a shared library: the caller resolves
 * vkGetInstanceProcAddr and passes it here. */
zvs_result zvs_loader_open(zvs_loader *loader, zvs_resolver instance_proc);
void zvs_loader_close(zvs_loader *loader);
zvs_result zvs_probe_runtime(zvs_resolver instance_proc, zvs_probe *report);

/* Native objects are supplied by the application. For Xlib pass Display*
 * and Window, for Wayland display and surface pointers, for Win32 HINSTANCE
 * and HWND, for Metal a CAMetalLayer pointer in object. */
typedef struct { uint32_t kind; void *display, *object; unsigned long window; } zvs_window;
zvs_result zvs_vk_create_surface(const zvs_loader *, void *instance, zvs_window, zvs_handle *);
void zvs_vk_destroy_surface(const zvs_loader *, void *instance, zvs_handle);

typedef struct {
    void *instance, *physical, *device, *graphics_queue, *present_queue;
    zvs_handle surface;
    uint32_t graphics_family, present_family;
    uint32_t image_usage;
    uint64_t timeout_ns;
    bool present_fences; /* Enable only with swapchainMaintenance1 enabled. */
} zvs_vk_config;

typedef struct {
    zvs_vk_config config;
    zvs_proc dispatch[20];
    zvs_handle acquire_fence;
    zvs_handle present_fences[ZVS_MAX_IMAGES];
    bool present_pending[ZVS_MAX_IMAGES];
    bool acquire_pending;
} zvs_vk_adapter;

zvs_result zvs_vk_bind(zvs_vk_adapter *, const zvs_loader *, zvs_vk_config);
const zvs_backend *zvs_vk_backend(void);
#endif

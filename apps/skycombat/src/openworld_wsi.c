/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "sky_combat/openworld_wsi.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
void *zgpu_linux_loader_open(void **entry);
void zgpu_linux_loader_close(void *library);
#endif

static uint64_t now_ns(void)
{
#ifdef _WIN32
    LARGE_INTEGER t, f;
    if (!QueryPerformanceFrequency(&f) || !QueryPerformanceCounter(&t))
        return 0;
    uint64_t ticks = t.QuadPart, hz = f.QuadPart;
    return ticks / hz * 1000000000 + (ticks % hz) * 1000000000 / hz;
#else
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t))
        return 0;
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
#endif
}

bool ow_sample(struct ow_profile *p, uint64_t ns)
{
    if (!p || (p->started && ns <= p->last))
        return false;
    if (p->started) {
        if (p->count == sizeof p->ns / sizeof *p->ns) {
            p->omitted++;
            return false;
        }
        p->ns[p->count++] = ns - p->last;
    }
    p->started = true;
    p->last = ns;
    return true;
}
static int compare_ns(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
struct ow_stats ow_summary(struct ow_profile *p)
{
    uint32_t n = p->count;
    struct ow_stats r = {.intervals = n, .omitted = p->omitted};
    if (!n)
        return r;
    qsort(p->ns, n, sizeof *p->ns, compare_ns);
    for (uint32_t i = 0; i < n; i++) {
        r.avg_ns += (double)p->ns[i];
        r.over_16_7ms += p->ns[i] > 16700000;
        r.over_100ms += p->ns[i] > 100000000;
    }
    r.avg_ns /= n;
    r.p50_ns = p->ns[(50 * n - 1) / 100];
    r.p95_ns = p->ns[(95 * n - 1) / 100];
    r.p99_ns = p->ns[(99 * n - 1) / 100];
    r.max_ns = p->ns[n - 1];
    return r;
}

/* Additional ABI records for the subset outside Commons zvulkan. */
enum {
    OUTDATED = -1000001004,
    SUBOPTIMAL = 1000001003,
    MAILBOX = 1,
    FIFO = 2,
    MAX_IMAGES = 32,
    TRANSFER_DST = 2,
    STORAGE_BUFFER = 32,
    TRANSFER_SRC = 1
};
struct extent {
    uint32_t w, h;
};
struct caps {
    uint32_t min, max;
    struct extent current, low, high;
    uint32_t layers, transforms, transform, alpha, usage;
};
struct format {
    uint32_t id, space;
};
struct surface_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    void *display;
    uintptr_t window;
};
struct swap_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint64_t surface;
    uint32_t count;
    struct format format;
    struct extent size;
    uint32_t layers, usage, sharing, families;
    const uint32_t *indices;
    uint32_t transform, alpha, mode, clipped;
    uint64_t old;
};
struct queue_info {
    uint32_t type;
    const void *next;
    uint32_t flags, family, count;
    const float *priority;
};
struct device_info {
    uint32_t type;
    const void *next;
    uint32_t flags, count;
    const struct queue_info *queues;
    uint32_t layers;
    const char *const *layer_names;
    uint32_t extensions;
    const char *const *names;
    const void *features;
};
struct extension {
    char name[256];
    uint32_t version;
};
struct buffer_info {
    uint32_t type;
    const void *next;
    uint32_t flags;
    uint64_t bytes;
    uint32_t usage, sharing, count;
    const uint32_t *indices;
};
struct requirements {
    uint64_t bytes, alignment;
    uint32_t bits;
};
struct allocation {
    uint32_t type;
    const void *next;
    uint64_t bytes;
    uint32_t index;
};
struct copy_region {
    uint64_t offset;
    uint32_t row, height, aspect, mip, base, layers;
    int32_t xyz[3];
    struct VkExtent3D size;
};
struct present_info {
    uint32_t type;
    const void *next;
    uint32_t waits;
    const VkSemaphore *ready;
    uint32_t count;
    const uint64_t *chains;
    const uint32_t *indices;
    VkResult *results;
};
struct past {
    uint32_t id;
    uint64_t desired, actual, earliest, margin;
};
struct desired {
    uint32_t id;
    uint64_t ns;
};
struct timing {
    uint32_t type;
    const void *next;
    uint32_t count;
    const struct desired *times;
};
struct slot {
    VkCommandPool pool;
    VkCommandBuffer cmd;
    VkFence fence;
    VkSemaphore acquired;
    VkBuffer pixels;
    uint64_t memory;
};
struct ow_wsi {
    void *library;
    struct zvk_loader loader;
    VkInstance instance;
    VkPhysicalDevice gpu;
    struct VkPhysicalDeviceMemoryProperties memory;
    VkDevice device;
    VkQueue queue;
    uint32_t family, index, count;
    uint64_t surface, chain;
    VkImage images[MAX_IMAGES];
    VkSemaphore ready[MAX_IMAGES];
    struct slot slots[OW_SLOTS];
    struct extent requested;
    uint32_t format;
    bool prefer_mailbox, dirty, failed, headless;
    struct ow_report report;
    struct ow_profile returns, displayed;

#define FN(ret, name, ...) ret(ZVK_CALL *name)(__VA_ARGS__)
    FN(void, DestroySurfaceKHR, VkInstance, uint64_t, const void *);
    FN(VkResult, GetPhysicalDeviceSurfaceSupportKHR, VkPhysicalDevice, uint32_t, uint64_t, VkBool32 *);
    FN(VkResult, GetPhysicalDeviceSurfaceCapabilitiesKHR, VkPhysicalDevice, uint64_t, struct caps *);
    FN(VkResult, GetPhysicalDeviceSurfaceFormatsKHR, VkPhysicalDevice, uint64_t, uint32_t *,
       struct format *);
    FN(VkResult, GetPhysicalDeviceSurfacePresentModesKHR, VkPhysicalDevice, uint64_t, uint32_t *,
       uint32_t *);
    FN(VkResult, EnumerateDeviceExtensionProperties, VkPhysicalDevice, const char *, uint32_t *,
       struct extension *);
    FN(VkResult, CreateDevice, VkPhysicalDevice, const struct device_info *, const void *, VkDevice *);
    FN(void, DestroyDevice, VkDevice, const void *);
    FN(void, GetDeviceQueue, VkDevice, uint32_t, uint32_t, VkQueue *);
    FN(VkResult, DeviceWaitIdle, VkDevice);
    FN(VkResult, CreateSwapchainKHR, VkDevice, const struct swap_info *, const void *, uint64_t *);
    FN(void, DestroySwapchainKHR, VkDevice, uint64_t, const void *);
    FN(VkResult, GetSwapchainImagesKHR, VkDevice, uint64_t, uint32_t *, VkImage *);
    FN(VkResult, AcquireNextImageKHR, VkDevice, uint64_t, uint64_t, VkSemaphore, VkFence, uint32_t *);
    FN(VkResult, QueuePresentKHR, VkQueue, const struct present_info *);
    FN(VkResult, GetPastPresentationTimingGOOGLE, VkDevice, uint64_t, uint32_t *, struct past *);
    FN(VkResult, CreateBuffer, VkDevice, const struct buffer_info *, const void *, VkBuffer *);
    FN(void, DestroyBuffer, VkDevice, VkBuffer, const void *);
    FN(void, GetBufferMemoryRequirements, VkDevice, VkBuffer, struct requirements *);
    FN(VkResult, AllocateMemory, VkDevice, const struct allocation *, const void *, uint64_t *);
    FN(void, FreeMemory, VkDevice, uint64_t, const void *);
    FN(VkResult, BindBufferMemory, VkDevice, VkBuffer, uint64_t, uint64_t);
    FN(void, CmdCopyBufferToImage, VkCommandBuffer, VkBuffer, VkImage, uint32_t, uint32_t,
       const struct copy_region *);
};

static bool open_instance(struct ow_wsi *s, struct ow_window w, PFN_vkGetInstanceProcAddr get)
{
    static const struct {
        const char *extension, *create;
        uint32_t type;
    } api[] = {[OW_WIN32] = {"VK_KHR_win32_surface", "vkCreateWin32SurfaceKHR", 1000009000},
               [OW_XLIB] = {"VK_KHR_xlib_surface", "vkCreateXlibSurfaceKHR", 1000004000},
               [OW_WAYLAND] = {"VK_KHR_wayland_surface", "vkCreateWaylandSurfaceKHR", 1000006000},
               [OW_HEADLESS] = {"VK_EXT_headless_surface", "vkCreateHeadlessSurfaceEXT", 1000256000}};
    if ((unsigned)w.backend >= sizeof api / sizeof *api)
        return false;
    s->headless = w.backend == OW_HEADLESS;
    if (!s->headless && (!w.display || !w.window))
        return false;
    if (zvk_loader_open(&s->loader, get) != ZVK_OK)
        return false;
    struct zvk_dispatch *d = &s->loader.dispatch;
    uint32_t version = 0;
    if (!d->vkEnumerateInstanceVersion || d->vkEnumerateInstanceVersion(&version) ||
        version < VK_API_VERSION_1_3)
        return false;
    const char *extensions[] = {"VK_KHR_surface", api[w.backend].extension};
    struct VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                                    .pApplicationName = "OpenWorld",
                                    .apiVersion = VK_API_VERSION_1_3};
    struct VkInstanceCreateInfo ci = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                                      .pApplicationInfo = &app,
                                      .enabledExtensionCount = 2,
                                      .ppEnabledExtensionNames = extensions};
    VkInstance instance = NULL;
    if (d->vkCreateInstance(&ci, NULL, &instance))
        return false;
    s->instance = instance;
#define LOAD(field, proc)                                                                              \
    do {                                                                                               \
        (field) = (typeof(field))(proc);                                                               \
        if (!(field))                                                                                  \
            return false;                                                                              \
    } while (0)
#define CORE(name) LOAD(d->name, get(instance, #name))
    CORE(vkDestroyInstance);
    CORE(vkGetDeviceProcAddr);
    CORE(vkEnumeratePhysicalDevices);
    CORE(vkGetPhysicalDeviceProperties);
    CORE(vkGetPhysicalDeviceFeatures2);
    CORE(vkGetPhysicalDeviceQueueFamilyProperties);
    CORE(vkGetPhysicalDeviceMemoryProperties);
#undef CORE
#define INSTANCE(name) LOAD(s->name, get(instance, "vk" #name))
    INSTANCE(DestroySurfaceKHR);
    INSTANCE(GetPhysicalDeviceSurfaceSupportKHR);
    INSTANCE(GetPhysicalDeviceSurfaceCapabilitiesKHR);
    INSTANCE(GetPhysicalDeviceSurfaceFormatsKHR);
    INSTANCE(GetPhysicalDeviceSurfacePresentModesKHR);
    INSTANCE(EnumerateDeviceExtensionProperties);
    INSTANCE(CreateDevice);
    INSTANCE(DestroyDevice);
#undef INSTANCE
    FN(VkResult, create, VkInstance, const struct surface_info *, const void *, uint64_t *);
    LOAD(create, get(instance, api[w.backend].create));
    struct surface_info info = {api[w.backend].type, NULL, 0, w.display, w.window};
    uint64_t surface = 0;
    if (create(instance, &info, NULL, &surface))
        return false;
    s->surface = surface;
    return true;
}
#undef FN

static bool has_swapchain(struct ow_wsi *s, VkPhysicalDevice gpu, bool *google)
{
    struct extension exts[512];
    uint32_t n = 512;
    if (s->EnumerateDeviceExtensionProperties(gpu, NULL, &n, exts))
        return false;
    bool swap = false;
    for (uint32_t j = 0; j < n; j++) {
        swap |= !strcmp(exts[j].name, "VK_KHR_swapchain");
        *google |= !strcmp(exts[j].name, "VK_GOOGLE_display_timing");
    }
    return swap;
}
static bool select_gpu(struct ow_wsi *s, bool *timing)
{
    struct zvk_dispatch *d = &s->loader.dispatch;
    struct zvk_device_info devices[16];
    size_t count = 0;
    if (zvk_device_load(d, s->instance, devices, 16, &count) != ZVK_OK)
        return false;
    uint64_t best = 0;
    for (size_t i = 0; i < count; i++) {
        struct zvk_device_info *gpu = &devices[i];
        if (gpu->properties.apiVersion < VK_API_VERSION_1_3 || !gpu->features13.synchronization2)
            continue;
        uint64_t score = zvk_device_score(gpu);
        if (s->gpu && score <= best)
            continue;
        bool google = false;
        if (!has_swapchain(s, gpu->handle, &google))
            continue;
        for (uint32_t j = 0; j < gpu->queue_count; j++) {
            VkBool32 supported = 0;
            if (!(gpu->queues[j].queueFlags & VK_QUEUE_GRAPHICS_BIT) ||
                s->GetPhysicalDeviceSurfaceSupportKHR(gpu->handle, j, s->surface, &supported) ||
                !supported)
                continue;
            best = score;
            s->gpu = gpu->handle;
            s->family = j;
            s->memory = gpu->memory;
            *timing = google && !s->headless;
            memcpy(s->report.adapter, gpu->properties.deviceName, sizeof s->report.adapter);
            break;
        }
    }
    return s->gpu != NULL;
}
static bool open_device(struct ow_wsi *s)
{
    struct zvk_dispatch *d = &s->loader.dispatch;
    bool timing = false;
    if (!select_gpu(s, &timing))
        return false;
    const char *names[] = {"VK_KHR_swapchain", "VK_GOOGLE_display_timing"};
    float priority = 1.0f;
    struct queue_info queue = {
        VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, s->family, 1, &priority};
    struct VkPhysicalDeviceVulkan13Features features = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES, .synchronization2 = 1};
    struct device_info info = {.type = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                               .next = &features,
                               .count = 1,
                               .queues = &queue,
                               .extensions = timing ? 2u : 1u,
                               .names = names};
    VkDevice device = NULL;
    if (s->CreateDevice(s->gpu, &info, NULL, &device))
        return false;
    s->device = device;
    if (zvk_loader_load_device(&s->loader, device) != ZVK_OK || !d->vkQueueSubmit2 ||
        !d->vkCmdPipelineBarrier2)
        return false;
#define DEVICE(name) LOAD(s->name, d->vkGetDeviceProcAddr(device, "vk" #name))
    DEVICE(GetDeviceQueue);
    DEVICE(DeviceWaitIdle);
    DEVICE(CreateSwapchainKHR);
    DEVICE(DestroySwapchainKHR);
    DEVICE(GetSwapchainImagesKHR);
    DEVICE(AcquireNextImageKHR);
    DEVICE(QueuePresentKHR);
    DEVICE(CreateBuffer);
    DEVICE(DestroyBuffer);
    DEVICE(GetBufferMemoryRequirements);
    DEVICE(AllocateMemory);
    DEVICE(FreeMemory);
    DEVICE(BindBufferMemory);
    DEVICE(CmdCopyBufferToImage);
    if (timing)
        DEVICE(GetPastPresentationTimingGOOGLE);
#undef DEVICE
#undef LOAD
    s->GetDeviceQueue(device, s->family, 0, &s->queue);
    return s->queue != NULL;
}

struct ow_wsi *ow_open(struct ow_window w)
{
    struct ow_wsi *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    PFN_vkGetInstanceProcAddr get = NULL;
#ifdef _WIN32
    s->library = LoadLibraryExW(L"vulkan-1.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (s->library) {
        FARPROC raw = GetProcAddress(s->library, "vkGetInstanceProcAddr");
        static_assert(sizeof raw == sizeof get);
        memcpy(&get, &raw, sizeof get);
    }
#else
    void *entry = NULL;
    s->library = zgpu_linux_loader_open(&entry);
    static_assert(sizeof entry == sizeof get);
    memcpy(&get, &entry, sizeof get);
#endif
    if (!open_instance(s, w, get) || !open_device(s)) {
        ow_close(s);
        return NULL;
    }
    s->prefer_mailbox = w.mailbox;
    s->dirty = true;
    return s;
}

static void poll_display(struct ow_wsi *s)
{
    if (!s->chain || !s->GetPastPresentationTimingGOOGLE)
        return;
    struct past batch[64];
    VkResult result;
    do {
        uint32_t count = 64;
        result = s->GetPastPresentationTimingGOOGLE(s->device, s->chain, &count, batch);
        if ((result != VK_SUCCESS && result != VK_INCOMPLETE) || !count)
            return;
        for (uint32_t i = 0; i < count; i++)
            if (batch[i].actual)
                ow_sample(&s->displayed, batch[i].actual);
    } while (result == VK_INCOMPLETE);
}
struct ow_report ow_measure(struct ow_wsi *s)
{
    poll_display(s);
    struct ow_report report = s->report;
    report.queue_returns = ow_summary(&s->returns);
    report.displayed = ow_summary(&s->displayed);
    return report;
}

static void retire(struct ow_wsi *s)
{
    struct zvk_dispatch *d = &s->loader.dispatch;
    VkDevice dev = s->device;
    for (unsigned i = 0; i < OW_SLOTS; i++) {
        struct slot *f = &s->slots[i];
        if (f->pool)
            d->vkDestroyCommandPool(dev, f->pool, NULL);
        if (f->fence)
            d->vkDestroyFence(dev, f->fence, NULL);
        if (f->acquired)
            d->vkDestroySemaphore(dev, f->acquired, NULL);
        if (f->pixels)
            s->DestroyBuffer(dev, f->pixels, NULL);
        if (f->memory)
            s->FreeMemory(dev, f->memory, NULL);
        *f = (struct slot){0};
    }
    for (unsigned i = 0; i < MAX_IMAGES; i++) {
        if (s->ready[i])
            d->vkDestroySemaphore(dev, s->ready[i], NULL);
        s->ready[i] = 0;
    }
    if (s->chain)
        s->DestroySwapchainKHR(dev, s->chain, NULL);
    s->chain = 0;
}
void ow_close(struct ow_wsi *s)
{
    if (!s)
        return;
    if (s->device) {
        if (s->DeviceWaitIdle)
            s->DeviceWaitIdle(s->device);
        retire(s);
        s->DestroyDevice(s->device, NULL);
    }
    if (s->surface)
        s->DestroySurfaceKHR(s->instance, s->surface, NULL);
    if (s->instance && s->loader.dispatch.vkDestroyInstance)
        s->loader.dispatch.vkDestroyInstance(s->instance, NULL);
#ifdef _WIN32
    if (s->library)
        FreeLibrary(s->library);
#else
    zgpu_linux_loader_close(s->library);
#endif
    free(s);
}

/* Only publish successful outputs. Vulkan leaves output handles undefined
 * on failure, and retire() must also unwind a partially built generation. */
#define CREATE(handle, call)                                                                           \
    do {                                                                                               \
        typeof(handle) out = 0;                                                                        \
        if ((call) != VK_SUCCESS)                                                                      \
            return false;                                                                              \
        (handle) = out;                                                                                \
    } while (0)
static bool create_slot(struct ow_wsi *s, struct slot *f, uint64_t bytes)
{
    VkDevice dev = s->device;
    struct zvk_dispatch *d = &s->loader.dispatch;
    struct VkCommandPoolCreateInfo pool = {VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, 0,
                                           s->family};
    CREATE(f->pool, d->vkCreateCommandPool(dev, &pool, NULL, &out));
    struct VkCommandBufferAllocateInfo cmd = {VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL,
                                              f->pool, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1};
    CREATE(f->cmd, d->vkAllocateCommandBuffers(dev, &cmd, &out));
    struct VkFenceCreateInfo fence = {VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, 1};
    CREATE(f->fence, d->vkCreateFence(dev, &fence, NULL, &out));
    struct VkSemaphoreCreateInfo sem = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
    CREATE(f->acquired, d->vkCreateSemaphore(dev, &sem, NULL, &out));
    struct buffer_info buffer = {
        .type = 12, .bytes = bytes, .usage = STORAGE_BUFFER | TRANSFER_SRC | TRANSFER_DST};
    CREATE(f->pixels, s->CreateBuffer(dev, &buffer, NULL, &out));
    struct requirements req;
    s->GetBufferMemoryRequirements(dev, f->pixels, &req);
    for (uint32_t i = 0; i < s->memory.memoryTypeCount; i++) {
        if (!(req.bits & (1u << i)) ||
            !(s->memory.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT))
            continue;
        struct allocation alloc = {5, NULL, req.bytes, i};
        CREATE(f->memory, s->AllocateMemory(dev, &alloc, NULL, &out));
        return s->BindBufferMemory(dev, f->pixels, f->memory, 0) == VK_SUCCESS;
    }
    return false;
}

static bool allocate_chain(struct ow_wsi *s, const struct swap_info *info)
{
    VkDevice dev = s->device;
    CREATE(s->chain, s->CreateSwapchainKHR(dev, info, NULL, &out));
    s->count = MAX_IMAGES;
    if (s->GetSwapchainImagesKHR(dev, s->chain, &s->count, s->images) || !s->count)
        return false;
    struct VkSemaphoreCreateInfo sem = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO};
    for (uint32_t i = 0; i < s->count; i++)
        CREATE(s->ready[i], s->loader.dispatch.vkCreateSemaphore(dev, &sem, NULL, &out));
    uint64_t pixels = (uint64_t)info->size.w * info->size.h;
    if (pixels > UINT64_MAX / 4)
        return false;
    for (unsigned i = 0; i < OW_SLOTS; i++)
        if (!create_slot(s, &s->slots[i], pixels * 4))
            return false;
    return true;
}
#undef CREATE

static uint32_t clamp_size(uint32_t x, uint32_t low, uint32_t high)
{
    return x < low ? low : x > high ? high : x;
}
static bool choose_surface(struct ow_wsi *s, struct format *format, uint32_t *present_mode)
{
    struct format formats[64], chosen = {0};
    uint32_t n = 64;
    if (s->GetPhysicalDeviceSurfaceFormatsKHR(s->gpu, s->surface, &n, formats))
        return false;
    for (uint32_t i = 0; i < n; i++) {
        if (formats[i].space)
            continue;
        if (!formats[i].id || formats[i].id == OW_BGRA8) {
            chosen.id = OW_BGRA8;
            break;
        }
        if (formats[i].id == OW_RGBA8)
            chosen = formats[i];
    }
    if (!chosen.id)
        return false;
    uint32_t modes[32], mode = FIFO;
    if (s->prefer_mailbox) {
        n = 32;
        if (s->GetPhysicalDeviceSurfacePresentModesKHR(s->gpu, s->surface, &n, modes))
            return false;
        for (uint32_t i = 0; i < n; i++)
            if (modes[i] == MAILBOX)
                mode = MAILBOX;
    }
    *format = chosen;
    *present_mode = mode;
    return true;
}
static enum ow_result rebuild(struct ow_wsi *s, uint32_t width, uint32_t height)
{
    struct caps c;
    if (s->GetPhysicalDeviceSurfaceCapabilitiesKHR(s->gpu, s->surface, &c))
        return OW_FAILED;
    struct extent size = c.current;
    if (size.w == UINT32_MAX) {
        size.w = clamp_size(width, c.low.w, c.high.w);
        size.h = clamp_size(height, c.low.h, c.high.h);
    }
    if (!size.w || !size.h)
        return OW_RETRY;
    if (!(c.usage & TRANSFER_DST) || !c.alpha || c.min > MAX_IMAGES)
        return OW_FAILED;
    struct format chosen;
    uint32_t mode;
    if (!choose_surface(s, &chosen, &mode))
        return OW_FAILED;
    struct swap_info info = {.type = 1000001000,
                             .surface = s->surface,
                             .count = clamp_size(c.min + 1, c.min, c.max ? c.max : MAX_IMAGES),
                             .format = chosen,
                             .size = size,
                             .layers = 1,
                             .usage = TRANSFER_DST,
                             .transform = c.transform,
                             .alpha = c.alpha & (0u - c.alpha),
                             .mode = mode,
                             .clipped = 1};
    if (s->chain) {
        if (s->DeviceWaitIdle(s->device))
            return OW_FAILED;
        poll_display(s);
        retire(s);
        s->displayed.started = false;
    }
    if (!allocate_chain(s, &info))
        return OW_FAILED;
    s->report.width = size.w;
    s->report.height = size.h;
    s->report.mailbox = mode == MAILBOX;
    s->report.rebuilds++;
    s->format = chosen.id;
    s->requested = (struct extent){width, height};
    s->dirty = false;
    return OW_QUEUED;
}

static void copy_pixels(struct ow_wsi *s, const struct slot *f, VkImage image)
{
    struct zvk_dispatch *d = &s->loader.dispatch;
    struct VkMemoryBarrier2 writes = {
        VK_STRUCTURE_TYPE_MEMORY_BARRIER_2,   NULL,
        VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT, VK_ACCESS_2_SHADER_WRITE | VK_ACCESS_2_TRANSFER_WRITE,
        VK_PIPELINE_STAGE_2_TRANSFER_BIT,     VK_ACCESS_2_TRANSFER_READ};
    struct VkImageMemoryBarrier2 transition = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2,
        .srcStageMask = VK_PIPELINE_STAGE_2_TRANSFER_BIT,
        .dstStageMask = VK_PIPELINE_STAGE_2_TRANSFER_BIT,
        .dstAccessMask = VK_ACCESS_2_TRANSFER_WRITE,
        .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
        .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = image,
        .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}};
    struct VkDependencyInfo dep = {.sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
                                   .memoryBarrierCount = 1,
                                   .pMemoryBarriers = &writes,
                                   .imageMemoryBarrierCount = 1,
                                   .pImageMemoryBarriers = &transition};
    d->vkCmdPipelineBarrier2(f->cmd, &dep);
    struct copy_region copy = {.aspect = VK_IMAGE_ASPECT_COLOR_BIT,
                               .layers = 1,
                               .size = {s->report.width, s->report.height, 1}};
    s->CmdCopyBufferToImage(f->cmd, f->pixels, image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, 1, &copy);
    transition.oldLayout = transition.newLayout;
    transition.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
    transition.srcAccessMask = VK_ACCESS_2_TRANSFER_WRITE;
    transition.dstAccessMask = VK_ACCESS_2_NONE;
    transition.dstStageMask = VK_PIPELINE_STAGE_2_NONE;
    dep.memoryBarrierCount = 0;
    d->vkCmdPipelineBarrier2(f->cmd, &dep);
}

static bool submit(struct ow_wsi *s, struct slot *f, uint32_t image, ow_record record, void *user)
{
    struct zvk_dispatch *d = &s->loader.dispatch;
    struct VkCommandBufferBeginInfo begin = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
                                             .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT};
    if (d->vkResetCommandPool(s->device, f->pool, 0) || d->vkBeginCommandBuffer(f->cmd, &begin))
        return false;
    struct ow_frame frame = {s->device, d->vkGetDeviceProcAddr, f->cmd,           f->pixels,
                             s->index,  s->report.width,        s->report.height, s->format};
    if (!record(&frame, user))
        return false;
    copy_pixels(s, f, s->images[image]);
    if (d->vkEndCommandBuffer(f->cmd) || d->vkResetFences(s->device, 1, &f->fence))
        return false;
    /* The submit fence protects slot resources. Only reacquisition of the
     * same image makes its presentation semaphore safe to signal again. */
    struct VkSemaphoreSubmitInfo wait = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
                                         .semaphore = f->acquired,
                                         .stageMask = VK_PIPELINE_STAGE_2_TRANSFER_BIT};
    struct VkSemaphoreSubmitInfo signal = {.sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO,
                                           .semaphore = s->ready[image],
                                           .stageMask = VK_PIPELINE_STAGE_2_ALL_COMMANDS_BIT};
    struct VkCommandBufferSubmitInfo cmd = {.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO,
                                            .commandBuffer = f->cmd};
    struct VkSubmitInfo2 info = {
        VK_STRUCTURE_TYPE_SUBMIT_INFO_2, NULL, 0, 1, &wait, 1, &cmd, 1, &signal};
    return d->vkQueueSubmit2(s->queue, 1, &info, f->fence) == VK_SUCCESS;
}

static enum ow_result queue_image(struct ow_wsi *s, uint32_t image, VkResult acquire)
{
    struct desired time = {(uint32_t)(s->report.queued + 1), 0};
    struct timing timing = {1000092000, NULL, 1, &time};
    struct present_info present = {1000001001, s->GetPastPresentationTimingGOOGLE ? &timing : NULL,
                                   1,          &s->ready[image],
                                   1,          &s->chain,
                                   &image,     NULL};
    VkResult result = s->QueuePresentKHR(s->queue, &present);
    if (result == OUTDATED) {
        s->dirty = true;
        return OW_RETRY;
    }
    if (result != VK_SUCCESS && result != SUBOPTIMAL)
        return OW_FAILED;
    uint64_t ns = now_ns();
    if (ns)
        ow_sample(&s->returns, ns);
    s->report.queued++;
    s->dirty = acquire == SUBOPTIMAL || result == SUBOPTIMAL;
    poll_display(s);
    return OW_QUEUED;
}
static enum ow_result ensure_chain(struct ow_wsi *s, uint32_t width, uint32_t height)
{
    if (!width || !height) {
        s->dirty = true;
        s->returns.started = s->displayed.started = false;
        return OW_RETRY;
    }
    if (s->dirty || width != s->requested.w || height != s->requested.h) {
        enum ow_result result = rebuild(s, width, height);
        if (result != OW_QUEUED)
            return result;
    }
    return OW_QUEUED;
}
static enum ow_result draw(struct ow_wsi *s, uint32_t width, uint32_t height, ow_record record,
                           void *user)
{
    enum ow_result ready = ensure_chain(s, width, height);
    if (ready != OW_QUEUED)
        return ready;
    struct slot *f = &s->slots[s->index];
    if (s->loader.dispatch.vkWaitForFences(s->device, 1, &f->fence, 1, UINT64_MAX))
        return OW_FAILED;
    uint32_t image = 0;
    VkResult acquire = s->AcquireNextImageKHR(s->device, s->chain, 1000000000, f->acquired, 0, &image);
    if (acquire == VK_TIMEOUT || acquire == VK_NOT_READY)
        return OW_RETRY;
    if (acquire == OUTDATED) {
        s->dirty = true;
        return OW_RETRY;
    }
    if ((acquire != VK_SUCCESS && acquire != SUBOPTIMAL) || image >= s->count)
        return OW_FAILED;
    if (!submit(s, f, image, record, user))
        return OW_FAILED;
    s->index = (s->index + 1) % OW_SLOTS;
    return queue_image(s, image, acquire);
}
enum ow_result ow_present(struct ow_wsi *s, uint32_t width, uint32_t height, ow_record record,
                          void *user)
{
    if (!s || s->failed || !record)
        return OW_FAILED;
    enum ow_result result = draw(s, width, height, record, user);
    s->failed = result == OW_FAILED;
    return result;
}

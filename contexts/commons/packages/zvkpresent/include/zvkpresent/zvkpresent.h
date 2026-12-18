/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVKPRESENT_H
#define ZVKPRESENT_H

#include <zcmdbuf/zcmdbuf.h>
#include <zframegraph/zframegraph.h>
#include <zvulkan/zvulkan.h>

enum {
    ZVP_MAX_IMAGES = 8, ZVP_MAX_SURFACE_OPTIONS = 64,
    ZVP_OUT_OF_DATE = -1000001004, ZVP_SUBOPTIMAL = 1000001003,
    ZVP_FORMAT_BGRA8_SRGB = 50, ZVP_COLORSPACE_SRGB = 0,
    ZVP_PRESENT_FIFO = 2, ZVP_PRESENT_MAILBOX = 1
};

enum zvp_status {
    ZVP_OK, ZVP_INVALID, ZVP_CAPACITY, ZVP_OUTDATED, ZVP_DEVICE_LOST,
    ZVP_UNBOUND, ZVP_UNSUPPORTED, ZVP_DRIVER_ERROR, ZVP_STATE
};

struct zvp_extent { uint32_t width, height; };
struct zvp_format { int32_t format, colorspace; };
struct zvp_surface_caps {
    struct zvp_extent current, min, max;
    uint32_t min_images, max_images, transform, alpha;
};
struct zvp_swapchain_desc {
    struct zvp_extent extent;
    struct zvp_format format;
    int32_t mode;
    uint32_t count, transform, alpha;
};
struct zvp_image { VkImage image; uint64_t view; VkSemaphore ready; };
struct zvp_attachment {
    uint32_t resource;
    VkImage image;
    uint64_t view;
    int32_t format;
    VkImageAspectFlags aspects;
};
struct zvp_target {
    struct zvp_attachment color, depth;
    bool clear_color, clear_depth;
    struct zvp_extent extent;
};
struct zvp_pipeline_desc {
    uint64_t vertex_shader, fragment_shader, layout;
    int32_t color_format, depth_format, stencil_format;
};
struct zvp_pipeline { uint32_t id; uint64_t handle, layout; };
struct zvp_set { uint32_t id; uint64_t handle, layout; };
struct zvp_rect { uint32_t x, y, width, height; };

struct zvp_vertex { float position[3], uv[2]; };
struct zvp_texture {
    const uint8_t *rgba;
    size_t bytes;
    struct zvp_extent extent;
};
struct zvp_mesh {
    const struct zvp_vertex *vertices;
    const uint32_t *indices;
    uint32_t vertex_count, index_count;
    struct zvp_texture texture;
    float mvp[16];
};
struct zvp_mesh_gpu {
    VkBuffer vertices, indices;
    struct zvp_set descriptors;
};
struct zvp_upload {
    void *context;
    VkResult (*write)(void *, const struct zvp_mesh *, struct zvp_mesh_gpu *);
    void (*release)(void *, struct zvp_mesh_gpu *);
};

/* Buffer callbacks receive byte offsets and index widths of two or four bytes.
 * Draw callback arguments are index count, first index and instance count. */
struct zvp_graphics {
    void (*begin)(void *, VkCommandBuffer, const struct zvp_target *);
    void (*end)(void *, VkCommandBuffer);
    void (*viewport)(void *, VkCommandBuffer, struct zvp_extent);
    void (*scissor)(void *, VkCommandBuffer, struct zvp_rect);
    void (*pipeline)(void *, VkCommandBuffer, uint64_t);
    void (*set)(void *, VkCommandBuffer, uint64_t, uint32_t, uint64_t);
    void (*vertex)(void *, VkCommandBuffer, VkBuffer, uint32_t);
    void (*index)(void *, VkCommandBuffer, VkBuffer, uint32_t, uint32_t);
    void (*draw)(void *, VkCommandBuffer, uint32_t, uint32_t, uint32_t);
};

struct zvp_dispatch {
    VkResult (*caps)(void *, struct zvp_surface_caps *);
    VkResult (*formats)(void *, uint32_t *, struct zvp_format *);
    VkResult (*modes)(void *, uint32_t *, int32_t *);
    VkResult (*create)(void *, const struct zvp_swapchain_desc *, uint64_t *);
    void (*destroy)(void *, uint64_t);
    VkResult (*images)(void *, uint64_t, uint32_t *, VkImage *);
    VkResult (*view)(void *, VkImage, int32_t, uint64_t *);
    void (*drop_view)(void *, uint64_t);
    VkResult (*acquire)(void *, uint64_t, VkFence, uint32_t *);
    VkResult (*present)(void *, uint64_t, uint32_t, VkSemaphore);
    VkResult (*idle)(void *);
    struct zvp_graphics graphics;
};

struct zvp_device {
    const struct zvk_dispatch *frames;
    const struct zvp_dispatch *dispatch;
    void *context;
    VkDevice device;
    VkQueue queue;
    uint32_t family, timestamp_bits;
    float timestamp_period;
};
struct zvp_presenter {
    struct zvp_device device;
    struct zvk_frame_ring ring;
    struct zvk_frame_slot slots[2];
    struct zvp_image images[ZVP_MAX_IMAGES];
    struct zvp_swapchain_desc chain;
    struct zvp_extent requested;
    uint64_t swapchain, generation;
    VkFence acquire_fence;
    uint32_t image_count;
    bool dirty, lost, acquire_pending;
};

struct zvp_pass {
    uint32_t id;
    const void *stream;
    size_t length;
    VkBuffer vertices, indices;
};
struct zvp_frame {
    const zfg_plan *plan;
    const struct zvp_pass *passes;
    size_t pass_count;
    const struct zvp_pipeline *pipelines;
    size_t pipeline_count;
    const struct zvp_set *sets;
    size_t set_count;
    uint32_t color_resource;
    struct zvp_attachment depth;
    uint64_t generation;
};
struct zvp_timing { uint64_t ticks; double us, ms; };
struct zvp_result { struct zvp_timing gpu; uint64_t digest; size_t draws; };

enum zvp_status zvp_init(struct zvp_presenter *, const struct zvp_device *);
enum zvp_status zvp_resize(struct zvp_presenter *, struct zvp_extent);
enum zvp_status zvp_execute(struct zvp_presenter *, const struct zvp_frame *,
                            struct zvp_result *);
enum zvp_status zvp_destroy(struct zvp_presenter *);
enum zvp_status zvp_recover(struct zvp_presenter *, const struct zvp_device *);
enum zvp_status zvp_mesh_upload(struct zvp_presenter *, const struct zvp_upload *,
                                const struct zvp_mesh *, struct zvp_mesh_gpu *);
enum zvp_status zvp_house_pass(zcmdbuf_encoder *, struct zvp_pass *,
                              const struct zvp_mesh *, const struct zvp_mesh_gpu *,
                              uint32_t pass_id, uint32_t pipeline_id);

struct zvp_house_frame {
    const zfg_plan *plan;
    const struct zvp_mesh *mesh;
    const struct zvp_mesh_gpu *gpu;
    struct zvp_pipeline pipeline;
    struct zvp_attachment depth;
    uint32_t pass_id, color_resource;
    uint64_t generation;
};

/* Re-encodes the house pass into caller scratch and executes through present. */
enum zvp_status zvp_render_house(struct zvp_presenter *, const struct zvp_house_frame *,
                                 void *scratch, size_t capacity, struct zvp_result *);

struct zvp_native_graphics {
    VkDevice device;
    PFN_vkVoidFunction begin, end, viewport, scissor, pipeline, set, vertex, index, draw;
    PFN_vkVoidFunction create_pipeline, destroy_pipeline;
    PFN_vkVoidFunction create_set_layout, destroy_set_layout;
    PFN_vkVoidFunction create_layout, destroy_layout, update_sets;
};
extern const struct zvp_graphics zvp_native_graphics;
bool zvp_graphics_load(struct zvp_native_graphics *, PFN_vkGetDeviceProcAddr, VkDevice);
/* Caller owns shaders, descriptor pool/sets, buffers, sampler and image view.
 * Destroy pipelines before layouts, after all submitted uses have completed. */
VkResult zvp_layout_create(struct zvp_native_graphics *, uint64_t *, uint64_t *);
void zvp_layout_drop(struct zvp_native_graphics *, uint64_t, uint64_t);
VkResult zvp_descriptors_write(struct zvp_native_graphics *, uint64_t,
    VkBuffer, VkDeviceSize, VkDeviceSize, uint64_t, uint64_t);
VkResult zvp_pipeline_create(struct zvp_native_graphics *,
    const struct zvp_pipeline_desc *, uint64_t *);
void zvp_pipeline_drop(struct zvp_native_graphics *, uint64_t);

struct zvp_native {
    struct zvp_native_graphics graphics;
    struct zvp_dispatch dispatch;
    const struct zvk_dispatch *frames;
    VkFence present_fences[ZVP_MAX_IMAGES];
    bool pending[ZVP_MAX_IMAGES];
    VkPhysicalDevice physical;
    VkQueue queue;
    uint64_t surface;
    PFN_vkVoidFunction caps, formats, modes, create, destroy, images;
    PFN_vkVoidFunction view, drop_view, acquire, present, idle;
};

/* The caller owns the instance, surface, device and queue. The device must
 * enable swapchain maintenance1, dynamic rendering and synchronization2. */
enum zvp_status zvp_native_load(struct zvp_native *, const struct zvk_loader *,
                                  VkInstance, VkPhysicalDevice, VkDevice, VkQueue,
                                  uint32_t family, uint64_t surface);

struct zvp_mapped_buffer {
    VkBuffer buffer;
    void *mapped;
    size_t capacity;
};
struct zvp_native_upload {
    struct zvp_native_graphics *graphics;
    struct zvk_frame_ring *ring;
    struct zvp_mapped_buffer vertices, indices, uniform, staging;
    VkImage texture;
    uint64_t view, sampler;
    struct zvp_extent extent;
    struct zvp_set descriptors;
    PFN_vkVoidFunction copy;
    bool initialized;
};
/* Caller supplies exclusive, host-coherent mapped buffers and a dedicated,
 * initialized frame ring on the graphics device/queue. The image must be
 * RGBA8 UNORM, one mip/layer, with transfer-dst and sampled usage. Set initialized
 * only when its current layout is SHADER_READ_ONLY_OPTIMAL; otherwise UNDEFINED.
 * Upload waits for completion. Before reusing storage, the caller must complete
 * every draw reading these resources. Pools, handles and mappings remain owned
 * by the caller; release only clears the returned mesh handles. On a failed
 * submitted upload, retire/reinitialize the context before retrying. */
bool zvp_native_upload_bind(struct zvp_native_upload *, PFN_vkGetDeviceProcAddr,
                             struct zvp_upload *);

#endif

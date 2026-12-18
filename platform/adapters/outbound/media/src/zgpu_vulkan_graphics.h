/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Share graphics resources, dispatch and fixture data across the Vulkan adapter.
 */
#ifndef ZGPU_VULKAN_GRAPHICS_H
#define ZGPU_VULKAN_GRAPHICS_H

#include "zgpu_vulkan_session.h"

#ifdef ZGPU_NATIVE_VULKAN
#define ZGPU_GRAPHICS_FUNCTIONS(X) \
    X(GetDeviceQueue) X(CreateImage) X(DestroyImage) X(GetImageMemoryRequirements) \
    X(CreateImageView) X(DestroyImageView) X(BindImageMemory) \
    X(CreateBuffer) X(DestroyBuffer) X(GetBufferMemoryRequirements) X(BindBufferMemory) \
    X(AllocateMemory) X(FreeMemory) X(MapMemory) X(UnmapMemory) \
    X(FlushMappedMemoryRanges) X(InvalidateMappedMemoryRanges) \
    X(CreateShaderModule) X(DestroyShaderModule) X(CreatePipelineLayout) X(DestroyPipelineLayout) \
    X(CreateGraphicsPipelines) X(DestroyPipeline) \
    X(CreateCommandPool) X(DestroyCommandPool) X(AllocateCommandBuffers) \
    X(BeginCommandBuffer) X(EndCommandBuffer) X(CmdPipelineBarrier) \
    X(CmdBindPipeline) X(CmdBindVertexBuffers) X(CmdBindIndexBuffer) X(CmdDrawIndexed) \
    X(CmdCopyImageToBuffer) X(QueueSubmit) X(QueueWaitIdle) \
    X(CreateFence) X(DestroyFence) X(WaitForFences)

#define ZGPU_CLASSIC_FUNCTIONS(X) \
    X(CreateRenderPass) X(DestroyRenderPass) X(CreateFramebuffer) X(DestroyFramebuffer) \
    X(CmdBeginRenderPass) X(CmdEndRenderPass)

#define ZGPU_DYNAMIC_FUNCTIONS(X) X(CmdBeginRendering) X(CmdEndRendering)

#define ZGPU_TIMING_FUNCTIONS(X) \
    X(CreateQueryPool) X(DestroyQueryPool) X(CmdResetQueryPool) \
    X(CmdWriteTimestamp) X(GetQueryPoolResults)

struct zgpu_vk_image {
    VkImage image;
    VkDeviceMemory memory;
    VkImageView view;
};

struct zgpu_vk_buffer {
    VkBuffer buffer;
    VkDeviceMemory memory;
    void *mapped;
    bool coherent;
};

struct zgpu_vertex {
    float position[3];
    float color[3];
    float normal[3];
};

struct zgpu_mesh {
    struct zgpu_vertex vertices[8];
    uint16_t indices[12];
};

static_assert(sizeof(float) == 4);
extern const struct zgpu_mesh zgpu_vk_mesh;
extern const uint32_t zgpu_vk_vertex_spirv[], zgpu_vk_fragment_spirv[];
extern const size_t zgpu_vk_vertex_spirv_size, zgpu_vk_fragment_spirv_size;

struct zgpu_vk_graphics {
    VkDevice device;
    VkQueue queue;
    VkExtent2D extent;
    VkFormat depth_format;
    VkViewport viewport;
    uint32_t family;
    uint32_t timestamp_bits;
    float timestamp_period;
    bool dynamic;
    bool submission_pending;
    struct zgpu_vk_image color, depth;
    struct zgpu_vk_buffer mesh, readback;
    VkShaderModule vertex_shader, fragment_shader;
    VkRenderPass render_pass;
    VkFramebuffer framebuffer;
    VkPipelineLayout layout;
    VkPipeline pipeline;
    VkCommandPool pool;
    VkCommandBuffer cmd;
    VkQueryPool queries;
    VkFence fence;
    ZGPU_GRAPHICS_FUNCTIONS(ZGPU_VK_MEMBER)
    ZGPU_CLASSIC_FUNCTIONS(ZGPU_VK_MEMBER)
    ZGPU_DYNAMIC_FUNCTIONS(ZGPU_VK_MEMBER)
    ZGPU_TIMING_FUNCTIONS(ZGPU_VK_MEMBER)
};

#define ZGPU_COLOR_FORMAT VK_FORMAT_R8G8B8A8_UNORM
#define ZGPU_COLOR_USAGE (VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT)

bool zgpu_vk_create_targets(struct zgpu_vk_graphics *g, const struct zgpu_vk_session *vk,
    size_t bytes);
void zgpu_vk_destroy_targets(const struct zgpu_vk_graphics *g);
bool zgpu_vk_invalidate_readback(const struct zgpu_vk_graphics *g);
bool zgpu_vk_create_pipeline(struct zgpu_vk_graphics *g);
void zgpu_vk_destroy_pipeline(const struct zgpu_vk_graphics *g);
bool zgpu_vk_record_graphics(struct zgpu_vk_graphics *g);
bool zgpu_vk_pixels_match(const struct zgpu_vk_graphics *g);
int zgpu_vk_qualify_graphics(size_t index, VkExtent2D extent, uint8_t *rgba, size_t bytes,
    uint64_t *host_us, uint64_t *gpu_ns, uint32_t api_ceiling);

#endif
#endif

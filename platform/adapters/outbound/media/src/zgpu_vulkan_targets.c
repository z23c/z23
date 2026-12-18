/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Own graphics attachments, mesh upload and host-visible readback memory.
 */
#include "zgpu_vulkan_graphics.h"

#ifdef ZGPU_NATIVE_VULKAN
#include <string.h>

static uint32_t memory_type(const VkPhysicalDeviceMemoryProperties *memory,
    uint32_t bits, VkMemoryPropertyFlags required, VkMemoryPropertyFlags preferred)
{
    uint32_t fallback = UINT32_MAX;
    for (uint32_t i = 0; i < memory->memoryTypeCount; ++i) {
        VkMemoryPropertyFlags flags = memory->memoryTypes[i].propertyFlags;
        if (!(bits & (UINT32_C(1) << i)) || (flags & required) != required)
            continue;
        if ((flags & preferred) == preferred)
            return i;
        fallback = i;
    }
    return fallback;
}

static bool allocate(const struct zgpu_vk_graphics *g, VkMemoryRequirements req,
    uint32_t type, VkDeviceMemory *out)
{
    if (type == UINT32_MAX)
        return false;
    const VkMemoryAllocateInfo info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = req.size, .memoryTypeIndex = type
    };
    return g->AllocateMemory(g->device, &info, NULL, out) == VK_SUCCESS;
}

static bool create_image(const struct zgpu_vk_graphics *g,
    const VkPhysicalDeviceMemoryProperties *memory, struct zgpu_vk_image *image,
    VkFormat format, VkImageUsageFlags usage, VkImageAspectFlags aspect)
{
    const VkImageCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
        .imageType = VK_IMAGE_TYPE_2D, .format = format,
        .extent = {g->extent.width, g->extent.height, 1},
        .mipLevels = 1, .arrayLayers = 1, .samples = VK_SAMPLE_COUNT_1_BIT,
        .tiling = VK_IMAGE_TILING_OPTIMAL, .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
        .usage = usage, .initialLayout = VK_IMAGE_LAYOUT_UNDEFINED
    };
    if (g->CreateImage(g->device, &info, NULL, &image->image) != VK_SUCCESS)
        return false;
    VkMemoryRequirements req;
    g->GetImageMemoryRequirements(g->device, image->image, &req);
    uint32_t type = memory_type(memory, req.memoryTypeBits, 0, VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);
    if (!allocate(g, req, type, &image->memory) ||
        g->BindImageMemory(g->device, image->image, image->memory, 0) != VK_SUCCESS)
        return false;
    const VkImageViewCreateInfo view = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO,
        .image = image->image, .viewType = VK_IMAGE_VIEW_TYPE_2D, .format = format,
        .subresourceRange = {.aspectMask = aspect, .levelCount = 1, .layerCount = 1}
    };
    return g->CreateImageView(g->device, &view, NULL, &image->view) == VK_SUCCESS;
}

static bool create_buffer(const struct zgpu_vk_graphics *g,
    const VkPhysicalDeviceMemoryProperties *memory, struct zgpu_vk_buffer *buffer,
    VkDeviceSize size, VkBufferUsageFlags usage)
{
    const VkBufferCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = size,
        .usage = usage, .sharingMode = VK_SHARING_MODE_EXCLUSIVE
    };
    if (g->CreateBuffer(g->device, &info, NULL, &buffer->buffer) != VK_SUCCESS)
        return false;
    VkMemoryRequirements req;
    g->GetBufferMemoryRequirements(g->device, buffer->buffer, &req);
    uint32_t type = memory_type(memory, req.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (!allocate(g, req, type, &buffer->memory) ||
        g->BindBufferMemory(g->device, buffer->buffer, buffer->memory, 0) != VK_SUCCESS ||
        g->MapMemory(g->device, buffer->memory, 0, VK_WHOLE_SIZE, 0, &buffer->mapped) != VK_SUCCESS)
        return false;
    buffer->coherent = (memory->memoryTypes[type].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
    return true;
}

static bool upload_mesh(const struct zgpu_vk_graphics *g)
{
    memcpy(g->mesh.mapped, &zgpu_vk_mesh, sizeof(zgpu_vk_mesh));
    const VkMappedMemoryRange range = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
        .memory = g->mesh.memory, .size = VK_WHOLE_SIZE
    };
    return g->mesh.coherent || g->FlushMappedMemoryRanges(g->device, 1, &range) == VK_SUCCESS;
}

bool zgpu_vk_invalidate_readback(const struct zgpu_vk_graphics *g)
{
    const VkMappedMemoryRange range = {
        .sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE,
        .memory = g->readback.memory, .size = VK_WHOLE_SIZE
    };
    return g->readback.coherent ||
        g->InvalidateMappedMemoryRanges(g->device, 1, &range) == VK_SUCCESS;
}

bool zgpu_vk_create_targets(struct zgpu_vk_graphics *g, const struct zgpu_vk_session *vk,
    size_t bytes)
{
    return create_image(g, &vk->memory, &g->color, ZGPU_COLOR_FORMAT,
               ZGPU_COLOR_USAGE, VK_IMAGE_ASPECT_COLOR_BIT) &&
           create_image(g, &vk->memory, &g->depth, g->depth_format,
               VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT, VK_IMAGE_ASPECT_DEPTH_BIT) &&
           create_buffer(g, &vk->memory, &g->mesh, sizeof(zgpu_vk_mesh),
               VK_BUFFER_USAGE_VERTEX_BUFFER_BIT | VK_BUFFER_USAGE_INDEX_BUFFER_BIT) &&
           upload_mesh(g) &&
           create_buffer(g, &vk->memory, &g->readback, bytes, VK_BUFFER_USAGE_TRANSFER_DST_BIT);
}

static void destroy_image(const struct zgpu_vk_graphics *g, const struct zgpu_vk_image *image)
{
    if (image->view) g->DestroyImageView(g->device, image->view, NULL);
    if (image->image) g->DestroyImage(g->device, image->image, NULL);
    if (image->memory) g->FreeMemory(g->device, image->memory, NULL);
}

static void destroy_buffer(const struct zgpu_vk_graphics *g, const struct zgpu_vk_buffer *buffer)
{
    if (buffer->mapped) g->UnmapMemory(g->device, buffer->memory);
    if (buffer->buffer) g->DestroyBuffer(g->device, buffer->buffer, NULL);
    if (buffer->memory) g->FreeMemory(g->device, buffer->memory, NULL);
}

void zgpu_vk_destroy_targets(const struct zgpu_vk_graphics *g)
{
    destroy_buffer(g, &g->readback);
    destroy_buffer(g, &g->mesh);
    destroy_image(g, &g->depth);
    destroy_image(g, &g->color);
}
#endif

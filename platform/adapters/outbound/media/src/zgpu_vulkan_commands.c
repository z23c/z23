/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Record attachment transitions, indexed drawing, timestamps and readback.
 */
#include "zgpu_vulkan_graphics.h"

#ifdef ZGPU_NATIVE_VULKAN
static void prepare_attachments(const struct zgpu_vk_graphics *g)
{
    const VkImageMemoryBarrier barriers[] = {
        {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
         .dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,
         .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED, .newLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
         .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
         .image = g->color.image, .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}},
        {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
         .dstAccessMask = VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT |
                          VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT,
         .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED,
         .newLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
         .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
         .image = g->depth.image, .subresourceRange = {VK_IMAGE_ASPECT_DEPTH_BIT, 0, 1, 0, 1}}
    };
    g->CmdPipelineBarrier(g->cmd, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,
        VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT |
        VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT | VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT,
        0, 0, NULL, 0, NULL, 2, barriers);
}

static void begin_dynamic(const struct zgpu_vk_graphics *g, const VkClearValue *clear)
{
    const VkRenderingAttachmentInfo color = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
        .imageView = g->color.view, .imageLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
        .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
        .clearValue = clear[0]
    };
    const VkRenderingAttachmentInfo depth = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO,
        .imageView = g->depth.view, .imageLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
        .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
        .clearValue = clear[1]
    };
    const VkRenderingInfo info = {
        .sType = VK_STRUCTURE_TYPE_RENDERING_INFO, .renderArea = {.extent = g->extent},
        .layerCount = 1, .colorAttachmentCount = 1, .pColorAttachments = &color,
        .pDepthAttachment = &depth
    };
    g->CmdBeginRendering(g->cmd, &info);
}

static void draw_mesh(const struct zgpu_vk_graphics *g)
{
    const VkClearValue clear[] = {
        {.color.float32 = {0, 0, 0, 1}},
        {.depthStencil = {.depth = 1.0f}}
    };
    if (g->dynamic) {
        begin_dynamic(g, clear);
    } else {
        const VkRenderPassBeginInfo begin = {
            .sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, .renderPass = g->render_pass,
            .framebuffer = g->framebuffer, .renderArea = {.extent = g->extent},
            .clearValueCount = 2, .pClearValues = clear
        };
        g->CmdBeginRenderPass(g->cmd, &begin, VK_SUBPASS_CONTENTS_INLINE);
    }

    const VkDeviceSize offset = 0;
    g->CmdBindPipeline(g->cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, g->pipeline);
    g->CmdBindVertexBuffers(g->cmd, 0, 1, &g->mesh.buffer, &offset);
    g->CmdBindIndexBuffer(g->cmd, g->mesh.buffer, offsetof(struct zgpu_mesh, indices), VK_INDEX_TYPE_UINT16);
    g->CmdDrawIndexed(g->cmd, sizeof(zgpu_vk_mesh.indices) / sizeof(*zgpu_vk_mesh.indices),
        1, 0, 0, 0);

    if (g->dynamic)
        g->CmdEndRendering(g->cmd);
    else
        g->CmdEndRenderPass(g->cmd);
}

static void copy_color(const struct zgpu_vk_graphics *g)
{
    const VkImageMemoryBarrier ready = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT,
        .oldLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, .newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = g->color.image, .subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1}
    };
    g->CmdPipelineBarrier(g->cmd, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
        VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &ready);

    const VkBufferImageCopy copy = {
        .imageSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT, .layerCount = 1},
        .imageExtent = {g->extent.width, g->extent.height, 1}
    };
    g->CmdCopyImageToBuffer(g->cmd, g->color.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
        g->readback.buffer, 1, &copy);

    const VkMemoryBarrier host = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT, .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    g->CmdPipelineBarrier(g->cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
        VK_PIPELINE_STAGE_HOST_BIT, 0, 1, &host, 0, NULL, 0, NULL);
}

static bool create_command_buffer(struct zgpu_vk_graphics *g)
{
    const VkCommandPoolCreateInfo pool = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = g->family
    };
    if (g->CreateCommandPool(g->device, &pool, NULL, &g->pool) != VK_SUCCESS)
        return false;
    const VkCommandBufferAllocateInfo info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = g->pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1
    };
    return g->AllocateCommandBuffers(g->device, &info, &g->cmd) == VK_SUCCESS;
}

static bool create_queries(struct zgpu_vk_graphics *g)
{
    const VkQueryPoolCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
        .queryType = VK_QUERY_TYPE_TIMESTAMP, .queryCount = 2
    };
    return g->CreateQueryPool(g->device, &info, NULL, &g->queries) == VK_SUCCESS;
}

static void timestamp(const struct zgpu_vk_graphics *g, VkPipelineStageFlagBits stage,
    uint32_t index)
{
    g->CmdWriteTimestamp(g->cmd, stage, g->queries, index);
    g->CmdPipelineBarrier(g->cmd, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
        VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, 0, 0, NULL, 0, NULL, 0, NULL);
}

bool zgpu_vk_record_graphics(struct zgpu_vk_graphics *g)
{
    if (!create_command_buffer(g) || (g->timestamp_bits && !create_queries(g)))
        return false;
    const VkCommandBufferBeginInfo begin = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT
    };
    if (g->BeginCommandBuffer(g->cmd, &begin) != VK_SUCCESS)
        return false;
    if (g->queries) {
        g->CmdResetQueryPool(g->cmd, g->queries, 0, 2);
        timestamp(g, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, 0);
    }
    prepare_attachments(g);
    draw_mesh(g);
    if (g->queries)
        timestamp(g, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 1);
    copy_color(g);
    return g->EndCommandBuffer(g->cmd) == VK_SUCCESS;
}
#endif

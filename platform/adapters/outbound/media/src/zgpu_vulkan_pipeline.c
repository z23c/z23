/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Build the same indexed depth-tested pipeline for dynamic and classic rendering.
 */
#include "zgpu_vulkan_graphics.h"

#ifdef ZGPU_NATIVE_VULKAN
static bool create_render_pass(struct zgpu_vk_graphics *g)
{
    const VkAttachmentDescription attachments[] = {
        {.format = ZGPU_COLOR_FORMAT, .samples = VK_SAMPLE_COUNT_1_BIT,
         .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_STORE,
         .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
         .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
         .initialLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,
         .finalLayout = VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL},
        {.format = g->depth_format, .samples = VK_SAMPLE_COUNT_1_BIT,
         .loadOp = VK_ATTACHMENT_LOAD_OP_CLEAR, .storeOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
         .stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE,
         .stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE,
         .initialLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
         .finalLayout = VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL}
    };
    const VkAttachmentReference color = {0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    const VkAttachmentReference depth = {1, VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};
    const VkSubpassDescription subpass = {
        .pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS,
        .colorAttachmentCount = 1, .pColorAttachments = &color, .pDepthStencilAttachment = &depth
    };
    const VkRenderPassCreateInfo pass = {
        .sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO,
        .attachmentCount = 2, .pAttachments = attachments, .subpassCount = 1, .pSubpasses = &subpass
    };
    if (g->CreateRenderPass(g->device, &pass, NULL, &g->render_pass) != VK_SUCCESS)
        return false;
    const VkImageView views[] = {g->color.view, g->depth.view};
    const VkFramebufferCreateInfo framebuffer = {
        .sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, .renderPass = g->render_pass,
        .attachmentCount = 2, .pAttachments = views, .layers = 1,
        .width = g->extent.width, .height = g->extent.height
    };
    return g->CreateFramebuffer(g->device, &framebuffer, NULL, &g->framebuffer) == VK_SUCCESS;
}

static bool create_shader(const struct zgpu_vk_graphics *g, const uint32_t *code, size_t size,
    VkShaderModule *shader)
{
    const VkShaderModuleCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = size, .pCode = code
    };
    return g->CreateShaderModule(g->device, &info, NULL, shader) == VK_SUCCESS;
}

static bool create_pipeline(struct zgpu_vk_graphics *g)
{
    const VkPipelineShaderStageCreateInfo stages[] = {
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_VERTEX_BIT, .module = g->vertex_shader, .pName = "main"},
        {.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
         .stage = VK_SHADER_STAGE_FRAGMENT_BIT, .module = g->fragment_shader, .pName = "main"}
    };
    const VkVertexInputBindingDescription binding = {0, sizeof(struct zgpu_vertex), VK_VERTEX_INPUT_RATE_VERTEX};
    const VkVertexInputAttributeDescription attributes[] = {
        {0, 0, VK_FORMAT_R32G32B32_SFLOAT, offsetof(struct zgpu_vertex, position)},
        {1, 0, VK_FORMAT_R32G32B32_SFLOAT, offsetof(struct zgpu_vertex, color)},
        {2, 0, VK_FORMAT_R32G32B32_SFLOAT, offsetof(struct zgpu_vertex, normal)}
    };
    const VkPipelineVertexInputStateCreateInfo vertices = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO,
        .vertexBindingDescriptionCount = 1, .pVertexBindingDescriptions = &binding,
        .vertexAttributeDescriptionCount = 3, .pVertexAttributeDescriptions = attributes
    };
    const VkPipelineInputAssemblyStateCreateInfo assembly = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO,
        .topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST
    };
    const VkRect2D scissor = {.extent = g->extent};
    const VkPipelineViewportStateCreateInfo viewport = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO,
        .viewportCount = 1, .pViewports = &g->viewport, .scissorCount = 1, .pScissors = &scissor
    };
    const VkPipelineRasterizationStateCreateInfo raster = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO,
        .polygonMode = VK_POLYGON_MODE_FILL, .cullMode = VK_CULL_MODE_NONE, .lineWidth = 1.0f
    };
    const VkPipelineMultisampleStateCreateInfo samples = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO,
        .rasterizationSamples = VK_SAMPLE_COUNT_1_BIT
    };
    const VkPipelineDepthStencilStateCreateInfo depth = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO,
        .depthTestEnable = 1, .depthWriteEnable = 1, .depthCompareOp = VK_COMPARE_OP_LESS
    };
    const VkPipelineColorBlendAttachmentState write_rgba = {
        .colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                          VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT
    };
    const VkPipelineColorBlendStateCreateInfo blend = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO,
        .attachmentCount = 1, .pAttachments = &write_rgba
    };
    const VkFormat color = ZGPU_COLOR_FORMAT;
    const VkPipelineRenderingCreateInfo rendering = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO,
        .colorAttachmentCount = 1, .pColorAttachmentFormats = &color,
        .depthAttachmentFormat = g->depth_format
    };
    const VkGraphicsPipelineCreateInfo info = {
        .sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,
        .pNext = g->dynamic ? &rendering : NULL,
        .stageCount = 2, .pStages = stages, .pVertexInputState = &vertices,
        .pInputAssemblyState = &assembly, .pViewportState = &viewport,
        .pRasterizationState = &raster, .pMultisampleState = &samples,
        .pDepthStencilState = &depth, .pColorBlendState = &blend,
        .layout = g->layout, .renderPass = g->render_pass, .basePipelineIndex = -1
    };
    return g->CreateGraphicsPipelines(g->device, 0, 1, &info, NULL, &g->pipeline) == VK_SUCCESS;
}

bool zgpu_vk_create_pipeline(struct zgpu_vk_graphics *g)
{
    const VkPipelineLayoutCreateInfo layout = {.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
    return (g->dynamic || create_render_pass(g)) &&
        create_shader(g, zgpu_vk_vertex_spirv, zgpu_vk_vertex_spirv_size, &g->vertex_shader) &&
        create_shader(g, zgpu_vk_fragment_spirv, zgpu_vk_fragment_spirv_size, &g->fragment_shader) &&
        g->CreatePipelineLayout(g->device, &layout, NULL, &g->layout) == VK_SUCCESS &&
        create_pipeline(g);
}

void zgpu_vk_destroy_pipeline(const struct zgpu_vk_graphics *g)
{
    if (g->pipeline) g->DestroyPipeline(g->device, g->pipeline, NULL);
    if (g->layout) g->DestroyPipelineLayout(g->device, g->layout, NULL);
    if (g->fragment_shader) g->DestroyShaderModule(g->device, g->fragment_shader, NULL);
    if (g->vertex_shader) g->DestroyShaderModule(g->device, g->vertex_shader, NULL);
    if (g->framebuffer) g->DestroyFramebuffer(g->device, g->framebuffer, NULL);
    if (g->render_pass) g->DestroyRenderPass(g->device, g->render_pass, NULL);
}
#endif

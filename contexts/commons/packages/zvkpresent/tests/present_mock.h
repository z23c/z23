/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_PRESENT_MOCK_H
#define ZVP_PRESENT_MOCK_H
static VkResult caps(void *ctx, struct zvp_surface_caps *out)
{
    assert(ctx == &m);
    *out = (struct zvp_surface_caps){m.extent, {1, 1}, {4096, 4096}, 2, 3, 1, 1};
    return VK_SUCCESS;
}
static VkResult formats(void *ctx, uint32_t *count, struct zvp_format *out)
{
    (void)ctx;
    if (out) { assert(*count >= 1); *out = (struct zvp_format){ZVP_FORMAT_BGRA8_SRGB, 0}; }
    *count = 1; return VK_SUCCESS;
}
static VkResult modes(void *ctx, uint32_t *count, int32_t *out)
{
    (void)ctx;
    if (out) { assert(*count >= 1); *out = ZVP_PRESENT_FIFO; }
    *count = 1; return VK_SUCCESS;
}
static VkResult chain_create(void *ctx, const struct zvp_swapchain_desc *desc, uint64_t *out)
{
    (void)ctx; assert(desc->count >= 2 && desc->count <= 3);
    assert(desc->extent.width && desc->extent.height);
    ++m.chains; *out = ++m.next_handle; return VK_SUCCESS;
}
static void chain_destroy(void *ctx, uint64_t chain)
{ (void)ctx; assert(chain); ++m.chain_drops; }
static VkResult images(void *ctx, uint64_t chain, uint32_t *count, VkImage *out)
{
    (void)ctx; assert(chain);
    if (m.zero_images) { *count = 0; return VK_SUCCESS; }
    if (out) { assert(*count >= 2); out[0] = 501; out[1] = 502; }
    *count = 2; return VK_SUCCESS;
}
static VkResult view(void *ctx, VkImage image, int32_t format, uint64_t *out)
{
    (void)ctx; assert(image >= 501 && format == ZVP_FORMAT_BGRA8_SRGB);
    ++m.views; *out = image + 100; return VK_SUCCESS;
}
static void drop_view(void *ctx, uint64_t image)
{ (void)ctx; assert(image); ++m.drops; }
static VkResult acquire(void *ctx, uint64_t chain, VkFence fence, uint32_t *index)
{
    (void)ctx; assert(chain && fence); ++m.acquires; *index = m.presents % 2;
    VkResult result = m.acquire_result; m.acquire_result = VK_SUCCESS; return result;
}
static VkResult present(void *ctx, uint64_t chain, uint32_t index, VkSemaphore ready)
{
    (void)ctx; assert(chain && index < 2 && ready && ready == m.present_signal); ++m.presents;
    VkResult result = m.present_result; m.present_result = VK_SUCCESS; return result;
}
static VkResult idle(void *ctx) { (void)ctx; return m.lost ? VK_ERROR_DEVICE_LOST : VK_SUCCESS; }
static void render_begin(void *ctx, VkCommandBuffer cmd, const struct zvp_target *target)
{
    (void)ctx; assert(cmd && target->color.image >= 501 && target->color.view >= 601);
    assert(target->extent.width == m.extent.width);
    assert(!target->depth.image || target->depth.image == 701); ++m.begins;
    if (target->clear_color) ++m.clear_begins;
}
static void render_end(void *ctx, VkCommandBuffer cmd)
{ (void)ctx; assert(cmd); ++m.ends; }
static void viewport(void *ctx, VkCommandBuffer cmd, struct zvp_extent extent)
{ (void)ctx; assert(cmd && extent.width == m.extent.width); ++m.viewports; }
static void scissor(void *ctx, VkCommandBuffer cmd, struct zvp_rect rect)
{
    (void)ctx; assert(cmd && !rect.x && !rect.y);
    assert(rect.width == m.extent.width && rect.height == m.extent.height); ++m.scissors;
}
static void pipeline(void *ctx, VkCommandBuffer cmd, uint64_t handle)
{ (void)ctx; assert(cmd && handle == 801 && m.pipeline_live); ++m.pipelines; }
static void set(void *ctx, VkCommandBuffer cmd, uint64_t layout, uint32_t index, uint64_t handle)
{ (void)ctx; assert(cmd && layout == 802 && index == 0 && handle == 803 && m.gpu_live); ++m.sets; }
static void vertex(void *ctx, VkCommandBuffer cmd, VkBuffer buffer, uint32_t offset)
{ (void)ctx; assert(cmd && buffer == 901 && offset == 0); ++m.vertices; }
static void index_buffer(void *ctx, VkCommandBuffer cmd, VkBuffer buffer, uint32_t offset, uint32_t width)
{ (void)ctx; assert(cmd && buffer == 902 && offset == 0 && width == 4); ++m.indices; }
static void draw(void *ctx, VkCommandBuffer cmd, uint32_t count, uint32_t first, uint32_t instances)
{ (void)ctx; assert(cmd && count == 54 && first == 0 && instances == 1); ++m.draws; }
static struct zvp_dispatch present_dispatch(void)
{
    return (struct zvp_dispatch){caps, formats, modes, chain_create, chain_destroy,
        images, view, drop_view, acquire, present, idle,
        {render_begin, render_end, viewport, scissor, pipeline, set, vertex, index_buffer, draw}};
}
static VkResult upload(void *ctx, const struct zvp_mesh *mesh, struct zvp_mesh_gpu *gpu)
{
    (void)ctx; assert(mesh->vertex_count == 38 && mesh->index_count == 54);
    assert(mesh->texture.bytes == 16 && mesh->texture.extent.width == 2);
    assert(mesh->texture.rgba[0] == 180 && mesh->texture.rgba[7] == 255);
    assert(mesh->vertices[34].position[1] == 3.0f && mesh->indices[53] == 37);
    assert(mesh->mvp[0] == 1.2f && mesh->mvp[14] == -5.2f && mesh->mvp[15] == 1.0f && !m.gpu_live);
    ++m.uploads; m.gpu_live = true;
    *gpu = (struct zvp_mesh_gpu){901, 902, {4, 803, 802}}; return VK_SUCCESS;
}
static void release(void *ctx, struct zvp_mesh_gpu *gpu)
{
    (void)ctx; assert(gpu->vertices == 901 && m.gpu_live);
    ++m.releases; m.gpu_live = false; memset(gpu, 0, sizeof(*gpu));
}
static struct zvp_pipeline pipeline_create(VkDevice device)
{
    assert(device && !m.pipeline_live); ++m.pipeline_creates; m.pipeline_live = true;
    return (struct zvp_pipeline){3,801,802};
}
static void pipeline_drop(struct zvp_pipeline *pipeline)
{
    assert(pipeline->handle == 801 && m.pipeline_live); ++m.pipeline_drops;
    m.pipeline_live = false; *pipeline = (struct zvp_pipeline){0};
}
#endif

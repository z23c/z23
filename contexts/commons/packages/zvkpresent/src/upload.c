/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zvkpresent/zvkpresent.h>
#include <string.h>

struct upload_region {
    VkDeviceSize offset;
    uint32_t row_length, image_height;
    struct { uint32_t aspects, mip, base_layer, layers; } subresource;
    struct { int32_t x, y, z; } image_offset;
    struct VkExtent3D extent;
};
static bool valid_span(const struct zvp_mapped_buffer *b)
{
    return b->buffer && b->mapped && b->capacity;
}
static VkResult upload_status(enum zvk_status s)
{
    if (s == ZVK_OK) return VK_SUCCESS;
    if (s == ZVK_ERR_DEVICE_LOST) return VK_ERROR_DEVICE_LOST;
    return VK_ERROR_INITIALIZATION_FAILED;
}
static enum zvk_status transition(struct zvp_native_upload *u,
                                  enum zvk_resource_state before,
                                  enum zvk_resource_state after)
{
    const struct zvk_barrier b={.before=before,.after=after,.image=u->texture,
        .src_queue_family=VK_QUEUE_FAMILY_IGNORED,.dst_queue_family=VK_QUEUE_FAMILY_IGNORED,
        .subresource={.aspectMask=VK_IMAGE_ASPECT_COLOR_BIT,.levelCount=1,.layerCount=1}};
    return zvk_frame_record_barrier(u->ring,&b);
}
static VkResult upload_texture(struct zvp_native_upload *u)
{
    size_t slot;
    enum zvk_status s=zvk_frame_begin(u->ring,&slot);
    if (s!=ZVK_OK) return upload_status(s);
    s=transition(u,u->initialized ? ZVK_RESOURCE_SHADER_READ : ZVK_RESOURCE_UNDEFINED,
                  ZVK_RESOURCE_TRANSFER_DST);
    if (s!=ZVK_OK) { u->ring->recording=false; return upload_status(s); }
    const struct upload_region region={
        .subresource={VK_IMAGE_ASPECT_COLOR_BIT,0,0,1},
        .extent={u->extent.width,u->extent.height,1}};
    ((void (ZVK_CALL *)(VkCommandBuffer,VkBuffer,VkImage,VkImageLayout,uint32_t,
                         const struct upload_region *))u->copy)(
        u->ring->slots[slot].command_buffer,u->staging.buffer,u->texture,
        VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,1,&region);
    s=transition(u,ZVK_RESOURCE_TRANSFER_DST,ZVK_RESOURCE_SHADER_READ);
    if (s!=ZVK_OK) { u->ring->recording=false; return upload_status(s); }
    s=zvk_frame_end(u->ring);
    if (s==ZVK_OK) s=zvk_frame_wait_all(u->ring);
    if (s==ZVK_OK) u->initialized=true;
    return upload_status(s);
}
static bool upload_fits(const struct zvp_native_upload *u,const struct zvp_mesh *m)
{
    if (!m || !m->vertices || !m->indices || !m->texture.rgba ||
        !m->vertex_count || !m->index_count) return false;
    if (m->texture.extent.width!=u->extent.width ||
        m->texture.extent.height!=u->extent.height) return false;
    if (m->vertex_count>u->vertices.capacity/sizeof(struct zvp_vertex) ||
        m->index_count>u->indices.capacity/sizeof(uint32_t)) return false;
    if (u->extent.width>SIZE_MAX/4/u->extent.height) return false;
    size_t bytes=(size_t)u->extent.width*u->extent.height*4;
    return bytes<=u->staging.capacity && bytes<=m->texture.bytes;
}
static VkResult write_mesh(void *context,const struct zvp_mesh *m,struct zvp_mesh_gpu *out)
{
    struct zvp_native_upload *u=context;
    if (!u || !out || !upload_fits(u,m)) return VK_ERROR_INITIALIZATION_FAILED;
    if (u->ring->state==ZVK_DEVICE_LOST) return VK_ERROR_DEVICE_LOST;
    if (u->ring->state!=ZVK_DEVICE_READY || u->ring->recording)
        return VK_ERROR_INITIALIZATION_FAILED;
    VkResult r=upload_status(zvk_frame_wait_all(u->ring));
    if (r!=VK_SUCCESS) return r;
    memcpy(u->vertices.mapped,m->vertices,(size_t)m->vertex_count*sizeof(struct zvp_vertex));
    memcpy(u->indices.mapped,m->indices,(size_t)m->index_count*sizeof(uint32_t));
    memcpy(u->uniform.mapped,m->mvp,sizeof m->mvp);
    memcpy(u->staging.mapped,m->texture.rgba,(size_t)u->extent.width*u->extent.height*4);
    r=upload_texture(u);
    if (r!=VK_SUCCESS) return r;
    r=zvp_descriptors_write(u->graphics,u->descriptors.handle,u->uniform.buffer,0,
                             sizeof m->mvp,u->sampler,u->view);
    if (r==VK_SUCCESS) *out=(struct zvp_mesh_gpu){u->vertices.buffer,u->indices.buffer,
                                                u->descriptors};
    return r;
}
static void release_mesh(void *context,struct zvp_mesh_gpu *mesh)
{
    (void)context;
    if (mesh) *mesh=(struct zvp_mesh_gpu){0};
}
static bool valid_resources(const struct zvp_native_upload *u)
{
    return valid_span(&u->vertices) && valid_span(&u->indices) &&
        valid_span(&u->uniform) && valid_span(&u->staging) &&
        u->extent.width && u->extent.height && u->texture && u->view && u->sampler;
}
static bool valid_upload_device(const struct zvp_native_upload *u)
{
    return u->graphics && u->ring && u->graphics->device &&
        u->ring->device==u->graphics->device && u->ring->state==ZVK_DEVICE_READY &&
        u->graphics->update_sets;
}
bool zvp_native_upload_bind(struct zvp_native_upload *u,PFN_vkGetDeviceProcAddr get,
                             struct zvp_upload *out)
{
    if (!out) return false;
    *out=(struct zvp_upload){0};
    if (!u || !get || !valid_upload_device(u) || !valid_resources(u)) return false;
    if (u->uniform.capacity<sizeof(float)*16 || !u->descriptors.handle ||
        !u->descriptors.layout) return false;
    u->copy=get(u->graphics->device,"vkCmdCopyBufferToImage");
    if (!u->copy) return false;
    *out=(struct zvp_upload){u,write_mesh,release_mesh};
    return true;
}

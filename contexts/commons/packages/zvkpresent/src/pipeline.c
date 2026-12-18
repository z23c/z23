/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "graphics_abi.h"

VkResult zvp_layout_create(struct zvp_native_graphics *g, uint64_t *set, uint64_t *layout)
{
    if (!g || !set || !layout || set==layout || !g->create_set_layout ||
        !g->create_layout || !g->destroy_set_layout) return VK_ERROR_INITIALIZATION_FAILED;
    *set=0; *layout=0;
    const struct gp_binding bindings[2]={{0,6,1,1,NULL},{1,1,1,0x10,NULL}};
    const struct gp_set_layout s={.type=32,.next=NULL,.flags=0,.count=2,.bindings=bindings};
    VkResult r=((gp_create)g->create_set_layout)(g->device,&s,NULL,set);
    if (r!=VK_SUCCESS) return r;
    const struct gp_layout l={.type=30,.next=NULL,.flags=0,.count=1,.sets=set};
    r=((gp_create)g->create_layout)(g->device,&l,NULL,layout);
    if (r!=VK_SUCCESS) {
        ((gp_destroy)g->destroy_set_layout)(g->device,*set,NULL);
        *set=0; *layout=0;
    }
    return r;
}
void zvp_layout_drop(struct zvp_native_graphics *g, uint64_t set, uint64_t layout)
{
    if (!g) return;
    if (layout && g->destroy_layout) ((gp_destroy)g->destroy_layout)(g->device,layout,NULL);
    if (set && g->destroy_set_layout) ((gp_destroy)g->destroy_set_layout)(g->device,set,NULL);
}
VkResult zvp_descriptors_write(struct zvp_native_graphics *g, uint64_t set,
    VkBuffer buffer, VkDeviceSize offset, VkDeviceSize range, uint64_t sampler, uint64_t view)
{
    if (!g || !g->update_sets || !set || !buffer || !range || !sampler || !view)
        return VK_ERROR_INITIALIZATION_FAILED;
    const struct gp_buffer b={buffer,offset,range};
    const struct gp_image i={sampler,view,VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
    const struct gp_write w[2]={
        {.type=35,.set=set,.binding=0,.count=1,.descriptor=6,.buffer=&b},
        {.type=35,.set=set,.binding=1,.count=1,.descriptor=1,.image=&i}};
    ((void (ZVK_CALL *)(VkDevice,uint32_t,const struct gp_write *,uint32_t,const void *))
        g->update_sets)(g->device,2,w,0,NULL);
    return VK_SUCCESS;
}
VkResult zvp_pipeline_create(struct zvp_native_graphics *g,
    const struct zvp_pipeline_desc *d, uint64_t *out)
{
    if (!g || !d || !out || !g->create_pipeline || !d->layout ||
        !d->vertex_shader || !d->fragment_shader || !d->color_format)
        return VK_ERROR_INITIALIZATION_FAILED;
    *out=0;
    const struct gp_stage stages[2]={
        {.type=18,.next=NULL,.flags=0,.stage=1,.module=d->vertex_shader,.name="main"},
        {.type=18,.next=NULL,.flags=0,.stage=0x10,.module=d->fragment_shader,.name="main"}};
    const struct gp_vertex_binding binding={0,sizeof(struct zvp_vertex),0};
    const struct gp_attribute attrs[2]={
        {0,0,106,offsetof(struct zvp_vertex,position)},
        {1,0,103,offsetof(struct zvp_vertex,uv)}};
    const struct gp_vertex_input v={.type=19,.next=NULL,.flags=0,.bindings=1,.binding=&binding,
        .attributes=2,.attribute=attrs};
    const struct gp_assembly a={.type=20,.next=NULL,.flags=0,.topology=3};
    const struct gp_view_state vs={.type=22,.next=NULL,.flags=0,.viewports=1,.scissors=1};
    const struct gp_raster r={.type=23,.next=NULL,.flags=0,.width=1.0f};
    const struct gp_samples s={.type=24,.next=NULL,.flags=0,.samples=1};
    const struct gp_depth depth={.type=25,.next=NULL,.flags=0,.test=d->depth_format!=0,
        .write=d->depth_format!=0,.compare=1,.max=1.0f};
    const struct gp_blend_attachment ba={.mask=15};
    const struct gp_blend b={.type=26,.next=NULL,.flags=0,.count=1,.attachments=&ba};
    const int32_t dynamic_states[2]={0,1};
    const struct gp_dynamic dy={.type=27,.next=NULL,.flags=0,.count=2,.states=dynamic_states};
    const struct gp_rendering rendering={.type=1000044002,.count=1,
        .colors=&d->color_format,.depth=d->depth_format,.stencil=d->stencil_format};
    const struct gp_pipeline p={.type=28,.next=&rendering,.flags=0,.count=2,.stages=stages,
        .vertex=&v,.assembly=&a,.viewport=&vs,.raster=&r,.samples=&s,
        .depth=&depth,.blend=&b,.dynamic=&dy,.layout=d->layout,.base_index=-1};
    return ((VkResult (ZVK_CALL *)(VkDevice,uint64_t,uint32_t,const struct gp_pipeline *,const void *,uint64_t *))
        g->create_pipeline)(g->device,0,1,&p,NULL,out);
}
void zvp_pipeline_drop(struct zvp_native_graphics *g, uint64_t pipeline)
{
    if (g && pipeline && g->destroy_pipeline)
        ((gp_destroy)g->destroy_pipeline)(g->device,pipeline,NULL);
}

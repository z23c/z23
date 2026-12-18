/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "graphics_abi.h"

static void begin(void *p, VkCommandBuffer cmd, const struct zvp_target *t)
{
    struct zvp_native_graphics *g = p;
    struct gp_attachment c = {.type=1000044001, .view=t->color.view,
        .layout=VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL, .load=t->clear_color ? 1 : 0, .store=0};
    struct gp_attachment d = {.type=1000044001, .view=t->depth.view,
        .layout=VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL, .load=t->clear_depth ? 1 : 0, .store=0,
        .clear.ds={1.0f,0}};
    struct gp_render r = {.type=1000044000, .area={0,0,t->extent.width,t->extent.height},
        .layers=1, .colors=1, .color=&c};
    if (t->depth.view && (t->depth.aspects & VK_IMAGE_ASPECT_DEPTH_BIT)) r.depth=&d;
    if (t->depth.view && (t->depth.aspects & VK_IMAGE_ASPECT_STENCIL_BIT)) r.stencil=&d;
    ((void (ZVK_CALL *)(VkCommandBuffer,const struct gp_render *))g->begin)(cmd,&r);
}
static void end(void *p, VkCommandBuffer c)
{
    ((void (ZVK_CALL *)(VkCommandBuffer))((struct zvp_native_graphics *)p)->end)(c);
}
static void viewport(void *p, VkCommandBuffer c, struct zvp_extent e)
{
    struct gp_viewport v={0,0,(float)e.width,(float)e.height,0,1};
    ((void (ZVK_CALL *)(VkCommandBuffer,uint32_t,uint32_t,const struct gp_viewport *))
        ((struct zvp_native_graphics *)p)->viewport)(c,0,1,&v);
}
static void scissor(void *p, VkCommandBuffer c, struct zvp_rect r)
{
    struct gp_rect s={(int32_t)r.x,(int32_t)r.y,r.width,r.height};
    ((void (ZVK_CALL *)(VkCommandBuffer,uint32_t,uint32_t,const struct gp_rect *))
        ((struct zvp_native_graphics *)p)->scissor)(c,0,1,&s);
}
static void pipeline(void *p, VkCommandBuffer c, uint64_t h)
{
    ((void (ZVK_CALL *)(VkCommandBuffer,int32_t,uint64_t))
        ((struct zvp_native_graphics *)p)->pipeline)(c,0,h);
}
static void set(void *p, VkCommandBuffer c, uint64_t l, uint32_t n, uint64_t s)
{
    ((void (ZVK_CALL *)(VkCommandBuffer,int32_t,uint64_t,uint32_t,uint32_t,const uint64_t *,uint32_t,const uint32_t *))
        ((struct zvp_native_graphics *)p)->set)(c,0,l,n,1,&s,0,NULL);
}
static void vertex(void *p, VkCommandBuffer c, VkBuffer b, uint32_t offset)
{
    VkDeviceSize o=offset;
    ((void (ZVK_CALL *)(VkCommandBuffer,uint32_t,uint32_t,const VkBuffer *,const VkDeviceSize *))
        ((struct zvp_native_graphics *)p)->vertex)(c,0,1,&b,&o);
}
static void index(void *p, VkCommandBuffer c, VkBuffer b, uint32_t offset, uint32_t width)
{
    ((void (ZVK_CALL *)(VkCommandBuffer,VkBuffer,VkDeviceSize,int32_t))
        ((struct zvp_native_graphics *)p)->index)(c,b,offset,(width == 4 ? 1 : 0));
}
static void draw(void *p, VkCommandBuffer c, uint32_t count, uint32_t first, uint32_t instances)
{
    ((void (ZVK_CALL *)(VkCommandBuffer,uint32_t,uint32_t,uint32_t,int32_t,uint32_t))
        ((struct zvp_native_graphics *)p)->draw)(c,count,instances,first,0,0);
}
const struct zvp_graphics zvp_native_graphics={begin,end,viewport,scissor,pipeline,set,vertex,index,draw};

bool zvp_graphics_load(struct zvp_native_graphics *g, PFN_vkGetDeviceProcAddr get, VkDevice d)
{
    if (!g || !get || !d) return false;
    *g=(struct zvp_native_graphics){.device=d};
    const char *names[]={"vkCmdBeginRendering","vkCmdEndRendering",
        "vkCmdSetViewport","vkCmdSetScissor","vkCmdBindPipeline",
        "vkCmdBindDescriptorSets","vkCmdBindVertexBuffers","vkCmdBindIndexBuffer",
        "vkCmdDrawIndexed","vkCreateGraphicsPipelines","vkDestroyPipeline",
        "vkCreateDescriptorSetLayout","vkDestroyDescriptorSetLayout",
        "vkCreatePipelineLayout","vkDestroyPipelineLayout","vkUpdateDescriptorSets"};
    PFN_vkVoidFunction *fields[]={&g->begin,&g->end,&g->viewport,&g->scissor,
        &g->pipeline,&g->set,&g->vertex,&g->index,&g->draw,&g->create_pipeline,
        &g->destroy_pipeline,&g->create_set_layout,&g->destroy_set_layout,
        &g->create_layout,&g->destroy_layout,&g->update_sets};
    for (size_t i=0;i<sizeof(names)/sizeof(names[0]);++i) {
        *fields[i]=get(d,names[i]);
        if (!*fields[i]) { *g=(struct zvp_native_graphics){0}; return false; }
    }
    return true;
}

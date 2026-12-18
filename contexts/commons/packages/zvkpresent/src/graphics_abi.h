/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVP_GRAPHICS_ABI_H
#define ZVP_GRAPHICS_ABI_H
#include <zvkpresent/zvkpresent.h>
/* Private, layout-compatible Vulkan 1.3 ABI declarations. */
#define GP_HEAD uint32_t type; const void *next; uint32_t flags
struct gp_rect { int32_t x, y; uint32_t width, height; };
struct gp_viewport { float x,y,width,height,min,max; };
union gp_clear { float color[4]; struct { float depth; uint32_t stencil; } ds; };
struct gp_attachment {
    uint32_t type; const void *next; uint64_t view; int32_t layout;
    uint32_t resolve_mode; uint64_t resolve_view; int32_t resolve_layout;
    int32_t load, store; union gp_clear clear;
};
struct gp_render {
    uint32_t type; const void *next; uint32_t flags;
    struct gp_rect area; uint32_t layers, mask, colors;
    const struct gp_attachment *color, *depth, *stencil;
};
struct gp_binding { uint32_t binding; int32_t type; uint32_t count, stages; const uint64_t *samplers; };
struct gp_set_layout { GP_HEAD; uint32_t count; const struct gp_binding *bindings; };
struct gp_layout { GP_HEAD; uint32_t count; const uint64_t *sets; uint32_t pushes; const void *push; };
struct gp_buffer { VkBuffer buffer; VkDeviceSize offset, range; };
struct gp_image { uint64_t sampler, view; int32_t layout; };
struct gp_write {
    uint32_t type; const void *next; uint64_t set;
    uint32_t binding, element, count; int32_t descriptor;
    const struct gp_image *image; const struct gp_buffer *buffer; const uint64_t *texel;
};
struct gp_stage { GP_HEAD; uint32_t stage; uint64_t module; const char *name; const void *specialization; };
struct gp_vertex_binding { uint32_t binding, stride; int32_t rate; };
struct gp_attribute { uint32_t location, binding; int32_t format; uint32_t offset; };
struct gp_vertex_input { GP_HEAD; uint32_t bindings; const struct gp_vertex_binding *binding; uint32_t attributes; const struct gp_attribute *attribute; };
struct gp_assembly { GP_HEAD; int32_t topology; uint32_t restart; };
struct gp_view_state { GP_HEAD; uint32_t viewports; const struct gp_viewport *viewport; uint32_t scissors; const struct gp_rect *scissor; };
struct gp_raster { GP_HEAD; uint32_t clamp, discard; int32_t polygon; uint32_t cull; int32_t front; uint32_t bias; float constant, clamp_value, slope, width; };
struct gp_samples { GP_HEAD; uint32_t samples, shading; float min; const uint32_t *mask; uint32_t coverage, alpha; };
struct gp_stencil { int32_t fail, pass, depth_fail, compare; uint32_t compare_mask, write_mask, reference; };
struct gp_depth { GP_HEAD; uint32_t test, write; int32_t compare; uint32_t bounds, stencil; struct gp_stencil front, back; float min,max; };
struct gp_blend_attachment { uint32_t enable; int32_t src,dst,op,src_alpha,dst_alpha,alpha_op; uint32_t mask; };
struct gp_blend { GP_HEAD; uint32_t logic; int32_t op; uint32_t count; const struct gp_blend_attachment *attachments; float constants[4]; };
struct gp_dynamic { GP_HEAD; uint32_t count; const int32_t *states; };
struct gp_rendering { uint32_t type; const void *next; uint32_t mask, count; const int32_t *colors; int32_t depth,stencil; };
struct gp_pipeline {
    GP_HEAD; uint32_t count; const struct gp_stage *stages;
    const struct gp_vertex_input *vertex; const struct gp_assembly *assembly;
    const void *tessellation; const struct gp_view_state *viewport;
    const struct gp_raster *raster; const struct gp_samples *samples;
    const struct gp_depth *depth; const struct gp_blend *blend;
    const struct gp_dynamic *dynamic; uint64_t layout, render_pass;
    uint32_t subpass; uint64_t base; int32_t base_index;
};
typedef VkResult (ZVK_CALL *gp_create)(VkDevice,const void *,const void *,uint64_t *);
typedef void (ZVK_CALL *gp_destroy)(VkDevice,uint64_t,const void *);
#undef GP_HEAD
#if UINTPTR_MAX == UINT64_MAX
static_assert(sizeof(struct gp_stage)==48, "shader stage ABI");
static_assert(sizeof(struct gp_attachment)==72, "render attachment ABI");
static_assert(sizeof(struct gp_render)==72, "render info ABI");
static_assert(sizeof(struct gp_pipeline)==144, "graphics pipeline ABI");
static_assert(offsetof(struct gp_pipeline,count)==20, "pipeline count ABI");
static_assert(offsetof(struct gp_depth,front)==40, "depth state ABI");
#endif
#endif

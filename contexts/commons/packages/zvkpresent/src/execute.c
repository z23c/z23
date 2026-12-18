/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

struct recording {
    const struct zvp_frame *frame;
    const struct zvp_graphics *graphics;
    void *context;
    VkCommandBuffer command;
    struct zvp_target target;
    const struct zvp_pipeline *pipeline;
    bool vertex_bound;
    bool began;
    size_t draws;
};

static const struct zvp_pass *find_pass(const struct zvp_frame *f, uint32_t id)
{
    for (size_t i = 0; i < f->pass_count; ++i) {
        if (f->passes[i].id == id) return &f->passes[i];
    }
    return NULL;
}

static enum zvp_status bind_pipeline(struct recording *r, uint32_t id)
{
    for (size_t i = 0; i < r->frame->pipeline_count; ++i) {
        const struct zvp_pipeline *pipeline = &r->frame->pipelines[i];
        if (pipeline->id != id) continue;
        if (!pipeline->handle || !pipeline->layout) return ZVP_UNBOUND;
        r->pipeline = pipeline;
        if (r->command) r->graphics->pipeline(r->context, r->command, pipeline->handle);
        return ZVP_OK;
    }
    return ZVP_UNBOUND;
}

static enum zvp_status bind_set(struct recording *r, uint32_t slot, uint32_t id)
{
    if (!r->pipeline) return ZVP_UNBOUND;
    for (size_t i = 0; i < r->frame->set_count; ++i) {
        const struct zvp_set *set = &r->frame->sets[i];
        if (set->id != id) continue;
        if (!set->handle || set->layout != r->pipeline->layout) return ZVP_UNBOUND;
        if (r->command) r->graphics->set(r->context, r->command, set->layout, slot, set->handle);
        return ZVP_OK;
    }
    return ZVP_UNBOUND;
}

static enum zvp_status bind_buffer(struct recording *r, const struct zvp_pass *pass,
                                    const zcmdbuf_packet *packet)
{
    const uint32_t *a = packet->args;
    if (packet->opcode == ZCMDBUF_OP_BIND_VB) {
        if (!pass->vertices) return ZVP_UNBOUND;
        if (a[2] != sizeof(struct zvp_vertex)) return ZVP_UNSUPPORTED;
        r->vertex_bound = true;
        if (r->command) r->graphics->vertex(r->context, r->command, pass->vertices, a[1]);
    } else {
        if (!pass->indices) return ZVP_UNBOUND;
        if (r->command) r->graphics->index(r->context, r->command, pass->indices, a[1], a[2]);
    }
    return ZVP_OK;
}

static enum zvp_status scissor(struct recording *r, struct zvp_rect rect)
{
    struct zvp_extent extent = r->target.extent;
    if (rect.x > extent.width || rect.width > extent.width - rect.x ||
        rect.y > extent.height || rect.height > extent.height - rect.y) return ZVP_INVALID;
    if (r->command) r->graphics->scissor(r->context, r->command, rect);
    return ZVP_OK;
}

static enum zvp_status begin_pass(struct recording *r, const struct zvp_pass *pass, uint32_t id)
{
    if (id != pass->id || r->began) return ZVP_INVALID;
    r->began = true;
    r->pipeline = NULL;
    r->vertex_bound = false;
    if (r->command) {
        r->graphics->begin(r->context, r->command, &r->target);
        r->graphics->viewport(r->context, r->command, r->target.extent);
        r->graphics->scissor(r->context, r->command,
            (struct zvp_rect){0, 0, r->target.extent.width, r->target.extent.height});
    }
    return ZVP_OK;
}

static enum zvp_status draw(struct recording *r, const uint32_t *a)
{
    if (!r->pipeline || !r->vertex_bound) return ZVP_UNBOUND;
    if (r->command) r->graphics->draw(r->context, r->command, a[0], a[1], a[2]);
    ++r->draws;
    return ZVP_OK;
}

static enum zvp_status packet_command(struct recording *r, const struct zvp_pass *pass,
                                       const zcmdbuf_packet *packet)
{
    const uint32_t *a = packet->args;
    switch (packet->opcode) {
    case ZCMDBUF_OP_BEGIN_PASS: return begin_pass(r, pass, a[0]);
    case ZCMDBUF_OP_BIND_PIPELINE: return bind_pipeline(r, a[0]);
    case ZCMDBUF_OP_BIND_DESC_SET: return bind_set(r, a[0], a[1]);
    case ZCMDBUF_OP_BIND_VB:
    case ZCMDBUF_OP_BIND_IB: return bind_buffer(r, pass, packet);
    case ZCMDBUF_OP_SET_SCISSOR: return scissor(r, (struct zvp_rect){a[0], a[1], a[2], a[3]});
    case ZCMDBUF_OP_DRAW_INDEXED: return draw(r, a);
    case ZCMDBUF_OP_END_PASS:
        if (r->command) r->graphics->end(r->context, r->command);
        return ZVP_OK;
    default: return ZVP_UNSUPPORTED;
    }
}

static enum zvp_status walk_stream(struct recording *r, const struct zvp_pass *pass)
{
    const uint8_t *bytes = pass->stream;
    r->began = false;
    for (size_t offset = 0; offset < pass->length; offset += ZCMDBUF_PACKET_SIZE) {
        zcmdbuf_packet packet;
        if (!zcmdbuf_packet_read(bytes + offset, &packet)) return ZVP_INVALID;
        enum zvp_status status = packet_command(r, pass, &packet);
        if (status != ZVP_OK) return status;
    }
    return ZVP_OK;
}

static enum zvp_status validate_stream(struct recording *r, const struct zvp_pass *pass)
{
    zcmdbuf_result result = zcmdbuf_validate(pass->stream, pass->length, NULL);
    if (result == ZCMDBUF_ERROR_PIPELINE_UNBOUND || result == ZCMDBUF_ERROR_INDEX_UNBOUND)
        return ZVP_UNBOUND;
    if (result != ZCMDBUF_OK || !pass->length) return ZVP_INVALID;
    enum zvp_status status = walk_stream(r, pass);
    if (status == ZVP_OK && !r->began) return ZVP_INVALID;
    return status;
}

struct layouts { uint32_t color, depth; };

static bool layout_allowed(uint32_t layout, bool color)
{
    if (layout == ZFG_LAYOUT_UNDEFINED) return true;
    if (color) return layout == ZFG_LAYOUT_COLOR_ATTACHMENT || layout == ZFG_LAYOUT_PRESENT;
    return layout == ZFG_LAYOUT_DEPTH_STENCIL;
}

static bool validate_barrier(const struct zvp_frame *f, const zfg_barrier *b,
                             struct layouts *layouts)
{
    bool color = b->resource_id == f->color_resource;
    if (!color && (!f->depth.image || b->resource_id != f->depth.resource)) return false;
    if (b->src_queue != b->dst_queue || (b->flags & ZFG_BARRIER_ALIAS)) return false;
    if (!layout_allowed(b->old_layout, color) || !b->new_layout ||
        !layout_allowed(b->new_layout, color))
        return false;
    uint32_t *layout = color ? &layouts->color : &layouts->depth;
    if (b->old_layout != *layout && !(b->flags & ZFG_BARRIER_DISCARD)) return false;
    *layout = b->new_layout;
    return true;
}

static bool valid_scheduled(const zfg_plan *plan, const zfg_scheduled_pass *s)
{
    return s->queue == ZFG_GRAPHICS && !s->wait_count &&
           s->first_barrier <= plan->barrier_count &&
           s->barrier_count <= plan->barrier_count - s->first_barrier;
}

static bool valid_inputs(const struct zvp_frame *f)
{
    const zfg_plan *plan = f->plan;
    return plan && plan->pass_count <= plan->pass_capacity &&
           plan->barrier_count <= plan->barrier_capacity && plan->passes &&
           (plan->barriers || !plan->barrier_count) &&
           f->passes && f->pass_count && f->pipelines && f->pipeline_count &&
           (f->sets || !f->set_count) && f->color_resource != ZFG_NIL;
}

static bool valid_depth(const struct zvp_frame *f)
{
    if (!f->depth.image) return !f->depth.view && !f->depth.aspects;
    VkImageAspectFlags valid = VK_IMAGE_ASPECT_DEPTH_BIT | VK_IMAGE_ASPECT_STENCIL_BIT;
    return f->depth.view && f->depth.format && f->depth.aspects &&
           !(f->depth.aspects & ~valid) && f->depth.resource != f->color_resource &&
           f->depth.resource != ZFG_NIL;
}

static enum zvp_status validate_pass(struct recording *r, const zfg_scheduled_pass *s,
                                     struct layouts *layouts, size_t *count)
{
    const struct zvp_frame *f = r->frame;
    for (size_t j = 0; j < s->barrier_count; ++j) {
        const zfg_barrier *b = &f->plan->barriers[s->first_barrier + j];
        if (b->pass_id != s->pass_id || !validate_barrier(f, b, layouts)) return ZVP_UNSUPPORTED;
    }
    const struct zvp_pass *pass = find_pass(f, s->pass_id);
    if (!pass) return ZVP_OK;
    ++*count;
    if (layouts->color != ZFG_LAYOUT_COLOR_ATTACHMENT ||
        (f->depth.image && layouts->depth != ZFG_LAYOUT_DEPTH_STENCIL)) return ZVP_INVALID;
    return validate_stream(r, pass);
}

enum zvp_status zvp_preflight(const struct zvp_presenter *p, const struct zvp_frame *f)
{
    if (!valid_inputs(f) || !valid_depth(f)) return ZVP_INVALID;
    if (f->plan->semaphore_count) return ZVP_UNSUPPORTED;
    struct recording r = {.frame = f, .target.extent = p->chain.extent};
    struct layouts layouts = {ZFG_LAYOUT_UNDEFINED, ZFG_LAYOUT_UNDEFINED};
    size_t count = 0;
    size_t barriers = 0;
    for (size_t i = 0; i < f->plan->pass_count; ++i) {
        const zfg_scheduled_pass *s = &f->plan->passes[i];
        if (!valid_scheduled(f->plan, s) || s->first_barrier != barriers) return ZVP_UNSUPPORTED;
        enum zvp_status status = validate_pass(&r, s, &layouts, &count);
        if (status != ZVP_OK) return status;
        barriers += s->barrier_count;
    }
    if (count != f->pass_count || barriers != f->plan->barrier_count ||
        layouts.color != ZFG_LAYOUT_PRESENT) return ZVP_INVALID;
    return ZVP_OK;
}

static enum zvk_resource_state resource_state(uint32_t layout)
{
    switch (layout) {
    case ZFG_LAYOUT_COLOR_ATTACHMENT: return ZVK_RESOURCE_COLOR_ATTACHMENT;
    case ZFG_LAYOUT_DEPTH_STENCIL: return ZVK_RESOURCE_DEPTH_WRITE;
    case ZFG_LAYOUT_PRESENT: return ZVK_RESOURCE_PRESENT;
    default: return ZVK_RESOURCE_UNDEFINED;
    }
}

static enum zvp_status record_discard(struct zvp_presenter *p, const struct zvk_barrier *barrier)
{
    struct VkImageMemoryBarrier2 image;
    if (!zvk_translate_image_barrier(barrier, &image)) return ZVP_INVALID;
    image.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    const struct VkDependencyInfo info = {
        .sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO,
        .imageMemoryBarrierCount = 1, .pImageMemoryBarriers = &image
    };
    PFN_vkCmdPipelineBarrier2 command = p->ring.dispatch->vkCmdPipelineBarrier2;
    if (!command) command = p->ring.dispatch->vkCmdPipelineBarrier2KHR;
    command(p->ring.slots[p->ring.current].command_buffer, &info);
    return ZVP_OK;
}

static enum zvp_status record_barriers(struct zvp_presenter *p, const struct recording *r,
                                       const zfg_scheduled_pass *s, struct layouts *layouts)
{
    for (size_t i = 0; i < s->barrier_count; ++i) {
        const zfg_barrier *b = &r->frame->plan->barriers[s->first_barrier + i];
        bool color = b->resource_id == r->target.color.resource;
        struct zvp_attachment a = color ? r->target.color : r->target.depth;
        uint32_t *layout = color ? &layouts->color : &layouts->depth;
        const struct zvk_barrier barrier = {
            .before = resource_state(*layout), .after = resource_state(b->new_layout),
            .image = a.image, .src_queue_family = VK_QUEUE_FAMILY_IGNORED,
            .dst_queue_family = VK_QUEUE_FAMILY_IGNORED,
            .subresource = {.aspectMask = a.aspects, .levelCount = 1, .layerCount = 1}
        };
        enum zvp_status status = b->flags & ZFG_BARRIER_DISCARD
            ? record_discard(p, &barrier)
            : zvp_ring_status(p, zvk_frame_record_barrier(&p->ring, &barrier));
        if (status != ZVP_OK) return status;
        *layout = b->new_layout;
    }
    return ZVP_OK;
}

static void apply_clears(struct recording *r, const zfg_scheduled_pass *s)
{
    for (size_t i = 0; i < s->barrier_count; ++i) {
        const zfg_barrier *b = &r->frame->plan->barriers[s->first_barrier + i];
        if (!(b->flags & ZFG_BARRIER_DISCARD) && b->old_layout != ZFG_LAYOUT_UNDEFINED) continue;
        if (b->resource_id == r->target.color.resource) r->target.clear_color = true;
        else r->target.clear_depth = true;
    }
}

static uint64_t mix(uint64_t hash, uint64_t value)
{
    return (hash ^ value) * UINT64_C(1099511628211);
}

enum zvp_status zvp_record(struct zvp_presenter *p, const struct zvp_frame *f, uint32_t index,
                           struct zvp_result *result)
{
    const struct zvp_image *image = &p->images[index];
    struct recording r = {
        .frame = f, .graphics = &p->device.dispatch->graphics, .context = p->device.context,
        .command = p->ring.slots[p->ring.current].command_buffer,
        .target = {
            .color = {f->color_resource, image->image, image->view, p->chain.format.format,
                      VK_IMAGE_ASPECT_COLOR_BIT},
            .depth = f->depth, .extent = p->chain.extent,
            .clear_color = true, .clear_depth = true
        }
    };
    uint64_t hash = mix(f->plan->digest, p->chain.extent.width);
    hash = mix(hash, p->chain.extent.height);
    hash = mix(hash, (uint32_t)p->chain.format.format);
    hash = mix(hash, (uint32_t)p->chain.format.colorspace);
    hash = mix(hash, (uint32_t)f->depth.format);
    hash = mix(hash, f->depth.aspects);
    struct layouts layouts = {ZFG_LAYOUT_UNDEFINED, ZFG_LAYOUT_UNDEFINED};
    for (size_t i = 0; i < f->plan->pass_count; ++i) {
        const zfg_scheduled_pass *s = &f->plan->passes[i];
        enum zvp_status status = record_barriers(p, &r, s, &layouts);
        if (status != ZVP_OK) return status;
        const struct zvp_pass *pass = find_pass(f, s->pass_id);
        apply_clears(&r, s);
        if (!pass) continue;
        status = walk_stream(&r, pass);
        r.target.clear_color = r.target.clear_depth = false;
        if (status != ZVP_OK) return status;
        uint64_t digest;
        if (!zcmdbuf_digest(pass->stream, pass->length, &digest)) return ZVP_INVALID;
        hash = mix(hash, digest);
    }
    result->digest = mix(hash, r.draws);
    result->draws = r.draws;
    return ZVP_OK;
}

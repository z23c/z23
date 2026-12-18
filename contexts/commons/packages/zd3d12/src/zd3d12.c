/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint32_t features(const zd12_adapter *a)
{
    uint32_t flags = 0;
    if (a->shader_model >= 0x66 && a->binding_tier == 3 && a->root11)
        flags |= ZD12_BINDLESS;
    if (a->shader_model >= 0x65 && a->mesh_tier >= 10)
        flags |= ZD12_MESH;
    if (a->shader_model >= 0x65 && a->ray_tier >= 11)
        flags |= ZD12_RAY;
    if (a->enhanced)
        flags |= ZD12_ENHANCED;
    return flags;
}

static uint32_t capability_score(const zd12_selection *s)
{
    return (s->adapter.shader_model << 4) | s->features;
}

static bool better(const zd12_selection *a, const zd12_selection *b)
{
    if (a->adapter.kind != b->adapter.kind)
        return a->adapter.kind > b->adapter.kind;
    if (a->adapter.vram != b->adapter.vram)
        return a->adapter.vram > b->adapter.vram;
    if (capability_score(a) != capability_score(b))
        return capability_score(a) > capability_score(b);
    return a->adapter.id < b->adapter.id;
}

zd12_result zd12_select_adapter(const zd12_adapter *adapters, size_t count, zd12_selection *out)
{
    if (!adapters || !out)
        return ZCONTRACT_INVALID_ARG;
    zd12_selection best = {0};
    for (size_t i = 0; i < count; ++i) {
        const zd12_adapter *a = &adapters[i];
        if (a->kind > ZD12_DISCRETE || a->shader_model < 0x60 || a->shader_model > 0xff)
            continue;
        zd12_selection current = {*a, features(a)};
        if (!best.adapter.shader_model || better(&current, &best))
            best = current;
    }
    if (!best.adapter.shader_model)
        return ZCONTRACT_UNSUPPORTED;
    *out = best;
    return ZCONTRACT_OK;
}

static bool valid_size(uint32_t width, uint32_t height, uint32_t buffers)
{
    return width && height && buffers >= 2 && buffers <= 3;
}

zd12_result zd12_plan_swapchain(const zd12_selection *adapter, const zd12_swap_request *req,
                               zd12_swap_plan *out)
{
    if (!adapter || !req || !out)
        return ZCONTRACT_INVALID_ARG;
    if (!valid_size(req->width, req->height, req->buffers))
        return ZCONTRACT_OUT_OF_RANGE;
    bool tearing = adapter->adapter.tearing && req->request_tearing;
    zd12_swap_plan plan = {
        .desc = {
            .width = req->width, .height = req->height, .format = ZD12_FORMAT_RGBA8,
            .sample = {1, 0}, .usage = 0x20, .buffers = req->buffers,
            .effect = ZD12_FLIP_DISCARD, .flags = tearing ? ZD12_SWAP_TEARING : 0
        },
        .color = ZD12_COLOR_SRGB,
        .interval = req->vsync ? 1 : 0,
        .present_flags = tearing && !req->vsync ? ZD12_PRESENT_TEARING : 0
    };
    if (req->output_hdr) {
        plan.desc.format = req->prefer_scrgb ? ZD12_FORMAT_RGBA16F : ZD12_FORMAT_RGB10A2;
        plan.color = req->prefer_scrgb ? ZD12_COLOR_SCRGB : ZD12_COLOR_HDR10;
    }
    *out = plan;
    return ZCONTRACT_OK;
}

zd12_result zd12_swap_resize(zd12_swapchain *swap)
{
    if (!swap)
        return ZCONTRACT_INVALID_ARG;
    if (swap->state == ZD12_REMOVED)
        return ZCONTRACT_DEVICE_LOST;
    swap->state = ZD12_RESIZE_PENDING;
    return ZCONTRACT_OK;
}

zd12_result zd12_swap_present_result(zd12_swapchain *swap, zd12_hresult hr)
{
    if (!swap)
        return ZCONTRACT_INVALID_ARG;
    /* HUNG and RESET require the same teardown as REMOVED. */
    if (hr == ZD12_DEVICE_REMOVED || hr == -2005270522 || hr == -2005270521)
        swap->state = ZD12_REMOVED;
    if (swap->state == ZD12_REMOVED)
        return ZCONTRACT_DEVICE_LOST;
    return hr < 0 ? ZCONTRACT_DENIED : ZCONTRACT_OK;
}

static bool valid_swap_plan(const zd12_swap_plan *p)
{
    if (!valid_size(p->desc.width, p->desc.height, p->desc.buffers))
        return false;
    return p->desc.effect == ZD12_FLIP_DISCARD && p->desc.sample.count == 1 &&
           p->desc.sample.quality == 0;
}

zd12_result zd12_swap_rebuild(zd12_swapchain *swap, const zd12_swap_plan *plan, uint64_t completed,
                             zd12_heap *resources, zd12_heap *samplers)
{
    if (!swap || !plan || !resources || !samplers || resources->type != ZD12_HEAP_RESOURCE ||
        samplers->type != ZD12_HEAP_SAMPLER || !valid_swap_plan(plan))
        return ZCONTRACT_INVALID_ARG;
    if (swap->generation == UINT32_MAX)
        return ZCONTRACT_OVERFLOW;
    if (swap->state == ZD12_REMOVED) {
        zd12_heap_reset(resources);
        zd12_heap_reset(samplers);
    } else {
        if (swap->state != ZD12_RESIZE_PENDING && swap->generation != 0)
            return ZCONTRACT_DENIED;
        for (size_t i = 0; i < ZD12_MAX_FRAMES; ++i)
            if (swap->fences[i] > completed)
                return ZCONTRACT_DENIED;
    }
    *swap = (zd12_swapchain){.plan = *plan, .generation = swap->generation + 1};
    return ZCONTRACT_OK;
}

static void hash_swap(struct zcontract_digest *d, const zd12_swap_plan *p)
{
    const uint32_t words[] = {
        p->desc.width, p->desc.height, p->desc.format, (uint32_t)p->desc.stereo,
        p->desc.sample.count, p->desc.sample.quality, p->desc.usage, p->desc.buffers,
        p->desc.scaling, p->desc.effect, p->desc.alpha, p->desc.flags,
        p->color, p->interval, p->present_flags
    };
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
        zd12_hash_u32(d, words[i]);
}

static void hash_barrier(struct zcontract_digest *d, const zd12_barrier *b)
{
    const uint32_t words[] = {
        b->pass, b->resource, b->kind, b->first, b->count, b->hazard, b->discard,
        b->before.sync, b->before.access, b->before.layout, b->before.initialized,
        b->after.sync, b->after.access, b->after.layout, b->after.initialized
    };
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); ++i)
        zd12_hash_u32(d, words[i]);
}

uint64_t zd12_session_digest(const zd12_swap_plan *swap, const zd12_root *root, zd12_bytes indirect,
                            const zd12_barrier *barriers, size_t batches, const zd12_pso_stats *stats)
{
    if (!swap || !root || !stats || (!indirect.data && indirect.size) || (!barriers && batches))
        return 0;
    struct zcontract_digest d;
    zcontract_digest_init(&d);
    zd12_hash_u32(&d, 1);
    hash_swap(&d, swap);
    zd12_hash_u32(&d, root->count);
    zd12_hash_u32(&d, root->dwords);
    zd12_hash_u32(&d, root->flags);
    zd12_hash_u64(&d, root->hash);
    zd12_hash_u64(&d, indirect.size);
    if (indirect.size)
        zcontract_digest_update(&d, indirect.data, indirect.size);
    zd12_hash_u64(&d, batches);
    for (size_t i = 0; i < batches; ++i)
        hash_barrier(&d, &barriers[i]);
    zd12_hash_u64(&d, stats->hits);
    zd12_hash_u64(&d, stats->misses);
    zd12_hash_u64(&d, stats->evictions);
    zd12_hash_u64(&d, stats->used);
    return zcontract_digest_finish(&d);
}

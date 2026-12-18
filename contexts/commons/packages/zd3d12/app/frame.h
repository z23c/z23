/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZD12_EXAMPLE_FRAME_H
#define ZD12_EXAMPLE_FRAME_H
#include <zd3d12/zd3d12.h>

enum { SHADOW, GBUFFER, HI_Z, LIGHTING, PRESENT };
enum { SHADOW_MAP, GBUFFER_IMAGE, HI_Z_IMAGE, HISTOGRAM, BACKBUFFER, GLOBAL_SCOPE };
enum { FRAME_SLOTS = 9, FRAME_MAX_BARRIERS = 24, FRAME_DRAWS = 8 };
#define USE(p, r, f, c, s, a, l) \
    {p, r, f, c, {ZD12_SYNC_##s, ZD12_ACCESS_##a, ZD12_LAYOUT_##l, false}}
static const zd12_resource frame_resources[] = {
    {ZD12_TEXTURE, 0, 2}, {ZD12_TEXTURE, 2, 2}, {ZD12_TEXTURE, 4, 2},
    {ZD12_BUFFER, 6, 1}, {ZD12_TEXTURE, 7, 1}, {ZD12_GLOBAL, 8, 1}
};
static const zd12_use frame_uses[] = {
    USE(SHADOW, SHADOW_MAP, 0, 1, DEPTH, DEPTH_WRITE, DEPTH_WRITE),
    USE(SHADOW, SHADOW_MAP, 1, 1, DEPTH, DEPTH_WRITE, DEPTH_WRITE),
    USE(GBUFFER, SHADOW_MAP, 0, 2, PIXEL, SHADER, SHADER),
    USE(GBUFFER, GBUFFER_IMAGE, 0, 2, TARGET, TARGET, TARGET),
    USE(GBUFFER, HISTOGRAM, 0, 1, COMPUTE, UAV, UNDEFINED),
    USE(GBUFFER, GLOBAL_SCOPE, 0, 1, COMPUTE, UAV, UNDEFINED),
    USE(HI_Z, GBUFFER_IMAGE, 0, 2, COMPUTE, SHADER, SHADER),
    USE(HI_Z, HI_Z_IMAGE, 0, 2, COMPUTE, UAV, UAV),
    USE(HI_Z, HISTOGRAM, 0, 1, COMPUTE, UAV, UNDEFINED),
    USE(HI_Z, GLOBAL_SCOPE, 0, 1, COMPUTE, UAV, UNDEFINED),
    USE(LIGHTING, SHADOW_MAP, 0, 2, PIXEL, SHADER, SHADER),
    USE(LIGHTING, GBUFFER_IMAGE, 0, 2, PIXEL, SHADER, SHADER),
    USE(LIGHTING, HI_Z_IMAGE, 0, 2, PIXEL, SHADER, SHADER),
    USE(LIGHTING, HISTOGRAM, 0, 1, PIXEL, SHADER, UNDEFINED),
    USE(LIGHTING, GLOBAL_SCOPE, 0, 1, PIXEL, SHADER, UNDEFINED),
    USE(LIGHTING, BACKBUFFER, 0, 1, TARGET, TARGET, TARGET),
    {PRESENT, BACKBUFFER, 0, 1, {ZD12_SYNC_NONE, ZD12_NO_ACCESS, ZD12_LAYOUT_PRESENT, false}}
};
#undef USE

typedef struct {
    zd12_selection selected;
    zd12_swap_plan swap;
    zd12_root root;
    alignas(4) unsigned char stream[24];
    zd12_barrier barriers[FRAME_MAX_BARRIERS];
    zd12_barrier_stats barrier_stats;
    zd12_pso_stats cache_stats;
    uint64_t digest;
} demo_frame;

static zd12_result frame_pipeline(uint64_t root, zd12_pso_stats *stats)
{
    const unsigned char vs[] = {1, 2, 3}, ps[] = {4, 5, 6};
    const zd12_bytes shaders[ZD12_SHADER_COUNT] = {[ZD12_VS] = {vs, sizeof(vs)},
                                                  [ZD12_PS] = {ps, sizeof(ps)}};
    zd12_pso_state state = {.rtv = {ZD12_FORMAT_RGB10A2}, .rtv_count = 1,
                           .samples = 1, .topology = 3, .sample_mask = UINT32_MAX};
    zd12_pso_entry entries[2];
    zd12_pso_cache cache;
    zd12_pso_key key;
    zd12_result rc = zd12_pso_key_build(shaders, &state, root, &key);
    if (rc == ZCONTRACT_OK)
        rc = zd12_pso_cache_init(&cache, entries, 2);
    if (rc == ZCONTRACT_OK)
        rc = zd12_pso_cache_insert(&cache, &key, 12);
    for (unsigned i = 0; i < FRAME_DRAWS && rc == ZCONTRACT_OK; ++i) {
        uint64_t token;
        rc = zd12_pso_cache_lookup(&cache, &key, &token);
        if (rc == ZCONTRACT_OK && token != 12)
            return ZCONTRACT_CORRUPT;
    }
    if (rc == ZCONTRACT_OK)
        *stats = cache.stats;
    return rc;
}

static zd12_result frame_commands(demo_frame *f)
{
    const zd12_root_param param = {.type = ZD12_CONSTANTS, .constants = {0, 0, 8}};
    uint32_t flags = ZD12_ROOT_RESOURCE_DIRECT | ZD12_ROOT_SAMPLER_DIRECT;
    zd12_result rc = zd12_root_sig_build(&f->selected, &param, 1, flags, &f->root);
    zd12_cmd_sig sig;
    if (rc == ZCONTRACT_OK)
        rc = zd12_cmd_sig_build(&f->selected, ZD12_DRAW_INDEXED, &param, 1, 0, 0, 1, &sig);
    if (rc != ZCONTRACT_OK)
        return rc;
    const zd12_draw_indexed arg = {24, 8, 0, -2, 0};
    const uint32_t material = 42;
    return zd12_indirect_encode(&sig, ZD12_DRAW_INDEXED, &arg, sizeof(arg), &material, 1, 1,
                                f->stream, sizeof(f->stream));
}

static zd12_result frame_plan(demo_frame *f)
{
    const zd12_adapter adapters[] = {
        {.id = 2, .kind = ZD12_SOFTWARE, .shader_model = 0x60, .root11 = true},
        {.id = 1, .kind = ZD12_INTEGRATED, .shader_model = 0x60, .root11 = true},
        {.id = 0, .kind = ZD12_DISCRETE, .shader_model = 0x66, .root11 = true,
         .vram = UINT64_C(12) << 30, .binding_tier = 3, .mesh_tier = 10, .ray_tier = 11,
         .tearing = true, .enhanced = true}
    };
    const zd12_swap_request req = {.width = 1920, .height = 1080, .buffers = 3,
                                   .output_hdr = true, .request_tearing = true};
    zd12_result rc = zd12_select_adapter(adapters, 3, &f->selected);
    if (rc == ZCONTRACT_OK)
        rc = zd12_plan_swapchain(&f->selected, &req, &f->swap);
    if (rc == ZCONTRACT_OK)
        rc = frame_commands(f);
    zd12_scope state[FRAME_SLOTS] = {0}, scratch[FRAME_SLOTS];
    state[7] = (zd12_scope){ZD12_SYNC_NONE, ZD12_NO_ACCESS, ZD12_LAYOUT_PRESENT, true};
    if (rc == ZCONTRACT_OK)
        rc = zd12_barrier_plan(frame_resources, sizeof(frame_resources) / sizeof(*frame_resources),
                               state, scratch, FRAME_SLOTS, frame_uses,
                               sizeof(frame_uses) / sizeof(*frame_uses), f->barriers,
                               FRAME_MAX_BARRIERS, &f->barrier_stats);
    if (rc == ZCONTRACT_OK)
        rc = frame_pipeline(f->root.hash, &f->cache_stats);
    if (rc == ZCONTRACT_OK)
        f->digest = zd12_session_digest(&f->swap, &f->root, (zd12_bytes){f->stream, sizeof(f->stream)},
                                       f->barriers, f->barrier_stats.batches, &f->cache_stats);
    return rc;
}
#endif

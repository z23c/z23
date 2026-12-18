/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#define MIB (UINT64_C(1) << 20)
#define GIB (UINT64_C(1) << 30)

static uint64_t smaller(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

static uint64_t available_memory(const struct zgo_device_caps *caps)
{
    if (caps->device_class == ZGO_DEV_SOFTWARE)
        return caps->host_visible_bytes;
    if (caps->device_local_bytes)
        return caps->device_local_bytes;
    if (caps->device_class != ZGO_DEV_DISCRETE_IMR)
        return caps->host_visible_bytes;
    return 0;
}

static bool caps_valid(const struct zgo_device_caps *caps)
{
    uint32_t wave = caps->subgroup_size;
    return (unsigned)caps->device_class <= ZGO_DEV_SOFTWARE &&
           wave >= 4 && wave <= 128 && (wave & (wave - 1)) == 0 &&
           caps->max_workgroup_invocations >= wave &&
           caps->host_visible_device_local_bytes <= caps->device_local_bytes &&
           caps->host_visible_device_local_bytes <= caps->host_visible_bytes &&
           caps->host_visible_bytes > 0 && available_memory(caps) > 0;
}

static enum zgo_mem_path memory_path(const struct zgo_device_caps *caps)
{
    if (caps->device_class == ZGO_DEV_SOFTWARE)
        return ZGO_MEM_SOFTWARE_HOST;
    if (caps->device_class == ZGO_DEV_INTEGRATED_UMA)
        return ZGO_MEM_UMA_ZERO_COPY;
    if (caps->device_class == ZGO_DEV_TBDR && caps->host_visible_bytes &&
        caps->host_visible_device_local_bytes == caps->device_local_bytes)
        return ZGO_MEM_UMA_ZERO_COPY;
    if (caps->device_class == ZGO_DEV_DISCRETE_IMR &&
        caps->host_visible_device_local_bytes >= 256 * MIB)
        return ZGO_MEM_REBAR_DIRECT;
    return ZGO_MEM_STAGING_RING;
}

static void dispatch_sizes(const struct zgo_device_caps *caps, struct zgo_tune_plan *plan)
{
    uint32_t wave = caps->subgroup_size;
    uint32_t width = 2;
    while (width * width < wave)
        width *= 2;
    plan->compute_wg_x = width;
    plan->compute_wg_y = wave / width;
    uint32_t task_size = wave < 32 ? 32 : (uint32_t)smaller(wave, 64);
    plan->task_wg_size = (uint32_t)smaller(task_size, caps->max_workgroup_invocations);
    plan->mesh_max_verts = 64;
    plan->mesh_max_prims = caps->device_class == ZGO_DEV_TBDR && wave == 32 ? 64 : 124;
}

static void render_policy(const struct zgo_device_caps *caps, struct zgo_tune_plan *plan)
{
    bool tiled = caps->device_class == ZGO_DEV_TBDR;
    bool hardware = caps->device_class != ZGO_DEV_SOFTWARE;
    plan->prefer_transient_gbuffer = tiled;
    plan->prefer_subpass_merge = tiled;
    plan->disable_msaa_resolve_store = tiled;
    plan->prefer_async_compute_overlap = hardware && caps->has_async_compute_queue;
    plan->use_fp16_lighting = hardware && caps->has_fp16_alu;
}

static void render_paths(const struct zgo_device_caps *caps, struct zgo_tune_plan *plan)
{
    bool tiled = caps->device_class == ZGO_DEV_TBDR;
    bool hardware = caps->device_class != ZGO_DEV_SOFTWARE;
    if (hardware && caps->has_mesh_shader)
        plan->geom_path = ZGO_GEOM_MESH_SHADER;
    else if (hardware && caps->max_draw_indirect_count > 1)
        plan->geom_path = ZGO_GEOM_INDIRECT_COMPUTE;

    if (hardware && caps->has_ray_query)
        plan->gi_path = ZGO_GI_RAY_QUERY_HYBRID;
    else if (hardware && caps->max_workgroup_invocations >= 32 &&
             caps->max_shared_mem_bytes >= 16 * 1024)
        plan->gi_path = ZGO_GI_RADIANCE_CASCADES;

    if (tiled && caps->has_astc_compression)
        plan->tex_format = ZGO_TEX_ASTC;
    else if (hardware && !tiled && caps->has_bcn_compression)
        plan->tex_format = ZGO_TEX_BCN;
}

static uint32_t shadow_atlas(uint64_t budget)
{
    if (budget >= 6 * GIB)
        return 4096;
    if (budget >= 2 * GIB)
        return 2048;
    if (budget >= 256 * MIB)
        return 1024;
    return 512;
}

static void assign_budgets(const struct zgo_device_caps *caps, struct zgo_tune_plan *plan)
{
    uint64_t available = available_memory(caps);
    bool discrete = caps->device_class == ZGO_DEV_DISCRETE_IMR;
    plan->vram_budget_bytes = discrete ? available - available / 4 : available - available / 2;
    plan->geom_pool_bytes = plan->vram_budget_bytes / 4;
    plan->tex_pool_bytes = plan->vram_budget_bytes / 2;
    plan->shadow_atlas_dim = shadow_atlas(plan->vram_budget_bytes);
    plan->frames_in_flight = discrete && plan->vram_budget_bytes >= 2 * GIB ? 3 : 2;

    if (plan->mem_path == ZGO_MEM_STAGING_RING) {
        uint64_t cache_limit = caps->has_transfer_queue ? 64 * MIB : 32 * MIB;
        uint64_t budget = plan->vram_budget_bytes / 8;
        plan->staging_ring_bytes = smaller(smaller(budget, cache_limit),
                                          caps->host_visible_bytes / 8);
    }
}

enum zcontract_err zgo_plan_hardware(const struct zgo_device_caps *caps,
                                   struct zgo_tune_plan *out_plan)
{
    if (!zgo_disjoint(caps, sizeof *caps, out_plan, sizeof *out_plan) || !caps_valid(caps))
        return ZCONTRACT_INVALID_ARG;

    struct zgo_tune_plan plan = {0};
    plan.mem_path = memory_path(caps);
    dispatch_sizes(caps, &plan);
    render_policy(caps, &plan);
    render_paths(caps, &plan);
    assign_budgets(caps, &plan);
    *out_plan = plan;
    return ZCONTRACT_OK;
}

enum zcontract_err zgo_score_device(const struct zgo_device_caps *caps, uint64_t *out_score)
{
    if (!zgo_disjoint(caps, sizeof *caps, out_score, sizeof *out_score) || !caps_valid(caps))
        return ZCONTRACT_INVALID_ARG;

    /* Class dominates. Within a class, rank by GiB band, direct upload, then bytes. */
    unsigned tier = 1;
    if (caps->device_class == ZGO_DEV_DISCRETE_IMR)
        tier = 3;
    else if (caps->device_class != ZGO_DEV_SOFTWARE)
        tier = 2;

    uint64_t bytes = smaller(available_memory(caps), (UINT64_C(1) << 60) - 1);
    uint64_t upper = bytes & ~(GIB - 1);
    uint64_t lower = bytes & (GIB - 1);
    uint64_t direct = memory_path(caps) == ZGO_MEM_REBAR_DIRECT ? GIB : 0;
    *out_score = ((uint64_t)tier << 62) | (upper << 1) | direct | lower;
    return ZCONTRACT_OK;
}

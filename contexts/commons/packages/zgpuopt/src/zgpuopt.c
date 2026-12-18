/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint64_t digest_words(const uint64_t *words, size_t count)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < count; ++i) {
        uint8_t bytes[8];
        for (unsigned byte = 0; byte < sizeof bytes; ++byte)
            bytes[byte] = (uint8_t)(words[i] >> (8 * byte));
        (void)zcontract_digest_update(&digest, bytes, sizeof bytes);
    }
    return zcontract_digest_finish(&digest);
}

static bool plan_shape_valid(const struct zgo_tune_plan *plan)
{
    return plan->compute_wg_x > 0 && plan->compute_wg_y > 0 &&
           plan->task_wg_size > 0 && plan->mesh_max_verts == 64 &&
           (plan->mesh_max_prims == 64 || plan->mesh_max_prims == 124) &&
           plan->shadow_atlas_dim > 0 &&
           (plan->frames_in_flight == 2 || plan->frames_in_flight == 3);
}

static bool plan_fields_valid(const struct zgo_tune_plan *plan)
{
    return (unsigned)plan->mem_path <= ZGO_MEM_SOFTWARE_HOST &&
           (unsigned)plan->geom_path <= ZGO_GEOM_MESH_SHADER &&
           (unsigned)plan->gi_path <= ZGO_GI_RAY_QUERY_HYBRID &&
           (unsigned)plan->tex_format <= ZGO_TEX_ASTC &&
           plan->vram_budget_bytes > 0 &&
           plan->geom_pool_bytes <= plan->vram_budget_bytes &&
           plan->tex_pool_bytes <= plan->vram_budget_bytes - plan->geom_pool_bytes &&
           plan->staging_ring_bytes <= plan->vram_budget_bytes -
               plan->geom_pool_bytes - plan->tex_pool_bytes;
}

enum zcontract_err zgo_plan_digest(const struct zgo_tune_plan *plan, uint64_t *out_digest)
{
    if (!zgo_disjoint(plan, sizeof *plan, out_digest, sizeof *out_digest) ||
        !plan_shape_valid(plan) || !plan_fields_valid(plan))
        return ZCONTRACT_INVALID_ARG;

    const uint64_t words[] = {
        1, plan->compute_wg_x, plan->compute_wg_y, plan->task_wg_size,
        plan->mesh_max_verts, plan->mesh_max_prims, plan->mem_path,
        plan->prefer_transient_gbuffer, plan->prefer_subpass_merge,
        plan->disable_msaa_resolve_store, plan->prefer_async_compute_overlap,
        plan->geom_path, plan->gi_path, plan->tex_format, plan->vram_budget_bytes,
        plan->geom_pool_bytes, plan->tex_pool_bytes, plan->staging_ring_bytes,
        plan->shadow_atlas_dim, plan->frames_in_flight, plan->use_fp16_lighting
    };
    *out_digest = digest_words(words, sizeof words / sizeof *words);
    return ZCONTRACT_OK;
}

static uint32_t quantize(double value)
{
    return (uint32_t)(value * ZGO_SCALE_UNITS + 0.5);
}

enum zcontract_err zgo_governor_digest(const struct zgo_governor *g, uint64_t *out_digest)
{
    if (!zgo_disjoint(g, sizeof *g, out_digest, sizeof *out_digest) || !zgo_governor_valid(g))
        return ZCONTRACT_INVALID_ARG;

    const uint64_t words[] = {
        2, quantize(g->render_scale), quantize(g->shadow_budget_scale),
        quantize(g->gi_budget_scale), quantize(g->lod_bias), g->tex_mip_bias, g->bottleneck,
        g->target_ns, g->vram_budget_bytes, g->cpu_ewma_ns, g->gpu_ewma_ns,
        g->min_scale_units, g->quality_headroom_frames, g->memory_headroom_frames, g->sampled
    };
    *out_digest = digest_words(words, sizeof words / sizeof *words);
    return ZCONTRACT_OK;
}

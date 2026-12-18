/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGPUOPT_H
#define ZGPUOPT_H

#include <zcontract/zcontract.h>

enum zgo_device_class {
    ZGO_DEV_DISCRETE_IMR,
    ZGO_DEV_INTEGRATED_UMA,
    ZGO_DEV_TBDR,
    ZGO_DEV_SOFTWARE
};

struct zgo_device_caps {
    uint32_t vendor_id, device_id, api_version;
    enum zgo_device_class device_class;
    uint32_t subgroup_size, max_workgroup_invocations, max_shared_mem_bytes;
    uint64_t device_local_bytes, host_visible_device_local_bytes, host_visible_bytes;
    bool has_async_compute_queue, has_transfer_queue, has_mesh_shader, has_ray_query;
    bool has_bindless_indexing, has_dynamic_rendering, has_sync2, has_fp16_alu;
    bool has_timestamp_queries, has_bcn_compression, has_astc_compression;
    uint32_t max_bindless_samplers, max_draw_indirect_count;
};

enum zgo_mem_path {
    ZGO_MEM_UMA_ZERO_COPY,
    ZGO_MEM_REBAR_DIRECT,
    ZGO_MEM_STAGING_RING,
    ZGO_MEM_SOFTWARE_HOST
};

enum zgo_geom_path {
    ZGO_GEOM_INSTANCED_DRAW,
    ZGO_GEOM_INDIRECT_COMPUTE,
    ZGO_GEOM_MESH_SHADER
};

enum zgo_gi_path {
    ZGO_GI_PROBES,
    ZGO_GI_RADIANCE_CASCADES,
    ZGO_GI_RAY_QUERY_HYBRID
};

enum zgo_tex_format { ZGO_TEX_RGBA8, ZGO_TEX_BCN, ZGO_TEX_ASTC };

struct zgo_tune_plan {
    uint32_t compute_wg_x, compute_wg_y, task_wg_size, mesh_max_verts, mesh_max_prims;
    enum zgo_mem_path mem_path;
    bool prefer_transient_gbuffer, prefer_subpass_merge, disable_msaa_resolve_store;
    bool prefer_async_compute_overlap;
    enum zgo_geom_path geom_path;
    enum zgo_gi_path gi_path;
    enum zgo_tex_format tex_format;
    uint64_t vram_budget_bytes, geom_pool_bytes, tex_pool_bytes, staging_ring_bytes;
    uint32_t shadow_atlas_dim, frames_in_flight;
    bool use_fp16_lighting;
};

/* All calls with output pointers require disjoint objects and preserve output on error. */
enum zcontract_err zgo_plan_hardware(const struct zgo_device_caps *caps,
                                   struct zgo_tune_plan *out_plan);
enum zcontract_err zgo_score_device(const struct zgo_device_caps *caps, uint64_t *out_score);

enum zgo_bottleneck {
    ZGO_BOTTLENECK_BALANCED,
    ZGO_BOTTLENECK_GPU,
    ZGO_BOTTLENECK_CPU,
    ZGO_BOTTLENECK_VRAM
};

struct zgo_governor_cfg {
    double target_frame_us, min_scale;
    uint64_t vram_budget_bytes;
};

struct zgo_frame_sample {
    double cpu_us, gpu_us;
    uint64_t vram_used_bytes;
};

struct zgo_governor {
    double render_scale, shadow_budget_scale, gi_budget_scale, lod_bias;
    uint32_t tex_mip_bias;
    enum zgo_bottleneck bottleneck;
    /* State owned by the governor. Initialize with zgo_governor_init. */
    uint64_t target_ns, vram_budget_bytes, cpu_ewma_ns, gpu_ewma_ns;
    uint32_t min_scale_units, quality_headroom_frames, memory_headroom_frames;
    bool sampled;
};

enum zcontract_err zgo_governor_init(struct zgo_governor *governor,
                                   const struct zgo_governor_cfg *cfg);
enum zcontract_err zgo_governor_step(struct zgo_governor *governor,
                                   const struct zgo_frame_sample *sample);
enum zcontract_err zgo_plan_digest(const struct zgo_tune_plan *plan, uint64_t *out_digest);
enum zcontract_err zgo_governor_digest(const struct zgo_governor *governor,
                                     uint64_t *out_digest);

#endif

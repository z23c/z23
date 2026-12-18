/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "../examples/scenario.h"

static const struct zgo_governor_cfg governor_cfg = {
    .target_frame_us = 16667,
    .min_scale = 0.5,
    .vram_budget_bytes = 1000,
};

static void recover_gpu(struct zgo_governor *gov, struct zgo_frame_sample frame)
{
    unsigned restored_frame = 0;
    for (unsigned i = 1; i <= 256; ++i) {
        double previous = gov->render_scale;
        frame.gpu_us = 7000 * previous * previous;
        assert(zgo_governor_step(gov, &frame) == ZCONTRACT_OK);
        assert(gov->render_scale >= previous && gov->render_scale <= 1);
        if (!restored_frame && gov->render_scale == 1)
            restored_frame = i;
    }
    assert(gov->render_scale == 1);
    assert(gov->shadow_budget_scale == 1 && gov->gi_budget_scale == 1);
    printf("GPU scale restores to 1 after %u light frames\n", restored_frame);
}

static void gpu_governor(void)
{
    struct zgo_governor gov;
    struct zgo_frame_sample frame = {.cpu_us = 6000, .vram_used_bytes = 500};
    unsigned settled_frame = 0;
    assert(zgo_governor_init(&gov, &governor_cfg) == ZCONTRACT_OK);
    assert(gov.render_scale == 1 && gov.tex_mip_bias == 0);
    for (unsigned i = 1; i <= 256; ++i) {
        double previous = gov.render_scale;
        frame.gpu_us = 22000 * previous * previous;
        assert(zgo_governor_step(&gov, &frame) == ZCONTRACT_OK);
        if (i == 1)
            assert(gov.bottleneck == ZGO_BOTTLENECK_GPU);
        if (settled_frame)
            assert(gov.render_scale == previous);
        else if (22000 * gov.render_scale * gov.render_scale <= governor_cfg.target_frame_us)
            settled_frame = i;
        assert(gov.render_scale >= governor_cfg.min_scale);
        assert(gov.render_scale <= previous && gov.tex_mip_bias == 0);
    }
    double settled_time = 22000 * gov.render_scale * gov.render_scale;
    assert(settled_time >= 0.90 * governor_cfg.target_frame_us);
    assert(settled_time <= governor_cfg.target_frame_us);
    assert(gov.render_scale < 1);

    printf("GPU settles after %u frames at %.5f scale (%.2f us)\n",
           settled_frame, gov.render_scale, settled_time);
    recover_gpu(&gov, frame);
}

static void cpu_governor(void)
{
    struct zgo_governor gov;
    const struct zgo_frame_sample frame = {
        .cpu_us = 20000, .gpu_us = 8000, .vram_used_bytes = 500,
    };
    assert(zgo_governor_init(&gov, &governor_cfg) == ZCONTRACT_OK);
    double initial_lod = gov.lod_bias;
    for (unsigned i = 0; i < 64; ++i) {
        assert(zgo_governor_step(&gov, &frame) == ZCONTRACT_OK);
        assert(gov.render_scale == 1);
    }
    assert(gov.lod_bias > initial_lod);
    assert(gov.tex_mip_bias == 0);
    assert(gov.bottleneck == ZGO_BOTTLENECK_CPU);
    printf("CPU scale %.2f, LOD bias %.2f\n", gov.render_scale, gov.lod_bias);
}

static void vram_governor(void)
{
    struct zgo_governor gov;
    struct zgo_frame_sample frame = {
        .cpu_us = 8000, .gpu_us = 8000, .vram_used_bytes = 910,
    };
    assert(zgo_governor_init(&gov, &governor_cfg) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 64; ++i) {
        assert(zgo_governor_step(&gov, &frame) == ZCONTRACT_OK);
    }
    assert(gov.tex_mip_bias == 3);
    assert(gov.bottleneck == ZGO_BOTTLENECK_VRAM);

    frame.vram_used_bytes = 500;
    unsigned restored_frame = 0;
    for (unsigned i = 0; i < 256; ++i) {
        uint32_t previous = gov.tex_mip_bias;
        assert(zgo_governor_step(&gov, &frame) == ZCONTRACT_OK);
        assert(gov.tex_mip_bias <= previous);
        if (!restored_frame && gov.tex_mip_bias == 0)
            restored_frame = i + 1;
    }
    assert(gov.tex_mip_bias == 0);
    printf("VRAM mip bias 3 -> 0 after %u low-usage frames\n", restored_frame);
}

static void timing_recovery_with_vram_pressure(void)
{
    const struct zgo_governor_cfg cfg = {100, 0.5, 1000};
    struct zgo_frame_sample frame = {70, 110, 910};
    struct zgo_governor gov;
    assert(zgo_governor_init(&gov, &cfg) == ZCONTRACT_OK);
    assert(zgo_governor_step(&gov, &frame) == ZCONTRACT_OK);
    assert(gov.render_scale < 1);
    frame.gpu_us = 85;
    for (unsigned i = 0; i < 240; ++i)
        assert(zgo_governor_step(&gov, &frame) == ZCONTRACT_OK);
    assert(gov.gpu_ewma_ns == 85000);
    assert(gov.render_scale == 1);
    assert(gov.tex_mip_bias == 3 && gov.bottleneck == ZGO_BOTTLENECK_VRAM);
}

static void reject_config(const struct zgo_governor_cfg *cfg)
{
    struct zgo_governor gov;
    unsigned char before[sizeof gov];
    memset(&gov, 0xa5, sizeof gov);
    memcpy(before, &gov, sizeof gov);
    assert(zgo_governor_init(&gov, cfg) != ZCONTRACT_OK);
    assert(memcmp(before, &gov, sizeof gov) == 0);
}

static void bad_configs(void)
{
    const double invalid_scale[] = {NAN, INFINITY, 0, -1, 1.01};
    const double invalid_target[] = {NAN, INFINITY, DBL_MAX, 0, -1};
    assert(zgo_governor_init(NULL, &governor_cfg) != ZCONTRACT_OK);
    reject_config(NULL);
    for (size_t i = 0; i < sizeof invalid_scale / sizeof *invalid_scale; ++i) {
        struct zgo_governor_cfg cfg = governor_cfg;
        cfg.min_scale = invalid_scale[i];
        reject_config(&cfg);
    }
    for (size_t i = 0; i < sizeof invalid_target / sizeof *invalid_target; ++i) {
        struct zgo_governor_cfg cfg = governor_cfg;
        cfg.target_frame_us = invalid_target[i];
        reject_config(&cfg);
    }
    struct zgo_governor_cfg cfg = governor_cfg;
    cfg.vram_budget_bytes = 0;
    reject_config(&cfg);
}

static void reject_sample(struct zgo_governor *gov,
                          const struct zgo_frame_sample *frame)
{
    unsigned char before[sizeof *gov];
    memcpy(before, gov, sizeof *gov);
    assert(zgo_governor_step(gov, frame) != ZCONTRACT_OK);
    assert(memcmp(before, gov, sizeof *gov) == 0);
}

static void bad_samples(void)
{
    struct zgo_governor gov;
    const struct zgo_frame_sample valid = {
        .cpu_us = 6000, .gpu_us = 19000, .vram_used_bytes = 500,
    };
    const double invalid_times[] = {NAN, INFINITY, -INFINITY, DBL_MAX, -1};
    assert(zgo_governor_init(&gov, &governor_cfg) == ZCONTRACT_OK);
    assert(zgo_governor_step(&gov, &valid) == ZCONTRACT_OK);
    assert(zgo_governor_step(NULL, &valid) != ZCONTRACT_OK);
    reject_sample(&gov, NULL);
    for (size_t i = 0; i < sizeof invalid_times / sizeof *invalid_times; ++i) {
        struct zgo_frame_sample frame = valid;
        frame.cpu_us = invalid_times[i];
        reject_sample(&gov, &frame);
        frame.cpu_us = valid.cpu_us;
        frame.gpu_us = invalid_times[i];
        reject_sample(&gov, &frame);
    }
}

static void overlap_governor(void)
{
    union {
        struct zgo_governor gov;
        struct zgo_governor_cfg cfg;
        struct zgo_frame_sample frame;
        uint64_t digest[2];
    } shared;
    unsigned char before[sizeof shared];
    memset(&shared, 0xa5, sizeof shared);
    shared.cfg = governor_cfg;
    memcpy(before, &shared, sizeof shared);
    assert(zgo_governor_init(&shared.gov, &shared.cfg) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);

    assert(zgo_governor_init(&shared.gov, &governor_cfg) == ZCONTRACT_OK);
    memcpy(before, &shared, sizeof shared);
    assert(zgo_governor_step(&shared.gov, &shared.frame) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);
    assert(zgo_governor_digest(&shared.gov, &shared.digest[1]) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);
    assert(zgo_governor_digest(&shared.gov, NULL) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);

    uint64_t digest = UINT64_MAX;
    assert(zgo_governor_digest(NULL, &digest) != ZCONTRACT_OK);
    assert(digest == UINT64_MAX);
}

static void discrete_profiles(const struct zgo_tune_plan *direct,
                              const struct zgo_tune_plan *staging)
{
    assert(direct->mem_path == ZGO_MEM_REBAR_DIRECT);
    assert(direct->compute_wg_x * direct->compute_wg_y == 32);
    assert(direct->geom_path == ZGO_GEOM_MESH_SHADER);
    assert(direct->task_wg_size == 32);
    assert(direct->mesh_max_verts == 64 && direct->mesh_max_prims == 124);
    assert(direct->gi_path == ZGO_GI_RAY_QUERY_HYBRID);
    assert(direct->tex_format == ZGO_TEX_BCN);
    assert(direct->prefer_async_compute_overlap);

    assert(staging->mem_path == ZGO_MEM_STAGING_RING);
    assert(staging->compute_wg_x * staging->compute_wg_y == 64);
    assert(staging->task_wg_size == 64);
    assert(staging->staging_ring_bytes > 0);
}

static void portable_profiles(const struct zgo_tune_plan *tile,
                              const struct zgo_tune_plan *integrated,
                              const struct zgo_tune_plan *software)
{
    assert(tile->mem_path == ZGO_MEM_UMA_ZERO_COPY);
    assert(tile->prefer_transient_gbuffer && tile->prefer_subpass_merge);
    assert(tile->disable_msaa_resolve_store);
    assert(tile->mesh_max_prims == 64);
    assert(tile->tex_format == ZGO_TEX_ASTC && tile->use_fp16_lighting);

    assert(integrated->mem_path == ZGO_MEM_UMA_ZERO_COPY);
    assert(integrated->gi_path == ZGO_GI_RADIANCE_CASCADES);

    assert(software->mem_path == ZGO_MEM_SOFTWARE_HOST);
    assert(software->geom_path == ZGO_GEOM_INSTANCED_DRAW);
    assert(!software->prefer_async_compute_overlap);
}

static void hardware(void)
{
    enum { REBAR, STAGING, TILE, INTEGRATED, SOFTWARE, PROFILE_COUNT };
    struct zgo_tune_plan plans[PROFILE_COUNT];
    uint64_t scores[PROFILE_COUNT];
    for (size_t i = 0; i < PROFILE_COUNT; ++i) {
        const struct zgo_device_caps *caps = &zgo_demo_caps[i];
        assert(zgo_plan_hardware(caps, &plans[i]) == ZCONTRACT_OK);
        assert(zgo_score_device(caps, &scores[i]) == ZCONTRACT_OK);
        uint32_t invocations = plans[i].compute_wg_x * plans[i].compute_wg_y;
        assert(invocations > 0 && invocations <= caps->max_workgroup_invocations);
        assert(plans[i].vram_budget_bytes > 0);
        assert(plans[i].geom_pool_bytes <= plans[i].vram_budget_bytes);
        assert(plans[i].tex_pool_bytes <= plans[i].vram_budget_bytes
                                        - plans[i].geom_pool_bytes);
    }
    discrete_profiles(&plans[REBAR], &plans[STAGING]);
    portable_profiles(&plans[TILE], &plans[INTEGRATED], &plans[SOFTWARE]);
    assert(scores[REBAR] > scores[STAGING]);
    assert(scores[STAGING] > scores[INTEGRATED]);
    assert(scores[INTEGRATED] > scores[SOFTWARE]);
}

static void reject_caps(const struct zgo_device_caps *caps)
{
    struct zgo_tune_plan plan;
    unsigned char before[sizeof plan];
    uint64_t score = UINT64_MAX;
    memset(&plan, 0xa5, sizeof plan);
    memcpy(before, &plan, sizeof plan);
    assert(zgo_plan_hardware(caps, &plan) != ZCONTRACT_OK);
    assert(zgo_score_device(caps, &score) != ZCONTRACT_OK);
    assert(memcmp(before, &plan, sizeof plan) == 0);
    assert(score == UINT64_MAX);
}

static void bad_caps(void)
{
    struct zgo_device_caps caps = zgo_demo_caps[0];
    assert(zgo_plan_hardware(&caps, NULL) != ZCONTRACT_OK);
    assert(zgo_score_device(&caps, NULL) != ZCONTRACT_OK);
    reject_caps(NULL);
    caps.subgroup_size = 31;
    reject_caps(&caps);
    caps.subgroup_size = 0;
    reject_caps(&caps);
    caps = zgo_demo_caps[0];
    caps.max_workgroup_invocations = caps.subgroup_size - 1;
    reject_caps(&caps);
    caps = zgo_demo_caps[0];
    caps.device_local_bytes = 0;
    caps.host_visible_device_local_bytes = 0;
    reject_caps(&caps);
    caps = zgo_demo_caps[0];
    caps.host_visible_device_local_bytes = caps.device_local_bytes + 1;
    reject_caps(&caps);
}

static void overlap_hardware(void)
{
    union {
        struct zgo_device_caps caps;
        struct zgo_tune_plan plan;
        uint64_t result[2];
    } shared;
    unsigned char before[sizeof shared];
    memset(&shared, 0xa5, sizeof shared);
    shared.caps = zgo_demo_caps[0];
    memcpy(before, &shared, sizeof shared);
    assert(zgo_plan_hardware(&shared.caps, &shared.plan) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);
    assert(zgo_score_device(&shared.caps, &shared.result[1]) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);

    assert(zgo_plan_hardware(&zgo_demo_caps[0], &shared.plan) == ZCONTRACT_OK);
    memcpy(before, &shared, sizeof shared);
    assert(zgo_plan_digest(&shared.plan, &shared.result[1]) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);
    assert(zgo_plan_digest(&shared.plan, NULL) != ZCONTRACT_OK);
    assert(memcmp(before, &shared, sizeof shared) == 0);

    uint64_t digest = UINT64_MAX;
    assert(zgo_plan_digest(NULL, &digest) != ZCONTRACT_OK);
    assert(digest == UINT64_MAX);
}

static void deterministic_digest(void)
{
    uint64_t first = 0;
    uint64_t second = UINT64_MAX;
    assert(zgo_demo_digest(&first) == ZCONTRACT_OK);
    assert(zgo_demo_digest(&second) == ZCONTRACT_OK);
    assert(first == ZGO_DEMO_GOLDEN && first == second);
    printf("zgpuopt qualification digest %016" PRIx64 "\n", first);
}

int main(void)
{
    hardware();
    gpu_governor();
    cpu_governor();
    vram_governor();
    timing_recovery_with_vram_pressure();
    bad_caps();
    bad_configs();
    bad_samples();
    overlap_hardware();
    overlap_governor();
    deterministic_digest();
    return 0;
}

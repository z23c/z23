/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdio.h>

#include "../examples/scenario.h"

static enum zcontract_err show_plan(size_t index)
{
    static const char *const archetypes[] = {
        "32-wide discrete ReBAR", "64-wide discrete staging", "Unified tile-based deferred",
        "Integrated UMA", "Software rasterizer"
    };
    static const char *const memory[] = {"UMA zero-copy", "ReBAR direct", "staging ring", "software host"};
    static const char *const geometry[] = {"instanced draw", "indirect compute", "mesh shader"};
    static const char *const lighting[] = {"probes", "radiance cascades", "hybrid ray query"};
    static const char *const textures[] = {"RGBA8", "BCn", "ASTC"};
    const struct zgo_device_caps *caps = &zgo_demo_caps[index];
    struct zgo_tune_plan p;
    uint64_t score;
    enum zcontract_err err = zgo_plan_hardware(caps, &p);
    if (err != ZCONTRACT_OK)
        return err;
    err = zgo_score_device(caps, &score);
    if (err != ZCONTRACT_OK)
        return err;

    printf("%s | %s | %s | %s | %s\n", archetypes[index],
           memory[p.mem_path], geometry[p.geom_path], lighting[p.gi_path], textures[p.tex_format]);
    printf("  Compute %" PRIu32 "x%" PRIu32 ", task %" PRIu32 ", mesh %" PRIu32 "/%" PRIu32
           ", async %s, transient %s, merge %s, omit resolve store %s, FP16 %s\n",
           p.compute_wg_x, p.compute_wg_y, p.task_wg_size, p.mesh_max_verts, p.mesh_max_prims,
           p.prefer_async_compute_overlap ? "yes" : "no", p.prefer_transient_gbuffer ? "yes" : "no",
           p.prefer_subpass_merge ? "yes" : "no", p.disable_msaa_resolve_store ? "yes" : "no",
           p.use_fp16_lighting ? "yes" : "no");
    printf("  Budget %" PRIu64 " MiB, geometry %" PRIu64 ", textures %" PRIu64
           ", staging %" PRIu64 ", shadows %" PRIu32 " px, frames %" PRIu32 ", score %016" PRIx64 "\n",
           p.vram_budget_bytes / ZGO_DEMO_MIB, p.geom_pool_bytes / ZGO_DEMO_MIB,
           p.tex_pool_bytes / ZGO_DEMO_MIB, p.staging_ring_bytes / ZGO_DEMO_MIB,
           p.shadow_atlas_dim, p.frames_in_flight, score);
    return ZCONTRACT_OK;
}

int main(void)
{
    for (size_t i = 0; i < ZGO_DEMO_COUNT; ++i) {
        enum zcontract_err err = show_plan(i);
        if (err != ZCONTRACT_OK) {
            fprintf(stderr, "Could not show profile %zu (%s)\n", i, zcontract_err_str(err));
            return 1;
        }
    }

    uint64_t digest;
    enum zcontract_err err = zgo_demo_digest(&digest);
    if (err != ZCONTRACT_OK) {
        fprintf(stderr, "Could not digest scenario (%s)\n", zcontract_err_str(err));
        return 1;
    }
    printf("Scenario digest %016" PRIx64 " (golden %016" PRIx64 ")\n", digest, ZGO_DEMO_GOLDEN);
    return digest != ZGO_DEMO_GOLDEN;
}

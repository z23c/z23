/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "frame.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const char *tier_name(uint32_t tier)
{
    const char *names[] = {"software", "integrated", "discrete"};
    return names[tier];
}

static int probe_native(void)
{
    zd12_runtime runtime = {0};
    zd12_selection selected;
    zd12_result rc = zd12_runtime_probe(&runtime);
    if (rc == ZCONTRACT_OK)
        rc = zd12_runtime_select(&runtime, &selected);
    if (rc == ZCONTRACT_OK) {
        zd12_device *device;
        rc = zd12_runtime_device(&runtime, &selected, &device);
        if (rc == ZCONTRACT_OK)
            device->vtbl->release(device);
    }
    zd12_runtime_close(&runtime);
    if (rc != ZCONTRACT_OK) {
        fprintf(stderr, "D3D12 adapter probe failed (%d)\n", rc);
        return 1;
    }
    printf("Native adapter tier %s, SM 0x%" PRIx32 ", features 0x%" PRIx32 "\n",
           tier_name(selected.adapter.kind), selected.adapter.shader_model, selected.features);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--probe") == 0)
        return probe_native();
    if (argc != 1) {
        fputs("Usage: zd3d12 [--probe]\n", stderr);
        return 2;
    }
    demo_frame f;
    zd12_result rc = frame_plan(&f);
    if (rc != ZCONTRACT_OK) {
        fprintf(stderr, "Frame planning failed (%d)\n", rc);
        return 1;
    }
    printf("Adapter tier %s (binding tier %" PRIu32 ")\n", tier_name(f.selected.adapter.kind),
           f.selected.adapter.binding_tier);
    printf("Root signature %" PRIu32 " DWORDs\n", f.root.dwords);
    printf("Barrier coalescing %zu/%zu batches (%.2fx)\n", f.barrier_stats.batches, f.barrier_stats.raw,
           (double)f.barrier_stats.raw / (double)f.barrier_stats.batches);
    const uint64_t lookups = f.cache_stats.hits + f.cache_stats.misses;
    printf("PSO hit rate %.0f%% (%" PRIu64 "/%" PRIu64 ")\n",
           100.0 * (double)f.cache_stats.hits / (double)lookups, f.cache_stats.hits, lookups);
    printf("Frame digest %016" PRIx64 "\n", f.digest);
    return 0;
}

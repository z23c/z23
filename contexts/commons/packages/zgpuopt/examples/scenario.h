/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGO_SCENARIO_H
#define ZGO_SCENARIO_H

#include <zgpuopt/zgpuopt.h>

#define ZGO_DEMO_MIB (UINT64_C(1) << 20)
#define ZGO_DEMO_GIB (UINT64_C(1) << 30)
#define ZGO_DEMO_GOLDEN UINT64_C(0x26bdf8409e802c9f)

static const struct zgo_device_caps zgo_demo_caps[] = {
    {
        .vendor_id = 0x10DEu, .device_class = ZGO_DEV_DISCRETE_IMR,
        .subgroup_size = 32, .max_workgroup_invocations = 1024, .max_shared_mem_bytes = 65536,
        .device_local_bytes = 16 * ZGO_DEMO_GIB, .host_visible_device_local_bytes = 16 * ZGO_DEMO_GIB,
        .host_visible_bytes = 32 * ZGO_DEMO_GIB, .has_async_compute_queue = true,
        .has_transfer_queue = true, .has_mesh_shader = true, .has_ray_query = true,
        .has_bindless_indexing = true, .has_dynamic_rendering = true, .has_sync2 = true,
        .has_fp16_alu = true, .has_timestamp_queries = true, .has_bcn_compression = true,
        .max_bindless_samplers = 4096, .max_draw_indirect_count = 65535
    },
    {
        .vendor_id = 0x1002u, .device_class = ZGO_DEV_DISCRETE_IMR,
        .subgroup_size = 64, .max_workgroup_invocations = 1024, .max_shared_mem_bytes = 32768,
        .device_local_bytes = 8 * ZGO_DEMO_GIB, .host_visible_device_local_bytes = 128 * ZGO_DEMO_MIB,
        .host_visible_bytes = 16 * ZGO_DEMO_GIB, .has_async_compute_queue = true,
        .has_transfer_queue = true, .has_timestamp_queries = true, .has_bcn_compression = true,
        .max_draw_indirect_count = 4096
    },
    {
        .vendor_id = 0x106Bu, .device_class = ZGO_DEV_TBDR,
        .subgroup_size = 32, .max_workgroup_invocations = 512, .max_shared_mem_bytes = 32768,
        .device_local_bytes = 16 * ZGO_DEMO_GIB, .host_visible_device_local_bytes = 16 * ZGO_DEMO_GIB,
        .host_visible_bytes = 16 * ZGO_DEMO_GIB, .has_fp16_alu = true, .has_astc_compression = true
    },
    {
        .vendor_id = 0x8086u, .device_class = ZGO_DEV_INTEGRATED_UMA,
        .subgroup_size = 16, .max_workgroup_invocations = 256, .max_shared_mem_bytes = 32768,
        .device_local_bytes = 8 * ZGO_DEMO_GIB, .host_visible_device_local_bytes = 8 * ZGO_DEMO_GIB,
        .host_visible_bytes = 8 * ZGO_DEMO_GIB, .has_fp16_alu = true, .has_bcn_compression = true,
        .max_draw_indirect_count = 1024
    },
    {
        .vendor_id = 0x10005u, .device_class = ZGO_DEV_SOFTWARE,
        .subgroup_size = 4, .max_workgroup_invocations = 128, .max_shared_mem_bytes = 16384,
        .host_visible_bytes = 16 * ZGO_DEMO_GIB, .has_async_compute_queue = true,
        .max_draw_indirect_count = 1024
    }
};

enum { ZGO_DEMO_COUNT = sizeof zgo_demo_caps / sizeof *zgo_demo_caps };

static inline void zgo_demo_hash_word(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static inline enum zcontract_err zgo_demo_hash_governor(struct zcontract_digest *digest)
{
    const struct zgo_governor_cfg cfg = {16667, 0.5, 1000};
    const struct zgo_frame_sample frames[] = {
        {6000, 22000, 500}, {6000, 20647, 500}, {6000, 19336, 950},
        {20000, 8000, 950}, {8000, 8000, 900}, {8000, 8000, 500}
    };
    struct zgo_governor g;
    enum zcontract_err err = zgo_governor_init(&g, &cfg);
    for (size_t i = 0; err == ZCONTRACT_OK && i < sizeof frames / sizeof *frames; ++i)
        err = zgo_governor_step(&g, &frames[i]);

    if (err != ZCONTRACT_OK)
        return err;
    uint64_t word;
    err = zgo_governor_digest(&g, &word);
    if (err == ZCONTRACT_OK)
        zgo_demo_hash_word(digest, word);
    return err;
}

static inline enum zcontract_err zgo_demo_digest(uint64_t *out)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (size_t i = 0; i < ZGO_DEMO_COUNT; ++i) {
        struct zgo_tune_plan plan;
        uint64_t word;
        enum zcontract_err err = zgo_plan_hardware(&zgo_demo_caps[i], &plan);
        if (err != ZCONTRACT_OK)
            return err;
        err = zgo_plan_digest(&plan, &word);
        if (err != ZCONTRACT_OK)
            return err;
        zgo_demo_hash_word(&digest, word);
    }
    enum zcontract_err err = zgo_demo_hash_governor(&digest);
    if (err == ZCONTRACT_OK)
        *out = zcontract_digest_finish(&digest);
    return err;
}

#endif

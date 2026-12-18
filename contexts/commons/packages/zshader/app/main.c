/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zshader/zshader.h"

#include <stdio.h>
#include <string.h>

static bool pipeline_selftest(const void *bytes, size_t length)
{
    struct zshader_module m;
    struct zshader_pipeline state = {.shader_key = 1, .features = ZSHADER_HAS_SKINNING};
    if (!zshader_spirv_validate(bytes, length, &m) ||
        !zshader_merge_stages(&m, 1, &state.layout))
        return false;
    uint64_t key = zshader_pso_key(&state);
    struct zshader_pso_cache cache;
    struct zshader_pso_slot slot;
    unsigned char storage[8], wire[64];
    size_t size;
    if (!zshader_pso_init(&cache, &slot, 1, storage, sizeof storage, 8) ||
        !zshader_pso_put(&cache, key, "blob", 4) ||
        !zshader_pso_deserialize(&cache, wire, zshader_pso_serialize(&cache, wire, sizeof wire)) ||
        !zshader_pso_get(&cache, key, &size) || size != 4 || memcmp(storage, "blob", 4))
        return false;

    return true;
}

static bool shader_selftest(void)
{
    const uint32_t words[] = {
        0x07230203, 0x00010000, 0, 5, 0,
        0x00020011, 1,
        0x0003000e, 0, 1,
        0x0005000f, 5, 3, 0x6e69616d, 0,
        0x00060010, 3, 17, 64, 1, 1,
        0x00020013, 1,
        0x00030021, 2, 1,
        0x00050036, 1, 3, 0, 2,
        0x000200f8, 4,
        0x000100fd, 0x00010038
    };
    unsigned char bytes[sizeof(words)];
    for (size_t i = 0; i < sizeof(words) / 4; ++i)
        for (unsigned j = 0; j < 4; ++j)
            bytes[4 * i + j] = (unsigned char)(words[i] >> (8 * j));

    struct zshader_reflection r;
    char json[256];
    const uint8_t uuid[ZSHADER_UUID_SIZE] = {0};
    return pipeline_selftest(bytes, sizeof bytes) &&
           zshader_spirv_reflect(bytes, sizeof(bytes), &r) &&
           r.execution_model == ZSHADER_COMPUTE && r.workgroup_x == 64 &&
           strcmp(r.entry_name, "main") == 0 &&
           zshader_reflect_json(&r, json, sizeof(json)) &&
           zshader_pipeline_cache_key(bytes, sizeof(bytes), uuid, r.entry_name, NULL, 0);
}

static bool graph_selftest(void)
{
    struct zrg_graph g = {0};
    return zrg_add_resource(&g, ZRG_BUFFER, false) == 0 &&
           zrg_add_pass(&g, ZRG_COMPUTE) == 0 &&
           zrg_add_pass(&g, ZRG_GRAPHICS) == 1 &&
           zrg_use(&g, 0, 0, ZRG_WRITE_STORAGE) &&
           zrg_use(&g, 1, 0, ZRG_READ_SHADER) &&
           zrg_compile(&g) && g.barrier_count == 1 &&
           g.barriers[0].pass_idx == 1 && g.barriers[0].src_access == ZRG_WRITE_STORAGE;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zshader selftest\n", stderr);
        return 2;
    }
    if (!shader_selftest() || !graph_selftest()) {
        fputs("zshader selftest failed\n", stderr);
        return 1;
    }
    puts("ok");
    return 0;
}

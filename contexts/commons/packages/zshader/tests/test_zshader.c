/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zshader/zshader.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* SPIR-V 1.4, Logical GLSL450, two StorageBuffer variables and an empty main. */
static const uint32_t module[] = {
    0x07230203, 0x00010400, 0, 10, 0,
    0x00020011, 1,                          /* OpCapability Shader */
    0x0003000e, 0, 1,                       /* OpMemoryModel */
    0x0007000f, 5, 8, 0x6e69616d, 0, 7, 6, /* OpEntryPoint */
    0x00060010, 8, 17, 64, 1, 1,            /* OpExecutionMode LocalSize */
    0x00030047, 4, 2,                       /* OpDecorate Block */
    0x00050048, 4, 0, 35, 0,                /* OpMemberDecorate Offset */
    0x00040047, 7, 33, 1,
    0x00040047, 6, 34, 0,
    0x00040047, 7, 34, 0,
    0x00040047, 6, 33, 0,
    0x00020013, 1,                          /* OpTypeVoid */
    0x00030021, 2, 1,                       /* OpTypeFunction */
    0x00040015, 3, 32, 0,                   /* OpTypeInt */
    0x0003001e, 4, 3,                       /* OpTypeStruct */
    0x00040020, 5, 12, 4,                   /* OpTypePointer StorageBuffer */
    0x0004003b, 5, 6, 12,                   /* OpVariable */
    0x0004003b, 5, 7, 12,
    0x00050036, 1, 8, 0, 2,                /* OpFunction */
    0x000200f8, 9,                          /* OpLabel */
    0x000100fd,                             /* OpReturn */
    0x00010038                              /* OpFunctionEnd */
};

static void encode(unsigned char *bytes, const uint32_t *words, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (unsigned j = 0; j < 4; ++j)
            bytes[4 * i + j] = (unsigned char)(words[i] >> (8 * j));
}

static void reflection_test(const unsigned char *bytes)
{
    struct zshader_reflection r;
    assert(zshader_spirv_reflect(bytes, sizeof(module), &r));
    assert(r.execution_model == ZSHADER_COMPUTE && r.entry_id == 8);
    assert(strcmp(r.entry_name, "main") == 0);
    assert(r.workgroup_x == 64 && r.workgroup_y == 1 && r.workgroup_z == 1);
    assert(r.capabilities == ZSHADER_SHADER && r.version == 0x10400 && r.bound == 10);
    assert(r.interface_count == 2 && r.interfaces[0] == 7 && r.interfaces[1] == 6);
    assert(r.binding_count == 2);
    assert(r.bindings[0].set == 0 && r.bindings[0].binding == 0 && r.bindings[0].id == 6);
    assert(r.bindings[1].set == 0 && r.bindings[1].binding == 1 && r.bindings[1].id == 7);

    char json[512];
    assert(zshader_reflect_json(&r, json, sizeof(json)));
    assert(strcmp(json, "{\"version\":66560,\"execution_model\":5,\"entry_name\":\"main\","
                       "\"capabilities\":1,\"workgroup_size\":[64,1,1],\"interface_ids\":[7,6],"
                       "\"bindings\":[{\"set\":0,\"binding\":0,\"id\":6},"
                       "{\"set\":0,\"binding\":1,\"id\":7}]}") == 0);
    size_t len = strlen(json);
    assert(zshader_reflect_json(&r, json, len + 1));
    assert(!zshader_reflect_json(&r, json, len) && json[0] == '\0');
    memcpy(r.entry_name, "\"\\\n\xc3\xa9", 6);
    assert(zshader_reflect_json(&r, json, sizeof(json)));
    assert(strstr(json, "\"entry_name\":\"\\\"\\\\\\u000a\xc3\xa9\""));
}

static void malformed_test(const unsigned char *bytes)
{
    static const struct { size_t index; uint32_t value; } edits[] = {
        {0, 0x03022307}, {1, 0x00010700}, {1, 0x00010401}, {3, 0}, {4, 1},
        {5, 17}, {5, 0xffff0011}, {10, 0x0005000f},
        {15, 10}, {17, 0x00050010}, {20, 0}, {sizeof(module) / 4 - 1, 0x00020038}
    };
    struct zshader_reflection r;
    unsigned char bad[sizeof(module)];
    assert(!zshader_spirv_reflect(bytes, sizeof(module) - 1, &r));
    assert(!zshader_spirv_reflect(bytes, 16, &r));
    assert(!zshader_spirv_reflect(bytes, 20, &r));
    memcpy(bad, bytes, sizeof(bad));
    const uint32_t unterminated[] = {0x0005000f, 5, 8, 0x6e69616d, 0x41414141};
    encode(bad + 40, unterminated, sizeof(unterminated) / 4);
    assert(!zshader_spirv_reflect(bad, 60, &r));
    for (size_t i = 0; i < sizeof(edits) / sizeof(edits[0]); ++i) {
        memcpy(bad, bytes, sizeof(bad));
        encode(bad + 4 * edits[i].index, &edits[i].value, 1);
        r = (struct zshader_reflection){.entry_id = 8, .binding_count = 2, .entry_name = "main"};
        assert(!zshader_spirv_reflect(bad, sizeof(bad), &r));
        assert(!r.entry_id && !r.binding_count && !r.entry_name[0]);
    }
}

static void entry_selection_test(const unsigned char *bytes)
{
    const uint32_t extra_entry[] = {0x0005000f, 5, 10, 0x65746c61, 0};
    const uint32_t extra_mode[] = {0x00060010, 10, 17, 8, 2, 1};
    const uint32_t extra_function[] = {0x00050036, 1, 10, 0, 2, 0x000200f8, 11,
                                       0x000100fd, 0x00010038};
    unsigned char extended[sizeof(module) + sizeof(extra_entry) +
                           sizeof(extra_mode) + sizeof(extra_function)];
    memcpy(extended, bytes, 68);
    encode(extended + 12, &(const uint32_t){12}, 1);
    encode(extended + 68, extra_entry, sizeof(extra_entry) / 4);
    memcpy(extended + 88, bytes + 68, 24);
    encode(extended + 112, extra_mode, sizeof(extra_mode) / 4);
    memcpy(extended + 136, bytes + 92, sizeof(module) - 92);
    encode(extended + sizeof(module) + 44, extra_function, sizeof(extra_function) / 4);
    struct zshader_reflection r;
    assert(zshader_spirv_reflect(extended, sizeof(extended), &r));
    assert(r.entry_id == 8 && strcmp(r.entry_name, "main") == 0);
    assert(r.workgroup_x == 64 && r.workgroup_y == 1 && r.workgroup_z == 1);
}

static void capability_test(const unsigned char *bytes)
{
    static const uint32_t caps[] = {0x00020011, 9, 0x00020011, 39, 0x00020011, 11};
    unsigned char extended[sizeof(module) + sizeof(caps)];
    memcpy(extended, bytes, 28);
    encode(extended + 28, caps, sizeof(caps) / 4);
    memcpy(extended + 28 + sizeof(caps), bytes + 28, sizeof(module) - 28);
    struct zshader_reflection r;
    assert(zshader_spirv_reflect(extended, sizeof(extended), &r));
    assert(r.capabilities == (ZSHADER_SHADER | ZSHADER_FLOAT16 | ZSHADER_INT8 | ZSHADER_INT64));
}

static void cache_test(const unsigned char *bytes)
{
    uint8_t uuid[ZSHADER_UUID_SIZE] = {0};
    const unsigned char vector[] = {3};
    assert(zshader_pipeline_cache_key(vector, sizeof(vector), uuid, "a", NULL, 0) ==
           UINT64_C(0x7d57c65b2e839cff));
    const unsigned char a[] = {1, 0, 0, 0}, b[] = {2};
    const struct zshader_spec specs[] = {{9, b, sizeof(b)}, {2, a, sizeof(a)}};
    const struct zshader_spec reverse[] = {specs[1], specs[0]};
    const struct zshader_spec duplicate[] = {specs[0], specs[0]};
    uint64_t key = zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "main", specs, 2);
    assert(key);
    assert(key == zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "main", reverse, 2));
    assert(key != zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "other", specs, 2));
    assert(key != zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "main", specs, 1));
    assert(key != zshader_pipeline_cache_key(bytes, sizeof(module) - 1, uuid, "main", specs, 2));
    assert(!zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "main", duplicate, 2));
    assert(!zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "main", NULL, 1));
    uuid[15] = 1;
    assert(key != zshader_pipeline_cache_key(bytes, sizeof(module), uuid, "main", specs, 2));
}

static void barrier_is(const struct zrg_graph *g, size_t i, unsigned pass,
                       unsigned resource, unsigned src, unsigned dst)
{
    assert(i < g->barrier_count);
    const struct zrg_barrier *b = &g->barriers[i];
    assert(b->pass_idx == pass && b->resource_id == resource);
    assert(b->src_access == src && b->dst_access == dst);
}

static void lifetime_is(const struct zrg_graph *g, unsigned r, int first, int last)
{
    assert(g->resources[r].first_pass == first && g->resources[r].last_pass == last);
}

static void chain_test(void)
{
    struct zrg_graph g = {0};
    assert(zrg_add_pass(&g, ZRG_COMPUTE) == 0);  /* Compute */
    assert(zrg_add_pass(&g, ZRG_GRAPHICS) == 1); /* Main */
    assert(zrg_add_pass(&g, ZRG_COMPUTE) == 2);  /* Post */
    assert(zrg_add_pass(&g, ZRG_GRAPHICS) == 3); /* Shadow */
    assert(zrg_add_resource(&g, ZRG_BUFFER, false) == 0);
    assert(zrg_add_resource(&g, ZRG_IMAGE, false) == 1);
    assert(zrg_add_resource(&g, ZRG_IMAGE, false) == 2);
    assert(zrg_add_resource(&g, ZRG_BUFFER, false) == 3);

    assert(zrg_use(&g, 0, 0, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 3, 0, ZRG_READ_SHADER));
    assert(zrg_use(&g, 3, 1, ZRG_DEPTH_ATTACHMENT));
    assert(zrg_use(&g, 1, 1, ZRG_READ_SHADER));
    assert(zrg_use(&g, 1, 2, ZRG_COLOR_ATTACHMENT));
    assert(zrg_use(&g, 2, 2, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 2, 3, ZRG_WRITE_STORAGE));
    assert(zrg_compile(&g));
    const unsigned expected[] = {0, 3, 1, 2};
    assert(memcmp(g.order, expected, sizeof(expected)) == 0);
    lifetime_is(&g, 0, 0, 1);
    lifetime_is(&g, 1, 1, 2);
    lifetime_is(&g, 2, 2, 3);
    lifetime_is(&g, 3, 3, 3);
    assert(g.barrier_count == 3);
    barrier_is(&g, 0, 3, 0, ZRG_WRITE_STORAGE, ZRG_READ_SHADER);
    barrier_is(&g, 1, 1, 1, ZRG_DEPTH_ATTACHMENT, ZRG_READ_SHADER);
    barrier_is(&g, 2, 2, 2, ZRG_COLOR_ATTACHMENT, ZRG_WRITE_STORAGE);
    assert(zrg_can_alias(&g, 0, 3));
    assert(!zrg_can_alias(&g, 0, 2)); /* Disjoint lifetimes, different kinds. */
    assert(!zrg_can_alias(&g, 1, 2) && !zrg_can_alias(&g, 0, 0));
}

static void hazard_test(void)
{
    struct zrg_graph g = {0};
    for (int p = 0; p < 6; ++p)
        assert(zrg_add_pass(&g, ZRG_COMPUTE) == p);
    assert(zrg_add_resource(&g, ZRG_BUFFER, false) == 0);
    assert(zrg_add_resource(&g, ZRG_IMAGE, true) == 1);
    assert(zrg_use(&g, 0, 0, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 1, 0, ZRG_READ_SHADER));
    assert(zrg_use(&g, 2, 0, ZRG_READ_SHADER));
    assert(zrg_use(&g, 3, 0, ZRG_TRANSFER_SRC));
    assert(zrg_use(&g, 4, 0, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 5, 0, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 1, 1, ZRG_READ_SHADER));
    assert(zrg_use(&g, 2, 1, ZRG_TRANSFER_SRC));
    assert(zrg_compile(&g) && g.barrier_count == 5);
    barrier_is(&g, 0, 1, 0, ZRG_WRITE_STORAGE, ZRG_READ_SHADER);
    barrier_is(&g, 1, 2, 1, ZRG_READ_SHADER, ZRG_TRANSFER_SRC);
    barrier_is(&g, 2, 3, 0, ZRG_WRITE_STORAGE, ZRG_TRANSFER_SRC);
    barrier_is(&g, 3, 4, 0, ZRG_READ_SHADER | ZRG_TRANSFER_SRC, ZRG_WRITE_STORAGE);
    barrier_is(&g, 4, 5, 0, ZRG_WRITE_STORAGE, ZRG_WRITE_STORAGE);
}

static void cycle_test(void)
{
    struct zrg_graph g = {0};
    for (int i = 0; i < 2; ++i) {
        assert(zrg_add_pass(&g, ZRG_COMPUTE) == i);
        assert(zrg_add_resource(&g, ZRG_BUFFER, false) == i);
    }
    assert(zrg_use(&g, 0, 0, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 1, 0, ZRG_READ_SHADER));
    assert(zrg_compile(&g) && g.barrier_count == 1);
    assert(zrg_use(&g, 0, 1, ZRG_READ_SHADER));
    assert(!zrg_compile(&g)); /* Missing transient producer. */
    assert(zrg_use(&g, 1, 1, ZRG_WRITE_STORAGE));
    assert(!zrg_compile(&g)); /* Mutually dependent producers. */
    assert(!g.compiled && !g.barrier_count);
    lifetime_is(&g, 0, ZRG_UNUSED, ZRG_UNUSED);
}

static void producer_order_test(void)
{
    struct zrg_graph g = {0};
    for (int i = 0; i < 3; ++i)
        assert(zrg_add_pass(&g, ZRG_COMPUTE) == i);
    assert(zrg_add_resource(&g, ZRG_BUFFER, false) == 0);
    assert(zrg_use(&g, 0, 0, ZRG_READ_SHADER));
    assert(zrg_use(&g, 1, 0, ZRG_WRITE_STORAGE));
    assert(zrg_use(&g, 2, 0, ZRG_WRITE_STORAGE));
    assert(zrg_compile(&g) && g.barrier_count == 2);
    assert(g.order[0] == 1 && g.order[1] == 0 && g.order[2] == 2);
    barrier_is(&g, 0, 0, 0, ZRG_WRITE_STORAGE, ZRG_READ_SHADER);
    barrier_is(&g, 1, 2, 0, ZRG_READ_SHADER, ZRG_WRITE_STORAGE);
}

static void capacity_test(void)
{
    struct zrg_graph g = {0};
    for (int i = 0; i < ZRG_MAX_PASSES; ++i)
        assert(zrg_add_pass(&g, ZRG_TRANSFER) == i);
    for (int i = 0; i < ZRG_MAX_RESOURCES; ++i)
        assert(zrg_add_resource(&g, ZRG_BUFFER, true) == i);
    assert(zrg_add_pass(&g, ZRG_GRAPHICS) == ZRG_UNUSED);
    assert(zrg_add_resource(&g, ZRG_IMAGE, false) == ZRG_UNUSED);
    assert(g.resource_count == ZRG_MAX_RESOURCES);
    assert(zrg_depend(&g, 63, 0));
    assert(zrg_compile(&g));
    assert(g.order[0] == 1 && g.order[62] == 63 && g.order[63] == 0);
    assert(zrg_depend(&g, 0, 63));
    assert(!zrg_compile(&g));
}

#include "test_pipeline.h"

int main(void)
{
    unsigned char bytes[sizeof(module)];
    encode(bytes, module, sizeof(module) / 4);
    reflection_test(bytes);
    malformed_test(bytes);
    entry_selection_test(bytes);
    capability_test(bytes);
    cache_test(bytes);
    chain_test();
    hazard_test();
    cycle_test();
    producer_order_test();
    capacity_test();
    pipeline_test();
    pso_test();
    puts("zshader tests passed");
    return 0;
}

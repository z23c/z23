/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../app/frame.h"
#include "runtime_fixture.h"

static const zd12_selection full = {
    .adapter = {.root11 = true, .tearing = true},
    .features = ZD12_BINDLESS | ZD12_MESH | ZD12_RAY | ZD12_ENHANCED
};

static void adapters(void)
{
    zd12_adapter input[] = {
        {.kind = ZD12_SOFTWARE, .id = 9, .shader_model = 0x66, .vram = UINT64_MAX},
        {.kind = ZD12_INTEGRATED, .id = 6, .shader_model = 0x60, .vram = 99},
        {.kind = ZD12_DISCRETE, .id = 3, .shader_model = 0x60, .vram = 1, .binding_tier = 3},
        {.kind = ZD12_DISCRETE, .id = 1, .shader_model = 0x66, .vram = 1, .binding_tier = 3,
         .mesh_tier = 10, .ray_tier = 11, .enhanced = true, .root11 = true}
    };
    zd12_selection s;
    assert(zd12_select_adapter(input, 4, &s) == ZCONTRACT_OK);
    assert(s.adapter.id == 1 && s.features == full.features);
    assert(zd12_select_adapter(input, 3, &s) == ZCONTRACT_OK);
    assert(s.adapter.id == 3 && s.features == 0);
    assert(zd12_select_adapter(input, 2, &s) == ZCONTRACT_OK && s.adapter.id == 6);
    assert(zd12_select_adapter(input, 1, &s) == ZCONTRACT_OK && s.adapter.id == 9);
    input[0].shader_model = 0x51;
    assert(zd12_select_adapter(input, 1, &s) == ZCONTRACT_UNSUPPORTED && s.adapter.id == 9);
}

static void swaps(void)
{
    zd12_swap_request req = {.width = 1280, .height = 720, .buffers = 2, .request_tearing = true};
    zd12_swap_plan plan;
    assert(zd12_plan_swapchain(&full, &req, &plan) == ZCONTRACT_OK);
    assert(plan.desc.effect == ZD12_FLIP_DISCARD && plan.desc.buffers == 2);
    assert(plan.desc.format == ZD12_FORMAT_RGBA8 && plan.color == ZD12_COLOR_SRGB);
    assert(plan.desc.flags == ZD12_SWAP_TEARING && plan.present_flags == ZD12_PRESENT_TEARING);
    req.output_hdr = true;
    req.vsync = true;
    assert(zd12_plan_swapchain(&full, &req, &plan) == ZCONTRACT_OK);
    assert(plan.desc.format == ZD12_FORMAT_RGB10A2 && plan.color == ZD12_COLOR_HDR10);
    assert(plan.desc.flags == ZD12_SWAP_TEARING && plan.interval == 1 && !plan.present_flags);
    req.prefer_scrgb = true;
    assert(zd12_plan_swapchain(&full, &req, &plan) == ZCONTRACT_OK);
    assert(plan.desc.format == ZD12_FORMAT_RGBA16F && plan.color == ZD12_COLOR_SCRGB);
    req.buffers = 1;
    assert(zd12_plan_swapchain(&full, &req, &plan) == ZCONTRACT_OUT_OF_RANGE);
    assert(plan.desc.buffers == 2);
}

static void root_signatures(void)
{
    const zd12_range range = {ZD12_RANGE_SRV, 128, 4, 0, 0, ZD12_RANGE_APPEND};
    zd12_root_param params[] = {
        {.type = ZD12_CONSTANTS, .constants = {0, 0, 57}},
        {.type = ZD12_CBV, .descriptor = {1, 0, ZD12_DATA_VOLATILE}},
        {.type = ZD12_SRV, .descriptor = {0, 0, 0}},
        {.type = ZD12_UAV, .descriptor = {0, 0, 0}},
        {.type = ZD12_TABLE, .table = {1, &range}}
    };
    zd12_root root;
    assert(zd12_root_sig_build(&full, params, 5, ZD12_ROOT_RESOURCE_DIRECT, &root) == ZCONTRACT_OK);
    assert(root.dwords == 64 && root.count == 5);
    uint64_t hash = root.hash;
    ++params[0].constants.count;
    assert(zd12_root_sig_build(&full, params, 5, 0, &root) == ZCONTRACT_OUT_OF_RANGE);
    assert(root.hash == hash && root.dwords == 64 && root.flags == ZD12_ROOT_RESOURCE_DIRECT);
    --params[0].constants.count;
    params[1].descriptor.reg = 0;
    assert(zd12_root_sig_build(&full, params, 5, 0, &root) == ZCONTRACT_INVALID_ARG);
    zd12_selection fallback = {.adapter.root11 = true};
    assert(zd12_root_sig_build(&fallback, params, 0, ZD12_ROOT_SAMPLER_DIRECT, &root) ==
           ZCONTRACT_UNSUPPORTED);
    assert(zd12_root_sig_build(&fallback, params, 1, 0, &root) == ZCONTRACT_OK);
}

static void descriptors(void)
{
    zd12_slot samplers[2048], resources[8];
    zd12_heap sampler, resource;
    assert(zd12_desc_heap_init(&sampler, samplers, 2049, ZD12_HEAP_SAMPLER, 3, 2049, 0) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zd12_desc_heap_init(&sampler, samplers, 2048, ZD12_HEAP_SAMPLER, 3, 2048, 0) == ZCONTRACT_OK);
    for (uint32_t i = 0; i < 2048; ++i) {
        zcontract_handle h;
        assert(zd12_desc_heap_alloc(&sampler, ZD12_STATIC, &h) == ZCONTRACT_OK);
        assert(zcontract_handle_unpack(h).index == i);
    }
    zcontract_handle a, b, ring;
    assert(zd12_desc_heap_alloc(&sampler, ZD12_STATIC, &a) == ZCONTRACT_CAPACITY);
    assert(zd12_desc_heap_init(&resource, resources, 8, ZD12_HEAP_RESOURCE, 1, 2, 2) == ZCONTRACT_OK);
    assert(zd12_desc_heap_alloc(&resource, ZD12_STATIC, &a) == ZCONTRACT_OK);
    assert(zd12_desc_heap_free(&resource, a) == ZCONTRACT_OK);
    assert(zd12_desc_heap_free(&resource, a) == ZCONTRACT_STALE_HANDLE);
    assert(zd12_desc_heap_alloc(&resource, ZD12_STATIC, &b) == ZCONTRACT_OK && a != b);
    assert(zd12_desc_heap_free(&resource, a) == ZCONTRACT_STALE_HANDLE);
    assert(zd12_desc_heap_alloc(&resource, 0, &ring) == ZCONTRACT_OK);
    assert(zcontract_handle_unpack(ring).index == 2);
    assert(zd12_desc_frame_seal(&resource, 0, 3) == ZCONTRACT_OK);
    assert(zd12_desc_heap_free(&resource, ring) == ZCONTRACT_DENIED);
    assert(zd12_desc_frame_begin(&resource, 0, 2) == ZCONTRACT_DENIED);
    assert(zd12_desc_frame_begin(&resource, 0, 3) == ZCONTRACT_OK);
    assert(zd12_desc_heap_free(&resource, ring) == ZCONTRACT_STALE_HANDLE);
    assert(resource.live == 1 && sampler.live == 2048);
}

static void recovery(void)
{
    zd12_slot rs[7], ss[1];
    zd12_heap resources, samplers;
    assert(zd12_desc_heap_init(&resources, rs, 7, ZD12_HEAP_RESOURCE, 3, 1, 3) == ZCONTRACT_OK);
    assert(zd12_desc_heap_init(&samplers, ss, 1, ZD12_HEAP_SAMPLER, 3, 1, 0) == ZCONTRACT_OK);
    zd12_swapchain swap = {0};
    zd12_swap_plan p;
    zd12_swap_request req = {.width = 1920, .height = 1080, .buffers = 3};
    assert(zd12_plan_swapchain(&full, &req, &p) == ZCONTRACT_OK);
    assert(zd12_swap_rebuild(&swap, &p, 0, &resources, &samplers) == ZCONTRACT_OK);
    assert(swap.generation == 1 && swap.state == ZD12_READY);
    zcontract_handle resource, sampler;
    assert(zd12_desc_heap_alloc(&resources, 1, &resource) == ZCONTRACT_OK);
    assert(zd12_desc_heap_alloc(&samplers, ZD12_STATIC, &sampler) == ZCONTRACT_OK);
    assert(zd12_desc_frame_seal(&resources, 1, 19) == ZCONTRACT_OK);
    swap.fences[1] = 19;
    assert(zd12_swap_resize(&swap) == ZCONTRACT_OK);
    assert(zd12_swap_rebuild(&swap, &p, 18, &resources, &samplers) == ZCONTRACT_DENIED);
    p.desc.width = 960;
    assert(zd12_swap_rebuild(&swap, &p, 19, &resources, &samplers) == ZCONTRACT_OK);
    assert(swap.generation == 2 && swap.plan.desc.width == 960);
    assert(swap.fences[1] == 0 && resources.live == 1 && samplers.live == 1);
    swap.fences[1] = 25;
    assert(zd12_swap_present_result(&swap, ZD12_DEVICE_REMOVED) == ZCONTRACT_DEVICE_LOST);
    assert(swap.state == ZD12_REMOVED && zd12_swap_resize(&swap) == ZCONTRACT_DEVICE_LOST);
    assert(zd12_swap_rebuild(&swap, &p, 0, &resources, &samplers) == ZCONTRACT_OK);
    assert(swap.generation == 3 && swap.state == ZD12_READY && !swap.fences[1]);
    assert(!resources.live && !samplers.live && !resources.fences[1]);
    assert(zd12_desc_heap_free(&resources, resource) == ZCONTRACT_STALE_HANDLE);
    assert(zd12_desc_heap_free(&samplers, sampler) == ZCONTRACT_STALE_HANDLE);
    zcontract_handle new_handle;
    assert(zd12_desc_heap_alloc(&samplers, ZD12_STATIC, &new_handle) == ZCONTRACT_OK);
    assert(new_handle != sampler && zd12_desc_heap_free(&samplers, new_handle) == ZCONTRACT_OK);
}

static void indirect_kind(uint32_t kind, const void *source, size_t stride, const unsigned char *gold)
{
    zd12_cmd_sig sig;
    alignas(4) unsigned char stream[24] = {0};
    assert(zd12_cmd_sig_build(&full, kind, NULL, 0, 0, 0, 0, &sig) == ZCONTRACT_OK);
    assert(sig.stride == stride && sig.argument_count == 1 && sig.arguments[0].type == kind);
    assert(zd12_indirect_encode(&sig, kind, source, stride, NULL, 0, 1, stream, stride) == ZCONTRACT_OK);
    assert(memcmp(stream, gold, stride) == 0 && stream[stride] == 0);
    assert(zd12_indirect_validate(&sig, kind, stride, 1, stride) == ZCONTRACT_OK);
    assert(zd12_indirect_validate(&sig, kind, stride, 2, stride) == ZCONTRACT_OUT_OF_RANGE);
    assert(zd12_indirect_encode(&sig, kind, source, stride, NULL, 0, 1, stream, stride - 1) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zd12_indirect_validate(&sig, kind, stride + 4, 1, stride + 4) == ZCONTRACT_INVALID_ARG);
    assert(zd12_indirect_encode(&sig, kind, source, stride, NULL, 0, 1, stream + 1, stride) ==
           ZCONTRACT_INVALID_ARG);
    sig.argument_count = 0;
    assert(zd12_indirect_validate(&sig, kind, stride, 1, stride) == ZCONTRACT_INVALID_ARG);
}

static void indirect(void)
{
    const zd12_draw draw = {3, 7, 11, 13};
    const zd12_draw_indexed indexed = {9, 2, 4, -3, 5};
    const zd12_dispatch_mesh mesh = {192, 16, 1};
    const unsigned char draw_bytes[16] = {[0] = 3, [4] = 7, [8] = 11, [12] = 13};
    const unsigned char index_bytes[20] = {9, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0, 253, 255, 255, 255, 5};
    const unsigned char mesh_bytes[12] = {[0] = 192, [4] = 16, [8] = 1};
    indirect_kind(ZD12_DRAW, &draw, 16, draw_bytes);
    indirect_kind(ZD12_DRAW_INDEXED, &indexed, 20, index_bytes);
    indirect_kind(ZD12_DISPATCH_MESH, &mesh, 12, mesh_bytes);
    zd12_cmd_sig sig;
    const zd12_root_param param = {.type = ZD12_CONSTANTS, .constants = {0, 0, 5}};
    assert(zd12_cmd_sig_build(&full, ZD12_DRAW_INDEXED, &param, 1, 0, 3, 3, &sig) ==
           ZCONTRACT_OUT_OF_RANGE);
    assert(zd12_cmd_sig_build(&full, ZD12_DRAW_INDEXED, &param, 1, 0, 3, 2, &sig) == ZCONTRACT_OK);
    alignas(4) unsigned char stream[28];
    const uint32_t constants[] = {0x01020304, 0xaabbccdd};
    assert(zd12_indirect_encode(&sig, ZD12_DRAW, &draw, 16, constants, 2, 1, stream, 28) ==
           ZCONTRACT_INVALID_ARG);
    assert(zd12_indirect_encode(&sig, ZD12_DRAW_INDEXED, &draw, 16, constants, 2, 1, stream, 28) ==
           ZCONTRACT_INVALID_ARG);
    assert(zd12_indirect_encode(&sig, ZD12_DRAW_INDEXED, &indexed, 20, constants, 2, 1, stream, 28) ==
           ZCONTRACT_OK);
    const unsigned char prefix[] = {4, 3, 2, 1, 0xdd, 0xcc, 0xbb, 0xaa};
    assert(sig.argument_count == 2 && sig.arguments[0].constant.offset == 3);
    assert(memcmp(stream, prefix, 8) == 0 && memcmp(stream + 8, index_bytes, 20) == 0);
}

static void invalid_barriers(void)
{
    zd12_resource tex = {ZD12_TEXTURE, 0, 1};
    zd12_scope state[2] = {0}, scratch[2];
    zd12_use uses[] = {
        {0, 0, 0, 1, {ZD12_SYNC_TARGET, ZD12_ACCESS_TARGET, ZD12_LAYOUT_TARGET, false}},
        {1, 0, 0, 1, {ZD12_SYNC_PIXEL, ZD12_ACCESS_SHADER, ZD12_LAYOUT_SHADER, false}},
        {2, 0, 0, 1, {ZD12_SYNC_TARGET, ZD12_ACCESS_TARGET, ZD12_LAYOUT_TARGET, false}}
    };
    zd12_barrier out[3] = {{.pass = 99}};
    zd12_barrier_stats stats = {9, 9};
    assert(zd12_barrier_plan(&tex, 1, state, scratch, 1, uses + 1, 1, out, 3, &stats) ==
           ZCONTRACT_DENIED);
    assert(!state[0].initialized && out[0].pass == 99 && stats.raw == 9);
    assert(zd12_barrier_plan(&tex, 1, state, scratch, 1, uses, 3, out, 2, &stats) ==
           ZCONTRACT_CAPACITY);
    assert(!state[0].initialized && out[0].pass == 99 && stats.batches == 9);
    assert(zd12_barrier_plan(&tex, 1, state, state + 1, 2, uses, 3, out, 3, &stats) ==
           ZCONTRACT_INVALID_ARG);
    uses[0].scope.layout = ZD12_LAYOUT_COMMON;
    assert(zd12_barrier_plan(&tex, 1, state, scratch, 1, uses, 3, out, 3, &stats) ==
           ZCONTRACT_INVALID_ARG);
    uses[0].scope.layout = ZD12_LAYOUT_TARGET;
    uses[0].scope.sync = ZD12_SYNC_COPY;
    assert(zd12_barrier_plan(&tex, 1, state, scratch, 1, uses, 3, out, 3, &stats) ==
           ZCONTRACT_INVALID_ARG);
    uses[0].scope.sync = ZD12_SYNC_TARGET;
    zd12_use read = uses[1];
    uses[1].scope = (zd12_scope){ZD12_SYNC_NONE, ZD12_NO_ACCESS, ZD12_LAYOUT_PRESENT, false};
    assert(zd12_barrier_plan(&tex, 1, state, scratch, 1, uses, 3, out, 3, &stats) ==
           ZCONTRACT_INVALID_ARG);
    uses[1] = read;
    assert(zd12_barrier_plan(&tex, 1, state, scratch, 1, uses, 3, out, 3, &stats) == ZCONTRACT_OK);
    assert(stats.raw == 3 && stats.batches == 3);
    assert(out[0].discard && out[1].hazard == ZD12_RAW && out[2].hazard == ZD12_WAR);
}

static void pso_cache(void)
{
    const unsigned char vs[] = {0x7e};
    const zd12_bytes shaders[ZD12_SHADER_COUNT] = {{vs, sizeof(vs)}};
    zd12_pso_state state = {.samples = 1, .rtv_count = 1, .rtv = {ZD12_FORMAT_RGBA8}};
    zd12_pso_key a, b, c, decoded;
    assert(zd12_pso_key_build(shaders, &state, 3, &a) == ZCONTRACT_OK);
    state.blend[0] ^= 1;
    assert(zd12_pso_key_build(shaders, &state, 3, &b) == ZCONTRACT_OK);
    assert(zd12_pso_key_build(shaders, &state, 4, &c) == ZCONTRACT_OK);
    zd12_pso_entry entries[2];
    zd12_pso_cache cache;
    uint64_t token = 42;
    assert(zd12_pso_cache_init(&cache, entries, 2) == ZCONTRACT_OK);
    assert(zd12_pso_cache_insert(&cache, &a, 8) == ZCONTRACT_OK);
    assert(zd12_pso_cache_lookup(&cache, &b, &token) == ZCONTRACT_NOT_FOUND && token == 42);
    assert(zd12_pso_cache_insert(&cache, &b, 9) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 20; ++i)
        assert(zd12_pso_cache_lookup(&cache, &a, &token) == ZCONTRACT_OK && token == 8);
    assert(cache.stats.hits == 20 && cache.stats.misses == 1);
    assert(zd12_pso_cache_insert(&cache, &c, 10) == ZCONTRACT_OK && cache.stats.evictions == 1);
    assert(zd12_pso_cache_lookup(&cache, &b, &token) == ZCONTRACT_NOT_FOUND);
    assert(zd12_pso_cache_lookup(&cache, &a, &token) == ZCONTRACT_OK && token == 8);
    assert(zd12_pso_cache_lookup(&cache, &c, &token) == ZCONTRACT_OK && token == 10);
    unsigned char wire[ZD12_PSO_RECORD_SIZE], roundtrip[ZD12_PSO_RECORD_SIZE];
    assert(zd12_pso_encode(&a, UINT64_C(0x0102030405060708), wire, sizeof(wire)) == ZCONTRACT_OK);
    assert(wire[sizeof(wire) - 8] == 8 && wire[sizeof(wire) - 1] == 1);
    assert(zd12_pso_decode(wire, sizeof(wire), &decoded, &token) == ZCONTRACT_OK);
    assert(token == UINT64_C(0x0102030405060708) && zd12_pso_key_hash(&decoded) == zd12_pso_key_hash(&a));
    assert(zd12_pso_encode(&decoded, token, roundtrip, sizeof(roundtrip)) == ZCONTRACT_OK);
    assert(memcmp(wire, roundtrip, sizeof(wire)) == 0);
    wire[7] ^= 1;
    assert(zd12_pso_decode(wire, sizeof(wire), &decoded, &token) == ZCONTRACT_CORRUPT);
    decoded.state.rtv[7] = 1;
    assert(zd12_pso_cache_insert(&cache, &decoded, 0) == ZCONTRACT_INVALID_ARG);
}

static void lower_barriers(void)
{
    zd12_barrier plan = {.kind = ZD12_TEXTURE, .first = 2, .count = 4, .discard = 1,
                        .before.layout = ZD12_LAYOUT_UNDEFINED, .after.layout = ZD12_LAYOUT_TARGET};
    uint32_t cursor = 0;
    int resource;
    zd12_native_barrier native;
    assert(zd12_barrier_lower(&plan, &resource, 3, 2, 1, &cursor, &native) == ZCONTRACT_OK);
    assert(cursor == 1 && native.texture.subresources.index == 2 && native.texture.subresources.mips == 1);
    assert(native.texture.flags == 1 && native.texture.resource == &resource);
    assert(zd12_barrier_lower(&plan, &resource, 3, 2, 1, &cursor, &native) == ZCONTRACT_OK);
    assert(cursor == 4 && native.texture.subresources.array == 1 && native.texture.subresources.mips == 3);
    plan.first = cursor = 0;
    plan.count = 6;
    assert(zd12_barrier_lower(&plan, &resource, 3, 2, 1, &cursor, &native) == ZCONTRACT_OK);
    assert(cursor == 6 && native.texture.subresources.index == UINT32_MAX);
    plan.kind = ZD12_BUFFER;
    plan.count = 1;
    cursor = 0;
    assert(zd12_barrier_lower(&plan, &resource, 0, 0, 0, &cursor, &native) == ZCONTRACT_OK);
    assert(cursor == 1 && native.buffer.size == UINT64_MAX);
}

static void golden(void)
{
    static const uint32_t hazards[] = {
        0, ZD12_RAW, 0, ZD12_RAW, 0, ZD12_WAW, ZD12_WAW,
        ZD12_RAW, ZD12_RAW, ZD12_RAW, 0, ZD12_RAW
    };
    demo_frame f;
    assert(frame_plan(&f) == ZCONTRACT_OK);
    assert(f.barrier_stats.raw == 18 && f.barrier_stats.batches == 12);
    for (size_t i = 0; i < sizeof(hazards) / sizeof(*hazards); ++i)
        assert(f.barriers[i].hazard == hazards[i]);
    assert(f.barriers[0].first == 0 && f.barriers[0].count == 2 && f.barriers[0].discard);
    assert(f.barriers[3].after.sync == (ZD12_SYNC_COMPUTE | ZD12_SYNC_PIXEL));
    assert(f.barriers[5].kind == ZD12_BUFFER && f.barriers[6].kind == ZD12_GLOBAL);
    assert(f.barriers[11].after.layout == ZD12_LAYOUT_PRESENT && f.barriers[11].after.access == ZD12_NO_ACCESS);
    assert(f.cache_stats.hits == FRAME_DRAWS && f.cache_stats.misses == 0);
    assert(f.digest == UINT64_C(0x526e8fc3daabf385));
}

int main(void)
{
    adapters();
    swaps();
    root_signatures();
    descriptors();
    recovery();
    indirect();
    invalid_barriers();
    pso_cache();
    lower_barriers();
    golden();
    runtime_fixture();
    puts("zd3d12 tests passed");
    return 0;
}

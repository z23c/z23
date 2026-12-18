/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvkexec/zvkexec.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)

static zve_graph_desc fixture(void)
{
    static const zve_pass_desc passes[] = {
        {.access_count = 1, .kind = ZVE_PASS_SHADOW},
        {.access_begin = 1, .access_count = 2, .dependency_count = 1, .kind = ZVE_PASS_GBUFFER},
        {.access_begin = 3, .access_count = 5, .dependency_begin = 1,
         .dependency_count = 2, .kind = ZVE_PASS_LIGHTING},
        {.access_begin = 8, .access_count = 4, .dependency_begin = 3,
         .dependency_count = 1, .kind = ZVE_PASS_VOLUMETRIC},
        {.access_begin = 12, .access_count = 5, .dependency_begin = 4,
         .dependency_count = 1, .kind = ZVE_PASS_POST},
        {.access_begin = 17, .access_count = 2, .dependency_begin = 5,
         .dependency_count = 1, .kind = ZVE_PASS_PRESENT, .output = true},
        {.access_begin = 19, .access_count = 1, .kind = ZVE_PASS_POST}
    };
    static const zve_access_desc accesses[] = {
        {0, ZVE_USAGE_DEPTH_ATTACHMENT},
        {1, ZVE_USAGE_COLOR_ATTACHMENT}, {2, ZVE_USAGE_DEPTH_ATTACHMENT},
        {0, ZVE_USAGE_SHADER_READ}, {1, ZVE_USAGE_SHADER_READ},
        {2, ZVE_USAGE_SHADER_READ}, {3, ZVE_USAGE_STORAGE_WRITE},
        {7, ZVE_USAGE_SHADER_READ},
        {3, ZVE_USAGE_SHADER_READ}, {4, ZVE_USAGE_COLOR_ATTACHMENT},
        {7, ZVE_USAGE_STORAGE_WRITE}, {8, ZVE_USAGE_STORAGE_WRITE},
        {3, ZVE_USAGE_SHADER_READ}, {4, ZVE_USAGE_SHADER_READ},
        {5, ZVE_USAGE_COLOR_ATTACHMENT}, {7, ZVE_USAGE_SHADER_READ},
        {8, ZVE_USAGE_TRANSFER_DST},
        {5, ZVE_USAGE_PRESENT_SRC}, {8, ZVE_USAGE_SHADER_READ},
        {6, ZVE_USAGE_STORAGE_WRITE}
    };
    static const zve_resource_desc resources[] = {
        {64, ZVE_FORMAT_D32_FLOAT, ZVE_LAYOUT_UNDEFINED, true},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true},
        {64, ZVE_FORMAT_D32_FLOAT, ZVE_LAYOUT_UNDEFINED, true},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, false},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_SHADER_READ, true},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true}
    };
    static const uint32_t dependencies[] = {0, 0, 1, 2, 3, 4};
    zve_graph_desc d = {
        .pass_count = 7, .resource_count = 9, .access_count = 20,
        .dependency_count = 6, .passes = passes, .resources = resources,
        .accesses = accesses, .dependencies = dependencies
    };
    return d;
}

static const zve_barrier *barrier_at(const zve_graph *graph, uint32_t pass,
                                     uint32_t resource)
{
    for (uint32_t i = 0; i < graph->barrier_count; ++i)
        if (graph->barriers[i].pass == pass && graph->barriers[i].resource == resource)
            return &graph->barriers[i];
    return NULL;
}

static int graph_compile(zve_graph *graph)
{
    zve_graph_desc desc = fixture();
    CHECK(zve_graph_compile(graph, &desc));
    CHECK(graph->pass_count == 6 && graph->resource_count == 9);
    CHECK(graph->access_count == 19 && graph->barrier_count == 17);
    CHECK(graph->resources[6].first_pass == UINT32_MAX);
    CHECK(graph->resources[0].memory_offset == graph->resources[4].memory_offset);
    CHECK(graph->resources[0].last_pass < graph->resources[4].first_pass);
    CHECK(graph->resources[0].memory_offset != graph->resources[1].memory_offset);
    CHECK(barrier_at(graph, 2, 1)->hazards == ZVE_HAZARD_RAW);
    CHECK(barrier_at(graph, 3, 7)->hazards == ZVE_HAZARD_WAR);
    CHECK(barrier_at(graph, 4, 8)->hazards == ZVE_HAZARD_WAW);
    CHECK(barrier_at(graph, 5, 8)->hazards == ZVE_HAZARD_RAW);
    CHECK(barrier_at(graph, 0, 0)->old_layout == ZVE_LAYOUT_UNDEFINED);
    CHECK(barrier_at(graph, 0, 0)->new_layout == ZVE_LAYOUT_DEPTH_ATTACHMENT);
    CHECK(barrier_at(graph, 0, 0)->source_stages == 0);
    return 0;
}

static int graph_execute(zve_graph *graph)
{
    zve_command commands[64];
    zve_stream stream;
    zve_stream_init(&stream, commands, 64);
    CHECK(zve_record_graph(&stream, graph));
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, NULL, ZVE_RESOURCE_NONE, ZVE_RESOURCE_NONE));
    zve_pso_cache cache;
    zve_pso_cache_init(&cache);
    zve_profiler profiler;
    zve_exec_stats stats;
    CHECK(zve_execute(&cpu.device, graph, &cache, &stream, &profiler, &stats));
    CHECK(stats.commands == 35 && stats.barriers == 17 && stats.timestamps == 6);
    CHECK(!cpu.report.layout_mismatches && !cpu.report.unsynchronized_reads);
    CHECK(!cpu.report.unsynchronized_writes && profiler.count == 6);
    for (uint32_t i = 1; i < profiler.count; ++i)
        CHECK(profiler.ticks[i] > profiler.ticks[i - 1]);
    return 0;
}

static int missing_barriers(const zve_graph *graph)
{
    zve_command commands[64];
    zve_stream stream;
    zve_stream_init(&stream, commands, 64);
    for (uint32_t p = 0; p < 3; ++p) {
        CHECK(zve_record_begin(&stream, graph, p));
        zve_command end = {.kind = ZVE_COMMAND_END_PASS, .data.end_pass = p};
        CHECK(zve_stream_push(&stream, &end));
    }
    zve_command begin = {.kind = ZVE_COMMAND_BEGIN_PASS, .data.begin_pass = 3};
    CHECK(zve_stream_push(&stream, &begin));
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, NULL, ZVE_RESOURCE_NONE, ZVE_RESOURCE_NONE));
    zve_pso_cache cache = {0};
    zve_exec_stats stats;
    CHECK(!zve_execute(&cpu.device, graph, &cache, &stream, NULL, &stats));
    CHECK(cpu.report.layout_mismatches && cpu.report.unsynchronized_reads);
    CHECK(cpu.report.unsynchronized_writes);
    return 0;
}

static int cycle_rejected(void)
{
    zve_pass_desc passes[2] = {
        {.dependency_count = 1, .kind = ZVE_PASS_POST, .output = true},
        {.dependency_begin = 1, .dependency_count = 1, .kind = ZVE_PASS_PRESENT}
    };
    uint32_t dependencies[2] = {1, 0};
    zve_graph_desc desc = {.pass_count = 2, .dependency_count = 2,
                           .passes = passes, .dependencies = dependencies};
    zve_graph graph;
    memset(&graph, 1, sizeof(graph));
    CHECK(!zve_graph_compile(&graph, &desc));
    for (size_t i = 0; i < sizeof(graph); ++i)
        CHECK(((unsigned char *)&graph)[i] == 0);
    return 0;
}

static zve_pso_desc pso_base(void)
{
    zve_pso_desc desc = {
        .vertex_layout = ZVE_VERTEX_POSITION_COLOR, .blend_mode = ZVE_BLEND_OPAQUE,
        .depth_op_reversed_z = ZVE_DEPTH_GREATER, .cull_mode = ZVE_CULL_NONE,
        .color_formats = {ZVE_FORMAT_RGBA8_UNORM}, .depth_format = ZVE_FORMAT_D32_FLOAT,
        .msaa_samples = 1
    };
    return desc;
}

static int pso_eviction(zve_pso_desc base)
{
    zve_pso_cache cache;
    zve_pso_cache_init(&cache);
    zve_pso_handle first, handle;
    CHECK(zve_pso_acquire(&cache, &base, &first));
    for (uint32_t i = 1; i < ZVE_MAX_PSOS; ++i) {
        zve_pso_desc d = base;
        d.cull_mode = (zve_cull_mode)(i % 3);
        d.blend_mode = (zve_blend_mode)((i / 3) % 3);
        d.msaa_samples = (uint8_t)((i & 1) ? 2 : 1);
        CHECK(zve_pso_acquire(&cache, &d, &handle));
    }
    base.cull_mode = ZVE_CULL_FRONT;
    base.blend_mode = ZVE_BLEND_ADDITIVE;
    base.msaa_samples = 8;
    CHECK(zve_pso_acquire(&cache, &base, &handle));
    CHECK(cache.evictions == 1 && !zve_pso_get(&cache, first));
    return 0;
}

static int pso_cache(void)
{
    zve_pso_cache cache;
    zve_pso_cache_init(&cache);
    zve_pso_desc desc = pso_base();
    zve_pso_handle handle;
    static const uint8_t expected_sha3[32] = {
        0x45,0xce,0xe8,0x17,0xb7,0xc8,0xd8,0x35,
        0x59,0x22,0x33,0xc3,0x0b,0x60,0xa2,0x6e,
        0x3e,0x82,0x22,0x9c,0x8e,0x91,0xe8,0x1d,
        0xee,0x86,0xca,0xfa,0x63,0xce,0xab,0xf7
    };
    CHECK(zve_pso_acquire(&cache, &desc, &handle));
    CHECK(!memcmp(cache.entries[handle.slot].key.sha3, expected_sha3, 32));
    for (uint32_t i = 0; i < 8; ++i)
        CHECK(zve_pso_acquire(&cache, &desc, &handle));
    CHECK(cache.hits == 8 && cache.misses == 1 && !cache.evictions);
    CHECK(zve_pso_get(&cache, handle) && zve_pso_compatible(&desc,
            ZVE_FORMAT_RGBA8_UNORM, ZVE_FORMAT_D32_FLOAT));
    zve_pso_desc padded;
    memset(&padded, 0xa5, sizeof(padded));
    padded.vertex_layout = desc.vertex_layout;
    padded.blend_mode = desc.blend_mode;
    padded.depth_op_reversed_z = desc.depth_op_reversed_z;
    padded.cull_mode = desc.cull_mode;
    memcpy(padded.color_formats, desc.color_formats, sizeof(desc.color_formats));
    padded.depth_format = desc.depth_format;
    padded.msaa_samples = desc.msaa_samples;
    CHECK(zve_pso_acquire(&cache, &padded, &handle) && cache.hits == 9);
    desc.msaa_samples = 3;
    CHECK(!zve_pso_acquire(&cache, &desc, &handle));
    desc = pso_base();
    desc.depth_op_reversed_z = (zve_depth_op)-1;
    CHECK(!zve_pso_acquire(&cache, &desc, &handle));
    desc.depth_op_reversed_z = ZVE_DEPTH_GREATER;
    desc.cull_mode = (zve_cull_mode)-1;
    CHECK(!zve_pso_acquire(&cache, &desc, &handle));
    return pso_eviction(pso_base());
}

static void triangle_vertices(zve_vertex vertices[9])
{
    const float positions[3][4] = {
        {-1.0f, 1.0f, 0.0f, 1.0f}, {1.0f, 1.0f, 0.0f, 1.0f},
        {-1.0f, -1.0f, 0.0f, 1.0f}
    };
    const float colors[3][4] = {{1,0,0,1}, {0,1,0,1}, {0,0,1,1}};
    const float depths[3] = {0.4f, 0.8f, 0.2f};
    for (uint32_t triangle = 0; triangle < 3; ++triangle)
        for (uint32_t corner = 0; corner < 3; ++corner) {
            uint32_t at = triangle * 3 + corner;
            memcpy(vertices[at].position, positions[corner], sizeof(vertices[at].position));
            vertices[at].position[2] = depths[triangle];
            memcpy(vertices[at].color, colors[triangle], sizeof(vertices[at].color));
        }
}

static int offscreen(uint64_t *digest)
{
    zve_pass_desc pass = {.access_count = 2, .kind = ZVE_PASS_POST, .output = true};
    zve_access_desc accesses[2] = {{0, ZVE_USAGE_COLOR_ATTACHMENT},
                                   {1, ZVE_USAGE_DEPTH_ATTACHMENT}};
    zve_resource_desc resources[2] = {
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, false},
        {64, ZVE_FORMAT_D32_FLOAT, ZVE_LAYOUT_UNDEFINED, false}
    };
    zve_graph_desc desc = {.pass_count = 1, .resource_count = 2, .access_count = 2,
                           .passes = &pass, .resources = resources, .accesses = accesses};
    zve_graph graph;
    CHECK(zve_graph_compile(&graph, &desc) && graph.barrier_count == 2);
    uint8_t color[64] = {0};
    float depth[16];
    zve_target target = {.width = 4, .height = 4, .color_stride = 4, .depth_stride = 4,
        .color_format = ZVE_FORMAT_RGBA8_UNORM, .depth_format = ZVE_FORMAT_D32_FLOAT,
        .color = color, .depth = depth};
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, &target, 0, 1));
    zve_pso_cache cache;
    zve_pso_cache_init(&cache);
    zve_pso_desc pso = pso_base();
    zve_pso_handle handle;
    CHECK(zve_pso_acquire(&cache, &pso, &handle));
    zve_vertex vertices[9];
    triangle_vertices(vertices);
    uint32_t indices[9] = {0,1,2,3,4,5,6,7,8};
    zve_command commands[32];
    zve_stream stream;
    zve_stream_init(&stream, commands, 32);
    CHECK(zve_record_begin(&stream, &graph, 0));
    zve_command bind = {.kind = ZVE_COMMAND_BIND_PSO, .data.bind_pso = handle};
    zve_command draw = {.kind = ZVE_COMMAND_DRAW_INDEXED, .data.draw_indexed = {
        .vertices = vertices, .indices = indices, .vertex_count = 9, .index_length = 9,
        .index_count = 9, .instance_count = 1}};
    zve_indirect_draw item = {.index_count = 3, .instance_count = 1, .first_index = 6};
    zve_command indirect = {.kind = ZVE_COMMAND_DRAW_INDIRECT, .data.draw_indirect = {
        .vertices = vertices, .indices = indices, .draws = &item,
        .vertex_count = 9, .index_length = 9, .draw_count = 1}};
    zve_command dispatch = {.kind = ZVE_COMMAND_DISPATCH, .data.dispatch = {1,1,1}};
    zve_command end = {.kind = ZVE_COMMAND_END_PASS, .data.end_pass = 0};
    zve_command stamp = {.kind = ZVE_COMMAND_TIMESTAMP, .data.timestamp = 0};
    CHECK(zve_stream_push(&stream, &bind) && zve_stream_push(&stream, &draw));
    CHECK(zve_stream_push(&stream, &indirect) && zve_stream_push(&stream, &dispatch));
    CHECK(zve_stream_push(&stream, &end) && zve_stream_push(&stream, &stamp));
    zve_exec_stats stats;
    CHECK(zve_execute(&cpu.device, &graph, &cache, &stream, NULL, &stats));
    CHECK(stats.draws == 2 && stats.indirect_draws == 1 && stats.dispatches == 1);
    CHECK(color[0] == 0 && color[1] == 255 && color[2] == 0 && color[3] == 255);
    CHECK(depth[0] == 0.8f && depth[15] == 0.0f);
    CHECK(color[60] == 0 && color[61] == 0 && color[62] == 0 && color[63] == 255);
    CHECK(cpu.report.pixels == 20 && !cpu.report.layout_mismatches);
    *digest = zve_digest(&target);
    CHECK(*digest);
    return 0;
}

static void solid_triangle(zve_vertex vertices[3], const float color[4])
{
    static const float positions[3][4] = {
        {-1.0f, 1.0f, 0.5f, 1.0f}, {1.0f, 1.0f, 0.5f, 1.0f},
        {-1.0f, -1.0f, 0.5f, 1.0f}
    };
    for (uint32_t i = 0; i < 3; ++i) {
        memcpy(vertices[i].position, positions[i], sizeof(vertices[i].position));
        memcpy(vertices[i].color, color, sizeof(vertices[i].color));
    }
}

static int access_overflow(void)
{
    zve_pass_desc passes[ZVE_MAX_PASSES];
    zve_access_desc accesses[5];
    zve_resource_desc resources[5];
    for (uint32_t i = 0; i < ZVE_MAX_PASSES; ++i)
        passes[i] = (zve_pass_desc){
            .access_count = 5, .kind = ZVE_PASS_POST, .output = true};
    for (uint32_t i = 0; i < 5; ++i) {
        accesses[i] = (zve_access_desc){i, ZVE_USAGE_STORAGE_WRITE};
        resources[i] = (zve_resource_desc){
            64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true};
    }
    zve_graph_desc desc = {
        .pass_count = ZVE_MAX_PASSES, .resource_count = 5, .access_count = 5,
        .passes = passes, .resources = resources, .accesses = accesses};
    zve_graph graph;
    CHECK(!zve_graph_compile(&graph, &desc));
    for (size_t i = 0; i < sizeof(graph); ++i)
        CHECK(((unsigned char *)&graph)[i] == 0);
    return 0;
}

static int implicit_producer(void)
{
    zve_pass_desc passes[3] = {
        {.access_count = 1, .kind = ZVE_PASS_SHADOW},
        {.access_begin = 1, .access_count = 1, .kind = ZVE_PASS_POST, .output = true},
        {.access_begin = 2, .access_count = 1, .kind = ZVE_PASS_POST}
    };
    zve_access_desc accesses[3] = {
        {0, ZVE_USAGE_STORAGE_WRITE}, {0, ZVE_USAGE_SHADER_READ},
        {1, ZVE_USAGE_STORAGE_WRITE}
    };
    zve_resource_desc resources[2] = {
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, false},
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, true}
    };
    zve_graph_desc desc = {
        .pass_count = 3, .resource_count = 2, .access_count = 3,
        .passes = passes, .resources = resources, .accesses = accesses};
    zve_graph graph;
    CHECK(zve_graph_compile(&graph, &desc));
    CHECK(graph.pass_count == 2 && graph.access_count == 2);
    CHECK(graph.passes[0].source_pass == 0 && graph.passes[1].source_pass == 1);
    CHECK(graph.resources[1].first_pass == UINT32_MAX);
    const zve_barrier *barrier = barrier_at(&graph, 1, 0);
    CHECK(barrier && barrier->hazards == ZVE_HAZARD_RAW && barrier->source_pass == 0);
    return 0;
}

static int draw_bounds(void)
{
    zve_vertex vertices[3];
    solid_triangle(vertices, (const float[]){1.0f, 1.0f, 1.0f, 1.0f});
    uint32_t indices[3] = {0, 1, 3};
    zve_command draw = {.kind = ZVE_COMMAND_DRAW_INDEXED, .data.draw_indexed = {
        .vertices = vertices, .indices = indices, .vertex_count = 3, .index_length = 3,
        .index_count = 3, .instance_count = 1}};
    zve_command storage[4];
    zve_stream stream;
    zve_stream_init(&stream, storage, 4);
    CHECK(!zve_stream_push(&stream, &draw));
    indices[2] = 2;
    draw.data.draw_indexed.first_index = 1;
    CHECK(!zve_stream_push(&stream, &draw));
    zve_indirect_draw item = {.index_count = 3, .instance_count = 1, .vertex_offset = 1};
    zve_command indirect = {.kind = ZVE_COMMAND_DRAW_INDIRECT, .data.draw_indirect = {
        .vertices = vertices, .indices = indices, .draws = &item,
        .vertex_count = 3, .index_length = 3, .draw_count = 1}};
    CHECK(!zve_stream_push(&stream, &indirect));
    item.vertex_offset = 0;
    item.first_index = 1;
    CHECK(!zve_stream_push(&stream, &indirect));
    CHECK(!stream.count);
    return 0;
}

static int raster_bounds(void)
{
    zve_vertex vertices[3];
    solid_triangle(vertices, (const float[]){1.0f, 1.0f, 1.0f, 1.0f});
    uint32_t indices[3] = {0, 1, 3};
    zve_draw_indexed draw = {
        .vertices = vertices, .indices = indices, .vertex_count = 3, .index_length = 3,
        .index_count = 3, .instance_count = 1};
    uint8_t color[16] = {0};
    float depth[4];
    for (uint32_t i = 0; i < 4; ++i)
        depth[i] = 0.5f;
    zve_target target = {
        .width = 2, .height = 2, .color_stride = 2, .depth_stride = 2,
        .color_format = ZVE_FORMAT_RGBA8_UNORM, .depth_format = ZVE_FORMAT_D32_FLOAT,
        .color = color, .depth = depth};
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, &target, 0, 1));
    zve_pso_desc pso = pso_base();
    pso.depth_op_reversed_z = ZVE_DEPTH_ALWAYS;
    cpu.active = true;
    cpu.bound = &pso;
    CHECK(!cpu.device.draw_indexed(&cpu, &draw) && !cpu.report.pixels);
    indices[2] = 2;
    draw.vertex_offset = -1;
    CHECK(!cpu.device.draw_indexed(&cpu, &draw) && !cpu.report.pixels);
    draw.vertex_offset = 0;
    for (uint32_t i = 0; i < 3; ++i)
        vertices[i].position[2] = -2.0f;
    CHECK(cpu.device.draw_indexed(&cpu, &draw) && depth[0] == 0.0f);
    for (uint32_t i = 0; i < 3; ++i)
        vertices[i].position[2] = 2.0f;
    CHECK(cpu.device.draw_indexed(&cpu, &draw) && depth[0] == 1.0f);
    CHECK(!cpu.device.dispatch(&cpu, NULL));
    CHECK(!cpu.device.begin_pass(&cpu, NULL, 0));
    return 0;
}

static int blend_target(zve_format format, uint8_t color[16])
{
    zve_pass_desc pass = {
        .access_count = 1, .kind = ZVE_PASS_POST,
        .color_load_op = ZVE_LOAD_LOAD, .output = true};
    zve_access_desc access = {0, ZVE_USAGE_COLOR_ATTACHMENT};
    zve_resource_desc resource = {16, format, ZVE_LAYOUT_UNDEFINED, false};
    zve_graph_desc desc = {
        .pass_count = 1, .resource_count = 1, .access_count = 1,
        .passes = &pass, .resources = &resource, .accesses = &access};
    zve_graph graph;
    CHECK(zve_graph_compile(&graph, &desc));
    zve_target target = {
        .width = 2, .height = 2, .color_stride = 2, .depth_stride = 2,
        .color_format = format, .depth_format = ZVE_FORMAT_UNDEFINED,
        .color = color, .depth = NULL};
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, &target, 0, ZVE_RESOURCE_NONE));
    zve_pso_desc pso = pso_base();
    pso.blend_mode = ZVE_BLEND_ALPHA;
    pso.depth_op_reversed_z = ZVE_DEPTH_DISABLED;
    pso.color_formats[0] = format;
    pso.depth_format = ZVE_FORMAT_UNDEFINED;
    zve_pso_cache cache;
    zve_pso_cache_init(&cache);
    zve_pso_handle handle;
    CHECK(zve_pso_acquire(&cache, &pso, &handle));
    zve_vertex vertices[3];
    solid_triangle(vertices, (const float[]){0.2f, 0.4f, 0.6f, 0.5f});
    uint32_t indices[3] = {0, 1, 2};
    zve_command commands[16];
    zve_stream stream;
    zve_stream_init(&stream, commands, 16);
    zve_command bind = {.kind = ZVE_COMMAND_BIND_PSO, .data.bind_pso = handle};
    zve_command draw = {.kind = ZVE_COMMAND_DRAW_INDEXED, .data.draw_indexed = {
        .vertices = vertices, .indices = indices, .vertex_count = 3, .index_length = 3,
        .index_count = 3, .instance_count = 1}};
    zve_command end = {.kind = ZVE_COMMAND_END_PASS, .data.end_pass = 0};
    CHECK(zve_record_begin(&stream, &graph, 0));
    CHECK(zve_stream_push(&stream, &bind) && zve_stream_push(&stream, &draw) &&
          zve_stream_push(&stream, &end));
    zve_exec_stats stats;
    CHECK(zve_execute(&cpu.device, &graph, &cache, &stream, NULL, &stats));
    CHECK(stats.draws == 1 && cpu.report.pixels);
    return 0;
}

static int bgra_blend(void)
{
    uint8_t rgba[16], bgra[16];
    for (uint32_t i = 0; i < 4; ++i) {
        rgba[4 * i] = 40;
        rgba[4 * i + 1] = 80;
        rgba[4 * i + 2] = 120;
        rgba[4 * i + 3] = 200;
        bgra[4 * i] = 120;
        bgra[4 * i + 1] = 80;
        bgra[4 * i + 2] = 40;
        bgra[4 * i + 3] = 200;
    }
    CHECK(blend_target(ZVE_FORMAT_RGBA8_UNORM, rgba) == 0);
    CHECK(blend_target(ZVE_FORMAT_BGRA8_UNORM, bgra) == 0);
    for (uint32_t i = 0; i < 4; ++i) {
        uint8_t canonical[4] = {
            bgra[4 * i + 2], bgra[4 * i + 1], bgra[4 * i], bgra[4 * i + 3]};
        CHECK(!memcmp(rgba + 4 * i, canonical, 4));
    }
    return 0;
}

static int load_preserves(void)
{
    zve_pass_desc passes[2] = {
        {.access_count = 1, .kind = ZVE_PASS_POST},
        {.access_begin = 1, .access_count = 1, .dependency_count = 1,
         .kind = ZVE_PASS_PRESENT, .color_load_op = ZVE_LOAD_LOAD, .output = true}
    };
    zve_access_desc accesses[2] = {
        {0, ZVE_USAGE_COLOR_ATTACHMENT}, {0, ZVE_USAGE_COLOR_ATTACHMENT}};
    zve_resource_desc resource = {16, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, false};
    uint32_t dependency = 0;
    zve_graph_desc desc = {
        .pass_count = 2, .resource_count = 1, .access_count = 2, .dependency_count = 1,
        .passes = passes, .resources = &resource, .accesses = accesses,
        .dependencies = &dependency};
    zve_graph graph;
    CHECK(zve_graph_compile(&graph, &desc) && graph.pass_count == 2);
    CHECK(graph.passes[1].color_load_op == ZVE_LOAD_LOAD);
    uint8_t color[16] = {0};
    zve_target target = {
        .width = 2, .height = 2, .color_stride = 2, .depth_stride = 2,
        .color_format = ZVE_FORMAT_RGBA8_UNORM, .depth_format = ZVE_FORMAT_UNDEFINED,
        .color = color, .depth = NULL};
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, &target, 0, ZVE_RESOURCE_NONE));
    zve_pso_desc first_pso = pso_base();
    first_pso.depth_op_reversed_z = ZVE_DEPTH_DISABLED;
    first_pso.depth_format = ZVE_FORMAT_UNDEFINED;
    zve_pso_desc second_pso = first_pso;
    second_pso.blend_mode = ZVE_BLEND_ALPHA;
    zve_pso_cache cache;
    zve_pso_cache_init(&cache);
    zve_pso_handle first_handle, second_handle;
    CHECK(zve_pso_acquire(&cache, &first_pso, &first_handle) &&
          zve_pso_acquire(&cache, &second_pso, &second_handle));
    zve_vertex first_vertices[3], second_vertices[3];
    solid_triangle(first_vertices, (const float[]){1.0f, 0.0f, 0.0f, 1.0f});
    solid_triangle(second_vertices, (const float[]){0.0f, 1.0f, 0.0f, 0.0f});
    uint32_t indices[3] = {0, 1, 2};
    zve_command commands[32];
    zve_stream stream;
    zve_stream_init(&stream, commands, 32);
    zve_command first_bind = {.kind = ZVE_COMMAND_BIND_PSO, .data.bind_pso = first_handle};
    zve_command second_bind = {.kind = ZVE_COMMAND_BIND_PSO, .data.bind_pso = second_handle};
    zve_command first_draw = {.kind = ZVE_COMMAND_DRAW_INDEXED, .data.draw_indexed = {
        .vertices = first_vertices, .indices = indices, .vertex_count = 3, .index_length = 3,
        .index_count = 3, .instance_count = 1}};
    zve_command second_draw = {.kind = ZVE_COMMAND_DRAW_INDEXED, .data.draw_indexed = {
        .vertices = second_vertices, .indices = indices, .vertex_count = 3, .index_length = 3,
        .index_count = 3, .instance_count = 1}};
    zve_command end = {.kind = ZVE_COMMAND_END_PASS, .data.end_pass = 0};
    CHECK(zve_record_begin(&stream, &graph, 0) && zve_stream_push(&stream, &first_bind) &&
          zve_stream_push(&stream, &first_draw) && zve_stream_push(&stream, &end));
    end.data.end_pass = 1;
    CHECK(zve_record_begin(&stream, &graph, 1) && zve_stream_push(&stream, &second_bind) &&
          zve_stream_push(&stream, &second_draw) && zve_stream_push(&stream, &end));
    zve_exec_stats stats;
    CHECK(zve_execute(&cpu.device, &graph, &cache, &stream, NULL, &stats));
    CHECK(stats.draws == 2 && color[0] == 255 && color[1] == 0 &&
          color[2] == 0 && color[3] == 255);
    return 0;
}

typedef struct {
    unsigned opens, unloads;
    bool present;
} fake_loader_state;

static void *fake_open(void *context, const char *path)
{
    fake_loader_state *state = context;
    if (!state->present || !path || !*path)
        return NULL;
    ++state->opens;
    return context;
}

static bool fake_entry(zve_device *device)
{
    memset(device, 0, sizeof(*device));
    return true;
}

static zve_runtime_entry *fake_resolve(void *context, void *handle, const char *name)
{
    (void)context;
    (void)handle;
    return strcmp(name, "zve_runtime_entry") ? NULL : fake_entry;
}

static void fake_unload(void *context, void *handle)
{
    (void)handle;
    ++((fake_loader_state *)context)->unloads;
}

static int runtime_loader(void)
{
    fake_loader_state state = {.present = true};
    zve_runtime_loader loader = {.context = &state, .open = fake_open,
        .resolve = fake_resolve, .unload = fake_unload};
    zve_runtime runtime;
    CHECK(!zve_runtime_probe(&runtime, "driver", NULL));
    CHECK(zve_runtime_probe(&runtime, "driver", &loader));
    CHECK(runtime.available && state.opens == 1);
    zve_runtime_close(&runtime);
    CHECK(state.unloads == 1 && !runtime.available);
    state.present = false;
    CHECK(!zve_runtime_probe(&runtime, "driver", &loader));
    return 0;
}

static int begin_before_reset(const zve_graph *graph)
{
    zve_cpu_device cpu;
    CHECK(zve_cpu_init(&cpu, NULL, ZVE_RESOURCE_NONE, ZVE_RESOURCE_NONE));
    CHECK(!cpu.device.begin_pass(cpu.device.context, graph, 0));
    return 0;
}

static int regressions(const zve_graph *graph)
{
    int line = access_overflow();
    if (!line) line = implicit_producer();
    if (!line) line = draw_bounds();
    if (!line) line = raster_bounds();
    if (!line) line = bgra_blend();
    if (!line) line = load_preserves();
    if (!line) line = begin_before_reset(graph);
    return line;
}

int main(void)
{
    zve_graph graph;
    uint64_t first = 0, second = 0;
    int line = graph_compile(&graph);
    if (!line) line = graph_execute(&graph);
    if (!line) line = missing_barriers(&graph);
    if (!line) line = cycle_rejected();
    if (!line) line = pso_cache();
    if (!line) line = regressions(&graph);
    if (!line) line = offscreen(&first);
    if (!line) line = offscreen(&second);
    if (!line) line = runtime_loader();
    if (line) {
        fprintf(stderr, "check failed at line %d\n", line);
        return 1;
    }
    CHECK(first == second && first == UINT64_C(0x06ecb113d1b25930));
    printf("%016" PRIx64 "\n", first);
    return 0;
}

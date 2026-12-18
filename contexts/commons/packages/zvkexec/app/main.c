/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvkexec/zvkexec.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zve_pass_desc pass = {.access_count = 2, .kind = ZVE_PASS_POST, .output = true};
    zve_access_desc accesses[] = {{0, ZVE_USAGE_COLOR_ATTACHMENT},
                                  {1, ZVE_USAGE_DEPTH_ATTACHMENT}};
    zve_resource_desc resources[] = {
        {64, ZVE_FORMAT_RGBA8_UNORM, ZVE_LAYOUT_UNDEFINED, false},
        {64, ZVE_FORMAT_D32_FLOAT, ZVE_LAYOUT_UNDEFINED, false}
    };
    zve_graph_desc desc = {.pass_count = 1, .resource_count = 2, .access_count = 2,
                           .passes = &pass, .resources = resources, .accesses = accesses};
    zve_graph graph;
    if (!zve_graph_compile(&graph, &desc))
        return 1;
    uint8_t color[64] = {0};
    float depth[16];
    zve_target target = {.width = 4, .height = 4, .color_stride = 4, .depth_stride = 4,
        .color_format = ZVE_FORMAT_RGBA8_UNORM, .depth_format = ZVE_FORMAT_D32_FLOAT,
        .color = color, .depth = depth};
    zve_cpu_device cpu;
    zve_pso_cache cache = {0};
    zve_pso_desc pso = {.vertex_layout = ZVE_VERTEX_POSITION_COLOR,
        .depth_op_reversed_z = ZVE_DEPTH_GREATER,
        .color_formats = {ZVE_FORMAT_RGBA8_UNORM}, .depth_format = ZVE_FORMAT_D32_FLOAT,
        .msaa_samples = 1};
    zve_pso_handle handle;
    if (!zve_cpu_init(&cpu, &target, 0, 1) || !zve_pso_acquire(&cache, &pso, &handle))
        return 2;
    zve_vertex vertices[3] = {
        {.position = {-1,1,0.75f,1}, .color = {0.125f,0.5f,1,1}},
        {.position = {1,1,0.75f,1}, .color = {0.125f,0.5f,1,1}},
        {.position = {-1,-1,0.75f,1}, .color = {0.125f,0.5f,1,1}}
    };
    uint32_t indices[] = {0,1,2};
    zve_command commands[16];
    zve_stream stream;
    zve_stream_init(&stream, commands, 16);
    zve_command bind = {.kind = ZVE_COMMAND_BIND_PSO, .data.bind_pso = handle};
    zve_command draw = {.kind = ZVE_COMMAND_DRAW_INDEXED, .data.draw_indexed = {
        .vertices = vertices, .indices = indices, .vertex_count = 3, .index_length = 3,
        .index_count = 3, .instance_count = 1}};
    zve_command end = {.kind = ZVE_COMMAND_END_PASS, .data.end_pass = 0};
    zve_command stamp = {.kind = ZVE_COMMAND_TIMESTAMP, .data.timestamp = 0};
    if (!zve_record_begin(&stream, &graph, 0) || !zve_stream_push(&stream, &bind) ||
        !zve_stream_push(&stream, &draw) || !zve_stream_push(&stream, &end) ||
        !zve_stream_push(&stream, &stamp))
        return 3;
    zve_profiler profiler;
    zve_exec_stats stats;
    if (!zve_execute(&cpu.device, &graph, &cache, &stream, &profiler, &stats))
        return 4;
    zve_runtime runtime;
    bool hardware = zve_runtime_probe(&runtime, NULL, NULL);
    zve_runtime_close(&runtime);
    printf("digest=%016" PRIx64 " pixel=%u,%u,%u,%u depth=%.3f ticks=%llu runtime=%s\n",
           zve_digest(&target), color[0], color[1], color[2], color[3], (double)depth[0],
           (unsigned long long)profiler.ticks[0], hardware ? "available" : "unavailable");
    return 0;
}

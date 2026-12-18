/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zve_internal.h"
#include <string.h>

static bool valid_index(const zve_draw_indexed *draw, uint32_t at)
{
    uint32_t index = draw->indices[draw->first_index + at];
    int64_t vertex = (int64_t)index + draw->vertex_offset;
    return vertex >= 0 && (uint64_t)vertex < draw->vertex_count;
}

static bool valid_indexed(const zve_draw_indexed *draw)
{
    if (!draw->vertices || !draw->indices || !draw->index_count ||
        draw->index_count % 3 || !draw->instance_count ||
        !zve_range_valid(draw->first_index, draw->index_count, draw->index_length))
        return false;
    for (uint32_t i = 0; i < draw->index_count; ++i)
        if (!valid_index(draw, i))
            return false;
    return true;
}

static bool valid_indirect(const zve_draw_indirect *draw)
{
    if (!draw->vertices || !draw->indices || !draw->draws || !draw->draw_count)
        return false;
    for (uint32_t i = 0; i < draw->draw_count; ++i) {
        const zve_indirect_draw *item = &draw->draws[i];
        zve_draw_indexed indexed = {
            .vertices = draw->vertices, .indices = draw->indices,
            .vertex_count = draw->vertex_count, .index_length = draw->index_length,
            .index_count = item->index_count, .instance_count = item->instance_count,
            .first_index = item->first_index, .vertex_offset = item->vertex_offset
        };
        if (!valid_indexed(&indexed))
            return false;
    }
    return true;
}

bool zve_command_valid(const zve_command *command)
{
    if (!command)
        return false;
    switch (command->kind) {
    case ZVE_COMMAND_BEGIN_PASS:
    case ZVE_COMMAND_END_PASS:
        return command->data.begin_pass < ZVE_MAX_PASSES;
    case ZVE_COMMAND_BIND_PSO:
        return command->data.bind_pso.slot < ZVE_MAX_PSOS &&
               command->data.bind_pso.generation;
    case ZVE_COMMAND_DRAW_INDEXED:
        return valid_indexed(&command->data.draw_indexed);
    case ZVE_COMMAND_DRAW_INDIRECT:
        return valid_indirect(&command->data.draw_indirect);
    case ZVE_COMMAND_DISPATCH:
        return command->data.dispatch.x && command->data.dispatch.y &&
               command->data.dispatch.z;
    case ZVE_COMMAND_BARRIER:
        return command->data.barrier < ZVE_MAX_BARRIERS;
    case ZVE_COMMAND_TIMESTAMP:
        return command->data.timestamp < ZVE_MAX_TIMESTAMPS;
    }
    return false;
}

void zve_stream_init(zve_stream *stream, zve_command *storage, uint32_t capacity)
{
    if (!stream)
        return;
    memset(stream, 0, sizeof(*stream));
    stream->storage = storage;
    stream->capacity = storage ? capacity : 0;
}

static uint32_t room(const zve_stream *stream)
{
    return stream && stream->storage && stream->count <= stream->capacity ?
           stream->capacity - stream->count : 0;
}

bool zve_stream_push(zve_stream *stream, const zve_command *command)
{
    if (!stream || !stream->storage || !zve_command_valid(command))
        return false;
    if (stream->count == stream->capacity) {
        ++stream->rejected;
        return false;
    }
    stream->storage[stream->write_index] = *command;
    stream->write_index = (stream->write_index + 1) % stream->capacity;
    ++stream->count;
    return true;
}

static bool pop(zve_stream *stream, zve_command *command)
{
    if (!stream->count)
        return false;
    *command = stream->storage[stream->read_index];
    stream->read_index = (stream->read_index + 1) % stream->capacity;
    --stream->count;
    return true;
}

bool zve_record_begin(zve_stream *stream, const zve_graph *graph, uint32_t pass)
{
    if (!stream || !graph || pass >= graph->pass_count)
        return false;
    uint32_t needed = 1;
    for (uint32_t i = 0; i < graph->barrier_count; ++i)
        if (graph->barriers[i].pass == pass)
            ++needed;
    if (room(stream) < needed)
        return false;
    for (uint32_t i = 0; i < graph->barrier_count; ++i)
        if (graph->barriers[i].pass == pass) {
            zve_command command = {.kind = ZVE_COMMAND_BARRIER, .data.barrier = i};
            if (!zve_stream_push(stream, &command))
                return false;
        }
    zve_command command = {.kind = ZVE_COMMAND_BEGIN_PASS, .data.begin_pass = pass};
    return zve_stream_push(stream, &command);
}

bool zve_record_graph(zve_stream *stream, const zve_graph *graph)
{
    if (!stream || !graph || graph->pass_count > ZVE_MAX_TIMESTAMPS)
        return false;
    uint64_t needed = (uint64_t)graph->pass_count * 3 + graph->barrier_count;
    if (needed > room(stream))
        return false;
    for (uint32_t p = 0; p < graph->pass_count; ++p) {
        if (!zve_record_begin(stream, graph, p))
            return false;
        zve_command end = {.kind = ZVE_COMMAND_END_PASS, .data.end_pass = p};
        zve_command stamp = {.kind = ZVE_COMMAND_TIMESTAMP, .data.timestamp = p};
        if (!zve_stream_push(stream, &end) || !zve_stream_push(stream, &stamp))
            return false;
    }
    return true;
}

static bool device_valid(const zve_device *device)
{
    return device && device->begin_pass && device->bind_pso && device->draw_indexed &&
           device->dispatch && device->barrier && device->end_pass && device->timestamp;
}

static bool execute_begin(zve_device *device, const zve_graph *graph,
                          const zve_command *command, bool *active,
                          bool *bound, uint32_t *current)
{
    uint32_t pass = command->data.begin_pass;
    if (*active || pass >= graph->pass_count || !device->begin_pass(device->context, graph, pass))
        return false;
    *active = true;
    *bound = false;
    *current = pass;
    return true;
}

static bool execute_indirect(zve_device *device, const zve_draw_indirect *indirect,
                             zve_exec_stats *stats)
{
    for (uint32_t i = 0; i < indirect->draw_count; ++i) {
        const zve_indirect_draw *item = &indirect->draws[i];
        zve_draw_indexed draw = {
            .vertices = indirect->vertices, .indices = indirect->indices,
            .vertex_count = indirect->vertex_count, .index_length = indirect->index_length,
            .index_count = item->index_count, .instance_count = item->instance_count,
            .first_index = item->first_index, .vertex_offset = item->vertex_offset
        };
        if (!device->draw_indexed(device->context, &draw))
            return false;
        ++stats->draws;
    }
    ++stats->indirect_draws;
    return true;
}

static bool execute_bind(zve_device *device, const zve_pso_cache *cache,
                         zve_pso_handle handle, bool active, bool *bound)
{
    const zve_pso_desc *desc = zve_pso_get(cache, handle);
    if (!active || !desc || !device->bind_pso(device->context, desc))
        return false;
    *bound = true;
    return true;
}

static bool execute_draw(zve_device *device, const zve_draw_indexed *draw,
                         bool active, bool bound, zve_exec_stats *stats)
{
    if (!active || !bound || !device->draw_indexed(device->context, draw))
        return false;
    ++stats->draws;
    return true;
}

static bool execute_dispatch(zve_device *device, const zve_dispatch *dispatch,
                             bool active, bool bound, zve_exec_stats *stats)
{
    if (!active || !bound || !device->dispatch(device->context, dispatch))
        return false;
    ++stats->dispatches;
    return true;
}

static bool execute_barrier(zve_device *device, const zve_graph *graph, uint32_t index,
                            bool active, zve_exec_stats *stats)
{
    if (active || index >= graph->barrier_count ||
        !device->barrier(device->context, &graph->barriers[index]))
        return false;
    ++stats->barriers;
    return true;
}

static bool execute_end(zve_device *device, uint32_t pass, bool *active,
                        bool *bound, uint32_t current)
{
    if (!*active || pass != current || !device->end_pass(device->context, current))
        return false;
    *active = false;
    *bound = false;
    return true;
}

static bool execute_timestamp(zve_device *device, uint32_t query,
                              zve_profiler *profiler, zve_exec_stats *stats)
{
    uint64_t ticks = 0;
    if (!device->timestamp(device->context, query, &ticks))
        return false;
    if (profiler) {
        profiler->ticks[query] = ticks;
        if (profiler->count <= query)
            profiler->count = query + 1;
    }
    ++stats->timestamps;
    return true;
}

static bool execute_command(zve_device *device, const zve_graph *graph,
                            const zve_pso_cache *cache, const zve_command *command,
                            zve_profiler *profiler, zve_exec_stats *stats,
                            bool *active, bool *bound, uint32_t *current)
{
    switch (command->kind) {
    case ZVE_COMMAND_BEGIN_PASS:
        return execute_begin(device, graph, command, active, bound, current);
    case ZVE_COMMAND_BIND_PSO:
        return execute_bind(device, cache, command->data.bind_pso, *active, bound);
    case ZVE_COMMAND_DRAW_INDEXED:
        return execute_draw(device, &command->data.draw_indexed, *active, *bound, stats);
    case ZVE_COMMAND_DRAW_INDIRECT:
        if (!*active || !*bound)
            return false;
        return execute_indirect(device, &command->data.draw_indirect, stats);
    case ZVE_COMMAND_DISPATCH:
        return execute_dispatch(device, &command->data.dispatch, *active, *bound, stats);
    case ZVE_COMMAND_BARRIER:
        return execute_barrier(device, graph, command->data.barrier, *active, stats);
    case ZVE_COMMAND_END_PASS:
        return execute_end(device, command->data.end_pass, active, bound, *current);
    case ZVE_COMMAND_TIMESTAMP:
        return execute_timestamp(device, command->data.timestamp, profiler, stats);
    }
    return false;
}

bool zve_execute(zve_device *device, const zve_graph *graph,
                 const zve_pso_cache *cache, zve_stream *stream,
                 zve_profiler *profiler, zve_exec_stats *stats)
{
    bool active = false, bound = false;
    uint32_t current = 0;
    if (!device_valid(device) || !graph || !cache || !stream || !stats)
        return false;
    memset(stats, 0, sizeof(*stats));
    if (profiler)
        memset(profiler, 0, sizeof(*profiler));
    if (device->reset && !device->reset(device->context, graph))
        return false;
    zve_command command;
    while (pop(stream, &command)) {
        if (!zve_command_valid(&command) ||
            !execute_command(device, graph, cache, &command, profiler, stats,
                             &active, &bound, &current))
            return false;
        ++stats->commands;
    }
    return !active;
}

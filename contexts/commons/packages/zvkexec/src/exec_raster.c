/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zve_internal.h"
#include <float.h>
#include <string.h>

typedef struct {
    float x, y, z, color[4];
} zve_screen_vertex;

typedef struct {
    int min_x, max_x, min_y, max_y;
} zve_bounds;

static bool finite(float value)
{
    return value == value && value <= FLT_MAX && value >= -FLT_MAX;
}

static bool project(const zve_vertex *in, const zve_target *target,
                    zve_screen_vertex *out)
{
    if (in->position[3] != 1.0f)
        return false;
    for (uint32_t i = 0; i < 3; ++i)
        if (!finite(in->position[i]))
            return false;
    for (uint32_t i = 0; i < 2; ++i)
        if (in->position[i] < -1.0f || in->position[i] > 1.0f)
            return false;
    for (uint32_t i = 0; i < 4; ++i)
        if (!finite(in->color[i]))
            return false;
    out->x = (in->position[0] * 0.5f + 0.5f) * (float)target->width;
    out->y = (0.5f - in->position[1] * 0.5f) * (float)target->height;
    out->z = in->position[2] < 0.0f ? 0.0f :
             (in->position[2] > 1.0f ? 1.0f : in->position[2]);
    memcpy(out->color, in->color, sizeof(out->color));
    return true;
}

static float minimum(float a, float b)
{
    return a < b ? a : b;
}

static float maximum(float a, float b)
{
    return a > b ? a : b;
}

static int floor_int(float value)
{
    int result = (int)value;
    return (float)result > value ? result - 1 : result;
}

static int ceil_int(float value)
{
    int result = (int)value;
    return (float)result < value ? result + 1 : result;
}

static int clamp(int value, int low, int high)
{
    if (value < low)
        return low;
    return value > high ? high : value;
}

static zve_bounds bounds_of(const zve_screen_vertex v[3], const zve_target *target)
{
    float min_x = minimum(v[0].x, minimum(v[1].x, v[2].x));
    float min_y = minimum(v[0].y, minimum(v[1].y, v[2].y));
    float max_x = maximum(v[0].x, maximum(v[1].x, v[2].x));
    float max_y = maximum(v[0].y, maximum(v[1].y, v[2].y));
    int width = (int)target->width, height = (int)target->height;
    zve_bounds b = {
        clamp(floor_int(min_x), 0, width), clamp(ceil_int(max_x), 0, width),
        clamp(floor_int(min_y), 0, height), clamp(ceil_int(max_y), 0, height)
    };
    return b;
}

static float edge(const zve_screen_vertex *a, const zve_screen_vertex *b,
                  float x, float y)
{
    return (x - a->x) * (b->y - a->y) - (y - a->y) * (b->x - a->x);
}

static float interpolate(float a, float b, float c, float u, float v)
{
    return a + (b - a) * u + (c - a) * v;
}

static float clamp_unit(float value)
{
    if (value < 0.0f)
        return 0.0f;
    return value > 1.0f ? 1.0f : value;
}

static uint8_t blend_channel(float source, uint8_t destination,
                             zve_blend_mode mode, float alpha)
{
    float prior = (float)destination / 255.0f;
    float value = source;
    if (mode == ZVE_BLEND_ALPHA)
        value = source * alpha + prior * (1.0f - alpha);
    else if (mode == ZVE_BLEND_ADDITIVE)
        value = source * alpha + prior;
    return (uint8_t)(clamp_unit(value) * 255.0f + 0.5f);
}

static bool depth_pass(zve_depth_op operation, float value, float previous)
{
    if (operation == ZVE_DEPTH_GREATER)
        return value > previous;
    if (operation == ZVE_DEPTH_GREATER_EQUAL)
        return value >= previous;
    return true;
}

static void shade_pixel(zve_cpu_device *cpu, const zve_screen_vertex v[3],
                        uint32_t x, uint32_t y, float u, float w)
{
    zve_target *target = cpu->target;
    const zve_pso_desc *pso = cpu->bound;
    float z = interpolate(v[0].z, v[1].z, v[2].z, u, w);
    size_t depth_at = (size_t)y * target->depth_stride + x;
    if (pso->depth_op_reversed_z != ZVE_DEPTH_DISABLED) {
        if (!depth_pass(pso->depth_op_reversed_z, z, target->depth[depth_at]))
            return;
        target->depth[depth_at] = z;
    }
    float color[4];
    for (uint32_t i = 0; i < 4; ++i)
        color[i] = interpolate(v[0].color[i], v[1].color[i], v[2].color[i], u, w);
    size_t pixel_at = 4 * ((size_t)y * target->color_stride + x);
    uint8_t *pixel = target->color + pixel_at;
    bool bgra = pso->color_formats[0] == ZVE_FORMAT_BGRA8_UNORM;
    uint8_t destination[4], output[4];
    memcpy(destination, pixel, sizeof(destination));
    if (bgra) {
        destination[0] = pixel[2];
        destination[2] = pixel[0];
    }
    for (uint32_t i = 0; i < 4; ++i)
        output[i] = blend_channel(color[i], destination[i], pso->blend_mode, color[3]);
    if (bgra) {
        pixel[0] = output[2];
        pixel[1] = output[1];
        pixel[2] = output[0];
        pixel[3] = output[3];
    } else {
        memcpy(pixel, output, sizeof(output));
    }
    ++cpu->report.pixels;
}

static void raster_triangle(zve_cpu_device *cpu, const zve_screen_vertex v[3])
{
    float area = edge(&v[0], &v[1], v[2].x, v[2].y);
    if (area == 0.0f || (cpu->bound->cull_mode == ZVE_CULL_BACK && area <= 0.0f) ||
        (cpu->bound->cull_mode == ZVE_CULL_FRONT && area >= 0.0f))
        return;
    zve_bounds b = bounds_of(v, cpu->target);
    for (int y = b.min_y; y < b.max_y; ++y)
        for (int x = b.min_x; x < b.max_x; ++x) {
            float px = (float)x + 0.5f, py = (float)y + 0.5f;
            float u = edge(&v[1], &v[2], px, py) / area;
            float w = edge(&v[0], &v[1], px, py) / area;
            float q = 1.0f - u - w;
            if (u >= 0.0f && w >= 0.0f && q >= 0.0f)
                shade_pixel(cpu, v, (uint32_t)x, (uint32_t)y, q, w);
        }
}

static bool vertex_at(const zve_draw_indexed *draw, uint32_t at,
                      const zve_vertex **vertex)
{
    if (!draw || !vertex || !draw->vertices || !draw->indices ||
        at >= draw->index_count ||
        !zve_range_valid(draw->first_index, draw->index_count, draw->index_length))
        return false;
    uint32_t index = draw->indices[draw->first_index + at];
    int64_t offset = (int64_t)index + draw->vertex_offset;
    if (offset < 0 || (uint64_t)offset >= draw->vertex_count)
        return false;
    *vertex = draw->vertices + (uint32_t)offset;
    return true;
}

bool zve_raster_draw(zve_cpu_device *cpu, const zve_draw_indexed *draw)
{
    if (!cpu || !cpu->target || !draw || !draw->vertices || !draw->indices ||
        !zve_pso_compatible(cpu->bound, cpu->target->color_format,
            cpu->target->depth_format) || cpu->bound->msaa_samples != 1 ||
        !zve_range_valid(draw->first_index, draw->index_count, draw->index_length))
        return false;
    for (uint32_t instance = 0; instance < draw->instance_count; ++instance) {
        (void)instance;
        for (uint32_t i = 0; i < draw->index_count; i += 3) {
            const zve_vertex *input[3];
            zve_screen_vertex projected[3];
            for (uint32_t j = 0; j < 3; ++j)
                if (!vertex_at(draw, i + j, &input[j]) ||
                    !project(input[j], cpu->target, &projected[j]))
                    return false;
            raster_triangle(cpu, projected);
        }
    }
    ++cpu->clock;
    return true;
}

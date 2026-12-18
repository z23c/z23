/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zve_internal.h"
#include <string.h>

static const zve_access_record *find_access(const zve_graph *graph, uint32_t pass,
                                            uint32_t resource)
{
    if (pass >= graph->pass_count)
        return NULL;
    const zve_compiled_pass *p = &graph->passes[pass];
    for (uint32_t i = 0; i < p->access_count; ++i) {
        const zve_access_record *a = &graph->accesses[p->access_begin + i];
        if (a->resource == resource)
            return a;
    }
    return NULL;
}

bool zve_cpu_barrier(zve_cpu_device *cpu, const zve_barrier *barrier)
{
    if (!cpu || !barrier || !cpu->graph || barrier->resource >= cpu->graph->resource_count ||
        barrier->hazards > (ZVE_HAZARD_RAW | ZVE_HAZARD_WAR | ZVE_HAZARD_WAW))
        return false;
    const zve_access_record *a = find_access(cpu->graph, barrier->pass, barrier->resource);
    if (!a || zve_usage_layout(a->usage) != barrier->new_layout ||
        zve_usage_access(a->usage) != barrier->destination_access ||
        zve_pass_stage(cpu->graph->passes[barrier->pass].kind) != barrier->destination_stages)
        return false;
    zve_cpu_resource *r = &cpu->resources[barrier->resource];
    if (r->layout != barrier->old_layout) {
        ++cpu->report.layout_mismatches;
        return false;
    }
    r->layout = barrier->new_layout;
    r->synchronized = true;
    ++cpu->clock;
    return true;
}

static bool check_access(zve_cpu_device *cpu, uint32_t pass,
                         const zve_access_record *a)
{
    zve_cpu_resource *r = &cpu->resources[a->resource];
    bool read = zve_usage_read(a->usage);
    bool write = zve_usage_write(a->usage);
    bool raw = read && r->writer >= 0;
    bool war_or_waw = write && (r->writer >= 0 || r->readers);
    bool ok = true;
    if (r->layout != zve_usage_layout(a->usage)) {
        ++cpu->report.layout_mismatches;
        ok = false;
    }
    if (raw && !r->synchronized) {
        ++cpu->report.unsynchronized_reads;
        ok = false;
    }
    if (war_or_waw && !r->synchronized) {
        ++cpu->report.unsynchronized_writes;
        ok = false;
    }
    if (raw) {
        r->writer = -1;
        r->readers = 0;
    }
    if (write) {
        r->writer = (int32_t)pass;
        r->readers = 0;
    } else {
        r->readers |= 1u << pass;
    }
    r->synchronized = false;
    return ok;
}

static bool uses(const zve_graph *graph, uint32_t pass, uint32_t resource,
                 zve_usage usage)
{
    const zve_access_record *a = find_access(graph, pass, resource);
    return a && a->usage == usage;
}

static void clear_target(zve_cpu_device *cpu, uint32_t pass)
{
    zve_target *target = cpu->target;
    if (!target || !cpu->graph || pass >= cpu->graph->pass_count)
        return;
    const zve_compiled_pass *p = &cpu->graph->passes[pass];
    if (p->color_load_op == ZVE_LOAD_CLEAR &&
        uses(cpu->graph, pass, cpu->color_resource, ZVE_USAGE_COLOR_ATTACHMENT))
        for (uint32_t y = 0; y < target->height; ++y)
            for (uint32_t x = 0; x < target->width; ++x) {
                uint8_t *pixel = target->color + 4 * ((size_t)y * target->color_stride + x);
                pixel[0] = pixel[1] = pixel[2] = 0;
                pixel[3] = 255;
            }
    if (p->depth_load_op == ZVE_LOAD_CLEAR &&
        uses(cpu->graph, pass, cpu->depth_resource, ZVE_USAGE_DEPTH_ATTACHMENT))
        for (uint32_t y = 0; y < target->height; ++y)
            for (uint32_t x = 0; x < target->width; ++x)
                target->depth[(size_t)y * target->depth_stride + x] = 0.0f;
}

bool zve_cpu_begin(zve_cpu_device *cpu, const zve_graph *graph, uint32_t pass)
{
    if (!cpu || !graph || !cpu->graph || cpu->graph != graph || pass >= graph->pass_count)
        return false;
    bool ok = true;
    const zve_compiled_pass *p = &graph->passes[pass];
    for (uint32_t i = 0; i < p->access_count; ++i)
        if (!check_access(cpu, pass, &graph->accesses[p->access_begin + i]))
            ok = false;
    if (ok)
        clear_target(cpu, pass);
    cpu->current_pass = pass;
    cpu->active = ok;
    ++cpu->clock;
    return ok;
}

static bool target_matches(const zve_cpu_device *cpu, const zve_graph *graph)
{
    const zve_target *t = cpu->target;
    if (!t)
        return true;
    if (cpu->color_resource != ZVE_RESOURCE_NONE &&
        (cpu->color_resource >= graph->resource_count ||
         graph->resources[cpu->color_resource].format != t->color_format))
        return false;
    if (cpu->depth_resource != ZVE_RESOURCE_NONE &&
        (cpu->depth_resource >= graph->resource_count ||
         graph->resources[cpu->depth_resource].format != t->depth_format))
        return false;
    return true;
}

bool zve_cpu_reset(zve_cpu_device *cpu, const zve_graph *graph)
{
    if (!cpu || !graph || graph->resource_count > ZVE_MAX_RESOURCES ||
        !target_matches(cpu, graph))
        return false;
    cpu->graph = graph;
    cpu->bound = NULL;
    cpu->active = false;
    cpu->clock = 0;
    cpu->current_pass = 0;
    memset(&cpu->report, 0, sizeof(cpu->report));
    for (uint32_t i = 0; i < graph->resource_count; ++i) {
        cpu->resources[i].layout = graph->resources[i].initial_layout;
        cpu->resources[i].writer = -1;
        cpu->resources[i].readers = 0;
        cpu->resources[i].synchronized = false;
    }
    return true;
}

bool zve_cpu_bind(zve_cpu_device *cpu, const zve_pso_desc *desc)
{
    if (!cpu || !desc)
        return false;
    cpu->bound = desc;
    ++cpu->clock;
    return true;
}

bool zve_cpu_draw(zve_cpu_device *cpu, const zve_draw_indexed *draw)
{
    return cpu && cpu->active && cpu->bound && zve_raster_draw(cpu, draw);
}

bool zve_cpu_dispatch(zve_cpu_device *cpu, const zve_dispatch *dispatch)
{
    if (!cpu || !cpu->active || !dispatch || !dispatch->x || !dispatch->y || !dispatch->z)
        return false;
    cpu->clock += (uint64_t)dispatch->x * dispatch->y * dispatch->z;
    return true;
}

bool zve_cpu_end(zve_cpu_device *cpu, uint32_t pass)
{
    if (!cpu || !cpu->active || cpu->current_pass != pass)
        return false;
    cpu->active = false;
    cpu->bound = NULL;
    ++cpu->clock;
    return true;
}

bool zve_cpu_timestamp(zve_cpu_device *cpu, uint32_t query, uint64_t *ticks)
{
    if (!cpu || !ticks || query >= ZVE_MAX_TIMESTAMPS)
        return false;
    *ticks = ++cpu->clock;
    return true;
}

static bool reset_cb(void *p, const zve_graph *g) { return zve_cpu_reset(p, g); }
static bool begin_cb(void *p, const zve_graph *g, uint32_t n) { return zve_cpu_begin(p, g, n); }
static bool bind_cb(void *p, const zve_pso_desc *d) { return zve_cpu_bind(p, d); }
static bool draw_cb(void *p, const zve_draw_indexed *d) { return zve_cpu_draw(p, d); }
static bool dispatch_cb(void *p, const zve_dispatch *d) { return zve_cpu_dispatch(p, d); }
static bool barrier_cb(void *p, const zve_barrier *b) { return zve_cpu_barrier(p, b); }
static bool end_cb(void *p, uint32_t n) { return zve_cpu_end(p, n); }
static bool timestamp_cb(void *p, uint32_t n, uint64_t *t) { return zve_cpu_timestamp(p, n, t); }

static bool valid_target(const zve_target *t)
{
    if (!t)
        return true;
    bool color = t->color_format == ZVE_FORMAT_RGBA8_UNORM ||
                 t->color_format == ZVE_FORMAT_BGRA8_UNORM;
    bool depth = t->depth_format == ZVE_FORMAT_D32_FLOAT ||
                 t->depth_format == ZVE_FORMAT_UNDEFINED;
    return t->width && t->height && t->width <= 16384 && t->height <= 16384 &&
           t->color_stride >= t->width && t->depth_stride >= t->width && color && depth &&
           t->color && (t->depth_format == ZVE_FORMAT_UNDEFINED || t->depth);
}

bool zve_cpu_init(zve_cpu_device *cpu, zve_target *target,
                  uint32_t color_resource, uint32_t depth_resource)
{
    if (!cpu || !valid_target(target))
        return false;
    memset(cpu, 0, sizeof(*cpu));
    cpu->target = target;
    cpu->color_resource = color_resource;
    cpu->depth_resource = depth_resource;
    cpu->device.context = cpu;
    cpu->device.reset = reset_cb;
    cpu->device.begin_pass = begin_cb;
    cpu->device.bind_pso = bind_cb;
    cpu->device.draw_indexed = draw_cb;
    cpu->device.dispatch = dispatch_cb;
    cpu->device.barrier = barrier_cb;
    cpu->device.end_pass = end_cb;
    cpu->device.timestamp = timestamp_cb;
    return true;
}

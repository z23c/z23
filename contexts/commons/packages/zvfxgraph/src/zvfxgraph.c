/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfx_internal.h"

#include <math.h>
#include <string.h>

const char *zvfx_err_str(enum zvfx_err error)
{
    static const char *const names[] = {
        "OK", "INVALID_ARG", "OUT_OF_RANGE", "CAPACITY", "NONFINITE",
        "ALIAS", "OVERFLOW", "CORRUPT"
    };
    static_assert(sizeof names / sizeof names[0] == ZVFX_CORRUPT + 1);
    return (unsigned)error <= ZVFX_CORRUPT ? names[error] : "UNKNOWN";
}

bool zvfx_finite_n(const double *values, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (!isfinite(values[i]))
            return false;
    return true;
}

bool zvfx_unit_interval(double value)
{
    return value >= 0.0 && value <= 1.0;
}

bool zvfx_color_ok(const double color[4])
{
    for (size_t i = 0; i < 4; ++i)
        if (!zvfx_unit_interval(color[i]))
            return false;
    return true;
}

double zvfx_length(const double v[3])
{
    return hypot(hypot(v[0], v[1]), v[2]);
}

void zvfx_normalize(double v[3])
{
    double length = zvfx_length(v);
    for (size_t k = 0; k < 3; ++k)
        v[k] /= length;
}

bool zvfx_overlap(struct zvfx_span a, struct zvfx_span b)
{
    uintptr_t ai = (uintptr_t)a.base, bi = (uintptr_t)b.base;
    if (!a.bytes || !b.bytes)
        return false;
    return ai < bi ? bi - ai < a.bytes : ai - bi < b.bytes;
}

static void storage_spans(const struct zvfx_graph *graph,
                          struct zvfx_span out[4])
{
    out[0] = (struct zvfx_span){graph, sizeof *graph};
    out[1] = (struct zvfx_span){graph->nodes,
                               (size_t)graph->node_cap * sizeof *graph->nodes};
    out[2] = (struct zvfx_span){graph->particles,
                       (size_t)graph->max_particles * sizeof *graph->particles};
    out[3] = (struct zvfx_span){graph->ribbons,
                         (size_t)graph->max_ribbons * sizeof *graph->ribbons};
}

enum zvfx_err zvfx_extra_disjoint(const struct zvfx_graph *graph,
                                  const void *extra, size_t bytes)
{
    if (!extra && bytes)
        return ZVFX_INVALID_ARG;
    struct zvfx_span spans[4], other = {extra, bytes};
    storage_spans(graph, spans);
    for (size_t i = 0; i < 4; ++i)
        if (zvfx_overlap(spans[i], other))
            return ZVFX_ALIAS;
    return ZVFX_OK;
}

static enum zvfx_err capacities_check(const struct zvfx_graph *graph)
{
    if (graph->magic != ZVFX_MAGIC || !graph->next_particle_id)
        return ZVFX_CORRUPT;
    if (graph->node_cap > ZVFX_NODE_CAPACITY_MAX ||
        graph->max_particles > ZVFX_CAPACITY_MAX ||
        graph->max_ribbons > ZVFX_CAPACITY_MAX)
        return ZVFX_CORRUPT;
    if (graph->node_count > graph->node_cap ||
        graph->particle_count > graph->max_particles ||
        graph->ribbon_count > graph->max_ribbons)
        return ZVFX_CORRUPT;
    return ZVFX_OK;
}

static enum zvfx_err pointers_check(const struct zvfx_graph *graph)
{
    if (graph->node_cap && !graph->nodes)
        return ZVFX_INVALID_ARG;
    if (graph->max_particles && !graph->particles)
        return ZVFX_INVALID_ARG;
    if (graph->max_ribbons && !graph->ribbons)
        return ZVFX_INVALID_ARG;
    return ZVFX_OK;
}

static enum zvfx_err storage_alias_check(const struct zvfx_graph *graph)
{
    struct zvfx_span spans[4];
    storage_spans(graph, spans);
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = i + 1; j < 4; ++j)
            if (zvfx_overlap(spans[i], spans[j]))
                return ZVFX_ALIAS;
    return ZVFX_OK;
}

static enum zvfx_err storage_check(const struct zvfx_graph *graph)
{
    if (!graph)
        return ZVFX_INVALID_ARG;
    enum zvfx_err status = capacities_check(graph);
    if (status == ZVFX_OK)
        status = pointers_check(graph);
    return status == ZVFX_OK ? storage_alias_check(graph) : status;
}

static bool pair_finite(double a, double b)
{
    return isfinite(a) && isfinite(b);
}

static bool axis_ok(const double axis[3])
{
    double length = zvfx_length(axis);
    return length > 0.0 && isfinite(length);
}

static bool emitter_ranges(const struct zvfx_emitter *emitter)
{
    return emitter->radius >= 0.0 && emitter->cone_angle >= 0.0 &&
           emitter->cone_angle <= 3.14159265358979323846 &&
           emitter->speed_min >= 0.0 && emitter->speed_min <= emitter->speed_max &&
           emitter->lifetime_min > 0.0 &&
           emitter->lifetime_min <= emitter->lifetime_max &&
           emitter->size >= 0.0 && emitter->rate >= 0.0 &&
           zvfx_color_ok(emitter->color);
}

static enum zvfx_err emitter_check(const struct zvfx_emitter *emitter)
{
    const double scalars[] = {
        emitter->radius, emitter->cone_angle, emitter->speed_min,
        emitter->speed_max, emitter->lifetime_min, emitter->lifetime_max,
        emitter->size, emitter->rate
    };
    if (!zvfx_finite_n(emitter->origin, 3) ||
        !zvfx_finite_n(emitter->direction, 3) ||
        !zvfx_finite_n(scalars, sizeof scalars / sizeof scalars[0]) ||
        !zvfx_finite_n(emitter->color, 4))
        return ZVFX_NONFINITE;
    if (!emitter_ranges(emitter) || (unsigned)emitter->shape > ZVFX_EMIT_CONE)
        return ZVFX_OUT_OF_RANGE;
    if (emitter->shape == ZVFX_EMIT_CONE && !axis_ok(emitter->direction))
        return ZVFX_OUT_OF_RANGE;
    return ZVFX_OK;
}

static enum zvfx_err drag_check(const struct zvfx_drag *drag)
{
    if (!pair_finite(drag->linear, drag->quadratic))
        return ZVFX_NONFINITE;
    return drag->linear >= 0.0 && drag->quadratic >= 0.0
               ? ZVFX_OK : ZVFX_OUT_OF_RANGE;
}

static enum zvfx_err vortex_check(const struct zvfx_vortex *vortex)
{
    if (!zvfx_finite_n(vortex->center, 3) ||
        !zvfx_finite_n(vortex->axis, 3) ||
        !pair_finite(vortex->swirl, vortex->radial_pull))
        return ZVFX_NONFINITE;
    return axis_ok(vortex->axis) ? ZVFX_OK : ZVFX_OUT_OF_RANGE;
}

static enum zvfx_err curl_check(const struct zvfx_curl *curl)
{
    if (!pair_finite(curl->strength, curl->frequency))
        return ZVFX_NONFINITE;
    return curl->frequency > 0.0 ? ZVFX_OK : ZVFX_OUT_OF_RANGE;
}

static enum zvfx_err plane_check(const struct zvfx_plane *plane)
{
    if (!zvfx_finite_n(plane->normal, 3) || !isfinite(plane->distance) ||
        !pair_finite(plane->restitution, plane->friction))
        return ZVFX_NONFINITE;
    if (!axis_ok(plane->normal))
        return ZVFX_OUT_OF_RANGE;
    return zvfx_unit_interval(plane->restitution) &&
                   zvfx_unit_interval(plane->friction)
               ? ZVFX_OK : ZVFX_OUT_OF_RANGE;
}

static enum zvfx_err color_check(const struct zvfx_color_life *color)
{
    if (!zvfx_finite_n(color->color0, 4) || !zvfx_finite_n(color->color1, 4))
        return ZVFX_NONFINITE;
    return zvfx_color_ok(color->color0) && zvfx_color_ok(color->color1)
               ? ZVFX_OK : ZVFX_OUT_OF_RANGE;
}

static enum zvfx_err node_config_check(const struct zvfx_node *node)
{
    if (!node)
        return ZVFX_INVALID_ARG;
    switch (node->kind) {
    case ZVFX_NODE_EMIT_BURST:
    case ZVFX_NODE_EMIT_RATE:
        return emitter_check(&node->u.emitter);
    case ZVFX_NODE_FORCE_GRAVITY:
        return zvfx_finite_n(node->u.gravity.acceleration, 3) ? ZVFX_OK
                                                              : ZVFX_NONFINITE;
    case ZVFX_NODE_FORCE_DRAG:
        return drag_check(&node->u.drag);
    case ZVFX_NODE_FORCE_VORTEX:
        return vortex_check(&node->u.vortex);
    case ZVFX_NODE_FORCE_CURL:
        return curl_check(&node->u.curl);
    case ZVFX_NODE_COLLIDE_PLANE:
        return plane_check(&node->u.plane);
    case ZVFX_NODE_COLOR_LIFE:
        return color_check(&node->u.color);
    case ZVFX_NODE_RIBBON_TRAIL:
        return node->u.ribbon == 0 ? ZVFX_OK : ZVFX_OUT_OF_RANGE;
    }
    return ZVFX_OUT_OF_RANGE;
}

enum zvfx_err zvfx_node_check(const struct zvfx_node *node)
{
    enum zvfx_err status = node_config_check(node);
    if (status != ZVFX_OK)
        return status;
    bool emitter = node->kind == ZVFX_NODE_EMIT_BURST ||
                   node->kind == ZVFX_NODE_EMIT_RATE;
    if (!emitter)
        return !node->rng_state && node->rate_fraction == 0.0 &&
               !node->burst_done ? ZVFX_OK : ZVFX_CORRUPT;
    if (!isfinite(node->rate_fraction))
        return ZVFX_NONFINITE;
    if (node->rate_fraction < 0.0 || node->rate_fraction >= 1.0 ||
        (node->kind != ZVFX_NODE_EMIT_BURST && node->burst_done) ||
        (node->kind == ZVFX_NODE_EMIT_BURST && node->rate_fraction != 0.0))
        return ZVFX_CORRUPT;
    return ZVFX_OK;
}

enum zvfx_err zvfx_particle_check(const struct zvfx_particle *particle)
{
    if (!zvfx_finite_n(particle->position, 3) ||
        !zvfx_finite_n(particle->velocity, 3) ||
        !zvfx_finite_n(particle->color, 4) ||
        !pair_finite(particle->age, particle->lifetime) ||
        !isfinite(particle->size))
        return ZVFX_NONFINITE;
    if (!zvfx_color_ok(particle->color) || particle->age < 0.0 ||
        !(particle->age < particle->lifetime) || particle->size < 0.0 ||
        !particle->particle_id)
        return ZVFX_OUT_OF_RANGE;
    return ZVFX_OK;
}

static enum zvfx_err particles_check(const struct zvfx_graph *graph)
{
    uint64_t previous = 0;
    for (uint32_t i = 0; i < graph->particle_count; ++i) {
        const struct zvfx_particle *p = &graph->particles[i];
        enum zvfx_err status = zvfx_particle_check(p);
        if (status != ZVFX_OK)
            return status;
        if (p->particle_id <= previous || p->particle_id >= graph->next_particle_id)
            return ZVFX_CORRUPT;
        previous = p->particle_id;
    }
    return ZVFX_OK;
}

static enum zvfx_err ribbons_check(const struct zvfx_graph *graph)
{
    for (uint32_t i = 0; i < graph->ribbon_count; ++i) {
        const struct zvfx_ribbon_pt *point = &graph->ribbons[i];
        if (!zvfx_finite_n(point->position, 3) ||
            !zvfx_finite_n(point->color, 4) || !isfinite(point->size))
            return ZVFX_NONFINITE;
        if (!zvfx_color_ok(point->color) || point->size < 0.0 ||
            !point->particle_id || point->node_index >= graph->node_count ||
            graph->nodes[point->node_index].kind != ZVFX_NODE_RIBBON_TRAIL ||
            point->sequence >= graph->step_count)
            return ZVFX_OUT_OF_RANGE;
    }
    return ZVFX_OK;
}

enum zvfx_err zvfx_graph_check(const struct zvfx_graph *graph)
{
    enum zvfx_err status = storage_check(graph);
    for (uint32_t i = 0; status == ZVFX_OK && i < graph->node_count; ++i)
        status = zvfx_node_check(&graph->nodes[i]);
    if (status == ZVFX_OK)
        status = particles_check(graph);
    return status == ZVFX_OK ? ribbons_check(graph) : status;
}

enum zvfx_err zvfx_graph_init(struct zvfx_graph *graph,
                              struct zvfx_node *nodes, uint32_t node_cap,
                              struct zvfx_particle *particles, uint32_t max_particles,
                              struct zvfx_ribbon_pt *ribbons, uint32_t max_ribbons)
{
    if (!graph || node_cap > ZVFX_NODE_CAPACITY_MAX ||
        max_particles > ZVFX_CAPACITY_MAX || max_ribbons > ZVFX_CAPACITY_MAX)
        return ZVFX_INVALID_ARG;
    if ((node_cap && !nodes) || (max_particles && !particles) ||
        (max_ribbons && !ribbons))
        return ZVFX_INVALID_ARG;
    struct zvfx_graph fresh = {
        .magic = ZVFX_MAGIC, .nodes = nodes, .node_cap = node_cap,
        .particles = particles, .max_particles = max_particles,
        .ribbons = ribbons, .max_ribbons = max_ribbons,
        .next_particle_id = 1
    };
    struct zvfx_span spans[4];
    storage_spans(&fresh, spans);
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = i + 1; j < 4; ++j)
            if (zvfx_overlap(spans[i], spans[j]))
                return ZVFX_ALIAS;
    *graph = fresh;
    return ZVFX_OK;
}

enum zvfx_err zvfx_graph_add_node(struct zvfx_graph *graph,
                                  const struct zvfx_node *node)
{
    enum zvfx_err status = zvfx_graph_check(graph);
    if (status != ZVFX_OK)
        return status;
    if (!node)
        return ZVFX_INVALID_ARG;
    if (graph->node_count == graph->node_cap)
        return ZVFX_CAPACITY;
    status = node_config_check(node);
    if (status != ZVFX_OK)
        return status;
    struct zvfx_node copy = *node;
    copy.rng_state = copy.kind == ZVFX_NODE_EMIT_BURST ||
                     copy.kind == ZVFX_NODE_EMIT_RATE ? copy.u.emitter.seed : 0;
    copy.rate_fraction = 0.0;
    copy.burst_done = false;
    graph->nodes[graph->node_count++] = copy;
    return ZVFX_OK;
}

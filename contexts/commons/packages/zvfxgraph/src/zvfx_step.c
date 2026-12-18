/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfx_internal.h"

#include <math.h>
#include <string.h>

static enum zvfx_err collide_plane(struct zvfx_particle *particle,
                                   const struct zvfx_plane *plane,
                                   uint32_t *collisions)
{
    double normal[3] = {plane->normal[0], plane->normal[1], plane->normal[2]};
    zvfx_normalize(normal);
    double distance = -plane->distance;
    for (size_t k = 0; k < 3; ++k)
        distance += normal[k] * particle->position[k];
    if (!(distance < 0.0))
        return ZVFX_OK;
    if (*collisions == UINT32_MAX)
        return ZVFX_OVERFLOW;
    ++*collisions;
    for (size_t k = 0; k < 3; ++k)
        particle->position[k] -= distance * normal[k];
    double normal_speed = 0.0;
    for (size_t k = 0; k < 3; ++k)
        normal_speed += particle->velocity[k] * normal[k];
    if (normal_speed < 0.0) {
        for (size_t k = 0; k < 3; ++k) {
            double tangent = particle->velocity[k] - normal_speed * normal[k];
            particle->velocity[k] = tangent * (1.0 - plane->friction) -
                                    plane->restitution * normal_speed * normal[k];
        }
    }
    return ZVFX_OK;
}

enum zvfx_err zvfx_simulate(const struct zvfx_graph *graph, double dt,
                            struct zvfx_particle *particle, bool *alive,
                            uint32_t *collisions)
{
    enum zvfx_err status = zvfx_apply_forces(graph, dt, particle);
    if (status != ZVFX_OK)
        return status;
    for (size_t k = 0; k < 3; ++k)
        particle->position[k] += particle->velocity[k] * dt;
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        if (graph->nodes[i].kind != ZVFX_NODE_COLLIDE_PLANE)
            continue;
        status = collide_plane(particle, &graph->nodes[i].u.plane, collisions);
        if (status != ZVFX_OK)
            return status;
    }
    particle->age += dt;
    *alive = particle->age < particle->lifetime;
    return zvfx_finite_n(particle->position, 3) &&
                   zvfx_finite_n(particle->velocity, 3) && isfinite(particle->age)
               ? ZVFX_OK : ZVFX_NONFINITE;
}

static enum zvfx_err preflight_existing(const struct zvfx_graph *graph, double dt,
                                        struct zvfx_plan *plan)
{
    for (uint32_t i = 0; i < graph->particle_count; ++i) {
        struct zvfx_particle copy = graph->particles[i];
        bool alive;
        enum zvfx_err status = zvfx_simulate(graph, dt, &copy, &alive,
                                             &plan->stats.collisions);
        if (status != ZVFX_OK)
            return status;
        plan->survivors += alive;
    }
    return ZVFX_OK;
}

static enum zvfx_err preflight_births(const struct zvfx_graph *graph, double dt,
                                      struct zvfx_plan *plan)
{
    uint64_t next_id = graph->next_particle_id;
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        const struct zvfx_node *node = &graph->nodes[i];
        uint32_t count;
        double fraction;
        enum zvfx_err status = zvfx_birth_plan(node, dt, &count, &fraction);
        if (status != ZVFX_OK)
            return status;
        uint64_t rng = node->rng_state;
        for (uint32_t j = 0; j < count; ++j) {
            struct zvfx_particle particle;
            bool alive;
            zvfx_spawn_one(node, &rng, next_id++, &particle);
            status = zvfx_simulate(graph, dt, &particle, &alive,
                                   &plan->stats.collisions);
            if (status != ZVFX_OK)
                return status;
            plan->survivors += alive;
        }
    }
    return ZVFX_OK;
}

static enum zvfx_err ribbon_capacity(const struct zvfx_graph *graph,
                                     struct zvfx_plan *plan)
{
    uint64_t trails = 0;
    for (uint32_t i = 0; i < graph->node_count; ++i)
        trails += graph->nodes[i].kind == ZVFX_NODE_RIBBON_TRAIL;
    uint64_t required = trails * plan->survivors;
    if (required > (uint64_t)(graph->max_ribbons - graph->ribbon_count))
        return ZVFX_CAPACITY;
    plan->stats.ribbon_points = (uint32_t)required;
    return ZVFX_OK;
}

static enum zvfx_err make_plan(const struct zvfx_graph *graph, double dt,
                               struct zvfx_plan *plan)
{
    enum zvfx_err status = zvfx_count_births(graph, dt, &plan->births);
    if (status != ZVFX_OK)
        return status;
    if (plan->births > graph->max_particles - graph->particle_count)
        return ZVFX_CAPACITY;
    if ((uint64_t)plan->births > UINT64_MAX - graph->next_particle_id ||
        graph->step_count == UINT64_MAX)
        return ZVFX_OVERFLOW;
    status = preflight_existing(graph, dt, plan);
    if (status == ZVFX_OK)
        status = preflight_births(graph, dt, plan);
    if (status != ZVFX_OK)
        return status;
    plan->stats.emitted = plan->births;
    plan->stats.expired = graph->particle_count + plan->births - plan->survivors;
    return ribbon_capacity(graph, plan);
}

static void compact_particles(struct zvfx_graph *graph)
{
    uint32_t write = 0;
    for (uint32_t read = 0; read < graph->particle_count; ++read) {
        if (!(graph->particles[read].age < graph->particles[read].lifetime))
            continue;
        if (write != read)
            graph->particles[write] = graph->particles[read];
        ++write;
    }
    if (write < graph->particle_count) {
        size_t bytes = (size_t)(graph->particle_count - write) *
                       sizeof *graph->particles;
        memset(graph->particles + write, 0, bytes);
    }
    graph->particle_count = write;
}

void zvfx_color_particles(struct zvfx_graph *graph)
{
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        const struct zvfx_node *node = &graph->nodes[i];
        if (node->kind != ZVFX_NODE_COLOR_LIFE)
            continue;
        for (uint32_t j = 0; j < graph->particle_count; ++j) {
            struct zvfx_particle *particle = &graph->particles[j];
            double t = particle->age / particle->lifetime;
            for (size_t k = 0; k < 4; ++k)
                particle->color[k] = node->u.color.color0[k] * (1.0 - t) +
                                     node->u.color.color1[k] * t;
        }
    }
}

static void record_ribbons(struct zvfx_graph *graph)
{
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        if (graph->nodes[i].kind != ZVFX_NODE_RIBBON_TRAIL)
            continue;
        for (uint32_t j = 0; j < graph->particle_count; ++j) {
            const struct zvfx_particle *particle = &graph->particles[j];
            struct zvfx_ribbon_pt point = {
                .size = particle->size, .particle_id = particle->particle_id,
                .sequence = graph->step_count, .node_index = i
            };
            for (size_t k = 0; k < 3; ++k)
                point.position[k] = particle->position[k];
            for (size_t k = 0; k < 4; ++k)
                point.color[k] = particle->color[k];
            graph->ribbons[graph->ribbon_count++] = point;
        }
    }
}

enum zvfx_err zvfx_graph_step(struct zvfx_graph *graph, double dt,
                              struct zvfx_step_stats *out_stats)
{
    if (!graph)
        return ZVFX_INVALID_ARG;
    if (!isfinite(dt))
        return ZVFX_NONFINITE;
    if (!(dt > 0.0 && dt <= ZVFX_DT_MAX))
        return ZVFX_OUT_OF_RANGE;
    enum zvfx_err status = zvfx_graph_check(graph);
    if (status == ZVFX_OK && out_stats)
        status = zvfx_extra_disjoint(graph, out_stats, sizeof *out_stats);
    if (status != ZVFX_OK)
        return status;
    struct zvfx_plan plan = {0};
    status = make_plan(graph, dt, &plan);
    if (status != ZVFX_OK)
        return status;
    zvfx_emit_all(graph, dt);
    uint32_t collisions = 0;
    for (uint32_t i = 0; i < graph->particle_count; ++i) {
        bool alive;
        (void)zvfx_simulate(graph, dt, &graph->particles[i], &alive, &collisions);
    }
    compact_particles(graph);
    zvfx_color_particles(graph);
    record_ribbons(graph);
    ++graph->step_count;
    if (out_stats)
        *out_stats = plan.stats;
    return ZVFX_OK;
}

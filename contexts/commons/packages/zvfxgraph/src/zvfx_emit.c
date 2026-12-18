/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfx_internal.h"

#include <math.h>

#define ZVFX_TAU 6.28318530717958647692

uint64_t zvfx_splitmix(uint64_t *state)
{
    uint64_t x = (*state += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

double zvfx_random_unit(uint64_t *state)
{
    return (double)(zvfx_splitmix(state) >> 11) * 0x1p-53;
}

static double random_between(uint64_t *rng, double low, double high)
{
    double t = zvfx_random_unit(rng);
    return low * (1.0 - t) + high * t;
}

static void direction_sample(uint64_t *rng, const double axis[3],
                             double cos_limit, double out[3])
{
    double z = 1.0 - zvfx_random_unit(rng) * (1.0 - cos_limit);
    double phi = ZVFX_TAU * zvfx_random_unit(rng);
    double radius = sqrt(fmax(0.0, 1.0 - z * z));
    double u[3] = {0.0, -axis[2], axis[1]};
    if (fabs(axis[0]) > 0.7) {
        u[0] = axis[2];
        u[1] = 0.0;
        u[2] = -axis[0];
    }
    zvfx_normalize(u);
    const double w[3] = {axis[1] * u[2] - axis[2] * u[1],
                         axis[2] * u[0] - axis[0] * u[2],
                         axis[0] * u[1] - axis[1] * u[0]};
    for (size_t k = 0; k < 3; ++k)
        out[k] = axis[k] * z +
                 (u[k] * cos(phi) + w[k] * sin(phi)) * radius;
}

static void shape_sample(const struct zvfx_emitter *emitter, uint64_t *rng,
                         double position[3], double heading[3])
{
    double axis[3] = {emitter->direction[0], emitter->direction[1],
                      emitter->direction[2]};
    for (size_t k = 0; k < 3; ++k)
        position[k] = emitter->origin[k];
    if (emitter->shape == ZVFX_EMIT_SPHERE) {
        const double up[3] = {0.0, 1.0, 0.0};
        direction_sample(rng, up, -1.0, heading);
        double radius = emitter->radius * cbrt(zvfx_random_unit(rng));
        for (size_t k = 0; k < 3; ++k)
            position[k] += radius * heading[k];
        return;
    }
    zvfx_normalize(axis);
    direction_sample(rng, axis, cos(emitter->cone_angle), heading);
}

void zvfx_spawn_one(const struct zvfx_node *node, uint64_t *rng,
                    uint64_t particle_id, struct zvfx_particle *out)
{
    const struct zvfx_emitter *emitter = &node->u.emitter;
    double heading[3];
    *out = (struct zvfx_particle){0};
    shape_sample(emitter, rng, out->position, heading);
    double speed = random_between(rng, emitter->speed_min, emitter->speed_max);
    for (size_t k = 0; k < 3; ++k)
        out->velocity[k] = speed * heading[k];
    for (size_t k = 0; k < 4; ++k)
        out->color[k] = emitter->color[k];
    out->lifetime = random_between(rng, emitter->lifetime_min,
                                   emitter->lifetime_max);
    out->size = emitter->size;
    out->particle_id = particle_id;
}

enum zvfx_err zvfx_birth_plan(const struct zvfx_node *node, double dt,
                              uint32_t *count, double *next_fraction)
{
    *count = 0;
    *next_fraction = node->rate_fraction;
    if (node->kind == ZVFX_NODE_EMIT_BURST) {
        if (!node->burst_done)
            *count = node->u.emitter.count;
        *next_fraction = 0.0;
        return ZVFX_OK;
    }
    if (node->kind != ZVFX_NODE_EMIT_RATE)
        return ZVFX_OK;
    double total = node->rate_fraction + node->u.emitter.rate * dt;
    if (!isfinite(total))
        return ZVFX_NONFINITE;
    if (total > (double)UINT32_MAX)
        return ZVFX_CAPACITY;
    double whole = floor(total);
    *count = (uint32_t)whole;
    *next_fraction = total - whole;
    return ZVFX_OK;
}

enum zvfx_err zvfx_count_births(const struct zvfx_graph *graph, double dt,
                                uint32_t *out_count)
{
    uint64_t total = 0;
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        uint32_t count;
        double fraction;
        enum zvfx_err status = zvfx_birth_plan(&graph->nodes[i], dt,
                                               &count, &fraction);
        if (status != ZVFX_OK)
            return status;
        total += count;
        if (total > UINT32_MAX)
            return ZVFX_CAPACITY;
    }
    *out_count = (uint32_t)total;
    return ZVFX_OK;
}

void zvfx_emit_all(struct zvfx_graph *graph, double dt)
{
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        struct zvfx_node *node = &graph->nodes[i];
        if (node->kind != ZVFX_NODE_EMIT_BURST &&
            node->kind != ZVFX_NODE_EMIT_RATE)
            continue;
        uint32_t count;
        double fraction;
        (void)zvfx_birth_plan(node, dt, &count, &fraction);
        uint64_t rng = node->rng_state;
        for (uint32_t j = 0; j < count; ++j) {
            zvfx_spawn_one(node, &rng, graph->next_particle_id++,
                           &graph->particles[graph->particle_count++]);
        }
        node->rng_state = rng;
        node->rate_fraction = fraction;
        if (node->kind == ZVFX_NODE_EMIT_BURST)
            node->burst_done = true;
    }
}

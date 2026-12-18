/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfx_internal.h"

#include <math.h>

#define ZVFX_MODES 3

static const double waves[3][ZVFX_MODES][3] = {
    {{1.0, 0.3, -0.7}, {-0.4, 1.1, 0.5}, {0.6, -0.8, 1.2}},
    {{0.2, -1.0, 0.8}, {1.2, 0.4, 0.6}, {-0.9, 0.7, -0.3}},
    {{-0.8, 0.6, 1.0}, {0.7, -1.3, -0.2}, {1.1, 0.5, 0.9}}
};

static double phase(uint64_t seed, int axis, int mode)
{
    uint64_t state = seed + (uint64_t)(axis * ZVFX_MODES + mode + 1) *
                            UINT64_C(0x9e3779b97f4a7c15);
    return (double)(zvfx_splitmix(&state) >> 11) *
           (6.28318530717958647692 * 0x1p-53);
}

/* Analytic d(potential[axis]) / d(q[along]). */
static double derivative(uint64_t seed, int axis, int along,
                         const double q[3])
{
    double sum = 0.0;
    for (int mode = 0; mode < ZVFX_MODES; ++mode) {
        const double *wave = waves[axis][mode];
        double angle = wave[0] * q[0] + wave[1] * q[1] + wave[2] * q[2] +
                       phase(seed, axis, mode);
        sum += cos(angle) * wave[along];
    }
    return sum / ZVFX_MODES;
}

static void curl_at(const struct zvfx_curl *curl, const double point[3],
                    double out[3])
{
    double q[3] = {point[0] * curl->frequency,
                   point[1] * curl->frequency,
                   point[2] * curl->frequency};
    out[0] = derivative(curl->seed, 2, 1, q) -
             derivative(curl->seed, 1, 2, q);
    out[1] = derivative(curl->seed, 0, 2, q) -
             derivative(curl->seed, 2, 0, q);
    out[2] = derivative(curl->seed, 1, 0, q) -
             derivative(curl->seed, 0, 1, q);
}

static void apply_gravity(const struct zvfx_gravity *gravity, double dt,
                          double velocity[3])
{
    for (size_t k = 0; k < 3; ++k)
        velocity[k] += gravity->acceleration[k] * dt;
}

static void apply_drag(const struct zvfx_drag *drag, double dt,
                       double velocity[3])
{
    double speed = zvfx_length(velocity);
    double rate = drag->linear + drag->quadratic * speed;
    double keep = exp(-rate * dt);
    for (size_t k = 0; k < 3; ++k)
        velocity[k] *= keep;
}

static void apply_vortex(const struct zvfx_vortex *vortex, double dt,
                         const double position[3], double velocity[3])
{
    double axis[3] = {vortex->axis[0], vortex->axis[1], vortex->axis[2]};
    zvfx_normalize(axis);
    double radial[3], along = 0.0;
    for (size_t k = 0; k < 3; ++k) {
        radial[k] = position[k] - vortex->center[k];
        along += radial[k] * axis[k];
    }
    for (size_t k = 0; k < 3; ++k)
        radial[k] -= along * axis[k];
    double swirl[3] = {axis[1] * radial[2] - axis[2] * radial[1],
                       axis[2] * radial[0] - axis[0] * radial[2],
                       axis[0] * radial[1] - axis[1] * radial[0]};
    for (size_t k = 0; k < 3; ++k)
        velocity[k] += (vortex->swirl * swirl[k] -
                        vortex->radial_pull * radial[k]) * dt;
}

static void apply_curl(const struct zvfx_curl *curl, double dt,
                       const double position[3], double velocity[3])
{
    double field[3];
    curl_at(curl, position, field);
    double scale = curl->strength * curl->frequency * dt;
    for (size_t k = 0; k < 3; ++k)
        velocity[k] += scale * field[k];
}

enum zvfx_err zvfx_apply_forces(const struct zvfx_graph *graph, double dt,
                                struct zvfx_particle *particle)
{
    for (uint32_t i = 0; i < graph->node_count; ++i) {
        const struct zvfx_node *node = &graph->nodes[i];
        switch (node->kind) {
        case ZVFX_NODE_FORCE_GRAVITY:
            apply_gravity(&node->u.gravity, dt, particle->velocity);
            break;
        case ZVFX_NODE_FORCE_DRAG:
            apply_drag(&node->u.drag, dt, particle->velocity);
            break;
        case ZVFX_NODE_FORCE_VORTEX:
            apply_vortex(&node->u.vortex, dt, particle->position,
                         particle->velocity);
            break;
        case ZVFX_NODE_FORCE_CURL:
            apply_curl(&node->u.curl, dt, particle->position, particle->velocity);
            break;
        default:
            break;
        }
    }
    return zvfx_finite_n(particle->velocity, 3) ? ZVFX_OK : ZVFX_NONFINITE;
}

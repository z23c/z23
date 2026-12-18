/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Pool validation, deterministic emitters and the rate accumulator.
 */
#include "zptc_internal.h"

#include <math.h>

static const double zptc_tau = 6.28318530717958647692;

bool zptc_finite_all(const float *values, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (!isfinite(values[i]))
            return false;
    return true;
}

bool zptc_spans_disjoint(const zptc_span *spans, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uintptr_t lo = (uintptr_t)spans[i].base;
        for (size_t j = i + 1; j < count; j++) {
            uintptr_t other = (uintptr_t)spans[j].base;
            if (spans[i].bytes && spans[j].bytes &&
                lo < other + spans[j].bytes && other < lo + spans[i].bytes)
                return false;
        }
    }
    return true;
}

void zptc_pool_spans(const zptc_pool *p, zptc_span out[ZPTC_POOL_SPANS])
{
    const void *bases[ZPTC_POOL_SPANS] = {
        p->pos_x, p->pos_y, p->pos_z, p->vel_x, p->vel_y, p->vel_z,
        p->age, p->lifetime, p->size, p->rgba, p->seed, p->flags};
    /* Every element type here is four bytes wide. */
    for (size_t i = 0; i < ZPTC_POOL_SPANS; i++)
        out[i] = (zptc_span){bases[i], p->capacity * 4u};
}

static zptc_status pool_shape_check(const zptc_pool *p)
{
    if (!p || p->capacity == 0 || p->capacity > ZPTC_CAPACITY_MAX ||
        p->alive > p->capacity)
        return ZPTC_ERR_ARGS;
    zptc_span spans[ZPTC_POOL_SPANS];
    zptc_pool_spans(p, spans);
    for (size_t i = 0; i < ZPTC_POOL_SPANS; i++)
        if (!spans[i].base)
            return ZPTC_ERR_ARGS;
    return zptc_spans_disjoint(spans, ZPTC_POOL_SPANS) ? ZPTC_OK
                                                       : ZPTC_ERR_ALIAS;
}

zptc_status zptc_pool_check(const zptc_pool *p)
{
    zptc_status status = pool_shape_check(p);
    if (status != ZPTC_OK)
        return status;
    for (size_t i = 0; i < p->alive; i++) {
        const float v[] = {p->pos_x[i], p->pos_y[i], p->pos_z[i],
                           p->vel_x[i], p->vel_y[i], p->vel_z[i],
                           p->age[i], p->lifetime[i], p->size[i]};
        if (!zptc_finite_all(v, sizeof v / sizeof v[0]))
            return ZPTC_ERR_NONFINITE;
        if (!(p->age[i] >= 0.0f && p->age[i] < p->lifetime[i]))
            return ZPTC_ERR_ARGS;
    }
    return ZPTC_OK;
}

zptc_status zptc_emitter_seed(zptc_emitter_state *state, uint64_t seed)
{
    if (!state)
        return ZPTC_ERR_ARGS;
    *state = (zptc_emitter_state){seed, 0.0};
    return ZPTC_OK;
}

static bool desc_finite(const zptc_emitter_desc *d)
{
    const float v[] = {d->radius, d->half_angle, d->speed_min, d->speed_max,
                       d->lifetime_min, d->lifetime_max, d->size, d->rate};
    return zptc_finite_all(d->origin, 3) && zptc_finite_all(d->direction, 3) &&
           zptc_finite_all(d->extent, 3) &&
           zptc_finite_all(v, sizeof v / sizeof v[0]);
}

static bool desc_ranges_ok(const zptc_emitter_desc *d)
{
    bool nonnegative = d->radius >= 0 && d->size >= 0 && d->rate >= 0 &&
                       d->extent[0] >= 0 && d->extent[1] >= 0 &&
                       d->extent[2] >= 0;
    bool ordered = d->speed_min <= d->speed_max && d->lifetime_min > 0 &&
                   d->lifetime_min <= d->lifetime_max;
    return nonnegative && ordered && d->half_angle >= 0 &&
           (double)d->half_angle <= zptc_tau * 0.5 + 1e-6;
}

/* Positions and speeds near FLT_MAX would overflow a new particle. */
static bool desc_magnitudes_ok(const zptc_emitter_desc *d)
{
    const float v[] = {d->origin[0], d->origin[1], d->origin[2], d->radius,
                       d->extent[0], d->extent[1], d->extent[2],
                       d->speed_min, d->speed_max};
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
        if (fabsf(v[i]) > 1e18f)
            return false;
    return true;
}

zptc_status zptc_desc_check(const zptc_emitter_desc *d)
{
    if (!d || (unsigned)d->shape > ZPTC_SHAPE_BOX_VOLUME)
        return ZPTC_ERR_ARGS;
    if (!desc_finite(d))
        return ZPTC_ERR_NONFINITE;
    bool aimed = d->direction[0] != 0 || d->direction[1] != 0 ||
                 d->direction[2] != 0;
    if (!desc_ranges_ok(d) || !desc_magnitudes_ok(d) ||
        (!aimed && d->shape != ZPTC_SHAPE_SPHERE_SHELL))
        return ZPTC_ERR_ARGS;
    return ZPTC_OK;
}

/* SplitMix64. */
static uint64_t next_u64(zptc_emitter_state *s)
{
    uint64_t x = (s->rng += UINT64_C(0x9e3779b97f4a7c15));
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static double next_unit(zptc_emitter_state *s)
{
    return (double)(next_u64(s) >> 11) * 0x1p-53;
}

/* A value in [low, high] that stays inside the float range of its bounds. */
static float next_between(zptc_emitter_state *s, float low, float high)
{
    double t = next_unit(s);
    return (float)((double)low * (1.0 - t) + (double)high * t);
}

static void normalize(double v[3])
{
    double length = sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
    for (int k = 0; k < 3; k++)
        v[k] /= length;
}

/* Uniform over the solid angle within acos(cos_limit) of the unit axis. */
static void cone_direction(zptc_emitter_state *s, const double axis[3],
                           double cos_limit, double out[3])
{
    double z = 1.0 - next_unit(s) * (1.0 - cos_limit);
    double phi = zptc_tau * next_unit(s);
    double r = sqrt(fmax(0.0, 1.0 - z * z));
    double u[3] = {0.0, -axis[2], axis[1]};
    if (fabs(axis[0]) > 0.7) {
        u[0] = axis[2];
        u[1] = 0.0;
        u[2] = -axis[0];
    }
    normalize(u);
    const double w[3] = {axis[1] * u[2] - axis[2] * u[1],
                         axis[2] * u[0] - axis[0] * u[2],
                         axis[0] * u[1] - axis[1] * u[0]};
    for (int k = 0; k < 3; k++)
        out[k] = axis[k] * z + (u[k] * cos(phi) + w[k] * sin(phi)) * r;
}

static void shape_sample(const zptc_emitter_desc *d, zptc_emitter_state *s,
                         float position[3], double heading[3])
{
    double axis[3] = {d->direction[0], d->direction[1], d->direction[2]};
    for (int k = 0; k < 3; k++)
        position[k] = d->origin[k];
    if (d->shape == ZPTC_SHAPE_SPHERE_SHELL) {
        const double up[3] = {0.0, 1.0, 0.0};
        cone_direction(s, up, -1.0, heading);
        for (int k = 0; k < 3; k++)
            position[k] += (float)((double)d->radius * heading[k]);
        return;
    }
    normalize(axis);
    if (d->shape == ZPTC_SHAPE_CONE_JET) {
        cone_direction(s, axis, cos((double)d->half_angle), heading);
        return;
    }
    for (int k = 0; k < 3; k++)
        heading[k] = axis[k];
    if (d->shape != ZPTC_SHAPE_BOX_VOLUME)
        return;
    for (int k = 0; k < 3; k++)
        position[k] += next_between(s, -d->extent[k], d->extent[k]);
}

static void spawn_one(zptc_pool *p, const zptc_emitter_desc *d,
                      zptc_emitter_state *s)
{
    size_t i = p->alive++;
    float position[3];
    double heading[3];
    shape_sample(d, s, position, heading);
    double speed = next_between(s, d->speed_min, d->speed_max);
    p->pos_x[i] = position[0];
    p->pos_y[i] = position[1];
    p->pos_z[i] = position[2];
    p->vel_x[i] = (float)(speed * heading[0]);
    p->vel_y[i] = (float)(speed * heading[1]);
    p->vel_z[i] = (float)(speed * heading[2]);
    p->age[i] = 0.0f;
    p->lifetime[i] = next_between(s, d->lifetime_min, d->lifetime_max);
    p->size[i] = d->size;
    for (int k = 0; k < 4; k++)
        p->rgba[i][k] = d->rgba[k];
    p->seed[i] = (uint32_t)next_u64(s);
    p->flags[i] = d->flags;
}

size_t zptc_spawn(zptc_pool *p, const zptc_emitter_desc *d,
                  zptc_emitter_state *s, size_t count)
{
    size_t room = p->capacity - p->alive;
    size_t spawned = count < room ? count : room;
    for (size_t i = 0; i < spawned; i++)
        spawn_one(p, d, s);
    return spawned;
}

static zptc_status spawn_check(const zptc_pool *p, const zptc_emitter_desc *d,
                               const zptc_emitter_state *s,
                               const size_t *spawned)
{
    zptc_status status = pool_shape_check(p);
    if (status == ZPTC_OK) {
        const zptc_span spans[] = {{p, sizeof *p},
                                   {spawned, spawned ? sizeof *spawned : 0}};
        if (!zptc_spans_disjoint(spans, 2))
            status = ZPTC_ERR_ALIAS;
    }
    if (status == ZPTC_OK)
        status = zptc_desc_check(d);
    if (status != ZPTC_OK)
        return status;
    return s ? ZPTC_OK : ZPTC_ERR_ARGS;
}

zptc_status zptc_burst(zptc_pool *p, const zptc_emitter_desc *d,
                       zptc_emitter_state *s, size_t count, size_t *spawned)
{
    zptc_status status = spawn_check(p, d, s, spawned);
    if (status != ZPTC_OK)
        return status;
    size_t made = zptc_spawn(p, d, s, count);
    if (spawned)
        *spawned = made;
    return ZPTC_OK;
}

zptc_status zptc_emit(zptc_pool *p, const zptc_emitter_desc *d,
                      zptc_emitter_state *s, float seconds, size_t *spawned)
{
    zptc_status status = spawn_check(p, d, s, spawned);
    if (status != ZPTC_OK)
        return status;
    if (!isfinite(seconds) || !isfinite(s->owed))
        return ZPTC_ERR_NONFINITE;
    if (!(seconds > 0.0f && seconds <= ZPTC_DT_MAX) || s->owed < 0.0 ||
        s->owed >= 1.0)
        return ZPTC_ERR_ARGS;
    double total = s->owed + (double)d->rate * (double)seconds;
    double whole = floor(total);
    size_t count = whole < (double)ZPTC_CAPACITY_MAX ? (size_t)whole
                                                     : ZPTC_CAPACITY_MAX;
    s->owed = total - whole;
    size_t made = zptc_spawn(p, d, s, count);
    if (spawned)
        *spawned = made;
    return ZPTC_OK;
}

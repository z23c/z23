/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwc_internal.h"

#include <string.h>

static vec3 inertia_product(vec3 v, vec3 inertia)
{
    return (vec3){v.x * inertia.x, v.y * inertia.y, v.z * inertia.z};
}

static vec3 inertia_quotient(vec3 v, vec3 inertia)
{
    return (vec3){v.x / inertia.x, v.y / inertia.y, v.z / inertia.z};
}

static quat advance_orientation(quat q, vec3 omega, double dt)
{
    vec3 axis = {q.x, q.y, q.z};
    double half_dt = 0.5 * dt;
    vec3 next = zwc_add(axis, zwc_scale(zwc_add(zwc_scale(omega, q.w),
                                               zwc_cross(omega, axis)), half_dt));
    double w = q.w - half_dt * zwc_dot(omega, axis);
    double norm = hypot(w, zwc_length(next));
    return (quat){w / norm, next.x / norm, next.y / norm, next.z / norm};
}

static void advance_body(const zwc_hull *hull, const zwc_water *water, zwc_body *body,
                         const zwc_load *external, const zwc_result *contact, double dt)
{
    vec3 force = zwc_add(external->force_n, contact->water_load.force_n);
    double mass = hull->mass_kg;
    vec3 accel = {force.x / mass, force.y / mass, force.z / mass};
    accel.y -= water->gravity_m_s2;
    vec3 slam = contact->slam_ns;
    vec3 impulse = {slam.x / mass, slam.y / mass, slam.z / mass};
    body->velocity = zwc_add(body->velocity, zwc_add(zwc_scale(accel, dt), impulse));
    body->pos = zwc_add(body->pos, zwc_scale(body->velocity, dt));

    quat inverse = zwc_inverse(body->quat);
    vec3 inertia = hull->inertia_kg_m2;
    vec3 local_momentum = inertia_product(zwc_rotate(inverse, body->omega), inertia);
    vec3 momentum = zwc_rotate(body->quat, local_momentum);
    vec3 torque = zwc_add(external->torque_nm, contact->water_load.torque_nm);
    momentum = zwc_add(momentum, zwc_add(zwc_scale(torque, dt), contact->slam_angular_nms));
    vec3 omega = zwc_rotate(body->quat, inertia_quotient(zwc_rotate(inverse, momentum), inertia));
    body->quat = advance_orientation(body->quat, omega, dt);
    body->omega = zwc_rotate(body->quat,
        inertia_quotient(zwc_rotate(zwc_inverse(body->quat), momentum), inertia));
}

/* Estimate the highest hydrostatic frequency from the sum of station
 * stiffness bounds in mass-normalized translation and rotation. */
static double substeps(const zwc_hull *hull, const zwc_water *water, double dt)
{
    vec3 cm = hull->center_of_mass_local, inertia = hull->inertia_kg_m2;
    double min_inertia = fmin(inertia.x, fmin(inertia.y, inertia.z));
    double frequency_squared = 0;
    for (size_t i = 0; i < hull->count; ++i) {
        const zwc_station *s = &hull->stations[i];
        vec3 arm = {s->pos_local[0] - cm.x, s->pos_local[1] - cm.y, s->pos_local[2] - cm.z};
        double radius = zwc_length(arm);
        double weight = water->density_kg_m3 * s->volume_m3 * water->gravity_m_s2;
        frequency_squared += weight * (0.75 / s->radius_m *
                             (1 / hull->mass_kg + radius * (radius / min_inertia)) +
                             radius / min_inertia);
    }
    if (!isfinite(frequency_squared))
        return INFINITY;
    return ceil(dt * fmax(240, 8 * sqrt(frequency_squared)));
}

static enum zcontract_err integrate(const zwc_hull *hull, const zwc_water *water,
                                    zwc_body *body, const zwc_load *external, double dt,
                                    double *history, unsigned count, zwc_result *result)
{
    vec3 slam = {0}, angular_slam = {0}, spray_origin = {0};
    double spray = 0, start = body->time_s, h = dt / count;

    for (unsigned i = 0; i < count; ++i) {
        double next_time = start + dt * ((double)(i + 1) / count);
        if (!isfinite(next_time) || next_time <= body->time_s)
            return ZCONTRACT_OUT_OF_RANGE;
        enum zcontract_err err = zwc_evaluate(hull, water, body, history, history, h, result);
        if (err != ZCONTRACT_OK)
            return err;
        slam = zwc_add(slam, result->slam_ns);
        angular_slam = zwc_add(angular_slam, result->slam_angular_nms);
        if (result->wake.bow_spray_m_s > spray) {
            spray = result->wake.bow_spray_m_s;
            spray_origin = result->wake.spray_origin;
        }
        advance_body(hull, water, body, external, result, h);
        body->time_s = next_time;
        if (!zwc_body_valid(body))
            return ZCONTRACT_OVERFLOW;
    }

    result->slam_ns = slam;
    result->slam_angular_nms = angular_slam;
    result->wake.bow_spray_m_s = spray;
    result->wake.spray_origin = spray_origin;
    return zwc_finite(slam) && zwc_finite(angular_slam) ? ZCONTRACT_OK : ZCONTRACT_OVERFLOW;
}

enum zcontract_err zwc_step(const zwc_hull *hull, const zwc_water *water,
                           zwc_body *body, const zwc_load *external, double dt,
                           double *previous, double *scratch, size_t scratch_count,
                           zwc_result *result)
{
    if (!external || !zcontract_si_finite_dt(dt) || dt > ZWC_MAX_STEP_SECONDS)
        return ZCONTRACT_INVALID_ARG;
    if (!zwc_finite(external->force_n) || !zwc_finite(external->torque_nm))
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zwc_validate(hull, water, body, previous, scratch, scratch_count, result);
    if (err != ZCONTRACT_OK)
        return err;
    double count = substeps(hull, water, dt);
    if (count > 4096)
        return ZCONTRACT_OUT_OF_RANGE;

    zwc_body next = *body;
    zwc_result contact;
    memcpy(scratch, previous, hull->count * sizeof(*previous));
    err = integrate(hull, water, &next, external, dt, scratch, (unsigned)count, &contact);
    if (err == ZCONTRACT_OK) {
        memcpy(previous, scratch, hull->count * sizeof(*previous));
        *body = next;
        *result = contact;
    }
    return err;
}

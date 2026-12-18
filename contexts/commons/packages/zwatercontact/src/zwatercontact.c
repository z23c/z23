/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwc_internal.h"

#include <string.h>

typedef struct {
    vec3 forward, side, up;
    double stern_z, bow_z, aft_z, total_area, dt;
} contact_axes;

typedef struct {
    vec3 arm, position, rel, normal;
    double depth, fraction;
} contact;

static bool nonnegative(double value)
{
    return isfinite(value) && value >= 0;
}

static bool station_valid(const zwc_station *s, double previous)
{
    return zwc_finite((vec3){s->pos_local[0], s->pos_local[1], s->pos_local[2]}) &&
           nonnegative(s->volume_m3) && nonnegative(s->area_m2) &&
           zwc_positive(s->radius_m) && nonnegative(s->drag_coeff) &&
           nonnegative(s->slam_coeff) && previous >= 0 && previous <= 1;
}

bool zwc_body_valid(const zwc_body *body)
{
    return zwc_finite(body->pos) && zwc_finite(body->velocity) &&
           zwc_finite(body->omega) && isfinite(body->time_s) &&
           zcontract_si_quat_unit(body->quat);
}

static bool hull_valid(const zwc_hull *hull)
{
    vec3 inertia = hull->inertia_kg_m2;
    return hull->count && hull->count <= SIZE_MAX / sizeof(*hull->stations) &&
           zcontract_si_finite_mass(hull->mass_kg) &&
           zwc_finite(hull->center_of_mass_local) &&
           zwc_positive(inertia.x) && zwc_positive(inertia.y) && zwc_positive(inertia.z);
}

static bool water_valid(const zwc_water *water)
{
    return water && water->sample && zwc_positive(water->density_kg_m3) &&
           zwc_positive(water->gravity_m_s2);
}

enum zcontract_err zwc_validate(const zwc_hull *hull, const zwc_water *water,
                                const zwc_body *body, const double *previous,
                                double *scratch, size_t capacity, zwc_result *result)
{
    if (!hull || !hull->stations || !body ||
        !previous || !scratch || !result || previous == scratch)
        return ZCONTRACT_INVALID_ARG;
    if (!hull_valid(hull) || !zwc_body_valid(body) || !water_valid(water))
        return ZCONTRACT_INVALID_ARG;
    if (capacity < hull->count)
        return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < hull->count; ++i)
        if (!station_valid(&hull->stations[i], previous[i]))
            return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

/* The spherical cap fraction uses signed distance to the local wave plane. */
static bool sample_contact(const zwc_hull *hull, const zwc_water *water,
                           const zwc_body *body, const zwc_station *s, contact *c)
{
    vec3 local = {s->pos_local[0], s->pos_local[1], s->pos_local[2]};
    c->arm = zwc_rotate(body->quat, zwc_add(local, zwc_scale(hull->center_of_mass_local, -1)));
    c->position = zwc_add(body->pos, c->arm);
    if (!zwc_finite(c->position))
        return false;
    zwc_surface surface = {NAN, {NAN, NAN, NAN}, {NAN, NAN, NAN}};
    if (!water->sample(c->position.x, c->position.z, body->time_s, &surface, water->ctx))
        return false;
    double length = zwc_length(surface.normal);
    if (!zwc_positive(length) || !(surface.normal.y > 0) ||
        !isfinite(surface.elevation_m) || !zwc_finite(surface.velocity_m_s))
        return false;
    c->normal = (vec3){surface.normal.x / length, surface.normal.y / length,
                       surface.normal.z / length};
    c->depth = (surface.elevation_m - c->position.y) * c->normal.y;
    c->rel = zwc_add(zwc_add(body->velocity, zwc_cross(body->omega, c->arm)),
                     zwc_scale(surface.velocity_m_s, -1));
    double u = fmin(1, fmax(0, 0.5 + 0.5 * (c->depth / s->radius_m)));
    c->fraction = u * u * (3 - 2*u);
    return isfinite(c->depth) && zwc_finite(c->rel);
}

static double resistance(double speed, double viscous_speed)
{
    return speed * (fabs(speed) + viscous_speed);
}

static vec3 drag(const zwc_station *s, const zwc_water *water, const contact_axes *axes,
                 const contact *c)
{
    double scale = -0.5 * water->density_kg_m3 * (s->area_m2 * c->fraction) * s->drag_coeff;
    double viscous = sqrt(water->gravity_m_s2) * sqrt(s->radius_m);
    vec3 longitudinal = zwc_scale(axes->forward, resistance(zwc_dot(c->rel, axes->forward), viscous));
    vec3 transverse = zwc_scale(axes->side, 3 * resistance(zwc_dot(c->rel, axes->side), viscous));
    vec3 vertical = zwc_scale(axes->up, 2 * resistance(zwc_dot(c->rel, axes->up), 3 * viscous));
    return zwc_scale(zwc_add(zwc_add(longitudinal, transverse), vertical), scale);
}

static vec3 planing(const zwc_station *s, const zwc_water *water, const contact_axes *axes,
                   const contact *c)
{
    double normal_speed = zwc_dot(c->rel, c->normal);
    vec3 tangent = zwc_add(c->rel, zwc_scale(c->normal, -normal_speed));
    double speed = zwc_dot(tangent, axes->forward);
    double onset = sqrt(water->gravity_m_s2) * sqrt(2 * s->radius_m);
    if (speed <= onset)
        return (vec3){0};
    /* Lift is perpendicular to the relative flow. Froude onset is based
     * on station diameter and fades in continuously above one. */
    double length = zwc_length(c->rel);
    vec3 direction = zwc_add(c->normal, zwc_scale(c->rel, -(normal_speed / length) / length));
    double pressure_coefficient = s->pos_local[2] <= axes->bow_z ? 2.5 : 1.25;
    double wet = c->fraction * (1 - c->fraction);
    double load = 0.5 * water->density_kg_m3 * s->area_m2 *
                  pressure_coefficient * wet * speed * (speed - onset);
    return zwc_scale(direction, load);
}

static double inverse_effective_mass(const zwc_hull *hull, const zwc_body *body,
                                     vec3 arm, vec3 direction)
{
    vec3 axis = zwc_rotate(zwc_inverse(body->quat), zwc_cross(arm, direction));
    vec3 inertia = hull->inertia_kg_m2;
    return 1 / hull->mass_kg + axis.x * (axis.x / inertia.x) +
           axis.y * (axis.y / inertia.y) + axis.z * (axis.z / inertia.z);
}

static vec3 limit_drag(const zwc_hull *hull, const zwc_body *body, const zwc_station *s,
                      const contact_axes *axes, const contact *c, vec3 force)
{
    double magnitude = zwc_length(force);
    if (axes->dt == 0 || magnitude == 0 || !isfinite(magnitude))
        return force;
    vec3 direction = {force.x / magnitude, force.y / magnitude, force.z / magnitude};
    double inverse_mass = inverse_effective_mass(hull, body, c->arm, direction);
    double stopping = fmax(0, -zwc_dot(c->rel, direction)) / inverse_mass;
    /* Area weights bound the combined kinetic-energy change for simultaneous
     * impulses. Reserve part of each station's budget for an entry impulse. */
    double limit = 0.75 * (s->area_m2 / axes->total_area) * stopping / axes->dt;
    return magnitude > limit ? zwc_scale(direction, limit) : force;
}

static void entry_impulse(const zwc_hull *hull, const zwc_water *water, const zwc_body *body,
                          const zwc_station *s, const contact *c, const contact_axes *axes,
                          zwc_result *result)
{
    double speed = -zwc_dot(c->rel, c->normal);
    if (!(speed > 0) || s->slam_coeff == 0 || s->area_m2 == 0)
        return;

    /* Bound each impulse by its share of the effective stopping impulse.
     * Area shares sum to at most one across simultaneously entering stations. */
    double inverse_mass = inverse_effective_mass(hull, body, c->arm, c->normal);
    /* The entrained layer uses station area so the impulse survives refinement
     * even when the first sampled wet cap is very small. */
    double added_mass = water->density_kg_m3 * s->radius_m * s->area_m2 * s->slam_coeff;
    double share = s->area_m2 / axes->total_area;
    vec3 impulse = zwc_scale(c->normal, speed * fmin(added_mass, 0.75 * share / inverse_mass));
    result->slam_ns = zwc_add(result->slam_ns, impulse);
    result->slam_angular_nms = zwc_add(result->slam_angular_nms, zwc_cross(c->arm, impulse));
    if (s->pos_local[2] <= axes->bow_z && speed > result->wake.bow_spray_m_s) {
        result->wake.bow_spray_m_s = speed;
        result->wake.spray_origin = c->position;
    }
}

static void stern_wake(const zwc_water *water, const zwc_station *s, const contact *c,
                       contact_axes *axes, zwc_wake *wake)
{
    vec3 direction = {-c->rel.x, 0, -c->rel.z};
    double speed = zwc_length(direction);
    double draft = fmax(0, c->depth + s->radius_m);
    if (s->pos_local[2] < fmax(axes->stern_z, axes->aft_z) || speed <= 0 || draft <= 0)
        return;
    if (s->pos_local[2] == axes->stern_z && draft <= wake->draft_m)
        return;
    axes->stern_z = s->pos_local[2];
    wake->stern = c->position;
    wake->direction = (vec3){direction.x / speed, 0, direction.z / speed};
    wake->speed_m_s = speed;
    wake->draft_m = draft;
    wake->width_m = speed * sqrt(draft / water->gravity_m_s2);
    wake->foam = fmin(1, wake->width_m / (2 * s->radius_m));
    wake->half_angle_rad = ZWC_KELVIN_HALF_ANGLE_RAD;
}

static void accumulate(const zwc_hull *hull, const zwc_water *water, const zwc_body *body,
                       const zwc_station *s, const contact *c, double previous,
                       contact_axes *axes, zwc_result *result)
{
    double volume = s->volume_m3 * c->fraction;
    double buoyancy = water->density_kg_m3 * volume * water->gravity_m_s2;
    vec3 lift = planing(s, water, axes, c);
    vec3 resistance_force = limit_drag(hull, body, s, axes, c, drag(s, water, axes, c));
    vec3 force = zwc_add(zwc_add((vec3){0, buoyancy, 0}, lift), resistance_force);
    result->water_load.force_n = zwc_add(result->water_load.force_n, force);
    result->water_load.torque_nm = zwc_add(result->water_load.torque_nm, zwc_cross(c->arm, force));
    result->displacement_m3 += volume;
    result->buoyancy_n += buoyancy;
    result->planing_lift_n += lift.y;
    if (previous == 0)
        entry_impulse(hull, water, body, s, c, axes, result);
    stern_wake(water, s, c, axes, &result->wake);
}

static bool result_finite(const zwc_result *r)
{
    return zwc_finite(r->water_load.force_n) && zwc_finite(r->water_load.torque_nm) &&
           zwc_finite(r->slam_ns) && zwc_finite(r->slam_angular_nms) &&
           isfinite(r->buoyancy_n) && isfinite(r->planing_lift_n) &&
           isfinite(r->displacement_m3) && isfinite(r->wake.speed_m_s) &&
           isfinite(r->wake.draft_m) && isfinite(r->wake.width_m);
}

enum zcontract_err zwc_evaluate(const zwc_hull *hull, const zwc_water *water,
                                const zwc_body *body, const double *previous,
                                double *submerged, double dt, zwc_result *out)
{
    contact_axes axes = {
        .forward = zwc_rotate(body->quat, (vec3){0, 0, -1}),
        .side = zwc_rotate(body->quat, (vec3){1, 0, 0}),
        .up = zwc_rotate(body->quat, (vec3){0, 1, 0}),
        .stern_z = -INFINITY, .bow_z = INFINITY, .aft_z = -INFINITY, .dt = dt
    };
    /* Total nominal area gives a conservative simultaneous entry cap. */
    for (size_t i = 0; i < hull->count; ++i) {
        axes.total_area += hull->stations[i].area_m2;
        axes.bow_z = fmin(axes.bow_z, hull->stations[i].pos_local[2]);
        axes.aft_z = fmax(axes.aft_z, hull->stations[i].pos_local[2]);
    }
    if (!isfinite(axes.total_area))
        return ZCONTRACT_OVERFLOW;
    axes.bow_z = 0.5 * axes.bow_z + 0.5 * hull->center_of_mass_local.z;
    axes.aft_z = 0.5 * axes.aft_z + 0.5 * hull->center_of_mass_local.z;
    *out = (zwc_result){0};
    for (size_t i = 0; i < hull->count; ++i) {
        const zwc_station *s = &hull->stations[i];
        contact c;
        if (!sample_contact(hull, water, body, s, &c))
            return ZCONTRACT_CORRUPT;
        double prior = previous[i];
        submerged[i] = c.fraction;
        if (c.fraction > 0)
            accumulate(hull, water, body, s, &c, prior, &axes, out);
    }
    return result_finite(out) ? ZCONTRACT_OK : ZCONTRACT_OVERFLOW;
}

enum zcontract_err zwc_solve(const zwc_hull *hull, const zwc_water *water,
                            const zwc_body *body, const double *previous,
                            double *submerged, double *scratch, size_t scratch_count,
                            zwc_result *result)
{
    if (!submerged || submerged == scratch || submerged == previous)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zwc_validate(hull, water, body, previous, scratch, scratch_count, result);
    if (err != ZCONTRACT_OK)
        return err;

    zwc_result next;
    err = zwc_evaluate(hull, water, body, previous, scratch, 0, &next);
    if (err == ZCONTRACT_OK) {
        memcpy(submerged, scratch, hull->count * sizeof(*submerged));
        *result = next;
    }
    return err;
}

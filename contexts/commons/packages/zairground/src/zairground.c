/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool buffers(const struct zairground_config *c, const struct zairground_controls *u,
                    const struct zairground_runway *r, zp_station *scratch, size_t capacity,
                    const struct zairground_state *s)
{
    if (!c || !u || !r || !s) return false;
    if (!zag_separate(s, sizeof *s, c, sizeof *c) ||
        !zag_separate(s, sizeof *s, u, sizeof *u) ||
        !zag_separate(s, sizeof *s, r, sizeof *r)) return false;
    if (c->layout == ZAG_SKIDS) return true;
    if (!scratch || capacity < c->propeller.count || capacity > SIZE_MAX / sizeof *scratch)
        return false;
    size_t bytes = capacity * sizeof *scratch;
    return zag_separate(scratch, bytes, c, sizeof *c) &&
           zag_separate(scratch, bytes, u, sizeof *u) &&
           zag_separate(scratch, bytes, r, sizeof *r) &&
           zag_separate(scratch, bytes, s, sizeof *s);
}

static void advance_rotation(struct zair_state *s, zag_vec inertia, zag_vec world_up,
                             zag_vec torque, double dt, bool hold)
{
    zag_vec w = s->omega_rad_s;
    zag_vec momentum = {inertia.x * w.x, inertia.y * w.y, inertia.z * w.z};
    zag_vec net = zag_add(torque, zag_scale(zag_cross(w, momentum), -1));
    w = zag_add(w, (zag_vec){dt * net.x / inertia.x, dt * net.y / inertia.y, dt * net.z / inertia.z});
    if (hold) w = zag_add(w, zag_scale(world_up, -zag_dot(w, world_up)));
    s->omega_rad_s = w;

    zag_quat q = s->ori;
    zag_vec u = {q.x, q.y, q.z};
    double scalar = q.w - .5 * dt * zag_dot(u, w);
    zag_vec vector = zag_add(u, zag_scale(zag_add(zag_scale(w, q.w), zag_cross(u, w)), .5 * dt));
    double norm = sqrt(scalar * scalar + zag_dot(vector, vector));
    s->ori = (zag_quat){scalar / norm, vector.x / norm, vector.y / norm, vector.z / norm};
}

static bool static_grip(const struct zairground_config *c, const struct zairground_controls *u,
                        const struct zairground_runway *r, const struct zairground_state *s,
                        const struct zag_load *load, zag_vec up)
{
    zag_vec v = s->aircraft.vel_mps;
    if (s->wow_count != ZAIRGROUND_STRUTS || hypot(v.x, v.y) > .075 ||
        fabs(zag_dot(s->aircraft.omega_rad_s, up)) > .10) return false;

    bool skid = c->layout == ZAG_SKIDS;
    double grip = 0, yaw_grip = 0;
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i) {
        const struct zairground_strut *g = &c->gear[i];
        double pedal = u->parking_brake ? 1 : (i == 1 ? u->left_brake : (i == 2 ? u->right_brake : 0));
        struct zchassis_force tire;
        if (!zchassis_tire_force(.17, 0, s->gear[i].normal_n, r->surface, &tire)) return false;
        double available = skid ? .65 * tire.fx : fmin(tire.fx, pedal * g->brake_nm / g->radius_m);
        zag_vec arm = zag_rotate(s->aircraft.ori, g->point_m);
        grip += available;
        yaw_grip += available * hypot(arm.x, arm.y);
    }
    if (grip <= 0 || yaw_grip <= 0) return false;
    return hypot(load->force.x, load->force.y) / grip
         + fabs(zag_dot(load->moment, up)) / yaw_grip <= 1;
}

static void advance(const struct zairground_config *c, struct zairground_state *s,
                    const struct zag_load *load, zag_vec up, bool hold, double dt)
{
    const struct zair_params *p = &c->aircraft;
    struct zair_state *a = &s->aircraft;
    zag_vec acceleration = zag_scale(load->force, 1 / zag_mass(c, s));
    acceleration.z -= ZAG_G;
    a->vel_mps = zag_add(a->vel_mps, zag_scale(acceleration, dt));
    if (hold) {
        a->vel_mps.x = 0;
        a->vel_mps.y = 0;
    }
    a->pos_m = zag_add(a->pos_m, zag_scale(a->vel_mps, dt));
    advance_rotation(a, (zag_vec){p->ixx_kgm2, p->iyy_kgm2, p->izz_kgm2}, up, load->moment, dt, hold);
    a->sim_time_s += dt;
}

static enum zairground_phase flying_phase(const struct zairground_config *c,
                                          const struct zairground_controls *u,
                                          const struct zairground_runway *r,
                                          const struct zairground_state *s)
{
    bool flare = s->aircraft.pos_m.z - r->elevation_m <= c->flare_height_m &&
                 s->aircraft.vel_mps.z < 0 && (u->flare || s->phase == ZAG_APPROACH_FLARE);
    return flare ? ZAG_APPROACH_FLARE : ZAG_AIRBORNE;
}

static enum zairground_phase rolling_phase(const struct zairground_config *c,
                                           const struct zairground_controls *u,
                                           const struct zairground_state *s)
{
    bool rollout = s->phase == ZAG_TOUCHDOWN || s->phase == ZAG_ROLLOUT_STOP;
    if (c->layout == ZAG_SKIDS)
        return rollout && u->rotor.collective == 0 ? ZAG_ROLLOUT_STOP : ZAG_TAXI;
    if (rollout && u->flight.throttle <= .10) return ZAG_ROLLOUT_STOP;
    if (u->flight.throttle < .65) return ZAG_TAXI;
    if (s->airspeed_mps >= c->rotation_mps && (u->flight.elevator < -.04 || !s->gear[0].wow))
        return ZAG_ROTATION;
    return ZAG_TAKEOFF_ROLL;
}

static enum zairground_phase phase(const struct zairground_config *c,
                                   const struct zairground_controls *u,
                                   const struct zairground_runway *r,
                                   const struct zairground_state *s, bool hold, bool *touched)
{
    if (s->wow_count == 0) return flying_phase(c, u, r, s);
    *touched |= s->phase == ZAG_AIRBORNE || s->phase == ZAG_APPROACH_FLARE;
    if (*touched) return ZAG_TOUCHDOWN;
    if (u->parking_brake && hold && s->wow_count == ZAIRGROUND_STRUTS) return ZAG_PARKED;
    if (s->phase == ZAG_TOUCHDOWN && s->wow_count < ZAIRGROUND_STRUTS) return ZAG_TOUCHDOWN;
    return rolling_phase(c, u, s);
}

static bool substep(const struct zairground_config *c, const struct zairground_controls *u,
                    const struct zairground_runway *r, zp_station *scratch, size_t capacity,
                    struct zairground_state *s, double dt, bool *touched)
{
    struct zag_load load;
    if (!zag_aero(c, u, r, scratch, capacity, s, &load)) return false;
    if (!zag_contacts(c, u, r, s, &load)) return false;
    zag_vec up = zag_body(s->aircraft.ori, (zag_vec){0, 0, 1});
    bool hold = static_grip(c, u, r, s, &load, up);
    advance(c, s, &load, up, hold, dt);
    struct zag_load end = {0};
    if (!zag_contacts(c, u, r, s, &end)) return false;
    s->phase = phase(c, u, r, s, hold, touched);
    return zag_state(s);
}

static unsigned subdivisions(const struct zairground_config *c, double mass, double dt)
{
    const struct zair_params *p = &c->aircraft;
    double min_inertia = fmin(p->ixx_kgm2, fmin(p->iyy_kgm2, p->izz_kgm2));
    double damping = 0, stiffness = 0;
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i) {
        const struct zairground_strut *g = &c->gear[i];
        double inverse_mass = 1 / mass + zag_dot(g->point_m, g->point_m) / min_inertia;
        damping += 3 * fmax(g->compression_ns_m, g->rebound_ns_m) * inverse_mass;
        stiffness += (4 * g->spring_n_m + 3 * g->bump_n_m) * inverse_mass;
    }
    double hz = fmax(240, fmax(damping / .8, 2 * sqrt(stiffness)));
    double steps = ceil(dt * hz);
    return steps <= 64 ? (unsigned)steps : 0;
}

bool zairground_step(const struct zairground_config *c, const struct zairground_controls *u,
                     const struct zairground_runway *r, double dt, zp_station *scratch,
                     size_t capacity, struct zairground_state *state)
{
    if (!buffers(c, u, r, scratch, capacity, state) || !zag_config(c) || !zag_runway(r) ||
        !zag_controls(u) || !zag_state(state) || !(dt > 0 && dt <= 1.0/30)) return false;

    struct zairground_state next = *state;
    unsigned steps = subdivisions(c, zag_mass(c, state), dt);
    if (!steps) return false;
    bool touched = false;
    for (unsigned i = 0; i < steps; ++i)
        if (!substep(c, u, r, scratch, capacity, &next, dt / steps, &touched)) return false;
    *state = next;
    return true;
}

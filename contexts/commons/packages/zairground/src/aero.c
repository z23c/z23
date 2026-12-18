/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include "zaerowing/zaerowing.h"

struct air_sample {
    zag_vec velocity;
    double density, sound, height;
};

static zag_vec controls_moment(const struct zair_params *p, const struct zair_controls *u,
                                zag_vec omega, double alpha, double beta,
                                double speed, double pressure_area)
{
    double denom = 2 * fmax(speed, 0.5);
    double roll = p->cl_da * u->aileron + p->cl_p * omega.x * p->wing_span_m / denom;
    double pitch = p->cm0 + p->cm_alpha * alpha + p->cm_de * u->elevator
                 - p->cm_q * omega.y * p->mean_chord_m / denom;
    double yaw = p->cn_beta * beta - p->cn_dr * u->rudder
               + p->cn_r * omega.z * p->wing_span_m / denom;
    return zag_scale((zag_vec){p->wing_span_m * roll, -p->mean_chord_m * pitch,
                               p->wing_span_m * yaw}, pressure_area);
}

static bool wing(const struct zair_params *p, const struct zair_controls *u,
                 const struct air_sample *a, struct zairground_state *s, struct zag_load *l)
{
    double aspect = p->wing_span_m * p->wing_span_m / p->wing_area_m2;
    double slope = 2 * ZAG_PI * aspect / (aspect + 2);
    zaerowing_strip section = {
        .area = p->wing_area_m2, .chord = p->mean_chord_m, .span = p->wing_span_m,
        .incidence = p->cl0 / slope,
        .foil = {aspect, zag_clamp(1 / (ZAG_PI * aspect * p->induced_k), .01, 1),
                 p->cd0, p->cm0, p->alpha_stall_rad, .18}
    };
    zag_vec v = a->velocity;
    double planar = hypot(v.x, v.z);
    double alpha = atan2(-v.z, v.x);
    double beta = atan2(v.y, planar);
    double h = a->height / section.span;
    double mach = planar / a->sound;
    zaerowing_polar near, far;
    if (!zaerowing_section(&section.foil, alpha, -section.incidence, mach, h, &near) ||
        !zaerowing_section(&section.foil, alpha, -section.incidence, mach, 1e6, &far))
        return false;

    double lift_scale = 1 + .25 * fmax(0, far.induced - near.induced) / fmax(1e-12, far.induced);
    double cl = zag_clamp(near.cl, -p->cl_max, p->cl_max);
    double q = .5 * a->density * planar * planar * section.area;
    s->free_air_lift_n = q * cl;
    s->lift_n = s->free_air_lift_n * lift_scale;
    s->induced_drag_n = q * near.induced * lift_scale * lift_scale;
    double drag = q * (near.cd - near.induced) + s->induced_drag_n;
    double lateral_q = .5 * a->density * s->airspeed_mps * s->airspeed_mps * section.area;
    l->force = (zag_vec){sin(alpha)*s->lift_n - cos(alpha)*drag,
                         -lateral_q * p->cn_beta * beta,
                         cos(alpha)*s->lift_n + sin(alpha)*drag};
    l->moment = controls_moment(p, u, s->aircraft.omega_rad_s, alpha, beta,
                                s->airspeed_mps, lateral_q);
    return true;
}

static bool propeller(const struct zairground_config *c, double throttle,
                       const struct air_sample *a, zp_station *scratch, size_t capacity,
                       struct zairground_state *s, struct zag_load *l)
{
    zag_vec v = a->velocity;
    /* The solver models the powered forward-flow branch. Blend tail winds
       and reverse taxi into static axial inflow with their cross flow intact. */
    double x = fmax(v.x, 0.01);
    zp_flight f = {
        .density = a->density, .speed = hypot(hypot(x, v.z), v.y),
        .alpha = atan2(-v.z, x), .sideslip = atan2(-v.y, hypot(x, v.z)),
        .rpm = throttle > 0 ? c->propeller_rpm : 0,
        .collective = c->propeller_collective_rad,
        .pitch_rate = -s->aircraft.omega_rad_s.y, .yaw_rate = -s->aircraft.omega_rad_s.z
    };
    zp_result out;
    if (!zp_solve(&c->propeller, &f, scratch, capacity, &out)) return false;
    s->thrust_n = throttle * out.thrust;
    s->shaft_torque_nm = throttle * out.torque;
    s->advance_ratio = out.advance;
    l->force.x += s->thrust_n;
    l->moment = zag_add(l->moment, zag_scale((zag_vec){-out.torque,
                            -out.pitch - out.gyro_pitch, -out.yaw - out.gyro_yaw}, throttle));
    return true;
}

static bool rotor(const struct zairground_config *c, const struct zairground_controls *u,
                  const struct air_sample *a, struct zairground_state *s, struct zag_load *l)
{
    zrot_model model = c->rotor;
    model.rho = a->density;
    zag_vec v = a->velocity;
    zag_quat q = s->aircraft.ori;
    zag_vec rel = zag_rotate(q, v);
    zrot_flow flow;
    if (!zrot_inflow(&model, 0, hypot(rel.x, rel.y), rel.z, a->height, &flow)) return false;
    s->rotor_ground_factor = flow.ground_factor;
    if (u->rotor.collective == 0) {
        l->force = zag_scale(v, -.5 * a->density * model.drag_area * s->airspeed_mps);
        return true;
    }

    zag_vec omega = s->aircraft.omega_rad_s;
    zrot_state rs = {
        .pos = {0, 0, a->height}, .vel = {rel.x, rel.y, rel.z},
        .quat = {q.w, q.x, q.y, q.z}, .omega = {omega.x, omega.y, omega.z}
    };
    zrot_load out;
    if (!zrot_forces(&model, &rs, &u->rotor, &out)) return false;
    s->rotor_ground_factor = out.flow.ground_factor;
    s->thrust_n = out.thrust;
    s->shaft_torque_nm = out.torque;
    s->lift_n = out.thrust * cos(u->rotor.cyclic_pitch) * cos(u->rotor.cyclic_roll);
    s->free_air_lift_n = s->lift_n / out.flow.ground_factor;
    l->force = (zag_vec){out.force[0], out.force[1], out.force[2]};
    l->moment = (zag_vec){out.moment[0], out.moment[1], out.moment[2]};
    return true;
}

bool zag_aero(const struct zairground_config *c, const struct zairground_controls *u,
              const struct zairground_runway *r, zp_station *scratch, size_t capacity,
              struct zairground_state *s, struct zag_load *load)
{
    struct air_sample a = {
        .velocity = zag_body(s->aircraft.ori, zag_add(s->aircraft.vel_mps, zag_scale(r->wind_mps, -1))),
        .height = fmax(0, s->aircraft.pos_m.z - r->elevation_m)
    };
    double temp;
    if (!zair_isa_density(s->aircraft.pos_m.z, &a.density, &temp)) return false;
    a.sound = sqrt(1.4 * 287.05287 * temp);
    s->airspeed_mps = sqrt(zag_dot(a.velocity, a.velocity));
    s->lift_n = s->free_air_lift_n = s->induced_drag_n = 0;
    s->thrust_n = s->shaft_torque_nm = s->advance_ratio = 0;
    s->rotor_ground_factor = 1;

    struct zag_load body = {0};
    bool ok;
    if (c->layout == ZAG_SKIDS)
        ok = rotor(c, u, &a, s, &body);
    else
        ok = wing(&c->aircraft, &u->flight, &a, s, &body) &&
             propeller(c, u->flight.throttle, &a, scratch, capacity, s, &body);
    if (!ok) return false;
    load->force = zag_rotate(s->aircraft.ori, body.force);
    load->moment = body.moment;
    return true;
}

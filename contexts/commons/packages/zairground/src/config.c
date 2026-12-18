/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static const double max_spring_n_m_per_kg = 3000;

struct zairground_config zairground_reference(enum zairground_layout layout)
{
    if ((unsigned)layout > ZAG_SKIDS) return (struct zairground_config){0};
    struct zairground_config c = {
        .layout = layout, .propeller = {0.18, 1.05, 0.17, 2.05, 0.12, 2, 7},
        .propeller_rpm = 2500, .steer_rad = 0.55, .steer_fade_mps = 9,
        .rotation_mps = 35, .flare_height_m = 5
    };
    zair_default_trainer(&c.aircraft);
    c.rotor = zrot_reference();
    double auxiliary = 1.7, main = -0.55;
    if (layout == ZAG_TAILDRAGGER) {
        auxiliary = -2.5;
        main = 0.35;
    }
    if (layout == ZAG_SKIDS) {
        c.aircraft.dry_mass_kg = c.rotor.mass;
        c.aircraft.ixx_kgm2 = c.rotor.inertia[0];
        c.aircraft.iyy_kgm2 = c.rotor.inertia[1];
        c.aircraft.izz_kgm2 = c.rotor.inertia[2];
    }
    double fraction = -main / (auxiliary - main);
    double static_deflection_m = 0.095;
    double spring_per_kg = ZAG_G / static_deflection_m;
    double natural_frequency_rad_s = sqrt(spring_per_kg);
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i) {
        double load = i == 0 ? fraction : (1 - fraction) / 2;
        c.gear[i] = (struct zairground_strut){
            .point_m = {i == 0 ? auxiliary : main, i == 0 ? 0 : (i == 1 ? 1.25 : -1.25),
                        layout == ZAG_TAILDRAGGER && i == 0 ? -.78 : -1},
            .spring_n_m = load * c.aircraft.dry_mass_kg * ZAG_G / static_deflection_m,
            .compression_ns_m = 1.15 * c.aircraft.dry_mass_kg * load * natural_frequency_rad_s,
            .rebound_ns_m = 1.35 * c.aircraft.dry_mass_kg * load * natural_frequency_rad_s,
            .travel_m = 0.27, .bump_n_m = 180000, .radius_m = 0.29,
            .brake_nm = i == 0 ? 0 : 1700
        };
    }
    return c;
}

static bool strut(const struct zairground_strut *g, double mass)
{
    /* Critical damping at the stiffness ceiling using the full aircraft mass. */
    double max_damping_ns_m = 2 * mass * sqrt(max_spring_n_m_per_kg);
    return zag_vector(g->point_m, 30) && g->point_m.z < -0.02 &&
           zag_range(g->travel_m, 0.02, -g->point_m.z) &&
           zag_range(g->spring_n_m / mass, 1, max_spring_n_m_per_kg) &&
           zag_range(g->compression_ns_m, 0, max_damping_ns_m) &&
           zag_range(g->rebound_ns_m, 0, max_damping_ns_m) &&
           zag_range(g->bump_n_m / mass, 1, 4000) &&
           zag_range(g->radius_m, 0.02, 3) && zag_range(g->brake_nm, 0, 1e6);
}

static bool footprint(const struct zairground_config *c)
{
    zag_vec a = c->gear[0].point_m, b = c->gear[1].point_m, d = c->gear[2].point_m;
    double sign = c->layout == ZAG_TAILDRAGGER ? -1 : 1;
    if (a.x * sign <= 0 || b.x * sign >= 0 || d.x * sign >= 0 ||
        b.y <= 0 || d.y >= 0) return false;
    return sign * zag_cross(a, b).z > 0.001 && sign * zag_cross(b, d).z > 0.001 &&
           sign * zag_cross(d, a).z > 0.001;
}

static bool propeller_config(const struct zairground_config *c)
{
    const zp_rotor *r = &c->propeller;
    if (r->count < 3 || r->count > 65536 || r->blades < 1 || r->blades > 64 ||
        !zag_range(r->hub, 1e-5, 100) || !zag_range(r->radius, r->hub, 100) ||
        r->radius == r->hub || !(r->chord > 0 && r->chord <= r->radius) ||
        !zag_range(r->pitch_length, 0, 1000) || !zag_range(r->inertia, 0, 1e9))
        return false;
    double tip_pitch = c->propeller_collective_rad + atan2(r->pitch_length, 2 * ZAG_PI * r->radius);
    return zag_range(c->propeller_rpm, 1e-6, 1e6) && tip_pitch > 0 &&
           fabs(c->propeller_collective_rad) <= ZAG_PI / 2;
}

static bool airplane(const struct zairground_config *c)
{
    const struct zair_params *p = &c->aircraft;
    const double rates[] = {p->cm_alpha, p->cm_q, p->cm_de,
                             p->cl_da, p->cl_p, p->cn_dr, p->cn_r, p->cn_beta};
    for (size_t i = 0; i < sizeof rates / sizeof *rates; ++i)
        if (fabs(rates[i]) > 100 || !isfinite(rates[i])) return false;
    if (!zag_range(p->wing_area_m2, 0.1, 1e4) || !zag_range(p->wing_span_m, 0.1, 100))
        return false;
    double aspect = p->wing_span_m * p->wing_span_m / p->wing_area_m2;
    double slope = 2 * ZAG_PI * aspect / (aspect + 2);
    return zag_range(aspect, 0.01, 1000) && zag_range(p->mean_chord_m, 0.05, 50) &&
           zag_range(p->cd0, 0, 2) && zag_range(p->induced_k, 1e-6, 10) &&
           zag_range(p->alpha_stall_rad, 0.01, 1) && fabs(p->cm0) <= 2 &&
           fabs(p->cl0) <= 2 && fabs(p->cl0 / slope) <= ZAG_PI &&
           zag_range(p->cl_max, 0.1, 4) && propeller_config(c);
}

bool zag_config(const struct zairground_config *c)
{
    if (!c || (unsigned)c->layout > ZAG_SKIDS) return false;
    const struct zair_params *p = &c->aircraft;
    double m = p->dry_mass_kg;
    if (!zag_range(m, 10, 50000) || !zag_range(p->ixx_kgm2 / m, .05, 1000) ||
        !zag_range(p->iyy_kgm2 / m, .05, 1000) || !zag_range(p->izz_kgm2 / m, .05, 1000) ||
        !zag_range(c->steer_rad, 0, 1.2) || !zag_range(c->steer_fade_mps, 0.5, 500) ||
        !zag_range(c->rotation_mps, 1, 150) || !zag_range(c->flare_height_m, 0.1, 100))
        return false;
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i)
        if (!strut(&c->gear[i], m)) return false;
    if (!footprint(c)) return false;
    if (c->layout != ZAG_SKIDS) return airplane(c);
    zrot_flow flow;
    return zrot_inflow(&c->rotor, 0, 0, 0, 0, &flow);
}

bool zag_runway(const struct zairground_runway *r)
{
    return r && zag_range(r->elevation_m, 0, 18000) &&
           (unsigned)r->surface <= ZC_ICE && zag_vector(r->wind_mps, 150);
}

bool zag_controls(const struct zairground_controls *u)
{
    if (!u || !zag_range(u->flight.throttle, 0, 1) ||
        !zag_range(u->left_brake, 0, 1) || !zag_range(u->right_brake, 0, 1)) return false;
    return fabs(u->steer) <= 1 && fabs(u->flight.elevator) <= 1 &&
           fabs(u->flight.aileron) <= 1 && fabs(u->flight.rudder) <= 1 &&
           zag_range(u->rotor.collective, 0, 0.5) && fabs(u->rotor.cyclic_pitch) <= 0.5 &&
           fabs(u->rotor.cyclic_roll) <= 0.5 && fabs(u->rotor.pedal) <= 1;
}

static bool flight_state(const struct zair_state *s)
{
    zag_quat q = s->ori;
    double norm = q.w*q.w + q.x*q.x + q.y*q.y + q.z*q.z;
    return zag_vector(s->pos_m, 1e8) && zag_range(s->pos_m.z, 0, 20000) &&
           zag_vector(s->vel_mps, 500) && zag_vector(s->omega_rad_s, 100) &&
           fabs(norm - 1) <= 1e-9 && zag_range(s->fuel_kg, 0, 1e5) &&
           zag_range(s->sim_time_s, 0, 1e12);
}

static bool contacts_valid(const struct zairground_state *s)
{
    unsigned count = 0;
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i) {
        const struct zairground_contact *g = &s->gear[i];
        if (!zag_range(g->normal_n, 0, 2e6) || !zag_range(g->peak_normal_n, g->normal_n, 2e6) ||
            !zag_range(g->compression_m, 0, 60) || !zag_range(g->touchdown_sink_mps, 0, 7000) ||
            !isfinite(g->brake_torque_nm) || g->wow != (g->normal_n > 0)) return false;
        count += g->wow;
    }
    return count == s->wow_count;
}

bool zag_state(const struct zairground_state *s)
{
    if (!s || (unsigned)s->phase > ZAG_ROLLOUT_STOP || !flight_state(&s->aircraft) ||
        !contacts_valid(s)) return false;
    return isfinite(s->airspeed_mps) && isfinite(s->lift_n) && isfinite(s->free_air_lift_n) &&
           isfinite(s->induced_drag_n) && isfinite(s->thrust_n) &&
           isfinite(s->shaft_torque_nm) && isfinite(s->advance_ratio) &&
           isfinite(s->steer_rad) && isfinite(s->rotor_ground_factor);
}

bool zag_separate(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y ? y - x >= n : x - y >= m;
}

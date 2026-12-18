/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

double zag_spring(const struct zairground_strut *g, double stroke)
{
    double travel = g->travel_m;
    double elastic = fmin(travel, stroke);
    double stop = fmax(0, stroke - travel);
    double compression = elastic / travel;
    return g->spring_n_m * (elastic * (1 + compression * compression) + 4 * stop)
         + g->bump_n_m * stop * (1 + stop / travel);
}

static double normal_force(const struct zairground_strut *g, double stroke, double sink)
{
    double rate = sink >= 0 ? g->compression_ns_m : g->rebound_ns_m;
    double engagement = fmin(1, stroke / .008);
    double damper = rate * sink * (1 + fmin(2, stroke / g->travel_m)) * engagement;
    return fmax(0, zag_spring(g, stroke) + damper);
}

static double braking(const struct zairground_controls *u, unsigned i)
{
    if (u->parking_brake) return 1;
    if (i == 0) return 0;
    return i == 1 ? u->left_brake : u->right_brake;
}

static bool friction(const struct zairground_runway *r, zag_vec direction, zag_vec v,
                     double normal, double brake_force, bool skid, zag_vec *force,
                     double *applied_brake)
{
    zag_vec side = {-direction.y, direction.x, 0};
    double forward = zag_dot(v, direction);
    double lateral = zag_dot(v, side);
    double alpha = atan2(-lateral, fmax(.55, fabs(forward)));
    struct zchassis_force limit, tire;
    if (!zchassis_tire_force(.17, 0, normal, r->surface, &limit) ||
        !zchassis_tire_force(0, alpha, normal, r->surface, &tire)) return false;

    static const double rolling[] = {.018, .021, .043, .012};
    double demand = rolling[r->surface] * normal + brake_force;
    if (skid) demand = .65 * limit.fx;
    double fx = -fmin(demand, limit.fx) * zag_clamp(forward / .65, -1, 1);
    double combined = hypot(fx, tire.fy);
    double scale = combined > limit.fx ? limit.fx / combined : 1;
    *applied_brake = skid ? 0 : fabs(fx) * scale * (brake_force / demand);
    *force = zag_add(zag_scale(direction, fx * scale), zag_scale(side, tire.fy * scale));
    force->z = normal;
    return true;
}

static zag_vec heading(zag_quat q, double steer)
{
    zag_vec f = zag_rotate(q, (zag_vec){1, 0, 0});
    double angle = atan2(f.y, f.x) + steer;
    return (zag_vec){cos(angle), sin(angle), 0};
}

static bool contact(const struct zairground_config *c, const struct zairground_controls *u,
                    const struct zairground_runway *r, unsigned i, struct zairground_state *s,
                    struct zag_load *load)
{
    const struct zairground_strut *strut = &c->gear[i];
    struct zairground_contact *g = &s->gear[i];
    const struct zair_state *a = &s->aircraft;
    zag_vec arm = zag_rotate(a->ori, strut->point_m);
    zag_vec vel = zag_add(a->vel_mps, zag_rotate(a->ori, zag_cross(a->omega_rad_s, strut->point_m)));
    double stroke = fmax(0, (r->elevation_m - a->pos_m.z) - arm.z);
    if (stroke > 2 * strut->travel_m) return false;
    double normal = stroke > 0 ? normal_force(strut, stroke, -vel.z) : 0;
    bool wow = normal > 0;
    if (wow && !g->wow) {
        /* A damped strut may lose load during extension while still compressed.
           Keep the strike telemetry until the patch actually leaves the runway. */
        if (g->compression_m == 0) {
            g->touchdown_sink_mps = fmax(0, -vel.z);
            g->peak_normal_n = 0;
        }
    }
    g->wow = wow;
    g->normal_n = normal;
    g->compression_m = stroke;
    g->peak_normal_n = fmax(g->peak_normal_n, normal);
    g->brake_torque_nm = 0;
    if (!wow) return true;
    ++s->wow_count;

    bool skid = c->layout == ZAG_SKIDS;
    double steer = i == 0 ? s->steer_rad : 0;
    zag_vec dir = heading(a->ori, steer);
    double demand = skid ? 0 : braking(u, i) * strut->brake_nm;
    zag_vec force;
    double applied;
    if (!friction(r, dir, vel, normal, demand / strut->radius_m, skid, &force, &applied))
        return false;
    g->brake_torque_nm = applied * strut->radius_m;
    load->force = zag_add(load->force, force);
    load->moment = zag_add(load->moment, zag_body(a->ori, zag_cross(arm, force)));
    return true;
}

bool zag_contacts(const struct zairground_config *c, const struct zairground_controls *u,
                  const struct zairground_runway *r, struct zairground_state *s,
                  struct zag_load *load)
{
    zag_vec v = s->aircraft.vel_mps;
    double ratio = hypot(v.x, v.y) / c->steer_fade_mps;
    s->steer_rad = c->layout == ZAG_SKIDS ? 0 : c->steer_rad * u->steer / (1 + ratio * ratio);
    s->wow_count = 0;
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i)
        if (!contact(c, u, r, i, s, load)) return false;
    if (!s->gear[0].wow) s->steer_rad = 0;
    return true;
}

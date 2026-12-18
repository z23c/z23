/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool static_load(const struct zairground_config *c, struct zairground_state *s)
{
    zag_vec a = zag_rotate(s->aircraft.ori, c->gear[0].point_m);
    zag_vec b = zag_rotate(s->aircraft.ori, c->gear[1].point_m);
    zag_vec d = zag_rotate(s->aircraft.ori, c->gear[2].point_m);
    const double weights[] = {zag_cross(b, d).z, zag_cross(d, a).z, zag_cross(a, b).z};
    double total = weights[0] + weights[1] + weights[2];
    for (unsigned i = 0; i < ZAIRGROUND_STRUTS; ++i) {
        double normal = c->aircraft.dry_mass_kg * ZAG_G * (weights[i] / total);
        const struct zairground_strut *strut = &c->gear[i];
        if (!(normal > 0 && normal < zag_spring(strut, strut->travel_m))) return false;
        double lo = 0, hi = strut->travel_m;
        for (unsigned k = 0; k < 48; ++k) {
            double mid = (lo + hi) / 2;
            if (zag_spring(strut, mid) < normal) lo = mid;
            else hi = mid;
        }
        s->gear[i] = (struct zairground_contact){
            .wow = true, .normal_n = normal, .peak_normal_n = normal, .compression_m = (lo + hi) / 2
        };
    }
    return true;
}

static bool static_pose(const struct zairground_config *c, double elevation,
                         struct zairground_state *s)
{
    zag_vec a = c->gear[0].point_m;
    zag_vec u = zag_add(c->gear[1].point_m, zag_scale(a, -1));
    zag_vec v = zag_add(c->gear[2].point_m, zag_scale(a, -1));
    double du = s->gear[0].compression_m - s->gear[1].compression_m;
    double dv = s->gear[0].compression_m - s->gear[2].compression_m;
    zag_vec perpendicular = zag_cross(u, v);
    double det = zag_dot(perpendicular, perpendicular);
    double uv = zag_dot(u, v);
    zag_vec partial = zag_add(zag_scale(u, (du*zag_dot(v, v) - dv*uv) / det),
                               zag_scale(v, (dv*zag_dot(u, u) - du*uv) / det));
    double room = 1 - zag_dot(partial, partial);
    if (!(room > 0)) return false;
    double scale = copysign(sqrt(room / det), perpendicular.z);
    zag_vec up = zag_add(partial, zag_scale(perpendicular, scale));
    if (!(up.z > .6)) return false;

    double pitch = -.5 * asin(up.x), roll = .5 * atan2(up.y, up.z);
    s->aircraft.ori = (zag_quat){cos(pitch)*cos(roll), cos(pitch)*sin(roll),
                                 sin(pitch)*cos(roll), -sin(pitch)*sin(roll)};
    s->aircraft.pos_m.z = elevation - s->gear[0].compression_m - zag_dot(up, a);
    return true;
}

bool zairground_park(const struct zairground_config *c, const struct zairground_runway *r,
                     struct zairground_state *state)
{
    if (!state || !zag_config(c) || !zag_runway(r)) return false;
    if (!zag_separate(c, sizeof *c, state, sizeof *state) ||
        !zag_separate(r, sizeof *r, state, sizeof *state)) return false;
    struct zairground_state s = {
        .aircraft.ori.w = 1, .phase = ZAG_PARKED, .wow_count = ZAIRGROUND_STRUTS,
        .rotor_ground_factor = 1
    };
    /* Project the footprint for static load sharing and fit the loaded stance.
       Iterate until position and orientation agree with the support loads. */
    for (unsigned i = 0; i < 48; ++i) {
        zag_quat old = s.aircraft.ori;
        if (!static_load(c, &s) || !static_pose(c, r->elevation_m, &s)) return false;
        zag_quat q = s.aircraft.ori;
        double delta = fabs(q.w-old.w) + fabs(q.x-old.x) + fabs(q.y-old.y) + fabs(q.z-old.z);
        if (delta < 1e-13 && zag_state(&s)) {
            *state = s;
            return true;
        }
    }
    return false;
}

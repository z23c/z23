/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double limit(double x)
{
    return fmin(1, fmax(-1, x));
}

static bool target_ok(const struct zair_hold *t, double ground)
{
    return t && isfinite(t->altitude_m) && t->altitude_m >= ground
        && isfinite(t->cruise_mps) && t->cruise_mps > 0
        && fabs(t->roll_rad) <= 0.6 && fabs(t->pitch_rad) <= 0.4
        && t->nacelle_tilt_rad >= 0 && t->nacelle_tilt_rad <= 1.5707963267948966;
}

/* Blend vertical thrust allocation into speed control as wing loading
 * builds. Keep a finite denominator even with horizontal nacelles. */
static double allocation(const struct zair_params *p, const struct zair_state *s,
                         const struct zair_hold *t, const struct zair_aero_out *a,
                         double nose, double *pitch)
{
    double mass = p->dry_mass_kg + s->fuel_kg;
    double az = 2 * (t->altitude_m - s->pos_m.z) - 2.8 * s->vel_mps.z;
    double lift = mass * (k_g + 4 * limit(az / 4));
    double qs = 0.5 * a->density_kgm3 * a->airspeed_mps * a->airspeed_mps * p->wing_area_m2;
    double tilt = t->nacelle_tilt_rad;
    double blend = sin(tilt) * sin(tilt);
    double alpha = (lift / fmax(qs, mass * k_g) - p->cl0) / p->cl_alpha;
    *pitch = t->pitch_rad + blend * 0.16 * limit(alpha / 0.16);
    double z = cos(tilt - nose);
    double vertical = (lift - a->lift_n) / fmax(0.2, z);
    double forward = a->drag_n + mass * 3 * limit((t->cruise_mps - a->airspeed_mps) / 6);
    return (1 - blend * blend) * vertical + blend * blend * forward;
}

bool zair_vtol_step(const struct zair_params *p, const struct zair_rotor *r,
                    struct zair_state *s, const struct zair_hold *t,
                    struct zair_vec3 wind, double ground, double dt,
                    struct zair_rotor_load *out)
{
    struct zair_controls wing = {};
    struct zair_aero_out a;
    if (!out || !target_ok(t, ground) || !(dt > 0 && dt <= 0.05))
        return false;
    if (!zair_eval_aero(p, s, &wing, wind, ground, &a))
        return false;
    struct zair_quat q = s->ori;
    if (!q_norm(&q))
        return false;
    struct zair_vec3 up = q_rot(q_conj(q), v3(0, 0, 1));
    struct zair_vec3 air = q_rot(q_conj(q), v_sub(s->vel_mps, wind));
    double nose = asin(limit(up.x)), bank = atan2(up.y, up.z);
    double pitch;
    double thrust = allocation(p, s, t, &a, nose, &pitch);
    struct zair_vec3 rate = s->omega_rad_s;
    struct zair_pitch c = {
        .nacelle_tilt_rad = t->nacelle_tilt_rad, .tail_trim = 1,
        .roll = limit(6 * (t->roll_rad - bank) - 2 * rate.x),
        .pitch = limit(8 * (nose - pitch) - 2.5 * rate.y),
        .yaw = limit(-4 * rate.z)
    };
    wing.aileron = 0.25 * c.roll;
    wing.rudder = 0.25 * c.yaw;
    wing.elevator = limit(-(p->cm0 + p->cm_alpha * a.alpha_rad + 0.3 * c.pitch) / p->cm_de);
    double h = s->pos_m.z - ground;
    if (!zair_collective(r, a.density_kgm3, h, air, c.nacelle_tilt_rad, thrust, &c.collective_rad))
        return false;
    struct zair_rotor_load load;
    if (!zair_rotor_eval(r, &c, a.density_kgm3, h, air, &load))
        return false;
    if (!zair_loaded_step(p, s, &wing, wind, ground, dt, &load))
        return false;
    *out = load;
    return true;
}

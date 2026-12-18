/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

struct disk {
    double rho_area, axial, cross, tip, gain, blade;
};

static bool geometry(const struct zair_rotor *r, double rho, double h,
                     struct zair_vec3 v, double tilt, struct disk *d)
{
    if (!r || (r->disks != 1 && r->disks != 2) || !v_finite(v))
        return false;
    if (!(r->radius_m > 0 && r->tip_mps > 0 && r->solidity > 0 && r->lift_slope > 0))
        return false;
    if (!(rho > 0 && isfinite(h) && h >= 0 && tilt >= 0 && tilt <= 1.5707963267948966))
        return false;
    double c = cos(tilt), s = sin(tilt);
    double ratio = c * r->radius_m / (4 * fmax(h, 0.5 * r->radius_m));
    d->gain = 1 / (1 - ratio * ratio);
    d->rho_area = rho * 3.141592653589793 * r->disks * r->radius_m * r->radius_m;
    d->axial = v.x * s + v.z * c;
    d->cross = hypot(v.x * c - v.z * s, v.y);
    d->tip = r->tip_mps;
    d->blade = r->solidity * r->lift_slope * 0.5;
    return isfinite(d->rho_area * d->blade * d->tip) && d->rho_area > 0;
}

static double inflow(const struct disk *d, double t)
{
    if (t <= 0)
        return 0;
    double vh = sqrt(t / (2 * d->rho_area));
    /* Oblique momentum balance. Regularize the recirculating descent
     * branch with a bounded inflow hump near one hover velocity. */
    double axial = fmax(0, d->axial);
    double lo = 0, hi = vh;
    for (int i = 0; i < 32; ++i) {
        double v = 0.5 * (lo + hi);
        if (v * hypot(d->cross, axial + v) < vh * vh)
            lo = v;
        else
            hi = v;
    }
    double sink = fmax(0, -d->axial) / vh;
    double cross = d->cross / vh;
    return hi * (1 + 0.6 * sink / (1 + sink * sink + cross * cross));
}

/* Integrated untwisted blade elements:
 * CT = solidity * slope/2 * (theta*(1/3 + mu^2/2) - lambda/2). */
static double pitch_for(const struct disk *d, double t)
{
    double mu = d->cross / d->tip;
    double lambda = (d->axial + inflow(d, t)) / d->tip;
    double ct = t / (d->rho_area * d->tip * d->tip);
    return (ct / d->blade + 0.5 * lambda) / (1.0 / 3 + 0.5 * mu * mu);
}

bool zair_collective(const struct zair_rotor *r, double rho, double h,
                     struct zair_vec3 v, double tilt, double thrust, double *theta)
{
    struct disk d;
    if (!geometry(r, rho, h, v, tilt, &d) || !isfinite(thrust))
        return false;
    double pitch = pitch_for(&d, fmax(0, thrust) / d.gain);
    *theta = fmin(0.8, fmax(0, pitch));
    return isfinite(pitch);
}

static bool controls(const struct zair_pitch *c)
{
    return c && c->collective_rad >= 0 && c->collective_rad <= 0.8
        && fabs(c->roll) <= 1 && fabs(c->pitch) <= 1 && fabs(c->yaw) <= 1
        && c->tail_trim >= 0 && c->tail_trim <= 1;
}

bool zair_rotor_eval(const struct zair_rotor *r, const struct zair_pitch *c,
                     double rho, double h, struct zair_vec3 air,
                     struct zair_rotor_load *out)
{
    struct disk d;
    if (!out || !controls(c) || !geometry(r, rho, h, air, c->nacelle_tilt_rad, &d))
        return false;
    double lo = 0, hi = d.rho_area * d.tip * d.tip;
    for (int i = 0; i < 44; ++i) {
        double mid = 0.5 * (lo + hi);
        if (pitch_for(&d, mid) < c->collective_rad)
            lo = mid;
        else
            hi = mid;
    }
    double t = lo * d.gain, vi = inflow(&d, lo);
    double power = fmax(0, t * d.axial + lo * vi);
    double torque = power * r->radius_m / d.tip;
    double reaction = r->disks == 1 ? torque * (1 - c->tail_trim) : 0;
    double flap = 0.15 * t * r->radius_m;
    double s = sin(c->nacelle_tilt_rad), z = cos(c->nacelle_tilt_rad);
    /* Twin yaw combines differential shaft torque and differential
       propulsive thrust. Single-disk yaw uses tail moment. */
    double yaw = r->disks == 2 ? 0.4 * torque * z + flap * s : 0.5 * torque;
    struct zair_vec3 force = v3(t * s, 0, t * z);
    struct zair_vec3 moment = v3(flap * c->roll * z - reaction * s,
                                 flap * c->pitch, yaw * c->yaw - reaction * z);
    if (!v_finite(force) || !v_finite(moment) || !isfinite(power) || !isfinite(vi))
        return false;
    *out = (struct zair_rotor_load){force, moment, t, vi, power, c->collective_rad};
    return true;
}

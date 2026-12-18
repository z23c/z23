// SPDX-License-Identifier: Apache-2.0
#include "zrot_internal.h"

double zr_ground(double radius, double height)
{
    if (height >= 20 * radius) return 1;
    double ratio = 0.25 * radius / fmax(height, 0.5 * radius);
    return 1 / (1 - ratio * ratio);
}

// Solve vi * |V + vi| = vh^2. Start above the normal working root.
// In descent bracket the largest root when the residual has two extrema.
static double zr_vi(double vh, double planar, double axial)
{
    if (vh == 0) return 0;
    double lo = 0, hi = vh + fmax(0, -axial);
    double d = axial*axial - 8*planar*planar;
    if (axial < 0 && d > 0) {
        double minimum = (-3*axial + sqrt(d)) / 4;
        if (minimum * hypot(planar, axial + minimum) <= vh*vh)
            lo = minimum;
        else
            hi = (-3*axial - sqrt(d)) / 4;
    }
    double v = hi;
    for (int i = 0; i < 80; ++i) {
        double speed = hypot(planar, axial + v);
        double residual = v * speed - vh*vh;
        if (fabs(residual) <= 1e-14 * vh*vh) return v;
        if (residual > 0) hi = v;
        else lo = v;
        double slope = speed > 0 ? speed + v*(axial+v)/speed : 0;
        double next = slope > 0 ? v - residual/slope : lo;
        v = next > lo && next < hi ? next : (lo + hi) * 0.5;
    }
    return NAN;
}

bool zrot_inflow(const zrot_model *m, double thrust, double planar,
                 double axial, double height, zrot_flow *out)
{
    double args[] = {thrust, planar, axial, height};
    if (!out || !zr_model(m) || OVERLAP(m,out) || !zr_finite(args,4) ||
        thrust < 0 || planar < 0 || height < 0) return false;
    double area = ZROT_PI * m->radius * m->radius;
    double vh = sqrt(thrust / (2*m->rho*area));
    double vi = zr_vi(vh, planar, axial);
    return zr_flow(m, thrust, planar, vi, height, out);
}

bool zr_flow(const zrot_model *m, double thrust, double planar, double vi,
             double height, zrot_flow *out)
{
    double area = ZROT_PI * m->radius * m->radius;
    double tip = m->omega * m->radius;
    double profile = m->rho*area*m->solidity*m->profile_cd/8
                   * tip * (tip*tip + 4.65*planar*planar);
    double power = thrust * vi;
    if (height < 0 || !isfinite(power) || !isfinite(profile)) return false;
    *out = (zrot_flow){vi, power, profile, zr_ground(m->radius, height)};
    return true;
}

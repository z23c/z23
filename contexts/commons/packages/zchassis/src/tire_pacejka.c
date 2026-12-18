/* SPDX-License-Identifier: Apache-2.0 */
#include "zchassis/zchassis.h"
#include <math.h>

static double curve(double slip, double stiffness, double shape)
{
    double x = stiffness * slip;
    return sin(shape * atan(x - .25 * (x - atan(x))));
}

bool zchassis_combined(double kappa, double alpha, double load, enum zchassis_surface surface,
                       struct zchassis_tread tread, struct zchassis_contact *out)
{
    static const double friction[] = {1.08, .76, .55, .17};
    if (!out)
        return false;
    *out = (struct zchassis_contact){0};
    if (!(fabs(kappa) <= 1e6 && fabs(alpha) <= 3.15 && load >= 0 && load <= 2e6)
        || (unsigned)surface > ZC_ICE || !(tread.wear >= 0 && tread.wear <= 1)
        || !(fabs(tread.temperature) <= 2000))
        return false;

    double thermal = fmax(.55, 1 - .002 * fabs(tread.temperature - 70));
    double sensitivity = fmax(.65, 1 - .08 * (load / 4000 - 1));
    double peak = friction[surface] * load * sensitivity * thermal * (1 - .45 * tread.wear);
    double x = curve(kappa, 11, 1.9);
    double y = curve(alpha, 12, 1.55);
    /* Reserve longitudinal demand first. The smooth reserve also leaves
       room for lateral compliance at intermediate braking pressures. */
    double reserve = sqrt(fmax(0, 1 - x * x)) / (1 + .12 * x * x);
    out->limit_x = peak;
    out->limit_y = .96 * peak;
    out->fx = peak * x;
    out->fy = out->limit_y * y * reserve;
    out->mz = -.055 * out->fy / (1 + 60 * alpha * alpha);
    return true;
}

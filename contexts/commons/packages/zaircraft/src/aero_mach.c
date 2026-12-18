/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

bool zair_mach_eval(double altitude, double speed, double dd, struct zair_mach *out)
{
    double rho, temp;
    if (!out || !isfinite(speed) || speed < 0 || !(dd > 0.2 && dd < 1))
        return false;
    if (!zair_isa_density(altitude, &rho, &temp))
        return false;
    double sound = sqrt(1.4 * 287.05287 * temp);
    double m = speed / sound;
    /* Ease into a finite lift slope over the last 0.04 Mach. */
    double x = fmax(0, fmin(1, (dd - m) / 0.04));
    double effective = m < dd - 0.04 ? m : dd - 0.04 * x*x*(2-x);
    /* Fourth-power onset with dCd/dM = 0.1 at divergence before
       saturation. Limit the transonic increment to 0.10. */
    double d = fmax(0, m - dd + cbrt(0.1 / 80));
    double wave = 0.1 * tanh(200 * pow(fmin(d, 1), 4));
    *out = (struct zair_mach){sound, m, 1 / sqrt(1 - effective*effective), wave};
    return true;
}

bool zair_mach_params(const struct zair_params *base, double altitude, double speed,
                      double dd, struct zair_params *out)
{
    struct zair_mach m;
    if (!out || !params_ok(base) || !zair_mach_eval(altitude, speed, dd, &m))
        return false;
    struct zair_params corrected = *base;
    corrected.cl_alpha *= m.slope_factor;
    corrected.cd0 += m.wave_cd;
    if (!params_ok(&corrected))
        return false;
    *out = corrected;
    return true;
}

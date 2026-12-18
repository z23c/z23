/* SPDX-License-Identifier: Apache-2.0 */
#include "zbio_internal.h"

bool zbio_surface_eval(double elevation, double temperature, double moisture,
                       double slope, struct zbio_surface *out)
{
    if (!out)
        return false;
    *out = (struct zbio_surface){0};
    if (!(fabs(elevation) <= 1 && temperature >= 0 && temperature <= 1 &&
          moisture >= 0 && moisture <= 1 && slope >= 0 && slope <= 1))
        return false;

    struct zbio_climate c = {(float)elevation, (float)temperature, (float)moisture, 0};
    struct zbio_sample sample;
    zbio_classify(&c, 0, 1, &sample);
    out->kind = sample.primary;
    if (elevation > 0.05 && slope >= 0.65)
        out->kind = ZBIO_ALPINE_CLIFF;
    else if (elevation >= 0.85)
        out->kind = ZBIO_SNOW_PEAK;

    double steep = ramp(0.45, 0.85, slope);
    double inland = ramp(0.015, 0.085, elevation);
    double arid = ramp(0.6, 0.8, temperature) * (1 - ramp(0.2, 0.4, moisture));
    out->snow = ramp(0.75, 0.95, elevation) * (1 - steep);
    out->rock = (1 - out->snow) * inland *
                (steep + (1 - steep) * ramp(0.65, 0.8, elevation));
    double remaining = 1 - out->snow - out->rock;
    out->vegetation = remaining * inland * (1 - arid);
    out->sand = remaining - out->vegetation;
    return true;
}

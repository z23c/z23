/* SPDX-License-Identifier: Apache-2.0 */
#include "zmaterial/zmaterial.h"
#include "zmaterial_internal.h"
#include <math.h>

static double elevation(double x)
{
    return asin(fmin(1, fmax(-1,x)));
}

/* Normal longitudinal density times a wrapped azimuthal density. */
static double lobe(double theta, double phi, double width, double spread)
{
    double t = theta/width;
    double r = exp(-spread);
    double azimuth = (1-r*r)/(6.283185307179586*(1+r*r-2*r*cos(phi)));
    return azimuth*exp(-0.5*t*t)/(2.506628274631*width);
}

bool zmat_hair_eval(const zmat_hair *s, const double v[3], const double l[3],
                    double rgb[3])
{
    if (!s || !rgb || !zmat_direction_valid(v) || !zmat_direction_valid(l) ||
        !(s->melanin >= 0 && s->melanin <= 1) ||
        !(s->roughness >= 0 && s->roughness <= 1) ||
        !(fabs(s->cuticle_shift_rad) <= 0.3))
        return false;
    double tv = elevation(v[0]), tl = elevation(l[0]);
    double theta = tv+tl, phi = atan2(v[1],v[2])-atan2(l[1],l[2]);
    double shift = s->cuticle_shift_rad;
    double w = 0.04 + 0.5*s->roughness*s->roughness;
    double r = lobe(theta+2*shift, phi, w, 0.45+w);
    double tt = lobe(theta-shift, phi-3.141592653589793, w/2, 0.18+w);
    double trt = lobe(theta-4*shift, phi, 2*w, 0.65+w);
    double incidence = cos((tv-tl)/2);
    double f = 0.046 + 0.954*pow(1-fmax(0,incidence), 5);
    static const double absorption[] = {0.419, 0.697, 1.37};
    for (int i = 0; i < 3; ++i) {
        double t = exp(-2*s->melanin*absorption[i]/fmax(0.1, incidence));
        rgb[i] = f*r + (1-f)*(1-f)*t*(tt + f*t*trt);
    }
    return true;
}

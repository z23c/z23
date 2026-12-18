/* SPDX-License-Identifier: Apache-2.0 */
#include "zmaterial/zmaterial.h"
#include <math.h>

static bool fraction(double x)
{
    return x >= 0 && x <= 1;
}

static bool color(const double c[3])
{
    return c && fraction(c[0]) && fraction(c[1]) && fraction(c[2]);
}

/* Tail integral of the normalized radial diffusion profile beyond r
 * transport lengths. Integration avoids a point singularity at r=0. */
static double diffusion(double r)
{
    return 0.25*exp(-r) + 0.75*exp(-r/3);
}

bool zmat_organic_eval(const zmat_organic *s, const double albedo[3],
                       double mu, double rgb[3])
{
    if (!s || !rgb || !color(albedo) || !color(s->scatter_color) ||
        !fraction(fabs(mu)) || !fraction(s->subsurface_weight) ||
        !fraction(s->transmission_weight) || !(s->scatter_radius_m > 0) ||
        !isfinite(s->scatter_radius_m) || !(s->thickness_m >= 0) ||
        !isfinite(s->thickness_m))
        return false;

    double front = fmax(mu,0), back = fmax(-mu,0);
    double depth = s->thickness_m * 1e-100 > s->scatter_radius_m
                       ? 1e100 : s->thickness_m/s->scatter_radius_m;
    double wrap = (1+mu)/2;
    /* At zero depth, wrap integrates to 2*pi and back to pi. */
    double spread = (wrap*diffusion((1-mu)*depth) + back*diffusion(depth))/3;
    double through = back*exp(-depth/fmax(back, 1e-6));
    for (int i = 0; i < 3; ++i) {
        double skin = (1-s->subsurface_weight)*front*albedo[i] +
                      s->subsurface_weight*spread*s->scatter_color[i];
        rgb[i] = ((1-s->transmission_weight)*skin +
                  s->transmission_weight*through*albedo[i])/3.141592653589793;
    }
    return true;
}

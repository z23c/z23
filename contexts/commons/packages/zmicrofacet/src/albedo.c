/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmicrofacet/zmicrofacet.h"
#include <math.h>

/* Azimuthal mean of D uses the first two inverse moments of A+B cos(phi).
 * Factor A-B as a sum of squares near the mirror direction. */
static double ring(double m, double v, double a)
{
    double s = sqrt(1-m*m), t = sqrt(1-v*v);
    double d = (m-v)/(s+t);
    double c = (1-a*a)*(m+v)*(m+v);
    double lo = (m+v)*(m+v)*(a*a+d*d);
    double mid = lo+2*s*t;
    double root = sqrt(lo*(lo+4*s*t));
    double r = c/root;
    double g = m*sqrt(v*v+a*a*t*t) + v*sqrt(m*m+a*a*s*s);
    return v*a*a*(1+2*r+r*r*mid/root)/g;
}

/* Eight point Gauss rule on panels expanding away from the specular peak. */
static double panel(double m, double a, double x, double y)
{
    static const double nodes[] = {0.1834346424956498,0.5255324099163290,
                                   0.7966664774136267,0.9602898564975363};
    static const double weights[] = {0.3626837833783620,0.3137066458778873,
                                     0.2223810344533745,0.1012285362903763};
    double center = (x+y)/2, radius = fabs(y-x)/2, sum = 0;
    for (int j = 0; j < 4; ++j) {
        double h = radius*nodes[j];
        sum += weights[j]*(ring(m,center-h,a)+ring(m,center+h,a));
    }
    return radius*sum;
}

static double direction(double m, double a)
{
    if (m == 0) return 1;
    double e = 0, left = m, right = m;
    for (double step = fmin(m,a*a); left > 0 || right < 1; step *= 2) {
        double l = fmax(0,left-step), r = fmin(1,right+step);
        if (l < left) e += panel(m,a,l,left);
        if (r > right) e += panel(m,a,right,r);
        left = l;
        right = r;
    }
    return fmin(1,e);
}

static double knot(int j)
{
    double x = (double)j/ZM_BINS;
    return x*x;
}

bool zm_prepare(zm_table *t, double alpha)
{
    if (!t || !(alpha >= 0.001 && alpha <= 1)) return false;
    t->alpha = alpha;
    t->average = 0;
    t->e[0] = 1;
    for (int j = 1; j <= ZM_BINS; ++j) {
        double x = knot(j-1), y = knot(j);
        t->e[j] = direction(y,alpha);
        t->average += (y-x)*((2*x+y)*t->e[j-1]+(x+2*y)*t->e[j])/3;
    }
    return true;
}

double zm_albedo(const zm_table *t, double mu)
{
    if (!t || !(mu >= 0 && mu <= 1)) return 0;
    int j = (int)(sqrt(mu)*ZM_BINS);
    if (j == ZM_BINS) return t->e[j];
    double f = (mu-knot(j))/(knot(j+1)-knot(j));
    return t->e[j] + f*(t->e[j+1]-t->e[j]);
}

double zm_ms(const zm_table *t, double mo, double mi, double f)
{
    if (!t || !(mo > 0 && mo <= 1 && mi > 0 && mi <= 1 && f >= 0 && f <= 1))
        return 0;
    double e = t->average;
    if (!(e > 0 && e < 1)) return 0;
    double factor = f*f*e/(1-f*(1-e));
    return factor*(1-zm_albedo(t,mo))*(1-zm_albedo(t,mi))/
           (3.14159265358979323846*(1-e));
}

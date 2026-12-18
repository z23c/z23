// SPDX-License-Identifier: Apache-2.0
#include "zwtr_internal.h"

typedef struct { double x, y, xx, xy, yy; } surface;
typedef struct { double x, y, a, b, c, d; } mapping;

// Vertical displacements of periodic travelling waves, with capillary dispersion.
static void wave(surface *s, double x, double y, double time,
                 double k, double l, double amplitude)
{
    double q = hypot(k, l);
    // Large unreduced phases drown the Newton tolerance in rounding noise.
    // x and y are already within one period, so only the time term needs it.
    double omega = sqrt(q*(9.81 + 0.000073*q*q));
    double phase = k*x + l*y - remainder(omega*time, 6.283185307179586);
    double slope = -amplitude*sin(phase);
    double curvature = -amplitude*cos(phase);
    s->x += slope*k;
    s->y += slope*l;
    s->xx += curvature*k*k;
    s->xy += curvature*k*l;
    s->yy += curvature*l*l;
}

static surface evaluate(const zwtr_pool *p, double x, double y)
{
    surface s = {};
    double k = 6.283185307179586 / p->period;
    wave(&s, x, y, p->time, k, 0, p->amplitude);
    wave(&s, x, y, p->time, 0, k, p->amplitude);
    wave(&s, x, y, p->time, 2*k, 2*k, p->amplitude*0.04);
    wave(&s, x, y, p->time, 4*k, -4*k, p->amplitude*0.006);
    return s;
}

// For vertical incidence the horizontal travel per metre is f(g) g,
// g = grad(height). Differentiate with respect to g, then multiply by H.
static mapping project(surface s, double depth)
{
    const double eta = 1/1.333, u = 1 - eta*eta;
    double w = sqrt(1 + u*(s.x*s.x + s.y*s.y));
    double f = u/(1 + eta*w);
    double b = -eta*f*f*depth/w;
    double a = depth*f + b*s.x*s.x, d = depth*f + b*s.y*s.y;
    double cross = b*s.x*s.y;
    return (mapping){depth*f*s.x, depth*f*s.y,
                     1 + a*s.xx + cross*s.xy, a*s.xy + cross*s.yy,
                     cross*s.xx + d*s.xy, 1 + cross*s.xy + d*s.yy};
}

static bool valid(const zwtr_pool *p)
{
    if (!isfinite(p->x) || !isfinite(p->y) || !isfinite(p->time) ||
        !isfinite(p->period) || p->period < 0.0001 || p->period > 1e6 ||
        !zwtr_nonnegative(p->amplitude) || !zwtr_nonnegative(p->depth))
        return false;
    // Bound the displacement derivative below one to exclude folded maps.
    double k = 6.283185307179586 / p->period;
    return p->amplitude*k <= 1 && p->amplitude*k*k*p->depth*0.38 < 0.9;
}

static double clamp(double x)
{
    return fmin(1, fmax(0, x));
}

static zwtr_sample sample(surface s, double depth, double det)
{
    double slope = hypot(s.x, s.y);
    double z = 1/hypot(1, slope);
    double shore = clamp(1 - depth/0.45)*clamp(0.2 + 4*slope);
    double crest = clamp(-0.5*(s.xx + s.yy))*clamp(3*slope);
    return (zwtr_sample){{-s.x*z, -s.y*z, z}, 1/det, shore + (1-shore)*crest};
}

bool zwtr_caustic(const zwtr_pool *in, zwtr_sample *out)
{
    if (!zwtr_disjoint(in, sizeof *in, out, sizeof *out) || !valid(in))
        return false;
    double x = remainder(in->x, in->period), y = remainder(in->y, in->period);
    double dx = 0, dy = 0;
    for (int i = 0; i < 24; ++i) {
        surface s = evaluate(in, x + dx, y + dy);
        mapping m = project(s, in->depth);
        double det = m.a*m.d - m.b*m.c;
        if (!isfinite(det) || det <= 0)
            return false;
        double rx = dx + m.x, ry = dy + m.y;
        if (hypot(rx, ry) <= 1e-14*in->period) {
            *out = sample(s, in->depth, det);
            return true;
        }
        dx -= (m.d*rx - m.b*ry)/det;
        dy -= (m.a*ry - m.c*rx)/det;
    }
    return false;
}

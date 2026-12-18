/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmicrofacet/zmicrofacet.h"
#include <math.h>

static const double pi = 3.14159265358979323846;

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool valid(zm_ggx a)
{
    return a.ax >= 0.001 && a.ay >= 0.001 && a.ax <= 1 && a.ay <= 1;
}

static double dot(zm_vec a, zm_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static bool upper(zm_vec w)
{
    return w.z > 0 && w.z <= 1 && fabs(dot(w,w)-1) < 1e-10;
}

static zm_vec normalize(zm_vec w)
{
    double r = hypot(hypot(w.x,w.y),w.z);
    return (zm_vec){w.x/r, w.y/r, w.z/r};
}

static double projected(zm_ggx a, zm_vec w)
{
    double x = a.ax*w.x, y = a.ay*w.y;
    return sqrt(x*x + y*y + w.z*w.z);
}

double zm_d(zm_ggx a, zm_vec h)
{
    if (!valid(a) || !upper(h)) return 0;
    double x = h.x/a.ax, y = h.y/a.ay;
    double q = x*x + y*y + h.z*h.z;
    return 1/(pi*a.ax*a.ay*q*q);
}

double zm_d_iso(double alpha, zm_vec h)
{
    return zm_d((zm_ggx){alpha,alpha}, h);
}

static double denominator(zm_ggx a, zm_vec o, zm_vec i)
{
    return o.z*projected(a,i) + i.z*projected(a,o);
}

double zm_g2(zm_ggx a, zm_vec o, zm_vec i)
{
    if (!valid(a) || !upper(o) || !upper(i)) return 0;
    return 2*o.z*i.z/denominator(a,o,i);
}

double zm_schlick(double c, double f0)
{
    if (!unit(c) || !unit(f0)) return 0;
    double x = 1-c;
    return f0 + (1-f0)*x*x*x*x*x;
}

double zm_conductor(double c, double eta, double k)
{
    if (!unit(c) || !(eta > 0) || !(k >= 0) || !isfinite(eta) || !isfinite(k)) return 0;
    if (eta == 1 && k == 0) return 0;
    if (c == 0) return 1;
    double s2 = (1-c)*(1+c);
    double t = eta*eta - k*k - s2;
    double r = hypot(t, 2*eta*k);
    double a = sqrt(fmax(0, (r+t)/2));
    double p = r+c*c, q = 2*c*a;
    double u = r*c*c + s2*s2, v = q*s2;
    double f = 0.5*((p-q)/(p+q))*(1+(u-v)/(u+v));
    return isfinite(f) ? fmin(1, fmax(0,f)) : 1;
}

double zm_single(zm_ggx a, zm_vec o, zm_vec i, double f0)
{
    if (!valid(a) || !upper(o) || !upper(i) || !unit(f0)) return 0;
    zm_vec h = normalize((zm_vec){o.x+i.x, o.y+i.y, o.z+i.z});
    double c = fmin(1, 0.5*hypot(hypot(o.x+i.x,o.y+i.y),o.z+i.z));
    return zm_d(a,h)*zm_schlick(c,f0)/(2*denominator(a,o,i));
}

double zm_pdf(zm_ggx a, zm_vec o, zm_vec h)
{
    if (!valid(a) || !upper(o) || !upper(h)) return 0;
    return 2*zm_d(a,h)*fmax(0,dot(o,h))/(o.z+projected(a,o));
}

bool zm_sample(zm_ggx a, zm_vec o, double u, double v, zm_vec *h)
{
    if (!h || !valid(a) || !upper(o) || !unit(u) || u == 1 || !unit(v))
        return false;
    zm_vec w = normalize((zm_vec){a.ax*o.x, a.ay*o.y, o.z});
    double l = hypot(w.x,w.y);
    double tx = l > 0 ? -w.y/l : 1, ty = l > 0 ? w.x/l : 0;
    double x = sqrt(u)*cos(2*pi*v), y = sqrt(u)*sin(2*pi*v);
    double s = (1+w.z)/2;
    y = (1-s)*sqrt(1-x*x) + s*y;
    double z = sqrt(fmax(0,1-x*x-y*y));
    zm_vec n = {a.ax*(x*tx-y*w.z*ty+z*w.x),
                a.ay*(x*ty+y*w.z*tx+z*w.y), y*l+z*w.z};
    *h = normalize(n);
    return true;
}

static double weight(double a, double b, bool power)
{
    if (!(a >= 0 && b >= 0) || !isfinite(a) || !isfinite(b)) return 0;
    double scale = fmax(a,b);
    if (scale == 0) return 0.5;
    a /= scale;
    b /= scale;
    return power ? a*a/(a*a+b*b) : a/(a+b);
}

double zm_balance(double a, double b) { return weight(a,b,false); }
double zm_power(double a, double b) { return weight(a,b,true); }

double zm_layer(const zm_table *t, zm_vec o, zm_vec i, double f0,
                double coat, double sheen)
{
    if (!t || !upper(o) || !upper(i) || !unit(f0) || !unit(coat) || !unit(sheen))
        return 0;
    zm_ggx a = {t->alpha,t->alpha};
    if (!valid(a)) return 0;
    double base = zm_single(a,o,i,f0) + zm_ms(t,o.z,i.z,f0+(1-f0)/21);
    double velvet = zm_schlick(fmin(o.z,i.z),0)*fmax(0,dot(o,i))/pi;
    double gloss = zm_single((zm_ggx){0.12,0.12},o,i,0.04);
    return coat*gloss + (1-coat)*(sheen*velvet + (1-sheen)*base);
}

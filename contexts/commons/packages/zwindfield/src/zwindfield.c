/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zwindfield/zwindfield.h"
#include <math.h>

static const double pi = 3.14159265358979323846;

static zw_vec add(zw_vec a, zw_vec b)
{
    return (zw_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zw_vec sub(zw_vec a, zw_vec b)
{
    return (zw_vec){a.x-b.x, a.y-b.y, a.z-b.z};
}

static zw_vec scale(zw_vec v, double s)
{
    return (zw_vec){v.x*s, v.y*s, v.z*s};
}

static double dot(zw_vec a, zw_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zw_vec cross(zw_vec a, zw_vec b)
{
    return (zw_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static bool valid(zw_vec v)
{
    return fabs(v.x) <= 1e30 && fabs(v.y) <= 1e30 && fabs(v.z) <= 1e30;
}

static bool positive(double x)
{
    return x >= 1e-30 && x <= 1e30;
}

static bool unit(zw_vec v, zw_vec *out)
{
    double n = sqrt(dot(v,v));
    if (!positive(n)) return false;
    *out = scale(v, 1/n);
    return true;
}

static uint64_t mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static double sample(uint64_t x)
{
    return (double)(mix(x) >> 11) * 0x1p-52 - 1;
}

static double fade(double t)
{
    return t*t*t*(10 + t*(6*t-15));
}

static double slope(double t)
{
    return 30*t*t*(1-t)*(1-t);
}

typedef struct {
    int64_t base;
    double weight[2], derivative[2];
} axis;

static axis basis(double x)
{
    double b = floor(x), t = x-b;
    return (axis){(int64_t)b, {fade(1-t), fade(t)}, {-slope(t), slope(t)}};
}

/* Differentiate each tensor basis before summing the corner potentials. */
static zw_vec noise(zw_vec p, double time, uint64_t seed, double ramp, zw_vec dr)
{
    axis a[] = {basis(p.x), basis(p.y), basis(p.z), basis(time)};
    zw_vec sum = {0};
    for (unsigned corner = 0; corner < 16; ++corner) {
        double w[4], d[4];
        uint64_t h = seed;
        for (unsigned j = 0; j < 4; ++j) {
            unsigned k = (corner >> j) & 1u;
            h = mix(h + (uint64_t)a[j].base + k + UINT64_C(0x9e3779b97f4a7c15));
            w[j] = a[j].weight[k];
            d[j] = a[j].derivative[k];
        }
        zw_vec potential = {sample(h), sample(h+1), sample(h+2)};
        zw_vec grad = {d[0]*w[1]*w[2], w[0]*d[1]*w[2], w[0]*w[1]*d[2]};
        grad = add(scale(grad,ramp), scale(dr,w[0]*w[1]*w[2]));
        sum = add(sum, scale(cross(grad,potential),w[3]));
    }
    return sum;
}

bool zw_curl(zw_vec p, double time, uint64_t seed, zw_wall wall, zw_vec *out)
{
    if (!out || !(fabs(time) <= 0x1p48) || !(fabs(p.x) <= 0x1p48) ||
        !(fabs(p.y) <= 0x1p48) || !(fabs(p.z) <= 0x1p48)) return false;
    if (!valid(wall.point) || !valid(wall.normal)) return false;
    double ramp = 1;
    zw_vec dr = {0};
    if (wall.width != 0) {
        zw_vec n;
        if (!positive(wall.width) || !unit(wall.normal,&n)) return false;
        double t = dot(sub(p,wall.point),n)/wall.width;
        if (t <= 0) {
            *out = (zw_vec){0};
            return true;
        }
        if (t < 1) {
            ramp = fade(t);
            dr = scale(n,slope(t)/wall.width);
        }
    }
    *out = noise(p,time,seed,ramp,dr);
    return true;
}

bool zw_log_wind(double z, double z0, double friction, double kappa, double *out)
{
    if (!out || !(z >= 0 && z <= 1e30) || !positive(z0) ||
        !positive(friction) || !positive(kappa)) return false;
    *out = (friction/kappa)*log1p(z/z0);
    return true;
}

/* Endpoint cosine difference, with the same-side subtraction rationalized. */
static zw_vec segment(zw_vec p, zw_vec a, zw_vec delta, double length,
                      double gamma, double core)
{
    zw_vec r = sub(p,a), dir = scale(delta,1/length);
    if (r.x == delta.x && r.y == delta.y && r.z == delta.z) return (zw_vec){0};
    zw_vec tangent = scale(cross(delta,r),1/length);
    double r2 = dot(tangent,tangent);
    if (r2 == 0) return (zw_vec){0};
    double s = dot(dir,r), t = s-length;
    double u = sqrt(s*s+r2), v = sqrt(t*t+r2);
    double span = s/u-t/v;
    if ((s > 0 && t > 0) || (s < 0 && t < 0))
        span = (r2/(u*v)) * (length/(s*v+t*u)) * (s+t);
    return scale(tangent, gamma*span/(4*pi*hypot(r2,core*core)));
}

static bool wake(zw_vec p, zw_vec a, double gamma, double core)
{
    return valid(p) && valid(a) && fabs(gamma) <= 1e30 && positive(core);
}

bool zw_filament(zw_vec p, zw_vec a, zw_vec b, double gamma, double core,
                 zw_vec *out)
{
    if (!out || !wake(p,a,gamma,core) || !valid(b)) return false;
    zw_vec delta = sub(b,a);
    double len = sqrt(dot(delta,delta));
    if (!positive(len)) return false;
    *out = segment(p,a,delta,len,gamma,core);
    return true;
}

bool zw_ring(zw_vec p, zw_vec center, zw_vec normal, double radius,
             double gamma, double core, size_t count, zw_vec *out)
{
    zw_vec n, x;
    if (!out || !wake(p,center,gamma,core) || !valid(normal) ||
        !positive(radius) || count < 3 || count > 65536 || !unit(normal,&n))
        return false;
    zw_vec ref = fabs(n.x) < 0.9 ? (zw_vec){1,0,0} : (zw_vec){0,1,0};
    if (!unit(cross(n,ref),&x)) return false;
    zw_vec y = cross(n,x), first = scale(x,radius), a = first, sum = {0};
    for (size_t i = 0; i < count; ++i) {
        double angle = 2*pi*(double)(i+1)/(double)count;
        zw_vec b = i+1 == count ? first :
            scale(add(scale(x,cos(angle)),scale(y,sin(angle))),radius);
        zw_vec delta = sub(b,a);
        double len = sqrt(dot(delta,delta));
        sum = add(sum,segment(sub(p,center),a,delta,len,gamma,core));
        a = b;
    }
    *out = sum;
    return true;
}

/* Logarithmic quadrature for (1 + frequency^2)^(-5/6).
   Each pole has unit variance, so its variance weight includes 1/rate. */
static double pole(zw_spectrum spectrum, size_t i, double *weight)
{
    if (spectrum == ZW_DRYDEN) {
        *weight = 1;
        return 1;
    }
    double s = 2*(double)i-39;
    double rate = sqrt(1+exp(s));
    *weight = exp(s/6)/rate;
    return rate/1.339;
}

static bool valid_step_parameters(double dt, double speed, double length, double sigma)
{
    return positive(dt) && positive(speed) && positive(length) &&
           sigma >= 0 && sigma <= 1e30;
}

static bool valid_mode(const zw_gust *state, const double *normal, size_t i)
{
    return fabs(normal[i]) <= 1e30 && fabs(state->mode[i]) <= 1e60;
}

bool zw_step(zw_gust *state, zw_spectrum spectrum, double dt, double speed,
             double length, double sigma, const double *normal, size_t count)
{
    if (!state || !normal || (spectrum != ZW_DRYDEN && spectrum != ZW_VON_KARMAN))
        return false;
    size_t modes = spectrum == ZW_DRYDEN ? 1 : ZW_MODES;
    if (count < modes || count > SIZE_MAX/sizeof(double) ||
        !valid_step_parameters(dt, speed, length, sigma)) return false;
    zw_gust next = {0};
    double variance = 0, sum = 0;
    for (size_t i = 0; i < modes; ++i) {
        if (!valid_mode(state, normal, i)) return false;
        double w, h = pole(spectrum,i,&w)*dt*speed/length;
        next.mode[i] = exp(-h)*state->mode[i] + sqrt(-expm1(-2*h))*normal[i];
        variance += w;
        sum += sqrt(w)*next.mode[i];
    }
    next.value = sigma*sum/sqrt(variance);
    *state = next;
    return true;
}

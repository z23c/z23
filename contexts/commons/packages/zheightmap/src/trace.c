/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef long double real;
typedef struct { real a[7]; } poly;

static real value(poly p, int n, real t)
{
    real y = p.a[n], correction = 0;
    while (n) {
        real product = y*t, a = p.a[--n], sum = product+a;
        real part = sum-product;
        real residual = (product-(sum-part))+(a-part);
        correction = correction*t + (fmal(y,t,-product)+residual);
        y = sum;
    }
    return y+correction;
}

static bool stationary_zero(real y, real t, real scale)
{
    return !y || (t < 1 && fabsl(y) <= 64*LDBL_EPSILON*LDBL_EPSILON*scale);
}

static real bisect(poly p, int n, real lo, real hi, real f)
{
    for (int i = 0; i < 1200; ++i) {
        real mid = (lo+hi)/2;
        if (mid == lo || mid == hi) break;
        real y = value(p,n,mid);
        if (!y) return mid;
        if ((f < 0) == (y < 0)) lo = mid;
        else hi = mid;
    }
    return (lo+hi)/2;
}

/* Derivative roots partition [0,1] into monotone intervals. */
static int roots(poly p, int n, real *out)
{
    while (n && !p.a[n]) --n;
    if (!n) {
        out[0] = 0;
        return p.a[0] == 0;
    }
    if (n == 1) {
        out[0] = -p.a[0]/p.a[1];
        return out[0] >= 0 && out[0] <= 1;
    }
    poly d = {0};
    real scale = fabsl(p.a[0]);
    for (int i = 1; i <= n; ++i) {
        d.a[i-1] = i*p.a[i];
        scale += fabsl(p.a[i]);
    }
    real stops[8];
    int k = roots(d,n-1,stops), count = 0;
    stops[k] = 1;
    real lo = 0, f = p.a[0];
    if (!f) out[count++] = 0;
    for (int i = 0; i <= k && count < n; ++i) {
        real hi = stops[i], y = value(p,n,hi);
        if (hi <= lo) continue;
        if (f && y && (f < 0) != (y < 0))
            out[count++] = bisect(p,n,lo,hi,f);
        else if (stationary_zero(y,hi,scale))
            out[count++] = hi;
        lo = hi;
        f = y;
    }
    return count;
}

typedef struct { real origin, step; size_t cell, last; } axis;

static bool clip(axis *a, real *lo, real *hi)
{
    real end = a->last+1;
    if (!a->step) return a->origin >= 0 && a->origin <= end;
    real t = -a->origin/a->step, u = (end-a->origin)/a->step;
    *lo = fmaxl(*lo,fminl(t,u));
    *hi = fminl(*hi,fmaxl(t,u));
    return *lo <= *hi;
}

static void enter(axis *a, real t)
{
    real x = fmaxl(0,fmal(a->step,t,a->origin));
    a->cell = fminl(x,a->last);
    if (a->step < 0 && a->cell && x == a->cell) --a->cell;
}

static real boundary(axis a)
{
    if (!a.step) return INFINITY;
    return (a.cell+(a.step > 0)-a.origin)/a.step;
}

static bool advance(axis *a)
{
    if (a->step > 0) return ++a->cell <= a->last;
    if (!a->cell) return false;
    --a->cell;
    return true;
}

static void multiply(poly *p, real base, real step)
{
    for (int i = 6; i > 0; --i) p->a[i] = p->a[i]*base+p->a[i-1]*step;
    p->a[0] *= base;
}

static poly restrict_cell(zh_patch p, axis x, axis z, real t, real dt)
{
    real u = fmal(x.step,t,x.origin)-x.cell;
    real v = fmal(z.step,t,z.origin)-z.cell;
    poly q = {0};
    for (int i = 3; i >= 0; --i) {
        poly row = {0};
        for (int j = 3; j >= 0; --j) {
            multiply(&row,v,z.step*dt);
            row.a[0] += p.a[i][j];
        }
        multiply(&q,u,x.step*dt);
        for (int j = 0; j <= 3; ++j) q.a[j] += row.a[j];
    }
    return q;
}

/* Maximize q(s)/(t+s dt), including the one-sided limit at the eye. */
static real skyline(poly q, real t, real dt)
{
    poly d = {0};
    for (int i = 0; i <= 6; ++i) {
        d.a[i] += (i-1)*dt*q.a[i];
        if (i) d.a[i-1] += i*t*q.a[i];
    }
    real r[8];
    int n = roots(d,6,r);
    r[n++] = 1;
    real best = t ? q.a[0]/t : q.a[1]/dt;
    for (int i = 0; i < n; ++i) {
        real distance = t+r[i]*dt;
        if (distance > 0) best = fmaxl(best,value(q,6,r[i])/distance);
    }
    return best;
}

typedef struct {
    const zh_grid *g;
    axis x, z;
    real y, dy, best;
    bool sky;
} trace;

static bool segment(trace *r, real t, real end)
{
    size_t i = r->x.cell, j = r->z.cell;
    real dt = end-t, y = fmal(r->dy,t,r->y);
    if (!r->sky && fminl(y,fmal(r->dy,end,r->y)) >
        r->g->maxima[j*(r->g->width-1)+i]) return false;
    poly q = restrict_cell(zh_cell(r->g,i,j),r->x,r->z,t,dt);
    q.a[0] -= y;
    q.a[1] -= r->dy*dt;
    if (r->sky) {
        if (!t) q.a[0] = 0;
        if (dt > 0) r->best = fmaxl(r->best,skyline(q,t,dt));
        return false;
    }
    real hits[7];
    if (!roots(q,6,hits)) return false;
    r->best = t+dt*hits[0];
    return true;
}

static bool traverse(trace *r, real limit)
{
    real t = 0;
    if (!clip(&r->x,&t,&limit) || !clip(&r->z,&t,&limit)) return false;
    enter(&r->x,t);
    enter(&r->z,t);
    for (;;) {
        real x = boundary(r->x), z = boundary(r->z);
        real end = fminl(limit,fminl(x,z));
        if (end >= t && segment(r,t,end)) return true;
        if (end >= limit) return false;
        if (x <= z && !advance(&r->x)) return false;
        if (z <= x && !advance(&r->z)) return false;
        t = fmaxl(t,end);
    }
}

static bool valid(zh_point p)
{
    return fabs(p.x) <= 1e60 && fabs(p.y) <= 1e60 && fabs(p.z) <= 1e60;
}

zh_result zh_ray(const zh_grid *g, zh_point o, zh_point d, double limit, zh_hit *hit)
{
    if (!zh_output(g,hit,sizeof *hit) || !valid(o) || !valid(d) ||
        !(limit >= 0 && limit <= 1e60) || (!d.x && !d.y && !d.z)) return ZH_INVALID;
    size_t n = zh_capacity(g->width,g->depth);
    if (fminl(o.y,fmal(d.y,limit,o.y)) > g->maxima[n-1]) return ZH_MISS;
    trace r = {g,{o.x,d.x,0,g->width-2},{o.z,d.z,0,g->depth-2},o.y,d.y,0,false};
    if (!traverse(&r,limit)) return ZH_MISS;
    *hit = (zh_hit){r.best,{fmal(d.x,r.best,o.x),fmal(d.y,r.best,o.y),
                            fmal(d.z,r.best,o.z)}};
    return ZH_HIT;
}

bool zh_horizon(const zh_grid *g, double azimuth, double *angles, size_t capacity)
{
    if (!g || !isfinite(azimuth) || !zh_capacity(g->width,g->depth)) return false;
    size_t n = g->width*g->depth;
    if (capacity < n || !zh_output(g,angles,n*sizeof *angles)) return false;
    double x = cos(azimuth), z = sin(azimuth);
    if (fabs(x) < DBL_EPSILON) x = 0;
    if (fabs(z) < DBL_EPSILON) z = 0;
    for (size_t i = 0; i < n; ++i) {
        trace r = {g,{i%g->width,x,0,g->width-2},{i/g->width,z,0,g->depth-2},
                   g->samples[i],0,-INFINITY,true};
        traverse(&r,INFINITY);
        angles[i] = atan(r.best);
    }
    return true;
}

bool zh_shadow(double horizon, double elevation)
{
    return isfinite(horizon) && isfinite(elevation) && elevation < horizon;
}

double zh_sky_view(const double *angles, size_t count)
{
    if (!angles || !count || count > PTRDIFF_MAX/sizeof *angles) return NAN;
    real sum = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!(fabs(angles[i]) <= acos(0))) return NAN;
        double c = cos(fmax(0,angles[i]));
        sum += c*c;
    }
    return sum/count;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool shape(zs_curve c)
{
    if (!c.points || c.count > SIZE_MAX/sizeof(zs_vec) || c.count > 2147483647)
        return false;
    switch (c.kind) {
    case ZS_CENTRIPETAL:
        return !c.weights && !c.breaks && c.count >= (c.closed ? 3u : 2u);
    case ZS_UNIFORM:
        return !c.breaks && c.count >= 4;
    case ZS_CLAMPED:
        return !c.closed && c.count >= 4;
    default:
        return false;
    }
}

static bool separated(zs_vec a, zs_vec b)
{
    double length = norm(sub(a,b));
    return length > 0 && isfinite(length);
}

static bool valid_breaks(const double *x, size_t n)
{
    if (!x) return true;
    for (size_t i=0; i<=n; ++i) {
        if (!isfinite(x[i])) return false;
        if (i && x[i]<=x[i-1]) return false;
    }
    return isfinite(x[n]-x[0]);
}

size_t zs_spans(zs_curve c)
{
    if (!shape(c)) return 0;
    size_t n = c.closed ? c.count : c.count - (c.kind == ZS_CENTRIPETAL ? 1 : 3);
    for (size_t i=0; i<c.count; ++i) {
        if (!valid(c.points[i])) return 0;
        if (i && !separated(c.points[i-1],c.points[i])) return 0;
        if (c.weights && (!(c.weights[i]>0) || !isfinite(c.weights[i]))) return 0;
    }
    if (c.closed && !separated(c.points[0],c.points[n-1])) return 0;
    if (!valid_breaks(c.breaks,n)) return 0;
    return n;
}

/* Differentiate the affine interpolation recurrence through order three. */
typedef struct { zs_vec v[4]; double w[4]; } jet;

static jet blend(jet a, jet b, double t, double slope)
{
    jet r = {0};
    for (int i=0; i<4; ++i) {
        r.v[i] = add(mul(a.v[i],1-t),mul(b.v[i],t));
        r.w[i] = (1-t)*a.w[i]+t*b.w[i];
        if (i) {
            r.v[i] = add(r.v[i],mul(sub(b.v[i-1],a.v[i-1]),i*slope));
            r.w[i] += i*slope*(b.w[i-1]-a.w[i-1]);
        }
    }
    return r;
}

static jet catmull(zs_curve c, size_t i, double t)
{
    size_t n = c.count;
    zs_vec b = c.points[i], d = c.points[(i+1)%n];
    zs_vec a = i || c.closed ? c.points[(i+n-1)%n] : add(b,sub(b,d));
    zs_vec e = i+2<n || c.closed ? c.points[(i+2)%n] : add(d,sub(d,b));
    double left = sqrt(norm(sub(b,a))), h = sqrt(norm(sub(d,b)));
    double right = sqrt(norm(sub(e,d)));
    jet p = {.v={a}}, q = {.v={b}}, r = {.v={d}}, s = {.v={e}};
    jet x = blend(p,q,1+t*h/left,h/left);
    jet y = blend(q,r,t,1);
    jet z = blend(r,s,(t-1)*h/right,h/right);
    jet l = blend(x,y,(left+t*h)/(left+h),h/(left+h));
    jet m = blend(y,z,t*h/(h+right),h/(h+right));
    jet result = blend(l,m,t,1);
    result.w[0] = 1;
    return result;
}

static double knot(zs_curve c, size_t i)
{
    if (c.kind == ZS_UNIFORM) return (double)i;
    size_t k = i<3 ? 0 : (i>=c.count ? c.count-3 : i-3);
    return c.breaks ? c.breaks[k] : (double)k;
}

static jet deboor(zs_curve c, size_t span, double t)
{
    jet v[4] = {0};
    double start = knot(c,span+3), h = knot(c,span+4)-start;
    for (size_t j=0; j<4; ++j) {
        size_t i = (span+j)%c.count;
        double w = c.weights ? c.weights[i] : 1;
        v[j].v[0] = mul(c.points[i],w);
        v[j].w[0] = w;
    }
    for (size_t r=1; r<=3; ++r) {
        for (size_t j=3; j>=r; --j) {
            double lo = knot(c,span+j), width = knot(c,span+j+4-r)-lo;
            v[j] = blend(v[j-1],v[j],(start-lo+t*h)/width,h/width);
        }
    }
    return v[3];
}

zs_sample zs_local(zs_curve c, size_t span, double t)
{
    jet j = c.kind == ZS_CENTRIPETAL ? catmull(c,span,t) : deboor(c,span,t);
    double *w = j.w;
    if (!(w[0]>0) || !isfinite(w[0])) return (zs_sample){0};
    double k = 1/w[0];
    zs_vec p = mul(j.v[0],k);
    zs_vec d = mul(sub(j.v[1],mul(p,w[1])),k);
    zs_vec a = mul(sub(sub(j.v[2],mul(p,w[2])),mul(d,2*w[1])),k);
    zs_vec b = sub(sub(j.v[3],mul(p,w[3])),mul(d,3*w[2]));
    zs_vec jerk = mul(sub(b,mul(a,3*w[1])),k);
    return (zs_sample){p,d,a,jerk,valid(p)&&valid(d)&&valid(a)&&valid(jerk)};
}

zs_sample zs_eval(zs_curve c, double u)
{
    size_t n = zs_spans(c);
    if (!n || !isfinite(u)) return (zs_sample){0};
    if (c.closed) {
        u = fmod(u,n);
        if (u<0) u += n;
    }
    if (u<0 || u>n) return (zs_sample){0};
    size_t i = u==n ? n-1 : (size_t)u;
    return zs_local(c,i,u-i);
}

double zs_curvature(zs_sample a)
{
    double h = norm(a.d1);
    if (!a.ok || !(h>0)) return NAN;
    double k = norm(cross(a.d1,a.d2))/h/h/h;
    return isfinite(k) ? k : NAN;
}

double zs_torsion(zs_sample a)
{
    zs_vec b = cross(a.d1,a.d2);
    double h = norm(b);
    if (!a.ok || !(h>0)) return NAN;
    double t = dot(b,a.d3)/h/h;
    return isfinite(t) ? t : NAN;
}

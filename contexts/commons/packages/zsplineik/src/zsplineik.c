/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

zsi_cubic zsi_hermite(vec p, vec q, vec m, vec n)
{
    return (zsi_cubic){p,q,m,n};
}

bool zsi_catmull(vec a, vec p, vec q, vec b, zsi_cubic *out)
{
    vec left = sub(p,a), mid = sub(q,p), right = sub(b,q);
    double x = sqrt(norm(left)), y = sqrt(norm(mid)), z = sqrt(norm(right));
    if (!out || !(x > 0 && y > 0 && z > 0) || !isfinite(x+y+z)) return false;
    vec m = add(mul(left,(y/x)*(y/(x+y))), mul(mid,x/(x+y)));
    vec n = add(mul(right,(y/z)*(y/(y+z))), mul(mid,z/(y+z)));
    if (!valid(m) || !valid(n) || !norm(m) || !norm(n)) return false;
    *out = zsi_hermite(p,q,m,n);
    return true;
}

/* p + m u + A u^2 + B u^3 */
static vec quadratic(zsi_cubic c)
{
    return sub(sub(mul(sub(c.q,c.p),3),mul(c.m,2)),c.n);
}

static vec cubic(zsi_cubic c)
{
    return add(mul(sub(c.p,c.q),2),add(c.m,c.n));
}

static vec velocity(zsi_cubic c, double u)
{
    if (u == 1) return c.n;
    return add(c.m,mul(add(mul(quadratic(c),2),mul(cubic(c),3*u)),u));
}

bool zsi_eval(zsi_cubic c, double u, zsi_sample *out)
{
    if (!out || !(u >= 0 && u <= 1)) return false;
    vec a = quadratic(c), b = cubic(c);
    vec p = u == 1 ? c.q : add(c.p,mul(add(c.m,mul(add(a,mul(b,u)),u)),u));
    vec v = velocity(c,u), w = add(mul(a,2),mul(b,6*u)), t;
    if (!valid(p) || !valid(w) || !unit(v,&t)) return false;
    double speed = norm(v), k = norm(cross(t,w))/speed/speed;
    if (!isfinite(k)) return false;
    *out = (zsi_sample){p,v,w,k};
    return true;
}

static double gauss(zsi_cubic c, double lo, double hi)
{
    double h = (hi-lo)*0.5, m = lo+h;
    double x = h*0.5384693101056831, y = h*0.9061798459386640;
    double a = norm(velocity(c,m-x)) + norm(velocity(c,m+x));
    double b = norm(velocity(c,m-y)) + norm(velocity(c,m+y));
    return h*(0.5688888888888889*norm(velocity(c,m)) +
              0.4786286704993665*a + 0.2369268850561891*b);
}

static double refine(zsi_cubic c, double lo, double hi, double whole, unsigned depth)
{
    double mid = (lo+hi)*0.5;
    double a = gauss(c,lo,mid), b = gauss(c,mid,hi);
    if (!isfinite(a+b)) return NAN;
    if (fabs(a+b-whole) <= 2e-14*(a+b)) return a+b;
    if (!depth) return NAN;
    return refine(c,lo,mid,a,depth-1) + refine(c,mid,hi,b,depth-1);
}

static double length(zsi_cubic c, double u)
{
    return refine(c,0,u,gauss(c,0,u),24);
}

bool zsi_build(const zsi_cubic *curves, size_t n, zsi_span *table, size_t capacity)
{
    if (capacity < n || n > PTRDIFF_MAX/sizeof(*curves) ||
        !table_ok(table,n,curves,n*sizeof(*curves))) return false;
    double total = 0, correction = 0;
    for (size_t i = 0; i < n; ++i) {
        zsi_cubic c = curves[i];
        zsi_sample tmp;
        if (i && norm(sub(c.p,curves[i-1].q)) != 0) return false;
        if (!zsi_eval(c,0,&tmp) || !zsi_eval(c,1,&tmp)) return false;
        double delta = length(c,1) - correction;
        double end = total + delta;
        if (!(end > total) || !isfinite(end)) return false;
        correction = (end-total)-delta;
        table[i] = (zsi_span){c,end};
        total = end;
    }
    return true;
}

bool zsi_at(const zsi_span *table, size_t n, double u, zsi_sample *out)
{
    if (!table_ok(table,n,out,sizeof(*out)) || !(u >= 0 && u <= n)) return false;
    size_t i = u == n ? n-1 : (size_t)u;
    return zsi_eval(table[i].curve,u-i,out);
}

static double solve(zsi_cubic c, double s, double span)
{
    double lo = 0, hi = 1, u = s/span;
    for (unsigned i = 0; i < 80; ++i) {
        double error = length(c,u)-s;
        if (!isfinite(error)) return NAN;
        if (error == 0 || hi-lo < 4*DBL_EPSILON) return u;
        if (error > 0) hi = u;
        else lo = u;
        double speed = norm(velocity(c,u));
        double next = speed > 0 ? u-error/speed : lo;
        if (next == u) return u;
        u = next > lo && next < hi ? next : (lo+hi)*0.5;
    }
    return NAN;
}

bool zsi_inverse(const zsi_span *table, size_t n, double s, double *u)
{
    if (!table_ok(table,n,u,sizeof(*u)) || !(s >= 0 && s <= table[n-1].end)) return false;
    size_t lo = 0, hi = n-1;
    while (lo < hi) {
        size_t mid = lo+(hi-lo)/2;
        if (table[mid].end < s) lo = mid+1;
        else hi = mid;
    }
    double start = lo ? table[lo-1].end : 0, end = table[lo].end;
    if (!(start <= s && s <= end && start < end) || !isfinite(end)) return false;
    double local = s == end ? 1 : solve(table[lo].curve,s-start,end-start);
    if (!(local >= 0 && local <= 1)) return false;
    *u = lo+local;
    return true;
}

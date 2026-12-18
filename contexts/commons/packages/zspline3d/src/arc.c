/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double gauss(zs_curve c, size_t i, double a, double b)
{
    static const double x[] = {0,-.5384693101056831,.5384693101056831,
                                -.906179845938664,.906179845938664};
    static const double w[] = {.5688888888888889,.4786286704993665,
                               .4786286704993665,.2369268850561891,.2369268850561891};
    double mid = (a+b)/2, h = (b-a)/2, sum = 0;
    for (int j=0; j<5; ++j) {
        zs_sample p = zs_local(c,i,mid+x[j]*h);
        if (!p.ok) return NAN;
        sum += w[j]*norm(p.d1);
    }
    return h*sum;
}

typedef struct {
    zs_curve c;
    size_t span;
    zs_node *nodes;
    size_t used, capacity;
} builder;

static double record(builder *b, double t, double length)
{
    if (!b->nodes) return length;
    if (b->used>=b->capacity) return NAN;
    zs_node last = b->nodes[b->used-1];
    zs_node next = {b->span+t,last.s+length};
    if (!(next.s>last.s) || !(next.u>last.u) || !isfinite(next.s)) return NAN;
    b->nodes[b->used++] = next;
    return length;
}

static double integrate(builder *b, double a, double z, double whole, double tol, int depth)
{
    double m = (a+z)/2;
    double left = gauss(b->c,b->span,a,m);
    double right = gauss(b->c,b->span,m,z);
    double sum = left+right;
    if (!isfinite(sum) || !isfinite(whole)) return NAN;
    if (fabs(sum-whole)<=tol) return record(b,z,sum);
    if (!depth) return NAN;
    double first = integrate(b,a,m,left,tol/2,depth-1);
    if (!isfinite(first)) return NAN;
    return first+integrate(b,m,z,right,tol/2,depth-1);
}

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    if (!b) return false;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x<=y ? y-x<n : x-y<m;
}

static bool storage_ok(zs_curve c, zs_node *p, size_t cap, size_t n)
{
    if (!p || cap<=n || cap>SIZE_MAX/sizeof(*p)) return false;
    size_t bytes = cap*sizeof(*p);
    return !overlaps(p,bytes,c.points,c.count*sizeof(zs_vec)) &&
           !overlaps(p,bytes,c.weights,c.count*sizeof(double)) &&
           !overlaps(p,bytes,c.breaks,(n+1)*sizeof(double));
}

zs_table zs_build(zs_curve c, zs_node *p, size_t cap, double tol)
{
    size_t n = zs_spans(c);
    if (!n || !storage_ok(c,p,cap,n) || !(tol>0) || !isfinite(tol))
        return (zs_table){0};
    builder b = {c,0,p,1,cap};
    p[0] = (zs_node){0,0};
    for (; b.span<n; ++b.span) {
        double whole = gauss(c,b.span,0,1);
        if (!isfinite(integrate(&b,0,1,whole,tol/n,28))) return (zs_table){0};
    }
    return (zs_table){c,p,b.used,tol};
}

static double solve(zs_table table, zs_node a, zs_node b, double s)
{
    if (s==a.s) return a.u;
    if (s==b.s) return b.u;
    size_t i = (size_t)a.u;
    builder work = {.c=table.curve,.span=i};
    double start = a.u-i, lo = start, hi = b.u-i;
    double t = lo+(hi-lo)*((s-a.s)/(b.s-a.s));
    for (int step=0; step<64; ++step) {
        double whole = gauss(work.c,i,start,t);
        double length = integrate(&work,start,t,whole,table.tolerance/4,28);
        double err = length-(s-a.s);
        if (!isfinite(err)) return NAN;
        if (fabs(err)<=table.tolerance) return i+t;
        if (err>0) hi=t;
        else lo=t;
        zs_sample p = zs_local(work.c,i,t);
        double speed = norm(p.d1);
        double next = p.ok && speed>0 ? t-err/speed : NAN;
        t = next>lo && next<hi ? next : (lo+hi)/2;
    }
    return NAN;
}

static bool bracket_ok(zs_node a, zs_node b, double s, size_t n)
{
    return a.u>=0 && a.u<b.u && b.u<=n && b.u<=floor(a.u)+1 &&
           a.s>=0 && a.s<b.s && a.s<=s && s<=b.s && isfinite(b.s);
}

static bool table_ok(zs_table t)
{
    return t.nodes && t.count>=2 && t.count<=SIZE_MAX/sizeof(zs_node) &&
           t.tolerance>0 && isfinite(t.tolerance);
}

double zs_inverse(zs_table table, double s)
{
    const zs_node *p = table.nodes;
    if (!table_ok(table) || !isfinite(s))
        return NAN;
    size_t lo = 0, hi = table.count-1;
    double total = p[hi].s;
    if (!(total>0) || !isfinite(total)) return NAN;
    if (table.curve.closed) {
        s = fmod(s,total);
        if (s<0) s += total;
    }
    if (s<0 || s>total) return NAN;
    while (hi-lo>1) {
        size_t mid = lo+(hi-lo)/2;
        if (p[mid].s<s) lo=mid;
        else hi=mid;
    }
    if (!bracket_ok(p[lo],p[hi],s,zs_spans(table.curve))) return NAN;
    return solve(table,p[lo],p[hi],s);
}

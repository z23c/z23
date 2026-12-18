/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef double matrix[3][3];

/* Diagonalize the Gram matrix while accumulating right singular vectors. */
static void rotate(matrix a, matrix v, int p, int q)
{
    double off = a[p][q];
    if (fabs(off) <= DBL_EPSILON*(a[p][p]+a[q][q])) return;
    double tau = (a[q][q]-a[p][p])/(2*off);
    double t = copysign(1/(fabs(tau)+hypot(1,tau)),tau);
    double c = 1/sqrt(1+t*t), s = c*t;
    a[p][p] -= t*off;
    a[q][q] += t*off;
    a[p][q] = a[q][p] = 0;
    for (int k = 0; k < 3; ++k) {
        double x = v[k][p], y = v[k][q];
        v[k][p] = c*x-s*y;
        v[k][q] = s*x+c*y;
        if (k == p || k == q) continue;
        x = a[k][p];
        y = a[k][q];
        a[p][k] = a[k][p] = c*x-s*y;
        a[q][k] = a[k][q] = s*x+c*y;
    }
}

static V solve(matrix a, V rhs, V center, double lambda)
{
    matrix v = {{1,0,0},{0,1,0},{0,0,1}};
    for (int k = 0; k < 12; ++k) {
        rotate(a,v,0,1);
        rotate(a,v,0,2);
        rotate(a,v,1,2);
    }
    for (int k = 0; k < 3; ++k) {
        V axis = {v[0][k],v[1][k],v[2][k]};
        if (a[k][k] > lambda)
            center = add(center,mul(axis,dot(axis,rhs)/(a[k][k]+lambda)));
    }
    return center;
}

typedef struct {
    matrix a;
    V rhs, center, lo, hi;
    double lambda;
} fit;

/* One ternary digit per coordinate selects a free axis or a cell wall. */
static V candidate(const fit *f, int code)
{
    double x[] = {f->center.x,f->center.y,f->center.z};
    double lo[] = {f->lo.x,f->lo.y,f->lo.z}, hi[] = {f->hi.x,f->hi.y,f->hi.z};
    double rhs[] = {f->rhs.x,f->rhs.y,f->rhs.z};
    bool fixed[3];
    for (int k = 0; k < 3; ++k, code /= 3) {
        fixed[k] = code%3 != 0;
        if (!fixed[k]) continue;
        double wall = code%3 == 1 ? lo[k] : hi[k];
        for (int j = 0; j < 3; ++j) rhs[j] -= f->a[j][k]*(wall-x[k]);
        x[k] = wall;
    }
    matrix a = {0};
    for (int j = 0; j < 3; ++j) {
        if (fixed[j]) rhs[j] = 0;
        for (int k = 0; k < 3; ++k)
            if (!fixed[j] && !fixed[k]) a[j][k] = f->a[j][k];
    }
    return solve(a,(V){rhs[0],rhs[1],rhs[2]},(V){x[0],x[1],x[2]},f->lambda);
}

static bool inside(V p, V lo, V hi)
{
    return p.x >= lo.x && p.y >= lo.y && p.z >= lo.z &&
           p.x <= hi.x && p.y <= hi.y && p.z <= hi.z;
}

static bool minimize(const fit *f, const zm_vertex *planes, size_t count, V *point)
{
    double best = INFINITY;
    V result = {0};
    for (int code = 0; code < 27; ++code) {
        V x = candidate(f,code);
        if (!inside(x,f->lo,f->hi)) continue;
        V d = sub(x,f->center);
        double cost = f->lambda*dot(d,d);
        for (size_t i = 0; i < count; ++i) {
            double e = dot(unit(planes[i].n),sub(x,planes[i].p));
            cost += e*e;
        }
        if (cost < best) {
            best = cost;
            result = x;
        }
        if (!code) break;
    }
    if (!isfinite(best)) return false;
    *point = result;
    return true;
}

bool zm_qef(const zm_vertex *planes, size_t count, V lo, V hi, V *point)
{
    region r[] = {REGION(planes,count), REGION(point,1)};
    if (!separate(r,2) || !valid(lo) || !valid(hi)) return false;
    if (lo.x > hi.x || lo.y > hi.y || lo.z > hi.z) return false;
    fit f = {.lo=lo,.hi=hi,.lambda=32*DBL_EPSILON*count};
    for (size_t i = 0; i < count; ++i)
        f.center = add(f.center,mul(sub(planes[i].p,f.center),1.0/(i+1)));
    for (size_t i = 0; i < count; ++i) {
        V n = unit(planes[i].n);
        if (!valid(n)) return false;
        double row[] = {n.x,n.y,n.z};
        f.rhs = add(f.rhs,mul(n,dot(n,sub(planes[i].p,f.center))));
        for (int j = 0; j < 3; ++j)
            for (int k = 0; k < 3; ++k)
                f.a[j][k] += row[j]*row[k];
    }
    if (!valid(f.rhs)) return false;
    return minimize(&f,planes,count,point);
}

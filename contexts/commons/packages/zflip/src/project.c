/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "grid.h"

static size_t coord(const grid *g, size_t i, int a)
{
    return i/g->out.stride[a] % (g->extent[a]+1);
}

static bool interior(const grid *g, size_t i)
{
    for (int a=0; a<3; ++a)
        if (coord(g,i,a) == g->extent[a]) return false;
    return true;
}

static size_t neighbor(const grid *g, size_t i, int a, int sign)
{
    size_t j = coord(g,i,a), h = g->out.stride[a];
    if (sign < 0) return j ? i-h : i;
    return j+1 < g->extent[a] ? i+h : i;
}

static double center(const grid *g, size_t i, int a)
{
    if (a >= g->dim) return 0;
    double *u = g->before[a];
    return .5*(u[i]+u[i+g->out.stride[a]]);
}

static double derivative(const grid *g, size_t i, int a, int b)
{
    size_t l = neighbor(g,i,b,-1), r = neighbor(g,i,b,1);
    return .5*(center(g,r,a)-center(g,l,a));
}

static double magnitude(const double v[3])
{
    double m = 0;
    for (int a=0; a<3; ++a) if (fabs(v[a]) > m) m = fabs(v[a]);
    if (!m) return 0;
    double q = 0;
    for (int a=0; a<3; ++a) q += (v[a]/m)*(v[a]/m);
    double r = 1;
    for (int j=0; j<6; ++j) r = .5*(r+q/r);
    return r*m;
}

static void curl(grid *g)
{
    for (size_t i=0; i<g->out.count; ++i) {
        if (!interior(g,i)) continue;
        double w[3];
        for (int a=0; a<3; ++a) {
            int b=(a+1)%3, c=(a+2)%3;
            w[a] = derivative(g,i,c,b)-derivative(g,i,b,c);
            g->work[a][i] = w[a];
        }
        g->work[3][i] = magnitude(w);
    }
}

static double force(const grid *g, size_t i, int a)
{
    double n[3] = {0};
    for (int b=0; b<g->dim; ++b)
        n[b] = g->work[3][neighbor(g,i,b,1)]-g->work[3][neighbor(g,i,b,-1)];
    double norm = magnitude(n);
    if (norm < 1e-12) return 0;
    int b=(a+1)%3, c=(a+2)%3;
    return g->cfg.confinement*(n[b]*g->work[c][i]-n[c]*g->work[b][i])/norm;
}

static void faces(grid *g, double dt, bool correct)
{
    for (size_t i=0; i<g->out.count; ++i) {
        if (!interior(g,i)) continue;
        for (int a=0; a<g->dim; ++a) {
            size_t l = neighbor(g,i,a,-1);
            if (l == i || !(g->out.fluid[l] || g->out.fluid[i])) continue;
            double f = g->cfg.gravity[a];
            if (correct) f = g->out.pressure[l]-g->out.pressure[i];
            else if (g->cfg.confinement) f += .5*(force(g,i,a)+force(g,l,a));
            g->out.velocity[a][i] += dt*f;
        }
    }
}

static double divergence(const grid *g, size_t i)
{
    double sum = 0;
    for (int a=0; a<g->dim; ++a) {
        double *u = g->out.velocity[a];
        sum += u[i+g->out.stride[a]]-u[i];
    }
    return sum;
}

/* Air has zero pressure. Missing neighbors across walls contribute
   neither a diagonal entry nor a pressure difference. */
static double apply(const grid *g, size_t i, const double *p, double *diag)
{
    double v = 0;
    *diag = 0;
    for (int a=0; a<g->dim; ++a)
        for (int sign=-1; sign<=1; sign+=2) {
            size_t j = neighbor(g,i,a,sign);
            if (j != i) {
                v += p[i]-p[j];
                *diag += 1;
            }
        }
    return v;
}

static bool relax(grid *g)
{
    double peak = 0;
    for (size_t color=0; color<2; ++color)
        for (size_t i=0; i<g->out.count; ++i) {
            if (!g->out.fluid[i]) continue;
            if ((coord(g,i,0)+coord(g,i,1)+coord(g,i,2))%2 != color) continue;
            double diag;
            double r = -divergence(g,i)-apply(g,i,g->out.pressure,&diag);
            g->out.pressure[i] += r/diag;
            if (fabs(r) > peak) peak = fabs(r);
        }
    return peak < 1e-8;
}

static double initialize(grid *g)
{
    double *r=g->work[0], *d=g->work[1], *inv=g->work[2];
    double rho = 0;
    for (size_t i=0; i<g->out.count; ++i) {
        d[i] = 0;
        if (!g->out.fluid[i]) continue;
        double diag;
        apply(g,i,g->out.pressure,&diag);
        inv[i] = 1/diag;
        r[i] = -divergence(g,i);
        d[i] = r[i]*inv[i];
        rho += r[i]*d[i];
    }
    return rho;
}

static void pcg(grid *g)
{
    double *r=g->work[0], *d=g->work[1], *inv=g->work[2], *q=g->work[3];
    double rho = initialize(g);
    for (unsigned k=0; k<g->cfg.iterations && rho>1e-20; ++k) {
        double dot = 0, next = 0;
        for (size_t i=0; i<g->out.count; ++i) {
            if (!g->out.fluid[i]) continue;
            double diag;
            q[i] = apply(g,i,d,&diag);
            dot += d[i]*q[i];
        }
        if (!(dot > 0)) return;
        double alpha = rho/dot;
        for (size_t i=0; i<g->out.count; ++i) {
            if (!g->out.fluid[i]) continue;
            g->out.pressure[i] += alpha*d[i];
            r[i] -= alpha*q[i];
            next += r[i]*r[i]*inv[i];
        }
        for (size_t i=0; i<g->out.count; ++i)
            if (g->out.fluid[i]) d[i] = r[i]*inv[i]+next/rho*d[i];
        rho = next;
    }
}

bool zflip_project(grid *g, double dt)
{
    if (g->cfg.confinement) curl(g);
    faces(g,dt,false);
    if (g->cfg.solver == ZFLIP_PCG) pcg(g);
    else for (unsigned k=0; k<g->cfg.iterations; ++k) if (relax(g)) break;
    faces(g,1,true);
    for (size_t i=0; i<g->out.count; ++i) {
        if (!g->out.fluid[i]) continue;
        double v = fabs(divergence(g,i));
        if (!(v < 1e-5)) return false;
        if (v > g->out.max_div) g->out.max_div = v;
        g->out.pressure[i] /= dt;
        if (!isfinite(g->out.pressure[i])) return false;
    }
    return true;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Average faces to centers, then differentiate with one-sided wall stencils. */
static double derivative(grid g, size_t i, const size_t pos[3], int axis, int c)
{
    size_t s = g.stride[axis];
    size_t l = pos[axis] ? i-s : i;
    size_t h = pos[axis]+1 < g.n[axis] ? i+s : i;
    double *v = g.f[c];
    double scale = (l == i || h == i) ? 1 : 0.5;
    if (c == 9) return scale * (v[h]-v[l]);
    size_t d = g.stride[c];
    return 0.5 * scale * (v[h]+v[h+d]-v[l]-v[l+d]);
}

static void curl(grid g)
{
    CELLS(g) {
        size_t pos[] = {x,y,z}, i = INDEX(g);
        double mag = 0;
        for (int a = 0; a < 3; ++a) {
            int b = (a+1)%3, c = (a+2)%3;
            double w = derivative(g,i,pos,b,c) - derivative(g,i,pos,c,b);
            g.f[6+a][i] = w;
            mag += w*w;
        }
        g.f[9][i] = sqrt(mag);
    }
}

static void forces(grid g, zsmoke_options o)
{
    curl(g);
    CELLS(g) {
        size_t pos[] = {x,y,z}, i = INDEX(g);
        double n[3], mag = 0;
        for (int a = 0; a < 3; ++a) {
            n[a] = derivative(g,i,pos,a,9);
            mag += n[a]*n[a];
        }
        double strength = mag > 0 ? o.confinement / sqrt(mag) : 0;
        for (int a = 0; a < 3; ++a) {
            int b = (a+1)%3, c = (a+2)%3;
            g.f[10+a][i] = strength * (n[b]*g.f[6+c][i] - n[c]*g.f[6+b][i]);
        }
        g.f[11][i] += o.beta*(g.f[ZS_TEMPERATURE][i]-o.ambient)
                       - o.alpha*g.f[ZS_DENSITY][i];
    }
    CELLS(g) {
        size_t pos[] = {x,y,z}, i = INDEX(g);
        for (int a = 0; a < 3; ++a) {
            if (!pos[a]) continue;
            double *force = g.f[10+a];
            g.f[a][i] += 0.5*o.dt*(force[i]+force[i-g.stride[a]]);
        }
    }
}

static bool parameters(zsmoke_options o)
{
    double input[] = {o.dt,o.alpha,o.beta,o.ambient,o.confinement,
                      o.ignition,o.burn_rate,o.heat_yield,o.smoke_yield};
    for (size_t i = 0; i < sizeof input / sizeof *input; ++i)
        if (!isfinite(input[i]) || fabs(input[i]) > 1e40) return false;
    return o.dt > 0 && o.burn_rate >= 0 && o.confinement >= 0;
}

bool zsmoke_step(zsmoke *state, zsmoke_options o)
{
    if (!parameters(o) || !zsmoke_advect(state, o.dt, true)) return false;
    grid g;
    if (!zs_open(state, &g)) return false;
    CELLS(g) {
        size_t i = INDEX(g);
        if (g.f[ZS_TEMPERATURE][i] < o.ignition) continue;
        double burn = fmin(fmax(0, g.f[ZS_FUEL][i]), o.dt*o.burn_rate);
        g.f[ZS_FUEL][i] -= burn;
        g.f[ZS_TEMPERATURE][i] += burn*o.heat_yield;
        g.f[ZS_DENSITY][i] += burn*o.smoke_yield;
    }
    forces(g, o);
    return zsmoke_project(state);
}

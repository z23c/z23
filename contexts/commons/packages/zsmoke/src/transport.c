/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

typedef struct { double value, low, high; } sample;

static sample interpolate(grid g, const double *field, int component,
                          const double point[3])
{
    size_t base = 0;
    double t[3];
    for (int a = 0; a < 3; ++a) {
        size_t last = g.n[a] - (a != component);
        double q = point[a] - (a == component ? 0 : 0.5);
        q = fmin(last, fmax(0, q));
        size_t j = q >= last ? last - 1 : (size_t)q;
        base += j * g.stride[a];
        t[a] = q - j;
    }
    sample out = {0, INFINITY, -INFINITY};
    for (int corner = 0; corner < 8; ++corner) {
        size_t i = base;
        double weight = 1;
        for (int a = 0; a < 3; ++a) {
            int bit = (corner >> a) & 1;
            i += bit * g.stride[a];
            weight *= bit ? t[a] : 1-t[a];
        }
        double value = field[i];
        out.low = fmin(out.low, value);
        out.high = fmax(out.high, value);
        out.value += weight * value;
    }
    out.value = fmin(out.high, fmax(out.low, out.value));
    return out;
}

static sample trace(grid g, const double *field, int c, const size_t pos[3],
                    double dt)
{
    double start[3], mid[3], end[3];
    for (int a = 0; a < 3; ++a) start[a] = pos[a] + (a == c ? 0 : 0.5);
    for (int a = 0; a < 3; ++a)
        mid[a] = start[a] - 0.5*dt*interpolate(g, g.f[a], a, start).value;
    for (int a = 0; a < 3; ++a)
        end[a] = start[a] - dt*interpolate(g, g.f[a], a, mid).value;
    return interpolate(g, field, c, end);
}

static void transport_component(grid g, int c, double dt, bool corrected)
{
    double *dst = g.f[6+c], *pred = g.f[12];
    memset(pred, 0, g.volume * sizeof *pred);
    CELLS(g) {
        size_t pos[] = {x,y,z};
        if (c < 3 && !pos[c]) continue;
        pred[INDEX(g)] = trace(g, g.f[c], c, pos, dt).value;
    }
    memcpy(dst, pred, g.volume * sizeof *dst);
    if (!corrected) return;
    CELLS(g) {
        size_t pos[] = {x,y,z}, i = INDEX(g);
        if (c < 3 && !pos[c]) continue;
        sample donor = trace(g, g.f[c], c, pos, dt);
        double reverse = trace(g, pred, c, pos, -dt).value;
        double value = pred[i] + 0.5 * (g.f[c][i] - reverse);
        dst[i] = fmin(donor.high, fmax(donor.low, value));
    }
}

bool zsmoke_advect(zsmoke *state, double dt, bool corrected)
{
    grid g;
    if (!(dt > 0 && dt <= 1e40) || !zs_open(state, &g)) return false;
    for (int c = 0; c < 6; ++c) transport_component(g, c, dt, corrected);
    memcpy(g.f[0], g.f[6], 6 * g.volume * sizeof(double));
    return true;
}

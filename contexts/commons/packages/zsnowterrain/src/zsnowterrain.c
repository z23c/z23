/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsnowterrain/zsnowterrain.h"
#include <math.h>

double zst_height(zst_cell c)
{
    return c.loose_um * (255.0 / (255 + c.compaction)) * 1e-6;
}

static zst_cell *at(zst_grid g, unsigned x, unsigned row)
{
    return &g.cells[(size_t)row * g.width + x];
}

bool zst_sample(zst_grid g, unsigned x, unsigned row, double pitch, zst_surface *out)
{
    if (!out || !g.cells || x >= g.width || row >= g.height ||
        !(pitch >= 1e-6 && pitch <= 1e6))
        return false;
    unsigned xs[] = {x ? x - 1 : x, x, x + (x + 1 < g.width)};
    unsigned rows[] = {row ? row - 1 : row, row, row + (row + 1 < g.height)};
    double h[9];
    for (unsigned i = 0; i < 9; ++i)
        h[i] = zst_height(*at(g, xs[i % 3], rows[i / 3]));
    double dx = (h[2]-h[0] + 2*(h[5]-h[3]) + h[8]-h[6]) / (8*pitch);
    double dz = (h[6]-h[0] + 2*(h[7]-h[1]) + h[8]-h[2]) / (8*pitch);
    double inv = 1 / sqrt(1 + dx*dx + dz*dz);
    double lap = (h[1]+h[3]+h[5]+h[7] - 4*h[4]) / (pitch*pitch);
    *out = (zst_surface){-dx*inv, inv, -dz*inv, lap};
    return true;
}

static void compress(zst_cell *c, unsigned pressure)
{
    if (c->loose_um)
        c->compaction += ((255 - c->compaction) * pressure + 254) / 255;
}

bool zst_drive(zst_grid g, unsigned center, unsigned offset, unsigned radius,
               unsigned from, unsigned to, uint8_t pressure)
{
    if (!g.cells || from >= g.height || to >= g.height || center >= g.width ||
        offset > center || radius >= offset || radius > center - offset ||
        center + offset + radius >= g.width)
        return false;
    unsigned end = from > to ? from : to;
    for (unsigned y = from < to ? from : to; y <= end; ++y) {
        for (unsigned i = 0; i <= 2 * radius; ++i) {
            unsigned x = center - radius + i;
            unsigned load = ((i + y) % 3 == 0) ? pressure : (3u * pressure + 3) / 4;
            compress(at(g, x - offset, y), load);
            compress(at(g, x + offset, y), load);
        }
    }
    return true;
}

static void deposit(zst_cell *c, uint64_t mass, uint64_t water)
{
    if (!mass)
        return;
    uint64_t total = mass + c->loose_um;
    water += (uint64_t)c->wetness * c->loose_um;
    c->wetness = (water + total / 2) / total;
    c->compaction = (uint64_t)c->compaction * c->loose_um / total;
    c->loose_um = total;
}

typedef struct {
    int x, radius;
    double slope;
    uint32_t clearance, right_share;
} blade;

static unsigned blade_row(blade b, int y, int dx)
{
    return y - (int)round(dx * b.slope);
}

/* Each centre row maps to distinct cells in every column, including berms.
 * A dry pass therefore suffices to reject overflow before touching any row. */
static bool sweep(zst_grid g, blade b, int y, bool apply)
{
    uint64_t mass = 0, water = 0;
    for (int i = -b.radius; i <= b.radius; ++i) {
        zst_cell *c = at(g, b.x + i, blade_row(b, y, i));
        uint64_t keep = (uint64_t)b.clearance * (255 + c->compaction) / 255;
        if (c->loose_um <= keep)
            continue;
        uint64_t cut = c->loose_um - keep;
        mass += cut;
        water += cut * c->wetness;
        if (apply) {
            c->loose_um = keep;
            if (!keep)
                *c = (zst_cell){0};
        }
    }
    int edge = b.radius + 1;
    zst_cell *l = at(g, b.x - edge, blade_row(b, y, -edge));
    zst_cell *r = at(g, b.x + edge, blade_row(b, y, edge));
    uint64_t right = (mass * b.right_share + 5000) / 10000;
    if (right + r->loose_um > UINT32_MAX || mass - right + l->loose_um > UINT32_MAX)
        return false;
    if (apply) {
        uint64_t wet = mass ? (water + mass / 2) / mass : 0;
        deposit(l, mass - right, wet * (mass - right));
        deposit(r, right, wet * right);
    }
    return true;
}

bool zst_plow(zst_grid g, unsigned center, unsigned radius, unsigned first,
              unsigned last, double yaw, uint32_t clearance)
{
    if (!g.cells || center >= g.width || radius >= center ||
        center + radius + 1 >= g.width || first > last || last >= g.height ||
        !(yaw >= -60 && yaw <= 60))
        return false;
    double angle = yaw * 0.017453292519943295;
    blade b = {(int)center, (int)radius, tan(angle), clearance,
               (uint32_t)round(5000 * (1 + sin(angle)))};
    unsigned margin = (unsigned)round((radius + 1) * fabs(b.slope));
    if (first < margin || last + margin >= g.height)
        return false;
    for (int pass = 0; pass < 2; ++pass)
        for (unsigned y = first; y <= last; ++y)
            if (!sweep(g, b, y, pass != 0))
                return false;
    return true;
}

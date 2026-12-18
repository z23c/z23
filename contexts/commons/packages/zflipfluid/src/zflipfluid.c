/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void deposit(zff_grid g, zff_particle *p)
{
    if (p->mass == 0) return;
    zff_wall(g, p);
    zff_sample s[27];
    size_t n = zff_kernel(g, p->x, s, 27);
    for (size_t k = 0; k < n; ++k) {
        zff_node *node = g.nodes + s[k].index;
        double m = p->mass * s[k].weight;
        node->mass += m;
        for (unsigned i = 0; i < g.dim; ++i) {
            double v = p->v[i];
            for (unsigned j = 0; j < g.dim; ++j)
                v += p->c[i][j] * s[k].offset[j];
            node->v[i] += m * v;
        }
    }
}

bool zff_p2g(zff_grid g, zff_particle *p, size_t count)
{
    if (!zff_valid(g, p, count)) return false;
    size_t n = zff_shape(g);
    for (size_t i = 0; i < n; ++i) g.nodes[i] = (zff_node){0};
    for (size_t k = 0; k < count; ++k) deposit(g, p + k);
    for (size_t k = 0; k < n; ++k) {
        zff_node *node = g.nodes + k;
        if (node->mass == 0) continue;
        for (unsigned i = 0; i < g.dim; ++i) {
            node->v[i] /= node->mass;
            node->old[i] = node->v[i];
        }
    }
    return true;
}

static bool readable(zff_grid g)
{
    size_t n = zff_shape(g);
    for (size_t k = 0; k < n; ++k) {
        const zff_node *node = g.nodes + k;
        if (!(node->mass >= 0 && node->mass <= 1e50)) return false;
        for (unsigned i = 0; i < g.dim; ++i)
            if (!bounded(node->v[i]) || !bounded(node->old[i])) return false;
    }
    return true;
}

static void gather(zff_grid g, zff_particle *p, double flip, double apic)
{
    zff_sample s[27];
    size_t n = zff_kernel(g, p->x, s, 27);
    double pic[3] = {0}, delta[3] = {0}, c[3][3] = {0};
    for (size_t k = 0; k < n; ++k) {
        const zff_node *node = g.nodes + s[k].index;
        for (unsigned i = 0; i < g.dim; ++i) {
            double wv = s[k].weight * node->v[i];
            pic[i] += wv;
            delta[i] += s[k].weight * (node->v[i] - node->old[i]);
            for (unsigned j = 0; j < g.dim; ++j)
                c[i][j] += wv * s[k].offset[j];
        }
    }
    for (unsigned i = 0; i < g.dim; ++i) {
        p->v[i] = (1-flip)*pic[i] + flip*(p->v[i] + delta[i]);
        for (unsigned j = 0; j < g.dim; ++j)
            p->c[i][j] = apic * 4 * c[i][j] / (g.dx*g.dx);
    }
}

bool zff_g2p(zff_grid g, zff_particle *p, size_t count, double flip, double apic)
{
    if (!(flip >= 0 && flip <= 1 && apic >= 0 && apic <= 1) ||
        !zff_valid(g, p, count) || !readable(g)) return false;
    for (size_t k = 0; k < count; ++k)
        if (p[k].mass > 0) gather(g, p + k, flip, apic);
    return true;
}

static void move(zff_grid g, zff_particle *p, double dt)
{
    zff_particle mid = *p;
    gather(g, &mid, 0, 0);
    for (unsigned i = 0; i < g.dim; ++i)
        mid.x[i] += 0.5 * dt * mid.v[i];
    zff_wall(g, &mid);
    gather(g, &mid, 0, 0);
    for (unsigned i = 0; i < g.dim; ++i)
        p->x[i] += dt * mid.v[i];
    zff_wall(g, p);
}

bool zff_advect(zff_grid g, zff_particle *p, size_t count, double dt)
{
    if (!(dt >= 0 && dt <= 1e20) || !zff_valid(g, p, count) || !readable(g))
        return false;
    for (size_t k = 0; k < count; ++k)
        if (p[k].mass > 0) move(g, p + k, dt);
    return true;
}

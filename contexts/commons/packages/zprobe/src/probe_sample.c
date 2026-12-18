// SPDX-License-Identifier: Apache-2.0
#include "zprb_internal.h"

double zprb_visibility(zprb_moments m, double d)
{
    if (!isfinite(m.mean) || !isfinite(m.second) || !isfinite(d) ||
        m.mean < 0 || m.second < 0 || d < 0)
        return 0;
    if (d <= m.mean)
        return 1;
    double variance = fmax(0, m.second - m.mean*m.mean);
    if (variance == 0)
        return 0;
    double gap = d - m.mean;
    double ratio = gap / sqrt(variance);
    return 1 / (1 + ratio*ratio);
}

typedef struct {
    int x, y;
    double u, v;
} footprint;

static footprint locate(zprb_vec dir, int n)
{
    zprb_uv uv = {0};
    zprb_oct_encode(dir, &uv);
    double x = (uv.u+1)*n/2 + 0.5, y = (uv.v+1)*n/2 + 0.5;
    return (footprint){(int)x, (int)y, x-floor(x), y-floor(y)};
}

static double tap(footprint f, int i, int j)
{
    return (i ? f.u : 1-f.u) * (j ? f.v : 1-f.v);
}

static zprb_vec lookup(const zprb_probe *p, footprint f)
{
    zprb_vec c = {0};
    for (int j = 0; j < 2; ++j)
        for (int i = 0; i < 2; ++i)
            c = add(c, scale(p->irradiance[f.y+j][f.x+i], tap(f,i,j)));
    return c;
}

static double visibility(const zprb_probe *p, zprb_vec ray, double distance)
{
    footprint f = locate(ray,16);
    zprb_moments m = {0};
    for (int j = 0; j < 2; ++j) {
        for (int i = 0; i < 2; ++i) {
            zprb_moments t = p->depth[f.y+j][f.x+i];
            double w = tap(f,i,j);
            m.mean += t.mean*w;
            m.second += t.second*w;
        }
    }
    return zprb_visibility(m, distance);
}

typedef struct {
    size_t base[3];
    double frac[3];
    zprb_vec point, surface, normal;
    footprint atlas;
} query;

static bool cage(const zprb_grid *g, query *q)
{
    zprb_vec v = add(q->point, scale(g->origin,-1));
    double xyz[] = {v.x, v.y, v.z};
    for (int i = 0; i < 3; ++i) {
        double t = xyz[i] / g->spacing;
        if (!isfinite(t))
            return false;
        t = fmin(g->size[i]-1, fmax(0,t));
        q->base[i] = (size_t)t;
        q->frac[i] = t-floor(t);
    }
    return true;
}

static double corner(const zprb_grid *g, const query *q, int bits, zprb_vec *color)
{
    size_t at[3];
    double w = 1;
    for (int i = 0; i < 3; ++i) {
        int high = (bits >> i) & 1;
        at[i] = q->base[i] + high;
        w *= high ? q->frac[i] : 1-q->frac[i];
    }
    if (!w)
        return 0;
    const zprb_probe *p = &g->probes[zprb_grid_index(g,at[0],at[1],at[2])];
    if (!p->valid)
        return 0;
    zprb_vec lattice = {at[0], at[1], at[2]};
    zprb_vec center = add(add(g->origin, scale(lattice,g->spacing)), p->offset);
    zprb_vec ray = add(q->point, scale(center,-1));
    double d = length3(ray);
    *color = lookup(p,q->atlas);
    zprb_vec to_probe = add(center, scale(q->surface,-1));
    double wrap = 1;
    if (unit(to_probe,&to_probe))
        wrap = (1 + dot(to_probe,q->normal))*0.5;
    return w * wrap*wrap * (d == 0 ? 1 : visibility(p,ray,d));
}

bool zprb_sample(const zprb_grid *g, zprb_vec pos, zprb_vec normal,
                 zprb_vec view, double nb, double vb, zprb_vec *out)
{
    if (!out || !zprb_grid_valid(g) || !finite3(pos) || !unit(normal,&normal) ||
        !unit(view,&view) || !(nb >= 0 && vb >= 0))
        return false;
    query q = {.surface = pos, .normal = normal, .atlas = locate(normal,8)};
    q.point = add(pos, add(scale(normal,nb), scale(view,vb)));
    if (!cage(g,&q))
        return false;
    double total = 0;
    zprb_vec sum = {0};
    for (int i = 0; i < 8; ++i) {
        zprb_vec color = {0};
        double w = corner(g,&q,i,&color);
        if (w > 0) {
            total += w;
            sum = add(sum, scale(add(color,scale(sum,-1)), w/total));
        }
    }
    *out = sum;
    return true;
}

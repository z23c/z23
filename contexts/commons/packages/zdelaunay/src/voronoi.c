/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool append(zd_polygon *p, zd_point q)
{
    if (p->count == ZD_CELL) return false;
    p->vertex[p->count++] = q;
    return true;
}

static bool clip(const zd_polygon *in, zd_polygon *out, zd_point a, zd_point b)
{
    out->count = 0;
    zd_point u = in->vertex[in->count-1];
    zd_area left = zd_margin(u,a,b);
    double s = zd_estimate(&left);
    for (int i = 0; i < in->count; ++i) {
        zd_point v = in->vertex[i];
        zd_area right = zd_margin(v,a,b);
        double t = zd_estimate(&right);
        if ((s < 0 && t > 0) || (s > 0 && t < 0)) {
            zd_point q = {zd_intersection(&left,&right,u.x,v.x),
                          zd_intersection(&left,&right,u.y,v.y)};
            if (!append(out,q)) return false;
        }
        if (t >= 0 && !append(out,v)) return false;
        u = v;
        left = right;
        s = t;
    }
    return true;
}

bool zd_clip_cell(const zd_mesh *m, int site, zd_point lo, zd_point hi, zd_polygon *out)
{
    if (!zd_ready(m) || !out || site < 0 || site >= m->count ||
        !zd_valid(lo) || !zd_valid(hi) || lo.x >= hi.x || lo.y >= hi.y ||
        zd_overlap(m,out,sizeof *out)) return false;
    zd_polygon p[2] = {{4,{lo,{hi.x,lo.y},hi,{lo.x,hi.y}}}};
    int k = 0;
    for (int i = 0; i < m->count && p[k].count; ++i) {
        if (i == site) continue;
        if (!clip(&p[k],&p[1-k],m->site[site],m->site[i])) return false;
        k = 1-k;
    }
    *out = p[k];
    return true;
}

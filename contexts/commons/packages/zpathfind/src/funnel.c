/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool valid(zp_point p)
{
    return fabs(p.x) <= 1e150 && fabs(p.y) <= 1e150;
}

static bool same(zp_point a, zp_point b)
{
    return a.x == b.x && a.y == b.y;
}

static double turn(zp_point a, zp_point b, zp_point c)
{
    return (b.x-a.x)*(c.y-a.y) - (b.y-a.y)*(c.x-a.x);
}

typedef struct {
    zp_point *path;
    size_t used, limit;
} string_path;

static bool append(string_path *s, zp_point p)
{
    if (s->used && same(s->path[s->used-1],p)) return true;
    if (s->used == s->limit) return false;
    s->path[s->used++] = p;
    return true;
}

/* Restart at the opposite leg whenever a tightened leg crosses it. */
static bool pull(string_path *s, const zp_portal *g, size_t count, zp_point end)
{
    zp_point apex = s->path[s->used-1], left = apex, right = apex;
    size_t li = 0, ri = 0;
    for (size_t i = 0; i <= count; ++i) {
        zp_portal p = i == count ? (zp_portal){end,end} : g[i];
        if (turn(apex,right,p.right) >= 0) {
            if (!same(apex,right) && turn(apex,left,p.right) > 0) {
                if (!append(s,left)) return false;
                apex = right = left;
                i = li;
                continue;
            }
            right = p.right;
            ri = i;
        }
        if (turn(apex,left,p.left) <= 0) {
            if (!same(apex,left) && turn(apex,right,p.left) < 0) {
                if (!append(s,right)) return false;
                apex = left = right;
                i = ri;
                continue;
            }
            left = p.left;
            li = i;
        }
    }
    return append(s,end);
}

size_t zp_funnel(zp_point start, zp_point end, const zp_portal *g,
                 size_t count, zp_point *out, size_t limit)
{
    zp_span input = {g,count,sizeof *g}, output = {out,limit,sizeof *out};
    if (!valid(start) || !valid(end) || !limit || !out) return 0;
    if (!count) input = (zp_span){&start,1,sizeof start};
    if (!separate(input,output)) return 0;
    string_path s = {out,0,limit};
    append(&s,start);
    size_t first = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!valid(g[i].left) || !valid(g[i].right)) return 0;
        if (!same(g[i].left,g[i].right)) continue;
        if (!pull(&s,g+first,i-first,g[i].left)) return 0;
        first = i+1;
    }
    if (!pull(&s,g ? g+first : NULL,count-first,end)) return 0;
    return s.used;
}

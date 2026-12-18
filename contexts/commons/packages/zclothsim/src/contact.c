/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stdint.h>

enum { BUCKETS = 521 };
typedef struct { int64_t x, y, z; } cell;
typedef struct {
    cell key[ZC_POINTS];
    size_t head[BUCKETS], next[ZC_POINTS];
} grid;

static size_t bucket(cell k)
{
    return ((uint64_t)k.x*73856093u ^ (uint64_t)k.y*19349663u ^
            (uint64_t)k.z*83492791u) % BUCKETS;
}

static bool locate(vec p, double width, cell *k)
{
    vec q = mul(p, 1/width);
    if (!bounded(q)) return false;
    *k = (cell){(int64_t)floor(q.x), (int64_t)floor(q.y), (int64_t)floor(q.z)};
    return true;
}

static void separate(zc_cloth *s, size_t i, size_t j, const vec *old)
{
    zc_point *a = &s->point[i], *b = &s->point[j];
    double w = a->inv_mass + b->inv_mass;
    vec r = sub(a->p,b->p);
    double d = length(r), depth = s->thickness-d;
    if (w == 0 || depth <= 0) return;
    vec before = sub(old[i],old[j]);
    vec n = {0,0,1};
    if (d > 0) n = mul(r,1/d);
    else if (length(before) > 0) n = mul(before,1/length(before));
    vec slip = sub(before,mul(n,dot(before,n)));
    vec correction = mul(n,depth);
    double t = length(slip);
    if (t > 0)
        correction = add(correction,mul(slip,fmin(1,s->friction*depth/t)));
    a->p = add(a->p,mul(correction,a->inv_mass/w));
    b->p = sub(b->p,mul(correction,b->inv_mass/w));
}

static void insert(grid *g, size_t i, cell k)
{
    size_t h = bucket(k);
    g->key[i] = k;
    g->next[i] = g->head[h];
    g->head[h] = i;
}

static bool same(cell a, cell b)
{
    return a.x==b.x && a.y==b.y && a.z==b.z;
}

static bool relocate(grid *g, size_t j, const zc_cloth *s)
{
    cell k;
    if (!locate(s->point[j].p,s->thickness,&k)) return false;
    if (same(k,g->key[j])) return true;
    size_t *link = &g->head[bucket(g->key[j])];
    while (*link!=j) link=&g->next[*link];
    *link = g->next[j];
    insert(g,j,k);
    return true;
}

static size_t neighbors(const grid *g, cell k, size_t *ids)
{
    size_t count = 0;
    for (int x=-1; x<=1; ++x)
        for (int y=-1; y<=1; ++y)
            for (int z=-1; z<=1; ++z) {
                cell v = {k.x+x,k.y+y,k.z+z};
                for (size_t j=g->head[bucket(v)]; j<ZC_POINTS; j=g->next[j])
                    if (same(v,g->key[j])) ids[count++]=j;
            }
    return count;
}

bool zc_contacts(zc_cloth *s, const vec *old)
{
    grid g;
    for (size_t i=0; i<BUCKETS; ++i) g.head[i]=ZC_POINTS;
    for (size_t i=0; i<s->points; ++i) {
        cell k;
        if (!locate(s->point[i].p,s->thickness,&k)) return false;
        size_t ids[ZC_POINTS];
        size_t count = neighbors(&g,k,ids);
        for (size_t n=0; n<count; ++n) {
            separate(s,i,ids[n],old);
            if (!relocate(&g,ids[n],s)) return false;
        }
        if (!locate(s->point[i].p,s->thickness,&k)) return false;
        insert(&g,i,k);
    }
    return true;
}

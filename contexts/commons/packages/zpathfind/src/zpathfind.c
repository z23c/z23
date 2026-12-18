/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stdlib.h>

static double distance(zp_grid g, size_t a, size_t b)
{
    return hypot((double)(a%g.width) - (double)(b%g.width),
                 (double)(a/g.width) - (double)(b/g.width));
}

/* Compare the next two boundary times by cross multiplication. */
bool zp_visible(zp_grid g, size_t a, size_t b)
{
    size_t n = cells(g), w = g.width;
    if (a >= n || b >= n || g.walls[a] || g.walls[b]) return false;
    int64_t dx = (int64_t)(b%w) - (int64_t)(a%w);
    int64_t dy = (int64_t)(b/w) - (int64_t)(a/w);
    size_t sx = dx < 0 ? SIZE_MAX : 1;
    size_t sy = dy < 0 ? 0-w : w;
    dx = llabs(dx);
    dy = llabs(dy);
    int64_t error = dy-dx;
    while (a != b) {
        if (!error && (g.walls[a+sx] || g.walls[a+sy])) return false;
        int64_t old = error;
        if (old <= 0) { a += sx; error += 2*dy; }
        if (old >= 0) { a += sy; error -= 2*dx; }
        if (g.walls[a]) return false;
    }
    return true;
}

bool zp_clear(zp_grid g, const size_t *p, size_t count)
{
    if (!count || count > cells(g) || !p || !zp_visible(g,p[0],p[0])) return false;
    for (size_t i = 1; i < count; ++i)
        if (!zp_visible(g,p[i-1],p[i])) return false;
    return true;
}

double zp_length(zp_grid g, const size_t *p, size_t count)
{
    if (!zp_clear(g,p,count)) return INFINITY;
    double sum = 0;
    for (size_t i = 1; i < count; ++i) sum += distance(g,p[i-1],p[i]);
    return sum;
}

/* The heap and its inverse share storage with the search records. */
typedef struct {
    zp_grid grid;
    zp_node *nodes;
    size_t goal, used;
    zp_mode mode;
} search;

static bool before(zp_node *v, size_t a, size_t b)
{
    return v[a].priority < v[b].priority ||
           (v[a].priority == v[b].priority && a < b);
}

static void place(zp_node *v, size_t slot, size_t item)
{
    v[slot].item = item;
    v[item].slot = slot;
}

static void promote(search *s, size_t id)
{
    zp_node *v = s->nodes;
    size_t i = v[id].slot;
    if (i == SIZE_MAX) i = s->used++;
    while (i) {
        size_t p = (i-1)/2;
        if (!before(v,id,v[p].item)) break;
        place(v,i,v[p].item);
        i = p;
    }
    place(v,i,id);
}

static size_t pop(search *s)
{
    zp_node *v = s->nodes;
    size_t id = v[0].item, last = v[--s->used].item, i = 0;
    while (i < s->used/2) {
        size_t c = 2*i+1;
        if (c+1 < s->used && before(v,v[c+1].item,v[c].item)) ++c;
        if (!before(v,v[c].item,last)) break;
        place(v,i,v[c].item);
        i = c;
    }
    if (s->used) place(v,i,last);
    v[id].closed = true;
    return id;
}

static void relax(search *s, size_t a, size_t b)
{
    zp_node *v = s->nodes;
    if (v[b].closed || !zp_visible(s->grid,a,b)) return;
    size_t p = a;
    if (s->mode == ZP_THETA && zp_visible(s->grid,v[a].parent,b))
        p = v[a].parent;
    double cost = v[p].cost + distance(s->grid,p,b);
    if (cost >= v[b].cost) return;
    v[b].cost = cost;
    v[b].priority = cost + distance(s->grid,b,s->goal);
    v[b].parent = p;
    promote(s,b);
}

static void expand(search *s, size_t a)
{
    zp_grid g = s->grid;
    for (int dy = -1; dy <= 1; ++dy) {
        size_t y = a/g.width + dy;
        if (y >= g.height) continue;
        for (int dx = -1; dx <= 1; ++dx) {
            size_t x = a%g.width + dx;
            if (x < g.width) relax(s,a,y*g.width+x);
        }
    }
}

static size_t trace(zp_node *v, size_t id, size_t *out, size_t limit)
{
    size_t count = 1;
    for (size_t i = id; i != v[i].parent; i = v[i].parent) ++count;
    if (count > limit) return 0;
    for (size_t i = count; i; --i) {
        out[i-1] = id;
        id = v[id].parent;
    }
    return count;
}

size_t zp_search(zp_grid g, size_t start, size_t goal, zp_mode mode,
                 zp_node *v, size_t cap, size_t *out, size_t limit)
{
    zp_span work = {v,cap,sizeof *v}, path = {out,limit,sizeof *out};
    if (!buffers(g,work,path) || (mode != ZP_ASTAR && mode != ZP_THETA)) return 0;
    size_t n = cells(g);
    if (start >= n || goal >= n || g.walls[start] || g.walls[goal]) return 0;
    for (size_t i = 0; i < n; ++i)
        v[i] = (zp_node){.cost=INFINITY, .slot=SIZE_MAX};
    search s = {g,v,goal,0,mode};
    v[start].cost = 0;
    v[start].parent = start;
    promote(&s,start);
    while (s.used) {
        size_t a = pop(&s);
        if (a == goal) return trace(v,a,out,limit);
        expand(&s,a);
    }
    return 0;
}

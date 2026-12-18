/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
#include <float.h>

static double dot(zb_vec a, zb_vec b)
{
    return a.x[0]*b.x[0] + a.x[1]*b.x[1] + a.x[2]*b.x[2];
}

static zb_vec along(zb_vec p, zb_vec d, double s)
{
    for (int i = 0; i < 3; ++i) p.x[i] += s*d.x[i];
    return p;
}

static zb_vec segment(zb_vec p, zb_vec a, zb_vec b)
{
    zb_vec d = sub(b,a);
    double len = dot(d,d), s = dot(sub(p,a),d);
    if (s <= 0) return a;
    if (s >= len) return b;
    return along(a,d,s/len);
}

static void update(zb_nearest *best, zb_vec p, zb_vec q, uint32_t id)
{
    zb_vec d = sub(p,q);
    double d2 = dot(d,d);
    if (d2 < best->distance2 || (d2 == best->distance2 && id < best->prim_id))
        *best = (zb_nearest){true, id, d2, q};
}

static void project(zb_nearest *best, zb_vec p, const zb_tri *tri, uint32_t id)
{
    zb_vec a = tri->a, b = tri->b, c = tri->c;
    zb_vec ab = sub(b,a), ac = sub(c,a), ap = sub(p,a);
    zb_vec n = cross(ab,ac);
    double scale = 0;
    for (int i = 0; i < 3; ++i)
        if (fabs(n.x[i]) > scale) scale = fabs(n.x[i]);
    if (scale > 0)
        for (int i = 0; i < 3; ++i) n.x[i] /= scale;
    double len = scale * dot(n,n);
    double u = dot(cross(ap,ac),n), v = dot(cross(ab,ap),n);
    if (len > 0 && u >= 0 && v >= 0 && u+v <= len) {
        update(best,p,along(along(a,ab,u/len),ac,v/len),id);
        return;
    }
    update(best,p,segment(p,a,b),id);
    update(best,p,segment(p,b,c),id);
    update(best,p,segment(p,c,a),id);
}

static double lower_bound(zb_vec p, zb_box b)
{
    zb_vec q = p;
    for (int i = 0; i < 3; ++i) {
        if (p.x[i] < b.lo.x[i]) q.x[i] = b.lo.x[i];
        if (p.x[i] > b.hi.x[i]) q.x[i] = b.hi.x[i];
    }
    zb_vec d = sub(p,q);
    return dot(d,d);
}

zb_nearest zb_point(const zb_tree *t, zb_vec p)
{
    zb_nearest best = {.distance2 = DBL_MAX};
    if (!ready(t) || !valid_vec(p)) return best;
    uint32_t stack[ZB_STACK] = {0};
    int top = 1;
    while (top) {
        const zb_node *node = &t->nodes[stack[--top]];
        if (lower_bound(p,node->box) > best.distance2) continue;
        if (!node->count) {
            uint32_t i = node->first;
            bool right = lower_bound(p,t->nodes[i+1].box) < lower_bound(p,t->nodes[i].box);
            stack[top++] = i + !right;
            stack[top++] = i + right;
            continue;
        }
        for (uint32_t i = 0; i < node->count; ++i) {
            uint32_t id = t->ids[node->first+i];
            project(&best,p,&t->tris[id],id);
        }
    }
    return best;
}

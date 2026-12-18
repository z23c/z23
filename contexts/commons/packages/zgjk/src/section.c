/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Parallel solids of revolution have a polygonal meridian section.
   Solve its boundary directly, including ties around a whole circle. */
static bool rounded(const Shape *s)
{
    return s->kind == ZGJK_CONE || s->kind == ZGJK_CYLINDER;
}

static bool axial(const Shape *s)
{
    return rounded(s) || s->kind == ZGJK_SPHERE || s->kind == ZGJK_CAPSULE;
}

static void profile(const Shape *s, Vec radial, Vec p[4])
{
    Vec h = mul(zgjk_axis(s),s->kind == ZGJK_SPHERE ? 0 : s->half_height);
    Vec base = sub(s->center,h), top = add(s->center,h);
    Vec bottom = mul(radial,rounded(s) ? s->radius : 0);
    Vec upper = s->kind == ZGJK_CONE ? (Vec){0} : bottom;
    p[0] = sub(base,bottom);
    p[1] = add(base,bottom);
    p[2] = add(top,upper);
    p[3] = sub(top,upper);
}

static void edge(Vertex a, Vertex b, Vec plane, Result *r, double eps)
{
    Vec u = sub(b.v,a.v);
    if (norm(u) <= eps) return;
    Vec n = unit(cross(u,plane));
    double h = dot(a.v,n);
    if (h < -eps || h >= r->depth) return;
    double t = -dot(a.v,u)/dot(u,u);
    if (t < -eps/norm(u) || t > 1+eps/norm(u)) return;
    t = fmax(0,fmin(1,t));
    r->depth = fmax(0,h);
    r->normal = n;
    r->a = add(a.a,mul(sub(b.a,a.a),t));
    r->b = add(a.b,mul(sub(b.b,a.b),t));
}

static bool boundary(const Vertex v[16], int i, int j, Vec plane, double eps)
{
    Vec u = sub(v[j].v,v[i].v);
    if (norm(u) <= eps) return false;
    Vec n = unit(cross(u,plane));
    for (int k=0; k<16; ++k)
        if (dot(n,sub(v[k].v,v[i].v)) > eps) return false;
    return true;
}

static bool penetrate(const Vec a[4], const Vec b[4], Vec plane, Result *r)
{
    Vertex v[16];
    double size = 0;
    for (int i=0; i<16; ++i) {
        v[i] = (Vertex){a[i/4],b[i%4],sub(a[i/4],b[i%4])};
        size = fmax(size,norm(v[i].v));
    }
    double eps = size*64*DBL_EPSILON;
    Result best = {.depth=DBL_MAX};
    for (int i=0; i<16; ++i) {
        for (int j=0; j<16; ++j) {
            if (!boundary(v,i,j,plane,eps)) continue;
            Vec n = unit(cross(sub(v[j].v,v[i].v),plane));
            if (dot(n,v[i].v) < -eps) return false;
            edge(v[i],v[j],plane,&best,eps);
        }
    }
    if (best.depth == DBL_MAX) return false;
    *r = best;
    return true;
}

bool zgjk_section(Pair pair, Result *r)
{
    const Shape *a = pair.a, *b = pair.b;
    if (!axial(a) || !axial(b) || (!rounded(a) && !rounded(b))) return false;
    const Shape *solid = rounded(a) ? a : b;
    if (!solid->radius || !solid->half_height) return false;
    Vec axis = zgjk_axis(rounded(a) ? a : b);
    const Shape *other = rounded(a) ? b : a;
    if (other->kind != ZGJK_SPHERE && norm(cross(axis,zgjk_axis(other))) > 8*DBL_EPSILON)
        return false;
    Vec plane = cross(axis,sub(b->center,a->center));
    if (norm(plane) <= pair.eps)
        plane = cross(axis,fabs(axis.x)<0.7 ? (Vec){1,0,0} : (Vec){0,1,0});
    Vec radial = unit(cross(unit(plane),axis));
    Vec pa[4], pb[4];
    profile(a,radial,pa);
    profile(b,radial,pb);
    return penetrate(pa,pb,unit(cross(axis,radial)),r);
}

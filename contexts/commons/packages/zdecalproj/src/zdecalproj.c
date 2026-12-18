/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdecalproj/zdecalproj.h"
#include <math.h>
#include <stdint.h>

typedef struct { double p[3]; zdp_vec3 n; } point;
typedef struct { zdp_vertex *out; size_t used, cap; } sink;
enum { corners = 9 };

static zdp_vec3 add(zdp_vec3 a, zdp_vec3 b)
{
    return (zdp_vec3){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zdp_vec3 scale(zdp_vec3 a, double s)
{
    return (zdp_vec3){a.x*s, a.y*s, a.z*s};
}

static zdp_vec3 sub(zdp_vec3 a, zdp_vec3 b)
{
    return add(a, scale(b, -1));
}

static double dot(zdp_vec3 a, zdp_vec3 b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zdp_vec3 area_vector(zdp_vec3 a, zdp_vec3 b, zdp_vec3 c)
{
    b = sub(b, a);
    c = sub(c, a);
    return (zdp_vec3){b.y*c.z-b.z*c.y, b.z*c.x-b.x*c.z, b.x*c.y-b.y*c.x};
}

static bool bounded(zdp_vec3 p)
{
    return fabs(p.x) <= 1e70 && fabs(p.y) <= 1e70 && fabs(p.z) <= 1e70;
}

static zdp_vec3 unit(zdp_vec3 n, zdp_vec3 fallback)
{
    double m = fmax(fabs(n.x), fmax(fabs(n.y), fabs(n.z)));
    if (m == 0) return fallback;
    n = (zdp_vec3){n.x/m,n.y/m,n.z/m};
    return scale(n, 1/sqrt(dot(n,n)));
}

static bool valid_box(const zdp_box *b, const zdp_vec3 axis[3])
{
    for (int i = 0; i < 3; ++i) {
        if (!(b->half_extent[i] >= 1e-70 && b->half_extent[i] <= 1e70))
            return false;
        if (!bounded(axis[i])) return false;
        for (int j = 0; j <= i; ++j)
            if (fabs(dot(axis[i],axis[j]) - (i == j)) > 1e-12) return false;
    }
    return bounded(b->center) && fabs(b->cos_angle_cutoff) <= 1 &&
           b->normal_offset >= 0 && b->normal_offset <= 1e70 &&
           b->depth_fade >= 0 && b->depth_fade <= 1;
}

static bool separate(const void *ptr[4], const size_t bytes[4])
{
    for (int i = 0; i < 4; ++i) {
        uintptr_t a = (uintptr_t)ptr[i];
        if (!ptr[i] || bytes[i] > UINTPTR_MAX-a) return false;
        for (int j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)ptr[j];
            if (a < b+bytes[j] && b < a+bytes[i]) return false;
        }
    }
    return true;
}

/* Always interpolate from the inside endpoint for shared edges. */
static point intersection(point in, point out, int k, double side)
{
    double t = (side-in.p[k])/(out.p[k]-in.p[k]);
    point q;
    for (int i = 0; i < 3; ++i)
        q.p[i] = (1-t)*in.p[i] + t*out.p[i];
    q.p[k] = side;
    q.n = add(scale(in.n, 1-t), scale(out.n, t));
    return q;
}

static int clip(const point *src, int n, point *dst, int k, double side)
{
    int m = 0;
    point a = src[n-1];
    for (int i = 0; i < n; ++i) {
        point b = src[i];
        double da = side*a.p[k]-1, db = side*b.p[k]-1;
        if ((da < 0 && db > 0) || (da > 0 && db < 0)) {
            if (m == corners) return -1;
            dst[m++] = da < 0 ? intersection(a,b,k,side) : intersection(b,a,k,side);
        }
        if (db <= 0) {
            if (m == corners) return -1;
            dst[m++] = b;
        }
        a = b;
    }
    return m;
}

static double clamp(double x)
{
    return x < 0 ? 0 : x > 1 ? 1 : x;
}

static double fade(double distance, double width)
{
    if (distance < 0.0) return 0.0;
    if (width == 0 || distance >= width) return 1;
    double t = clamp(distance/width);
    return t*t*(3-2*t);
}

static zdp_vertex vertex(const zdp_box *b, const zdp_vec3 *axis, point q, zdp_vec3 face)
{
    zdp_vec3 n = unit(q.n, face);
    zdp_vec3 p = b->center;
    double offset = b->normal_offset;
    for (int i = 0; i < 3; ++i) {
        double h = b->half_extent[i], d = dot(n,axis[i]);
        p = add(p, scale(axis[i], h*q.p[i]));
        double room = fmax(0.0, h*(1-(d < 0 ? -q.p[i] : q.p[i])));
        if (fabs(d)*offset > room && d != 0) offset = room/fabs(d);
    }
    double angle = fade(dot(n,b->forward)-b->cos_angle_cutoff, 1-b->cos_angle_cutoff);
    return (zdp_vertex){add(p,scale(n,offset)), n, clamp((q.p[0]+1)*0.5),
                        clamp((q.p[1]+1)*0.5), angle*fade(1-fabs(q.p[2]),b->depth_fade)};
}

static bool emit(sink *s, zdp_vertex *v, int n, zdp_vec3 face)
{
    for (int i = 2; i < n; ++i) {
        zdp_vec3 area = area_vector(v[0].position,v[i-1].position,v[i].position);
        if (dot(area,face) <= 0) continue;
        if (s->cap-s->used < 3) return false;
        if (s->out) {
            s->out[s->used] = v[0];
            s->out[s->used+1] = v[i-1];
            s->out[s->used+2] = v[i];
        }
        s->used += 3;
    }
    return true;
}

static bool project(const zdp_box *b, const zdp_vec3 *axis, const zdp_triangle *t, sink *s)
{
    point poly[2][corners];
    const zdp_vec3 *p = t->position;
    for (int i = 0; i < 3; ++i) {
        if (!bounded(p[i]) || !bounded(t->normal[i])) return false;
        poly[0][i].n = t->normal[i];
        for (int j = 0; j < 3; ++j)
            poly[0][i].p[j] = dot(sub(p[i],b->center),axis[j])/b->half_extent[j];
    }
    zdp_vec3 face = unit(area_vector(p[0],p[1],p[2]), (zdp_vec3){0});
    if (dot(face,face) == 0 || dot(face,b->forward) < b->cos_angle_cutoff) return true;
    int n = 3;
    for (int i = 0; i < 6; ++i) {
        n = clip(poly[i%2],n,poly[1-i%2],i/2,i%2 ? 1 : -1);
        if (n < 3) return n >= 0;
    }
    zdp_vertex v[corners];
    for (int i = 0; i < n; ++i) {
        v[i] = vertex(b,axis,poly[0][i],face);
        zdp_vec3 delta = sub(v[i].position,b->center);
        for (int j = 0; j < 3; ++j)
            if (fabs(dot(delta,axis[j])) > b->half_extent[j]*(1+1e-6)) return false;
    }
    return emit(s,v,n,face);
}

bool zdecalproj_project(const zdp_box *box, const zdp_triangle *mesh,
                        size_t triangles, zdp_vertex *out, size_t capacity,
                        size_t *count)
{
    if (triangles > SIZE_MAX/sizeof *mesh || capacity > SIZE_MAX/sizeof *out)
        return false;
    const void *ptr[] = {box,mesh,out,count};
    const size_t bytes[] = {sizeof *box,triangles*sizeof *mesh,capacity*sizeof *out,sizeof *count};
    if (!separate(ptr,bytes)) return false;
    const zdp_vec3 axis[] = {box->right,box->up,box->forward};
    if (!valid_box(box,axis)) return false;
    sink s = {NULL,0,capacity};
    for (int pass = 0; pass < 2; ++pass) {
        s.used = 0;
        for (size_t i = 0; i < triangles; ++i)
            if (!project(box,axis,mesh+i,&s)) return false;
        s.out = out;
    }
    *count = s.used;
    return true;
}

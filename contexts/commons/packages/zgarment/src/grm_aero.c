// SPDX-License-Identifier: Apache-2.0
#include "zgrm_internal.h"

static void face_force(const zgrm_world *w, zgrm_work *s, zgrm_face f, vec wind)
{
    const zgrm_point *a = s->point+f.i, *b = s->point+f.j, *c = s->point+f.k;
    vec normal = cross(sub(b->x,a->x),sub(c->x,a->x));
    double size = length(normal);
    if (size < 1e-14)
        return;
    vec n = scale(normal,1/size);
    vec rel = sub(wind,scale(add(a->v,add(b->v,c->v)),1.0/3));
    double speed = length(rel);
    if (speed < 1e-12)
        return;
    double vn = dot(rel,n);
    // Lift is perpendicular to flow and invariant to triangle winding.
    vec lateral = sub(scale(n,speed),scale(rel,vn/speed));
    vec force = add(scale(rel,w->drag),scale(lateral,copysign(w->lift,vn)));
    vec share = scale(force,size*fabs(vn)/6);
    s->force[f.i] = add(s->force[f.i],share);
    s->force[f.j] = add(s->force[f.j],share);
    s->force[f.k] = add(s->force[f.k],share);
}

void zgrm_forces(const zgrm_world *w, zgrm_work *s, double t)
{
    vec wind = add(w->wind,scale(w->gust,sin(2*acos(-1.0)*w->frequency*t)));
    for (unsigned i=0; i<w->count; ++i) {
        vec rel = sub(wind,s->point[i].v);
        s->force[i] = scale(rel,w->strand_drag*length(rel));
    }
    for (unsigned i=0; i<w->faces; ++i)
        face_force(w,s,w->face[i],wind);
}

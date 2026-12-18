// SPDX-License-Identifier: Apache-2.0
#include "zgrm_internal.h"

static vec perpendicular(vec axis)
{
    if (length(axis) < 1e-14)
        return (vec){1,0,0};
    vec basis = fabs(axis.x) < fabs(axis.y) ? (vec){1,0,0} : (vec){0,1,0};
    vec v = cross(axis,basis);
    return scale(v,1/length(v));
}

static double project(zgrm_point *p, vec old, const zgrm_capsule *c,
                      double t, double dt, unsigned pass)
{
    vec a = mix(c->a,c->next_a,t), b = mix(c->b,c->next_b,t);
    vec axis = sub(b,a);
    double d2 = dot(axis,axis);
    double u = d2 > 0 ? fmin(1,fmax(0,dot(sub(p->x,a),axis)/d2)) : 0;
    vec offset = sub(p->x,mix(a,b,u));
    double d = length(offset), depth = c->radius-d;
    if (depth <= 0 || p->pinned)
        return depth;
    vec n = d > 1e-14 ? scale(offset,1/d) : perpendicular(axis);
    if (pass == 0) {
        vec motion = mix(sub(c->next_a,c->a),sub(c->next_b,c->b),u);
        vec rel = sub(sub(p->x,old),scale(motion,dt));
        vec tangent = sub(rel,scale(n,dot(n,rel)));
        double slip = length(tangent);
        if (slip > 0)
            p->x = sub(p->x,scale(tangent,fmin(1,c->friction*depth/slip)));
    }
    // Break a symmetric cycle between opposing contact normals.
    if (pass == 8) {
        vec side = cross(axis,n);
        double span = length(side);
        vec tangent = span > 1e-14 ? scale(side,1/span) : perpendicular(n);
        p->x = add(p->x,scale(tangent,depth));
    }
    p->x = add(p->x,scale(n,depth+1e-10));
    return depth;
}

bool zgrm_contacts(const zgrm_world *w, zgrm_work *s, unsigned step)
{
    double dt = 1.0/w->substeps;
    for (unsigned i=0; i<w->count; ++i) {
        for (unsigned pass=0; ; ++pass) {
            double worst = 0;
            for (unsigned j=0; j<w->capsules; ++j) {
                double depth = project(s->point+i,s->old[i],w->capsule+j,
                                       (double)step/w->substeps,dt,pass);
                if (!isfinite(depth))
                    return false;
                worst = fmax(worst,depth);
            }
            if (worst <= 0 || (s->point[i].pinned && worst <= 1e-8))
                break;
            if (pass >= 63 || s->point[i].pinned)
                return false;
        }
    }
    return true;
}

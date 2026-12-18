// SPDX-License-Identifier: Apache-2.0
#include "zgrm_internal.h"

// Signed rotation between consistently oriented faces. The derivatives at
// the edge endpoints balance the opposite vertices' force and torque.
static bool hinge(zgrm_point **p, vec *g, double *error, double rest)
{
    vec e = sub(p[1]->x,p[0]->x);
    vec u = sub(p[2]->x,p[0]->x), v = sub(p[3]->x,p[0]->x);
    vec a = cross(e,u), b = cross(v,e);
    double d = length(e);
    if (d < 1e-12 || length(a) < 1e-14 || length(b) < 1e-14)
        return false;
    double angle = atan2(dot(e,cross(a,b))/d,dot(a,b));
    *error = remainder(angle-rest, 2*acos(-1.0));
    g[2] = scale(a,-d/dot(a,a));
    g[3] = scale(b,-d/dot(b,b));
    g[1] = scale(add(scale(g[2],dot(e,u)),scale(g[3],dot(e,v))),-1/dot(e,e));
    g[0] = scale(add(g[1],add(g[2],g[3])),-1);
    return true;
}

static double weight(const zgrm_point *p)
{
    return p->pinned ? 0 : 1/p->mass;
}

static void solve_link(const zgrm_link *c, zgrm_point *points, double *lambda, double h)
{
    zgrm_point *p[4] = {points+c->i,points+c->j};
    vec g[4];
    double error;
    unsigned n = 2;
    if (c->kind == ZGRM_BEND) {
        n = 4;
        p[2] = points+c->k;
        p[3] = points+c->l;
        if (!hinge(p,g,&error,c->rest))
            return;
    } else {
        vec delta = sub(p[0]->x,p[1]->x);
        double d = length(delta);
        error = d-c->rest;
        g[0] = d > 1e-14 ? scale(delta,1/d) : (vec){1,0,0};
        g[1] = scale(g[0],-1);
    }
    double alpha = c->compliance/(h*h), denom = alpha;
    for (unsigned i=0; i<n; ++i)
        denom += weight(p[i])*dot(g[i],g[i]);
    if (denom == 0)
        return;
    double dl = (-error-alpha*(*lambda))/denom;
    if (c->kind == ZGRM_TETHER)
        dl = fmin(dl,-*lambda);
    *lambda += dl;
    for (unsigned i=0; i<n; ++i)
        p[i]->x = add(p[i]->x,scale(g[i],weight(p[i])*dl));
}

void zgrm_solve(const zgrm_world *w, zgrm_work *s, double h)
{
    for (unsigned i=0; i<w->links; ++i)
        s->lambda[i] = 0;
    for (unsigned k=0; k<w->iterations; ++k)
        for (unsigned i=0; i<w->links; ++i)
            solve_link(w->link+i,s->point,s->lambda+i,h);
}

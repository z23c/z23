// SPDX-License-Identifier: Apache-2.0
#include "zstr_internal.h"

// World rotation variation gives Jq = [d]x. The Schur block has one
// axial eigenvalue and two equal transverse eigenvalues.
static void stretch(zstr_particle *p, zstr_frame *f, bool pinned, double alpha)
{
    double a = pinned ? 0 : p[0].inv_mass;
    double b = p[1].inv_mass;
    double w = pinned ? 0 : f->inv_inertia;
    double l = f->length;
    double axial = (a+b)/(l*l) + alpha;
    vec d = director(f->q);
    vec edge = scale(sub(p[1].pos,p[0].pos),1/l);
    vec rhs = sub(sub(d,edge),scale(f->stretch_lambda,alpha));
    vec parallel = scale(d,dot(d,rhs));
    if (axial+w == 0)
        return;
    vec dl = scale(sub(rhs,parallel),1/(axial+w));
    if (axial > 0)
        dl = add(dl,scale(parallel,1/axial));
    f->stretch_lambda = add(f->stretch_lambda,dl);
    p[0].pos = sub(p[0].pos,scale(dl,a/l));
    p[1].pos = add(p[1].pos,scale(dl,b/l));
    if (w > 0)
        f->q = unit(mul(increment(scale(cross(dl,d),w)),f->q));
}

// Right perturbations in each local frame give Jacobian rows
// e x v - w e and e x v + w e for relative quaternion (w,v).
static void bend_axis(zstr_frame *f, double a, vec e, double alpha)
{
    double b = f[1].inv_inertia;
    quat q = shortest(mul(conjugate(f[0].q),f[1].q));
    vec u = cross(e,q.v);
    vec ga = sub(u,scale(e,q.w)), gb = add(u,scale(e,q.w));
    double denom = a*dot(ga,ga) + b*dot(gb,gb) + alpha;
    if (denom == 0)
        return;
    double c = dot(e,sub(scale(q.v,2),f->rest));
    double dl = -(c + alpha*dot(e,f->bend_lambda))/denom;
    f->bend_lambda = add(f->bend_lambda,scale(e,dl));
    if (a > 0)
        f[0].q = unit(mul(f[0].q,increment(scale(ga,a*dl))));
    if (b > 0)
        f[1].q = unit(mul(f[1].q,increment(scale(gb,b*dl))));
}

void zstr_solve(zstr_rod *r, bool pinned, double h)
{
    double factor = 1/(h*h);
    for (size_t i=0; i+2<r->count; ++i) {
        zstr_frame *f = &r->frames[i];
        double a = pinned && i==0 ? 0 : f->inv_inertia;
        bend_axis(f,a,(vec){1,0,0},r->alpha_bend*factor);
        bend_axis(f,a,(vec){0,1,0},r->alpha_bend*factor);
        bend_axis(f,a,(vec){0,0,1},r->alpha_twist*factor);
    }
    for (size_t i=0; i+1<r->count; ++i)
        stretch(&r->particles[i],&r->frames[i],pinned && i==0,r->alpha_stretch*factor);
}

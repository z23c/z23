/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* One scalar strain contributes -k C g and the tangent -k g g^T.
   In the initial residual the elastic tangent acts on old velocity. */
static void row(Assembly *a, const size_t *idx, int n, const V *g,
                double force, double weight, bool elastic)
{
    double speed = 0;
    const zcf_mesh *m = a->m;
    for (int j=0; j<n; ++j) {
        size_t i = idx[j];
        V v = a->product ? m->work[i].p : m->nodes[i].v;
        speed += dot(g[j],v);
    }
    for (int j=0; j<n; ++j) {
        zcf_work *w = &m->work[idx[j]];
        if (a->product) {
            w->ap = add(w->ap,mul(g[j],weight*speed));
        } else {
            w->force = add(w->force,mul(g[j],force));
            w->diagonal += weight*dot(g[j],g[j]);
            if (elastic) w->r = sub(w->r,mul(g[j],weight*speed));
        }
    }
}

static void strain(Assembly *a, const size_t *idx, int n, const V *g,
                   double c, double k)
{
    a->energy += 0.5*k*c*c;
    row(a,idx,n,g,-k*c,k*a->step.dt*a->step.dt,true);
}

static void air(Assembly *a, const size_t *idx, V normal, double area2)
{
    V g[3], relative = a->step.wind;
    for (int j=0; j<3; ++j) {
        g[j] = mul(normal,1.0/3);
        relative = sub(relative,mul(a->m->nodes[idx[j]].v,1.0/3));
    }
    double s = dot(normal,relative);
    double b = a->step.drag*0.5*area2*fabs(s);
    row(a,idx,3,g,b*s,2*b*a->step.dt,false);
}

static bool material(const zcf_face *f)
{
    return isfinite(f->k_u) && f->k_u>=0 && isfinite(f->k_v) && f->k_v>=0
        && isfinite(f->k_uv) && f->k_uv>=0;
}

static bool triangle(Assembly *a, const zcf_face *f)
{
    const double (*uv)[2] = f->uv;
    double u1=uv[1][0]-uv[0][0], v1=uv[1][1]-uv[0][1];
    double u2=uv[2][0]-uv[0][0], v2=uv[2][1]-uv[0][1];
    double d = u1*v2-u2*v1;
    if (!material(f) || !isfinite(d) || d==0) return false;
    double du[3]={(v1-v2)/d,v2/d,-v1/d};
    double dv[3]={(u2-u1)/d,-u2/d,u1/d};
    V x[3];
    for (int j=0; j<3; ++j) {
        if (f->i[j]>=a->m->n) return false;
        x[j]=a->m->nodes[f->i[j]].x;
    }
    V e=sub(x[1],x[0]), h=sub(x[2],x[0]);
    V u=add(mul(e,du[1]),mul(h,du[2]));
    V v=add(mul(e,dv[1]),mul(h,dv[2]));
    V normal=cross(e,h);
    double lu=norm(u), lv=norm(v), area2=norm(normal);
    if (!(lu>0 && lv>0 && area2>0 && isfinite(area2))) return false;
    V gu[3], gv[3], gs[3];
    for (int j=0; j<3; ++j) {
        gu[j]=mul(u,du[j]/lu);
        gv[j]=mul(v,dv[j]/lv);
        gs[j]=add(mul(u,dv[j]),mul(v,du[j]));
    }
    double scale=0.25*d*d;
    strain(a,f->i,3,gu,lu-1,scale*f->k_u);
    strain(a,f->i,3,gv,lv-1,scale*f->k_v);
    strain(a,f->i,3,gs,dot(u,v),scale*f->k_uv);
    if (a->step.drag>0) air(a,f->i,mul(normal,1/area2),area2);
    return true;
}

static bool hinge_data(const zcf_hinge *h)
{
    return h->rest_length>0 && isfinite(h->rest_length)
        && h->rest_area>0 && isfinite(h->rest_area)
        && h->stiffness>=0 && isfinite(h->stiffness)
        && fabs(h->rest_angle)<=3.141592653589793;
}

/* Oriented faces (0,1,2) and (1,0,3). The opposite gradients
   are negative unit normals divided by the corresponding heights. */
static bool bending(Assembly *a, const zcf_hinge *h)
{
    V x[4], g[4];
    if (!hinge_data(h)) return false;
    for (int j=0; j<4; ++j) {
        if (h->i[j]>=a->m->n) return false;
        for (int l=0; l<j; ++l)
            if (h->i[l]==h->i[j]) return false;
        x[j]=a->m->nodes[h->i[j]].x;
    }
    V e=sub(x[1],x[0]), p=sub(x[2],x[0]), q=sub(x[3],x[0]);
    V n=cross(e,p), m=cross(q,e);
    double len=norm(e), b=norm(n), c=norm(m);
    if (!(len>0 && b>0 && c>0)) return false;
    n=mul(n,1/b);
    m=mul(m,1/c);
    double theta=atan2(dot(mul(e,1/len),cross(n,m)),dot(n,m));
    double angle=remainder(theta-h->rest_angle,6.283185307179586);
    g[2]=mul(n,-len/b);
    g[3]=mul(m,-len/c);
    g[1]=mul(add(mul(g[2],dot(p,e)),mul(g[3],dot(q,e))),-1/dot(e,e));
    g[0]=mul(add(g[1],add(g[2],g[3])),-1);
    double k=3*h->stiffness*h->rest_length*h->rest_length/h->rest_area;
    strain(a,h->i,4,g,angle,k);
    return true;
}

bool zcf_assemble(Assembly *a)
{
    const zcf_mesh *m=a->m;
    for (size_t j=0; j<m->nf; ++j)
        if (!triangle(a,&m->faces[j])) return false;
    for (size_t j=0; j<m->nh; ++j)
        if (!bending(a,&m->hinges[j])) return false;
    return isfinite(a->energy);
}

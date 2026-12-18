/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static V unit(V a) { return mul(a,1/norm(a)); }

/* Half the squared sum avoids cancellation near a reversal. */
static double denominator(V a, V b)
{
    V s = add(a,b);
    return 0.5*dot(s,s);
}

/* A shortest rotation has no direction-independent limit at -a. In the
   reversal cap first turn about u, then transport from -a. Reject the
   intervening band so the two incompatible charts never meet. */
static bool admissible(V a, V b)
{
    double d = denominator(a,b);
    return d < 1e-24 || d >= 4e-24;
}

static V start_tangent(V a, V b)
{
    return denominator(a,b) < 1e-24 ? mul(a,-1) : a;
}

static V curvature(V a, V b)
{
    return mul(cross(a,b),2/denominator(a,b));
}

static V connection(V a, V b)
{
    return mul(curvature(start_tangent(a,b),b),0.5);
}

static V transport(V a, V b, V u)
{
    a = start_tangent(a,b);
    V k = cross(a,b);
    V axis = mul(k,1/sqrt(denominator(a,b)));
    V rotated = add(add(mul(u,dot(a,b)),cross(k,u)),mul(axis,dot(axis,u)));
    return unit(normal(rotated,b));
}

static bool material(double b, double k, double rho)
{
    return scalar(b) && b >= 0 && scalar(k) && k >= 0 && positive(rho);
}

bool zh_init(zh_rod *r, const V *points, size_t n, double b, double k, double rho)
{
    if (!r || !points || n < 2 || n > ZH_CAP || !material(b,k,rho)
        || !separate(r,sizeof *r,points,n*sizeof *points)) return false;
    zh_rod tmp = {.n=n,.bend=b,.twist=k,.density=rho};
    for (size_t i=0; i<n; ++i) {
        if (!valid(points[i])) return false;
        tmp.node[i].x = points[i];
        if (!i) continue;
        V e = sub(points[i],points[i-1]);
        zh_edge *p = &tmp.edge[i-1];
        p->length = norm(e);
        if (!positive(p->length)) return false;
        V t = p->reference_t = unit(e);
        if (i == 1) {
            V seed = fabs(t.x)<0.8 ? (V){1,0,0} : (V){0,1,0};
            p->reference_u = unit(normal(seed,t));
        } else {
            zh_edge *prev = &tmp.edge[i-2];
            if (!admissible(prev->reference_t,t)) return false;
            p->reference_u = transport(prev->reference_t,t,prev->reference_u);
        }
    }
    *r = tmp;
    return true;
}

static bool edge_ok(const zh_edge *p)
{
    V a = p->reference_t, u = p->reference_u;
    return positive(p->length) && scalar(p->theta) && scalar(p->omega)
        && scalar(p->reference_twist) && fabs(norm(a)-1)<1e-10
        && fabs(norm(u)-1)<1e-10 && fabs(dot(a,u))<1e-10;
}

static bool frames(const zh_rod *r, zh_result *out, double *len)
{
    for (size_t i=0; i<r->n; ++i) {
        const zh_node *n = &r->node[i];
        if (!valid(n->x) || !valid(n->velocity) || !valid(n->load)
            || !scalar(n->k1_bar) || !scalar(n->k2_bar) || !scalar(n->m_bar)) return false;
        if (!i) continue;
        const zh_edge *p = &r->edge[i-1];
        V e = sub(n->x,r->node[i-1].x);
        len[i-1] = norm(e);
        if (!positive(len[i-1]) || !edge_ok(p)) return false;
        zh_sample *q = &out->at[i-1];
        q->t = unit(e);
        if (!admissible(p->reference_t,q->t)) return false;
        q->u = transport(p->reference_t,q->t,p->reference_u);
        q->v = cross(q->t,q->u);
        q->bishop_u = q->u;
        if (i>1) {
            const zh_sample *prev = &out->at[i-2];
            if (!admissible(prev->t,q->t)) return false;
            q->bishop_u = transport(prev->t,q->t,prev->bishop_u);
        }
        q->bishop_v = cross(q->t,q->bishop_u);
        q->m1 = add(mul(q->u,cos(p->theta)),mul(q->v,sin(p->theta)));
        q->m2 = cross(q->t,q->m1);
    }
    return true;
}

static double twist_angle(const zh_sample *a, const zh_sample *b, double old)
{
    V u = transport(a->t,b->t,a->u);
    double angle = atan2(dot(cross(u,b->u),b->t),dot(u,b->u));
    return old + remainder(angle-old,2*acos(-1));
}

/* Reverse differentiation with respect to unit tangents. The connection
   terms include the spin of each temporally transported reference frame. */
static void joint(const zh_rod *r, zh_result *out, size_t i, const double *len)
{
    zh_sample *a = &out->at[i-1], *b = &out->at[i];
    const zh_edge *p = &r->edge[i-1], *q = &r->edge[i];
    double l = (p->length+q->length)*0.5;
    double d = denominator(a->t,b->t);
    bool reversal = d < 1e-24;
    double sign = reversal ? -1 : 1;
    double cap = sqrt(8e24);
    V k = b->kb = reversal ? mul(a->u,cap) : curvature(a->t,b->t);

    /* Incoming material coordinates. In the cap k follows u exactly. */
    double w1 = reversal ? cap*cos(p->theta) : dot(k,a->m1);
    double w2 = reversal ? -cap*sin(p->theta) : dot(k,a->m2);
    double e1 = w1-r->node[i].k1_bar, e2 = w2-r->node[i].k2_bar;
    double g1 = r->bend*e1/l, g2 = r->bend*e2/l;
    double moment = r->bend*(r->node[i].k2_bar*w1-r->node[i].k1_bar*w2)/l;
    b->ref_twist = twist_angle(a,b,q->reference_twist);
    b->integrated = q->theta-p->theta+b->ref_twist;
    double m = b->integrated-r->node[i].m_bar;
    double tau = r->twist*m/l;
    out->bending += 0.5*(e1*g1+e2*g2);
    out->twisting += 0.5*tau*m;
    a->torque += tau-moment;
    b->torque -= tau;

    /* Temporal spin is -connection.dt. The half turn reverses the
       incoming spin and tangent variation in spatial transport. */
    V spin = connection(a->t,b->t);
    V ca = connection(p->reference_t,a->t);
    V cb = connection(q->reference_t,b->t);
    V da = mul(add(spin,ca),sign*tau);
    V db = mul(sub(spin,cb),tau);
    if (!reversal) {
        /* Frame tilt drops out since k is perpendicular to the tangent. */
        da = sub(da,mul(ca,moment));
        V g = add(mul(a->m1,g1),mul(a->m2,g2));
        double h = dot(g,k);
        da = add(da,mul(sub(mul(cross(b->t,g),2),mul(b->t,h)),1/d));
        db = add(db,mul(sub(mul(cross(g,a->t),2),mul(a->t,h)),1/d));
    }
    V left = mul(normal(da,a->t),1/len[i-1]);
    V right = mul(normal(db,b->t),1/len[i]);
    a->force = add(a->force,left);
    b->force = add(b->force,sub(right,left));
    out->at[i+1].force = sub(out->at[i+1].force,right);
}

bool zh_evaluate(const zh_rod *r, zh_result *out)
{
    if (!r || !out || r->n<2 || r->n>ZH_CAP
        || !separate(r,sizeof *r,out,sizeof *out)
        || !material(r->bend,r->twist,r->density)) return false;
    zh_result tmp = {0};
    double len[ZH_CAP];
    if (!frames(r,&tmp,len)) return false;
    for (size_t i=1; i+1<r->n; ++i) joint(r,&tmp,i,len);
    *out = tmp;
    return true;
}

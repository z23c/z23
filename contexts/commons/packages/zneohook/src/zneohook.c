/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zneohook/zneohook.h"
#include "algebra.h"

static void rotate(zn_mat *a, int i, int j, double c, double s)
{
    zn_vec x=a->c[i], y=a->c[j];
    a->c[i]=add(scale(x,c),scale(y,-s));
    a->c[j]=add(scale(x,s),scale(y,c));
}

static double length3(zn_vec x)
{
    return hypot(hypot(x.x,x.y),x.z);
}

/* One-sided Jacobi rotation, with bounded tangent. */
static bool pair(zn_mat *a, zn_mat *v, int i, int j)
{
    zn_vec x=a->c[i], y=a->c[j];
    double magnitude=fmax(length3(x),length3(y));
    if (magnitude==0) return false;
    x=(zn_vec){x.x/magnitude,x.y/magnitude,x.z/magnitude};
    y=(zn_vec){y.x/magnitude,y.y/magnitude,y.z/magnitude};
    double p=dot(x,x), q=dot(y,y), r=dot(x,y);
    if (fabs(r)<=4*DBL_EPSILON*sqrt(p)*sqrt(q)) return false;
    double d=(q-p)*0.5, h=fabs(d)+fabs(r);
    double t=(r/h)/(d/h+copysign(sqrt((d/h)*(d/h)+(r/h)*(r/h)),d));
    double c=1/sqrt(1+t*t);
    rotate(a,i,j,c,c*t);
    rotate(v,i,j,c,c*t);
    return true;
}


static zn_vec unit(zn_vec x)
{
    double n=length3(x);
    return (zn_vec){x.x/n,x.y/n,x.z/n};
}

static zn_mat basis(zn_mat a)
{
    if (dot(a.c[0],a.c[0])==0) return eye;
    zn_vec x=unit(a.c[0]), z=cross(x,a.c[1]);
    if (length3(z)==0)
        z=cross(x,eye.c[fabs(x.x)<0.8 ? 0 : 1]);
    z=unit(z);
    return (zn_mat){{x,cross(z,x),z}};
}

bool zn_svd(const zn_mat *f, zn_factors *out)
{
    if (!f || !out || !finite_matrix(*f)) return false;
    zn_mat a=*f, v=eye;
    double h=0;
    for (int i=0; i<3; ++i) {
        zn_vec b=a.c[i];
        h=fmax(h,fmax(fabs(b.x),fmax(fabs(b.y),fabs(b.z))));
    }
    if (h>0) for (int i=0; i<3; ++i) {
        zn_vec b=a.c[i];
        a.c[i]=(zn_vec){b.x/h,b.y/h,b.z/h};
    }
    for (int k=0; k<32; ++k) {
        bool changed=pair(&a,&v,0,1);
        changed |= pair(&a,&v,0,2);
        changed |= pair(&a,&v,1,2);
        if (!changed) break;
    }
    for (int i=0; i<2; ++i) for (int j=i+1; j<3; ++j)
        if (length3(a.c[i])<length3(a.c[j])) {
            rotate(&a,i,j,0,1);
            rotate(&v,i,j,0,1);
        }
    zn_mat u=basis(a), vs=v, vt=transpose(v);
    double s[3];
    for (int i=0; i<3; ++i) {
        s[i]=dot(u.c[i],a.c[i])*h;
        vs.c[i]=scale(v.c[i],s[i]);
    }
    zn_factors result={u,v,product(u,vt),product(vs,vt),{s[0],s[1],s[2]}};
    if (!finite_matrix(result.stretch)) return false;
    *out=result;
    return true;
}

static zn_mat edges(zn_nodes x)
{
    zn_mat a;
    for (int i=0;i<3;++i) a.c[i]=add(x.v[i+1],scale(x.v[0],-1));
    return a;
}

static bool reference(zn_nodes rest, zn_mat *inv, double *volume)
{
    zn_mat a=edges(rest), b=cof(a);
    double j=det(a);
    if (!isfinite(j) || fabs(j)<6*DBL_MIN) return false;
    for (int i=0;i<3;++i) b.c[i]=scale(b.c[i],1/j);
    *volume=fabs(j)/6;
    *inv=transpose(b);
    return finite_matrix(b);
}

bool zn_gradient(const zn_nodes *rest, const zn_nodes *x, zn_mat *out)
{
    zn_mat inv;
    double volume;
    if (!rest || !x || !out || !reference(*rest,&inv,&volume)) return false;
    zn_mat f=product(edges(*x),inv);
    if (!finite_matrix(f)) return false;
    *out=f;
    return true;
}

static bool material(zn_material *m)
{
    if (!(m->mu>0 && m->lambda>0 && m->fiber_modulus>=0 &&
          m->activation>=0 && m->activation<=1)) return false;
    if (!isfinite(m->mu+m->lambda+m->fiber_modulus) || !valid(m->fiber)) return false;
    if (m->fiber_modulus>0) {
        double n=dot(m->fiber,m->fiber);
        if (!isfinite(n) || n<DBL_MIN) return false;
        m->fiber=unit(m->fiber);
    }
    return true;
}

static zn_mat fiber_gradient(zn_vec b, zn_vec a, double length)
{
    if (length==0) return (zn_mat){0};
    zn_vec n=scale(b,1/length);
    return (zn_mat){{scale(n,a.x),scale(n,a.y),scale(n,a.z)}};
}

bool zn_evaluate(const zn_mat *f, const zn_material *m, zn_response *out)
{
    if (!f || !m || !out) return false;
    zn_material t=*m;
    if (!material(&t)) return false;
    double j=det(*f), d=j-1;
    double energy=t.mu*(0.5*(norm2(*f)-3)-d)+0.5*t.lambda*d*d;
    zn_mat p=cof(*f);
    for (int i=0;i<3;++i)
        p.c[i]=add(scale(f->c[i],t.mu),scale(p.c[i],t.lambda*d-t.mu));
    if (t.fiber_modulus>0) {
        zn_vec b=apply(*f,t.fiber);
        double length=sqrt(dot(b,b)), e=length-(1-t.activation);
        zn_mat g=fiber_gradient(b,t.fiber,length);
        energy+=0.5*t.fiber_modulus*e*e;
        for (int i=0;i<3;++i)
            p.c[i]=add(p.c[i],scale(g.c[i],t.fiber_modulus*e));
    }
    if (!isfinite(energy) || !finite_matrix(p)) return false;
    *out=(zn_response){energy,j,p};
    return true;
}

static zn_nodes pullback(zn_mat p, zn_mat inv, double s)
{
    zn_mat h=product(p,transpose(inv));
    zn_nodes g={0};
    for (int i=0;i<3;++i) {
        g.v[i+1]=scale(h.c[i],s);
        g.v[0]=add(g.v[0],scale(g.v[i+1],-1));
    }
    return g;
}

static bool finite_nodes(zn_nodes g)
{
    for (int i=0;i<4;++i) if (!valid(g.v[i])) return false;
    return true;
}

bool zn_forces(const zn_nodes *rest, const zn_nodes *x, const zn_material *m,
               zn_nodes *out)
{
    zn_mat inv;
    double volume;
    if (!rest || !x || !out || !reference(*rest,&inv,&volume)) return false;
    zn_mat f=product(edges(*x),inv);
    zn_response r;
    if (!zn_evaluate(&f,m,&r)) return false;
    zn_nodes force=pullback(r.stress,inv,-volume);
    if (!finite_nodes(force)) return false;
    *out=force;
    return true;
}

typedef struct {
    zn_nodes x;
    zn_mat inv;
    zn_material m;
    const double *w;
    double compliance[3], multiplier[3];
} step;

enum { DEV, HYDRO, FIBER };

static double constraint(step *s, int id, zn_mat f, zn_mat *p)
{
    if (id==HYDRO) {
        *p=cof(f);
        return (det(f)-1)-s->m.mu/s->m.lambda;
    }
    if (id==FIBER) {
        zn_vec b=apply(f,s->m.fiber);
        double length=sqrt(dot(b,b));
        *p=fiber_gradient(b,s->m.fiber,length);
        return length-(1-s->m.activation);
    }
    double length=sqrt(norm2(f));
    for (int i=0;i<3;++i) p->c[i]=scale(f.c[i],length>0 ? 1/length : 0);
    return length;
}

/* Limit a linearized update near collapse in deformation space. */
static double bounded_delta(step *s, zn_nodes g, double delta)
{
    for (int i=0;i<4;++i) g.v[i]=scale(g.v[i],s->w[i]);
    zn_mat direction=product(edges(g),s->inv);
    double n=sqrt(norm2(direction));
    if (!isfinite(n) || !isfinite(delta)) return NAN;
    double limit=n>0 ? 0.5/n : DBL_MAX;
    return fabs(delta)>limit ? copysign(limit,delta) : delta;
}

static bool project_one(step *s, int id)
{
    zn_mat p;
    double c=constraint(s,id,product(edges(s->x),s->inv),&p);
    zn_nodes g=pullback(p,s->inv,1);
    double a=s->compliance[id], denom=a;
    for (int i=0;i<4;++i) denom+=s->w[i]*dot(g.v[i],g.v[i]);
    if (!isfinite(denom) || !isfinite(c)) return false;
    if (denom==0) return true;
    double delta=-(c+a*s->multiplier[id])/denom;
    delta=bounded_delta(s,g,delta);
    s->multiplier[id]+=delta;
    if (!isfinite(s->multiplier[id])) return false;
    for (int i=0;i<4;++i)
        s->x.v[i]=add(s->x.v[i],scale(g.v[i],s->w[i]*delta));
    return finite_nodes(s->x);
}

static bool parameters(const double w[4], double dt, unsigned iterations)
{
    if (!w || !iterations || !(dt>0) || !isfinite(dt)) return false;
    for (int i=0;i<4;++i) if (w[i]<0 || !isfinite(w[i])) return false;
    return true;
}

bool zn_project(const zn_nodes *rest, zn_nodes *x, const zn_material *m,
                const double w[4], double dt, unsigned iterations)
{
    if (!rest || !x || !m || !parameters(w,dt,iterations))
        return false;
    step s={.x=*x,.m=*m,.w=w};
    double volume;
    if (!material(&s.m) || !reference(*rest,&s.inv,&volume)) return false;
    double k[]={m->mu,m->lambda,m->fiber_modulus};
    int count=k[FIBER]>0 ? 3 : 2;
    for (int i=0;i<count;++i) s.compliance[i]=1/k[i]/volume/dt/dt;
    for (unsigned n=0;n<iterations;++n)
        for (int i=0;i<count;++i)
            if (!project_one(&s,i)) return false;
    *x=s.x;
    return true;
}

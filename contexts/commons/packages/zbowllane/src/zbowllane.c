/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

unsigned zbowllane_value(unsigned x) { return x; }

bool zb_inverse(M m,M *out)
{
    V a=row(m,0), b=row(m,1), c=row(m,2);
    V u=cross(b,c), v=cross(c,a), w=cross(a,b);
    double det=dot(a,u);
    if (!(a.x>0 && w.z>0 && det>1e-12)) return false;
    *out=(M){{{u.x,v.x,w.x},{u.y,v.y,w.y},{u.z,v.z,w.z}}};
    for (int i=0;i<3;i++)
        for (int j=0;j<3;j++) out->a[i][j]/=det;
    return true;
}

static void accumulate(zb_ball *b,double mass,V p,V diagonal,V axis,double axial)
{
    double x[]={p.x,p.y,p.z}, n[]={axis.x,axis.y,axis.z};
    double d[]={diagonal.x,diagonal.y,diagonal.z};
    b->mass+=mass;
    b->com=add(b->com,mul(p,mass));
    for (int i=0;i<3;i++)
        for (int j=0;j<3;j++) {
            double t=i==j ? d[i]+dot(p,p) : 0;
            b->inertia.a[i][j]+=mass*(t-x[i]*x[j]+axial*(n[i]*n[j]));
        }
}

static void sphere(zb_ball *b,double r,double density)
{
    double q=0.4*r*r;
    accumulate(b,4*PI*r*r*r*density/3,(V){0},(V){q,q,q},(V){0},0);
}

static double extent(V a) { return fmax(a.x,fmax(a.y,a.z)); }
static bool overlap(const zb_design *d,const zb_ball *out)
{
    uintptr_t a=(uintptr_t)d,b=(uintptr_t)out;
    return a<=b ? b-a<sizeof(*d) : a-b<sizeof(*out);
}

static void cylinder(zb_ball *b,V p,V n,double r,double l,double density)
{
    double t=(3*r*r+l*l)/12;
    accumulate(b,-PI*r*r*l*density,p,(V){t,t,t},n,r*r/2-t);
}

/* A radial bore intersects a sphere in a cylinder and a spherical cap.
   Three Gauss points integrate all disk moments through degree four. */
static void bore(zb_ball *b,V n,double lo,double hi,double r,double radius,double rho)
{
    hi=fmin(hi,radius);
    if (hi<=lo) return;
    double cut=sqrt(fmax(0,radius*radius-r*r));
    double end=fmin(hi,cut);
    if (end>lo) cylinder(b,mul(n,(lo+end)/2),n,r,end-lo,rho);
    lo=fmax(lo,cut);
    if (hi<=lo) return;
    double half=(hi-lo)/2;
    for (int i=-1;i<=1;i++) {
        double t=lo+half*(1+i*sqrt(.6));
        double q=(radius*radius-t*t)/4;
        double mass=-rho*4*PI*q*half*(i ? 5 : 8)/9;
        accumulate(b,mass,mul(n,t),(V){q,q,q},n,q);
    }
}

static bool clear_bore(const zb_design *d,size_t i,V n)
{
    zb_hole h=d->holes[i];
    double bound=hypot(h.radius,h.length/2);
    if (d->core_density && norm(sub(h.center,d->offset))<extent(d->axes)+bound)
        return false;
    for (size_t k=0;k<i;k++) {
        zb_hole other=d->holes[k];
        V delta=sub(other.center,h.center);
        V side=unit(cross(n,cross(delta,n)));
        double reach=h.radius+other.radius+fabs(dot(side,other.axis))*other.length/2;
        if (dot(delta,side)<=reach && norm(delta)<bound+hypot(other.radius,other.length/2))
            return false;
    }
    return true;
}

static bool drill(zb_ball *b,const zb_design *d,size_t i)
{
    zb_hole h=d->holes[i];
    double r=h.radius,l=h.length;
    if (!(r>0 && r<=.025 && l>0 && l<=.18 && fabs(norm(h.axis)-1)<1e-10 &&
          norm(h.center)<d->radius)) return false;
    V n=unit(h.axis), p=h.center;
    if (!clear_bore(d,i,n)) return false;
    double along=fabs(dot(n,p))+l/2, radial=norm(cross(n,p))+r;
    double limit=d->cover_density==d->filler ? d->radius : d->radius-d->shell;
    if (along*along+radial*radial<=limit*limit) {
        cylinder(b,p,n,r,l,d->filler);
        return true;
    }
    if (norm(cross(n,p))>1e-14 || norm(p)<l/2 || along>d->radius+1e-14) return false;
    n=unit(p);
    bore(b,n,along-l,along,r,d->radius,d->cover_density);
    bore(b,n,along-l,along,r,d->radius-d->shell,d->filler-d->cover_density);
    return true;
}

static bool core(zb_ball *b,const zb_design *d)
{
    V a=d->axes;
    if (a.x==0 && a.y==0 && a.z==0) return d->core_density==0 && norm(d->offset)==0;
    if (!(a.x>0 && a.y>0 && a.z>0 && d->core_density>0 &&
          d->core_density<=30000 && norm(d->offset)+extent(a)<=d->radius-d->shell))
        return false;
    double m=4*PI*a.x*a.y*a.z*(d->core_density-d->filler)/3;
    double x=a.x*a.x/5,y=a.y*a.y/5,z=a.z*a.z/5;
    accumulate(b,m,d->offset,(V){y+z,x+z,x+y},(V){0},0);
    return true;
}


/* Symmetric Jacobi rotations preserve the trace and principal values. */
static void rotate(M *m,int p,int q)
{
    double (*a)[3]=m->a;
    if (fabs(a[p][q])<1e-18) return;
    double angle=.5*atan2(2*a[p][q],a[q][q]-a[p][p]);
    double c=cos(angle),s=sin(angle);
    for (int k=0;k<3;k++) {
        double x=a[p][k],y=a[q][k];
        a[p][k]=c*x-s*y;
        a[q][k]=s*x+c*y;
    }
    for (int k=0;k<3;k++) {
        double x=a[k][p],y=a[k][q];
        a[k][p]=c*x-s*y;
        a[k][q]=s*x+c*y;
    }
    a[p][q]=a[q][p]=0;
}

static void principal(zb_ball *b)
{
    M m=b->inertia;
    for (int i=0;i<10;i++) {
        rotate(&m,0,1);
        rotate(&m,0,2);
        rotate(&m,1,2);
    }
    for (int i=0;i<3;i++) {
        double v=m.a[i][i];
        int j=i;
        while (j>0 && b->moment[j-1]>v) {
            b->moment[j]=b->moment[j-1];
            j--;
        }
        b->moment[j]=v;
    }
    for (int i=0;i<3;i++) b->rg[i]=sqrt(b->moment[i]/b->mass);
    b->differential=b->rg[2]-b->rg[0];
}

static bool dimensions(const zb_design *d)
{
    return d->radius>=.08 && d->radius<=.13 && d->shell>=0 && d->shell<d->radius &&
           d->cover_density>0 && d->cover_density<=10000 &&
           d->filler>0 && d->filler<=10000 && d->count<=ZB_HOLES;
}

bool zb_build(const zb_design *d,zb_ball *out)
{
    if (!d || !out || overlap(d,out) || !dimensions(d)) return false;
    zb_ball b={.radius=d->radius};
    sphere(&b,d->radius,d->cover_density);
    sphere(&b,d->radius-d->shell,d->filler-d->cover_density);
    if (!core(&b,d)) return false;
    for (size_t i=0;i<d->count;i++) if (!drill(&b,d,i)) return false;
    if (!(b.mass>=1 && b.mass<=12)) return false;
    V c=mul(b.com,1/b.mass);
    double mass=b.mass;
    accumulate(&b,-mass,c,(V){0},(V){0},0);
    b.mass=mass;
    b.com=c;
    M inverse;
    if (!zb_inverse(b.inertia,&inverse)) return false;
    principal(&b);
    *out=b;
    return true;
}

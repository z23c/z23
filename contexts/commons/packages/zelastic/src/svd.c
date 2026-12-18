/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zelastic/zelastic.h"
#include "algebra.h"

static void rotate(ze_mat *a, int i, int j, double c, double s)
{
    ze_vec x=a->c[i], y=a->c[j];
    a->c[i]=add(scale(x,c),scale(y,-s));
    a->c[j]=add(scale(x,s),scale(y,c));
}

static double length3(ze_vec x)
{
    return hypot(hypot(x.x,x.y),x.z);
}

/* One-sided Jacobi rotation, with bounded tangent. */
static bool pair(ze_mat *a, ze_mat *v, int i, int j)
{
    ze_vec x=a->c[i], y=a->c[j];
    double magnitude=fmax(length3(x),length3(y));
    if (magnitude==0) return false;
    x=(ze_vec){x.x/magnitude,x.y/magnitude,x.z/magnitude};
    y=(ze_vec){y.x/magnitude,y.y/magnitude,y.z/magnitude};
    double p=dot(x,x), q=dot(y,y), r=dot(x,y);
    if (fabs(r)<=4*DBL_EPSILON*sqrt(p)*sqrt(q)) return false;
    double d=(q-p)*0.5, h=fabs(d)+fabs(r);
    double t=(r/h)/(d/h+copysign(sqrt((d/h)*(d/h)+(r/h)*(r/h)),d));
    double c=1/sqrt(1+t*t);
    rotate(a,i,j,c,c*t);
    rotate(v,i,j,c,c*t);
    return true;
}


static ze_vec unit(ze_vec x)
{
    double n=length3(x);
    return (ze_vec){x.x/n,x.y/n,x.z/n};
}

static ze_mat basis(ze_mat a)
{
    if (dot(a.c[0],a.c[0])==0) return eye;
    ze_vec x=unit(a.c[0]), z=cross(x,a.c[1]);
    if (length3(z)==0)
        z=cross(x,eye.c[fabs(x.x)<0.8 ? 0 : 1]);
    z=unit(z);
    return (ze_mat){{x,cross(z,x),z}};
}

bool ze_svd(ze_mat f, ze_factors *out)
{
    if (!out || !finite_matrix(f)) return false;
    ze_mat a=f, v=eye;
    double h=0;
    for (int i=0; i<3; ++i) {
        ze_vec b=a.c[i];
        h=fmax(h,fmax(fabs(b.x),fmax(fabs(b.y),fabs(b.z))));
    }
    if (h>0) for (int i=0; i<3; ++i) {
        ze_vec b=a.c[i];
        a.c[i]=(ze_vec){b.x/h,b.y/h,b.z/h};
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
    ze_mat u=basis(a);
    double s[3];
    for (int i=0; i<3; ++i) {
        s[i]=dot(u.c[i],a.c[i])*h;
        if (!isfinite(s[i])) return false;
    }
    ze_factors result={u,v,{s[0],s[1],s[2]}};
    *out=result;
    return true;
}

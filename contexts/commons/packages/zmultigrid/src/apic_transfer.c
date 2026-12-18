// SPDX-License-Identifier: Apache-2.0
#include "zmultigrid/zmultigrid.h"
#include <math.h>
#include <string.h>

size_t zmg_faces(int n)
{
    if (n<8 || n>128 || (n&(n-1))) return 0;
    return (n+3)*(n+3);
}

static bool valid(const zmg_particle *p)
{
    if (!isfinite(p->mass) || p->mass<=0) return false;
    for (int d=0; d<2; ++d) {
        if (!(p->x[d]>=0 && p->x[d]<=1) || !isfinite(p->v[d])) return false;
        for (int j=0; j<2; ++j)
            if (!isfinite(p->c[d][j])) return false;
    }
    return true;
}

typedef struct {
    int base;
    double w[3], dx[3];
} axis;

static axis weights(double x, int n, double offset)
{
    double s=x*n-offset;
    int center=(int)floor(s+0.5);
    double t=s-center, l=0.5-t, r=0.5+t;
    return (axis){center-1,{0.5*l*l,0.75-t*t,0.5*r*r},
                  {(-1-t)/n,-t/n,(1-t)/n}};
}

static void scatter(int n, zmg_face *f, const zmg_particle *p, int d, bool affine)
{
    axis x=weights(p->x[0],n,d==0 ? 0 : 0.5);
    axis y=weights(p->x[1],n,d==1 ? 0 : 0.5);
    for (int j=0; j<3; ++j)
        for (int i=0; i<3; ++i) {
            zmg_face *q=f+((y.base+j+1)*(n+3)+x.base+i+1);
            double mass=p->mass*x.w[i]*y.w[j], v=p->v[d];
            if (affine) v+=p->c[d][0]*x.dx[i]+p->c[d][1]*y.dx[j];
            q->mass[d]+=mass;
            q->v[d]+=mass*v;
        }
}

bool zmg_p2g(int n, zmg_face *f, size_t length, const zmg_particle *p, size_t count,
             bool affine)
{
    size_t m=zmg_faces(n);
    if (!m || !f || length<m || !p || !count) return false;
    for (size_t k=0; k<count; ++k)
        if (!valid(p+k)) return false;
    memset(f,0,m*sizeof *f);
    for (size_t k=0; k<count; ++k)
        for (int d=0; d<2; ++d) scatter(n,f,p+k,d,affine);
    for (size_t k=0; k<m; ++k)
        for (int d=0; d<2; ++d) {
            if (f[k].mass[d]>0) f[k].v[d]/=f[k].mass[d];
            if (!isfinite(f[k].v[d]) || !isfinite(f[k].mass[d])) return false;
            f[k].old[d]=f[k].v[d];
        }
    return true;
}

static void gather(int n, const zmg_face *f, zmg_particle *p, int d, double flip,
                   bool affine)
{
    axis x=weights(p->x[0],n,d==0 ? 0 : 0.5);
    axis y=weights(p->x[1],n,d==1 ? 0 : 0.5);
    double v=0, delta=0, cx=0, cy=0;
    for (int j=0; j<3; ++j)
        for (int i=0; i<3; ++i) {
            const zmg_face *q=f+((y.base+j+1)*(n+3)+x.base+i+1);
            double w=x.w[i]*y.w[j], a=w*q->v[d];
            v+=a;
            if (flip>0) delta+=w*(q->v[d]-q->old[d]);
            cx+=a*x.dx[i];
            cy+=a*y.dx[j];
        }
    p->v[d]=(1-flip)*v+flip*(p->v[d]+delta);
    // The quadratic spline has second moment h^2/4 on each axis.
    p->c[d][0]=affine ? 4*n*n*cx : 0;
    p->c[d][1]=affine ? 4*n*n*cy : 0;
}

bool zmg_g2p(int n, const zmg_face *f, size_t length, zmg_particle *p, size_t count,
             double flip, bool affine)
{
    size_t m=zmg_faces(n);
    if (!m || !f || length<m || !p || !count || !(flip>=0 && flip<=1)) return false;
    for (size_t k=0; k<count; ++k) {
        if (!valid(p+k)) return false;
        for (int d=0; d<2; ++d) gather(n,f,p+k,d,flip,affine);
        if (!valid(p+k)) return false;
    }
    return true;
}

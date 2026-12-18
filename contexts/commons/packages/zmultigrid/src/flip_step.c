// SPDX-License-Identifier: Apache-2.0
#include "zmultigrid/zmultigrid.h"
#include <math.h>
#include <string.h>

static zmg_grid domain(int n)
{
    return (zmg_grid){n,2,ZMG_FLUX,ZMG_V};
}

size_t zmg_step_scratch(int n)
{
    return zmg_faces(n) ? 2*n*n+zmg_scratch(domain(n)) : 0;
}

static zmg_face *face(zmg_face *f, int n, int x, int y)
{
    return f+(y+1)*(n+3)+x+1;
}

static void force(zmg_face *f, int n, double dv)
{
    for (int i=0; i<n; ++i) {
        face(f,n,0,i)->v[0]=face(f,n,n,i)->v[0]=0;
        face(f,n,i,0)->v[1]=face(f,n,i,n)->v[1]=0;
        for (int j=1; j<n; ++j) {
            zmg_face *q=face(f,n,i,j);
            if (q->mass[1]>0) q->v[1]+=dv;
        }
    }
}

static double divergence(zmg_face *f, int n, double *rhs)
{
    double peak=0;
    for (int j=0; j<n; ++j)
        for (int i=0; i<n; ++i) {
            zmg_face *q=face(f,n,i,j);
            double d=n*((q[1].v[0]-q->v[0])+(q[n+3].v[1]-q->v[1]));
            if (!isfinite(d)) return INFINITY;
            rhs[j*n+i]=-d;
            peak=fmax(peak,fabs(d));
        }
    return peak;
}

static bool project(zmg_face *f, int n, double *w, size_t capacity, double *peak)
{
    int m=n*n;
    double *rhs=w+m, residual;
    memset(w,0,m*sizeof *w);
    if (!isfinite(divergence(f,n,rhs))) return false;
    if (!zmg_solve(domain(n),w,rhs,m,w+2*m,capacity-2*m,8,&residual)) return false;
    for (int j=0; j<n; ++j)
        for (int i=0; i<n; ++i) {
            zmg_face *q=face(f,n,i,j);
            int k=j*n+i;
            if (i) q->v[0]-=n*(w[k]-w[k-1]);
            if (j) q->v[1]-=n*(w[k]-w[k-n]);
        }
    *peak=divergence(f,n,rhs);
    return isfinite(*peak);
}

static double clamp(double x, int n)
{
    double pad=1.0/n;
    return fmin(1-pad,fmax(pad,x));
}

static bool advect(int n, const zmg_face *f, zmg_particle *p, double dt)
{
    zmg_particle mid=*p;
    if (!zmg_g2p(n,f,zmg_faces(n),&mid,1,0,false)) return false;
    for (int d=0; d<2; ++d) mid.x[d]=clamp(p->x[d]+0.5*dt*mid.v[d],n);
    if (!zmg_g2p(n,f,zmg_faces(n),&mid,1,0,false)) return false;
    for (int d=0; d<2; ++d) {
        double x=p->x[d]+dt*mid.v[d];
        if (!isfinite(x)) return false;
        p->x[d]=clamp(x,n);
        if (p->x[d]!=x) p->v[d]=0;
    }
    return true;
}

static bool interior(const zmg_particle *p, size_t count, int n)
{
    if (!p) return false;
    for (size_t i=0; i<count; ++i)
        for (int d=0; d<2; ++d)
            if (p[i].x[d]!=clamp(p[i].x[d],n)) return false;
    return true;
}

static bool valid_forcing(double dt, double gravity, double flip)
{
    return isfinite(dt) && dt>0 && isfinite(gravity) && isfinite(dt*gravity)
        && flip>=0 && flip<=1;
}

bool zmg_step(int n, zmg_face *f, size_t length, zmg_particle *p, size_t count,
              double dt, double gravity, double flip, double *work, size_t capacity,
              double *peak)
{
    size_t need=zmg_step_scratch(n);
    if (!need || !work || !peak || capacity<need) return false;
    if (!valid_forcing(dt,gravity,flip)) return false;
    if (!interior(p,count,n)) return false;
    if (!zmg_p2g(n,f,length,p,count,true)) return false;
    force(f,n,dt*gravity);
    if (!project(f,n,work,capacity,peak)) return false;
    if (!zmg_g2p(n,f,length,p,count,flip,true)) return false;
    for (size_t k=0; k<count; ++k)
        if (!advect(n,f,p+k,dt)) return false;
    return true;
}

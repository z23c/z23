// SPDX-License-Identifier: Apache-2.0
#include "zmultigrid/zmultigrid.h"
#include <math.h>
#include <string.h>

typedef struct {
    int n, dim, sign, visits;
    double *x;
    const double *b;
} level;

static int volume(int n, int d)
{
    return n*n*(d == 3 ? n : 1);
}

size_t zmg_scratch(zmg_grid g)
{
    if (g.dim != 2 && g.dim != 3) return 0;
    if (g.n < 8 || g.n > (g.dim == 2 ? 128 : 16) || (g.n & (g.n-1))) return 0;
    if (g.boundary != ZMG_FIXED && g.boundary != ZMG_FLUX) return 0;
    if (g.cycle != ZMG_V && g.cycle != ZMG_W) return 0;
    size_t size = volume(g.n,g.dim);
    for (int n=g.n/2; n>=2; n/=2) size += 3*volume(n,g.dim);
    return size;
}

// Eliminate reflected ghosts from the diagonal before smoothing.
static double stencil(level a, int i, double *diag)
{
    double sum = 0;
    *diag = 2*a.dim;
    for (int k=0, s=1; k<a.dim; ++k, s*=a.n) {
        int j = i/s % a.n;
        if (j) sum += a.x[i-s];
        else *diag -= a.sign;
        if (j+1<a.n) sum += a.x[i+s];
        else *diag -= a.sign;
    }
    return sum;
}

static void smooth(level a, int sweeps)
{
    int n=a.n, depth=a.dim==3 ? n : 1;
    for (int pass=0; pass<2*sweeps; ++pass)
        for (int z=0; z<depth; ++z)
            for (int y=0; y<n; ++y)
                for (int x=(pass+y+z)&1; x<n; x+=2) {
                    int i=x+n*(y+n*z);
                    double diag, sum=stencil(a,i,&diag);
                    a.x[i]=(sum+a.b[i]/(n*n))/diag;
                }
}

static void defect(level a, double *r)
{
    int m=volume(a.n,a.dim);
    for (int i=0; i<m; ++i) {
        double diag, sum=stencil(a,i,&diag);
        r[i]=a.b[i]+a.n*a.n*(sum-diag*a.x[i]);
    }
}

static double center(double *v, int m)
{
    double mean=0;
    for (int i=0; i<m; ++i) mean+=v[i];
    mean/=m;
    for (int i=0; i<m; ++i) v[i]-=mean;
    return mean;
}

// Scatter the transpose of linear interpolation, divided by the volume
// ratio. In one dimension this gives [1,3,3,1]/8 in the interior.
static void transfer(level a, level coarse, double *r, double *b, bool down)
{
    int n=coarse.n, corners=1<<a.dim;
    for (int i=0; i<volume(a.n,a.dim); ++i) {
        for (int mask=0; mask<corners; ++mask) {
            int j=0, stride=1, t=i;
            double w=1;
            for (int k=0; k<a.dim; ++k, stride*=n, t/=a.n) {
                int u=t%a.n, v=u/2;
                if (mask & (1<<k)) {
                    int next=v+((u&1) ? 1 : -1);
                    w*=0.25;
                    if (next<0 || next>=n) w*=a.sign;
                    else v=next;
                } else w*=0.75;
                j+=v*stride;
            }
            if (down) b[j]+=w*r[i]/corners;
            else a.x[i]+=w*coarse.x[j];
        }
    }
}

static void cycle(level a, double *r)
{
    if (a.n==2) {
        smooth(a,16);
        return;
    }
    smooth(a,4);
    defect(a,r);
    int m=volume(a.n/2,a.dim);
    double *b=r+volume(a.n,a.dim);
    memset(b,0,2*m*sizeof *b);
    level c={a.n/2,a.dim,a.sign,a.visits,b+m,b};
    transfer(a,c,r,b,true);
    if (a.sign==1) center(b,m);
    for (int j=0; j<a.visits; ++j) cycle(c,b+2*m);
    transfer(a,c,r,b,false);
    smooth(a,4);
}

static bool compatible(level a, int m)
{
    double sum=0, scale=0;
    for (int i=0; i<m; ++i) {
        if (!isfinite(a.x[i]) || !isfinite(a.b[i])) return false;
        sum+=a.b[i];
        scale+=fabs(a.b[i]);
    }
    return a.sign<0 || fabs(sum)<=1e-12*scale;
}

static double rms(const double *work, int m)
{
    double peak=0, norm=0;
    for (int i=0; i<m; ++i) peak=fmax(peak,fabs(work[i]));
    for (int i=0; i<m; ++i) {
        double scaled=work[i]/(peak>0 ? peak : 1);
        norm+=scaled*scaled;
    }
    return peak*sqrt(norm/m);
}

bool zmg_solve(zmg_grid g, double *pressure, const double *rhs, size_t cells,
               double *work, size_t capacity, int cycles, double *residual)
{
    size_t need=zmg_scratch(g);
    if (!need || capacity<need || !work || !pressure || !rhs || !residual) return false;
    int m=volume(g.n,g.dim);
    if (cells<(size_t)m || cycles<1) return false;
    level a={g.n,g.dim,g.boundary==ZMG_FIXED ? -1 : 1,g.cycle,pressure,rhs};
    if (!compatible(a,m)) return false;
    for (int j=0; j<cycles; ++j) cycle(a,work);
    if (a.sign==1) center(pressure,m);
    defect(a,work);
    *residual=rms(work,m);
    return isfinite(*residual);
}

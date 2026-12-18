// SPDX-License-Identifier: Apache-2.0
#include "zmultigrid/zmultigrid.h"
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { cap=65536, n=16, len=19*19, count=256 };
static double u[16384], b[16384], w[cap], exact[4096];
static zmg_face f[len];
static zmg_particle p[count], copy[count];

static double sequential(bool update)
{
    double sum=0;
    for (int i=0; i<4096; ++i) {
        int x=i%64,y=i/64;
        double a=x ? u[i-1] : 0, r=x<63 ? u[i+1] : 0;
        double c=y ? u[i-64] : 0, d=y<63 ? u[i+64] : 0;
        int diag=4+(!x)+(x==63)+(!y)+(y==63);
        double residual=b[i]+4096*(a+r+c+d-diag*u[i]);
        sum+=residual*residual;
        if (update) u[i]+=residual/(diag*4096);
    }
    return sqrt(sum/4096);
}

static void manufactured(void)
{
    double pi=acos(-1), r, err=0;
    zmg_grid g={64,2,ZMG_FIXED,ZMG_V};
    for (int i=0; i<4096; ++i) {
        exact[i]=sin(pi*(i%64+0.5)/64)*sin(pi*(i/64+0.5)/64);
        b[i]=2*pi*pi*exact[i];
    }
    clock_t start=clock();
    assert(zmg_solve(g,u,b,4096,w,cap,8,&r));
    clock_t elapsed=clock()-start;
    for (int i=0; i<4096; ++i) err+=pow(u[i]-exact[i],2);
    err=sqrt(err/4096);
    fprintf(stderr,"64^2 V=8 RMS %.9g L2 %.9g\n",r,err);
    assert(err<1e-3 && r<1e-6 && sequential(false)<1e-6);
    memset(u,0,sizeof u);
    start=clock();
    int passes=0;
    do {
        sequential(true);
        ++passes;
        assert(passes<30000);
    } while (passes%10 || sequential(false)>=1e-6);
    fprintf(stderr,"sequential sweeps %d, CPU speedup %.2fx\n",passes,
           (double)(clock()-start)/fmax(1,(double)elapsed));
}

static void modes(int side, int dim, zmg_boundary bc, zmg_cycle cycle)
{
    zmg_grid g={side,dim,bc,cycle};
    int m=side*side*(dim==3 ? side : 1);
    double r, initial=0;
    for (int i=0; i<m; ++i) {
        u[i]=0;
        b[i]=(i%side+0.5)/side-0.5 + ((i*37)%32-15.5)/32;
        initial+=b[i]*b[i];
    }
    assert(zmg_solve(g,u,b,m,w,zmg_scratch(g),10,&r));
    fprintf(stderr,"%d^%d bc=%d cycle=%d relative %.9g\n",side,dim,bc,cycle,r/sqrt(initial/m));
    assert(r<1e-6*sqrt(initial/m));
}

typedef struct { double x,y,l; } moments;

static moments total(const zmg_particle *a)
{
    moments s={0};
    for (int i=0; i<count; ++i) {
        const zmg_particle q=a[i];
        s.x+=q.mass*q.v[0];
        s.y+=q.mass*q.v[1];
        s.l+=q.mass*(q.x[0]*q.v[1]-q.x[1]*q.v[0]+(q.c[1][0]-q.c[0][1])/(4*n*n));
    }
    return s;
}

static void vortex(void)
{
    for (int i=0; i<count; ++i) {
        double x=(i%16-7.5)/48, y=(i/16-7.5)/48;
        p[i]=(zmg_particle){{0.5+x,0.5+y},{0.2-3*y,0.1+3*x},{{0,-3},{3,0}},1.0/count};
        copy[i]=p[i];
        memset(copy[i].c,0,sizeof copy[i].c);
    }
    moments a=total(p), b0=total(copy);
    assert(zmg_p2g(n,f,len,p,count,true));
    assert(zmg_g2p(n,f,len,p,count,0,true));
    moments c=total(p);
    assert(fabs(c.x-a.x)<1e-5 && fabs(c.y-a.y)<1e-5 && fabs(c.l-a.l)<1e-5);
    assert(zmg_p2g(n,f,len,copy,count,false));
    assert(zmg_g2p(n,f,len,copy,count,0,false));
    double loss=b0.l-total(copy).l;
    fprintf(stderr,"angular error %.9g PIC loss %.9g\n",fabs(c.l-a.l),loss);
    assert(loss>1e-5 && loss>fabs(c.l-a.l));
}

static void splash(void)
{
    for (int i=0; i<count; ++i)
        p[i]=(zmg_particle){.x={0.08+(i%16)*0.022,0.1+(i/16)*0.05},.mass=1};
    memcpy(copy,p,sizeof p);
    double worst=0;
    for (int t=0; t<60; ++t) {
        double d,e;
        assert(zmg_step(n,f,len,p,count,0.006,-9.81,0.9,w,zmg_step_scratch(n),&d));
        assert(zmg_step(n,f,len,copy,count,0.006,-9.81,0.9,w,cap,&e));
        assert(d<1e-4 && d==e && zmg_digest(p,count)==zmg_digest(copy,count));
        assert(memcmp(p,copy,sizeof p)==0);
        worst=fmax(worst,d);
        for (int i=0; i<count; ++i)
            for (int j=0; j<2; ++j) {
                assert(p[i].x[j]>=0 && p[i].x[j]<=1 && isfinite(p[i].v[j]));
                assert(isfinite(p[i].c[j][0]) && isfinite(p[i].c[j][1]));
            }
    }
    assert(p[count-1].x[1]<0.85);
    fprintf(stderr,"peak divergence %.9g\n",worst);
    printf("digest %016" PRIx64 "\n",zmg_digest(p,count));
}

static void corners(void)
{
    double d;
    zmg_particle q={.v={1,2},.mass=1};
    assert(zmg_p2g(n,f,len,&q,1,true));
    for (int i=0; i<len; ++i) f[i].old[0]=NAN;
    assert(zmg_g2p(n,f,len,&q,1,0,false));
    assert(q.v[0]==1 && q.v[1]==2);
    assert(!zmg_step(n,f,len,&q,1,0.01,0,0,w,cap,&d));
    q=(zmg_particle){.x={1.0/n,0.5},.mass=1};
    assert(zmg_step(n,f,len,&q,1,0.01,0,0,w,cap,&d));
    assert(q.x[0]==1.0/n && q.x[1]==0.5 && d==0);
}

static void invalid(void)
{
    double d;
    zmg_grid g={12,2,ZMG_FIXED,ZMG_V};
    assert(!zmg_solve(g,u,b,256,w,cap,1,&d));
    g.n=16;
    assert(!zmg_solve(g,u,b,256,w,zmg_scratch(g)-1,1,&d));
    b[4]=NAN;
    assert(!zmg_solve(g,u,b,256,w,cap,1,&d));
    assert(!zmg_step(n,f,len,p,count,0,-1,0,w,cap,&d));
    assert(!zmg_step(n,f,len,p,count,-1,-1,0,w,cap,&d));
    assert(!zmg_step(n,f,len,p,count,0.1,INFINITY,0,w,cap,&d));
    assert(!zmg_step(n,f,len,p,count,0.1,-1,0,w,zmg_step_scratch(n)-1,&d));
    p[0].x[0]=NAN;
    assert(!zmg_p2g(n,f,len,p,count,true));
}

int main(void)
{
    manufactured();
    for (int side=8; side<=128; side*=2) {
        modes(side,2,ZMG_FIXED,ZMG_V);
        modes(side,2,ZMG_FLUX,ZMG_V);
    }
    modes(16,3,ZMG_FIXED,ZMG_V);
    modes(16,3,ZMG_FLUX,ZMG_V);
    modes(16,3,ZMG_FLUX,ZMG_W);
    vortex();
    splash();
    corners();
    invalid();
    puts("zmultigrid qualification passed");
    return 0;
}

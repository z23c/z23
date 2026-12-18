/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zacousticray/zacousticray.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest=UINT64_C(14695981039346656037);

static void sample(double x)
{
    uint64_t value=(uint64_t)llround(x*1e8);
    for (unsigned i=0; i<8; ++i) {
        digest=(digest^(value&255))*UINT64_C(1099511628211);
        value>>=8;
    }
}

static const zar_wall box[]={
    {{-1,0,0},0,{{0.2,0.4,0.8}}}, {{1,0,0},7,{{0}}},
    {{0,-1,0},0,{{0}}}, {{0,1,0},5,{{0}}},
    {{0,0,-1},0,{{0}}}, {{0,0,1},3,{{0}}}
};
static const zar_room room={{1.1,1.7,0.9},{3.4,2.2,1.6},{{0,0.02,0.04}},3};

static void images(void)
{
    zar_path p[63];
    size_t n=zar_images(room,box,6,p,63);
    assert(n==63);
    unsigned total[4]={0}, seen=0;
    const double delta[]={4.5,9.5,3.9,6.1,2.5,3.5};
    const double direct[]={2.3,0.5,0.7};
    double d2=2.3*2.3+0.5*0.5+0.7*0.7;
    for (size_t i=0; i<n; ++i) {
        assert(p[i].order<=3);
        ++total[p[i].order];
        sample(p[i].distance);
        if (p[i].order!=1) continue;
        size_t k=p[i].wall[0];
        assert(k<6);
        seen|=1u<<k;
        double d=sqrt(d2+delta[k]*delta[k]-direct[k/2]*direct[k/2]);
        assert(fabs(d-p[i].distance)<1e-10);
        for (int b=0; b<3; ++b) {
            double e=(1-box[k].absorption.band[b])*exp(-0.02*b*d)/(d*d);
            assert(fabs(p[i].energy.band[b]-e)<1e-13);
        }
    }
    assert(seen==63 && total[0]==1 && total[1]==6 && total[2]==18 && total[3]==38);
    assert(fabs(p[0].energy.band[0]-1/d2)<1e-14);
}

static void guards(void)
{
    zar_path p[63]={{.distance=9}};
    zar_room r=room;
    assert(!zar_images(r,box,6,p,62) && p[0].distance==9);
    assert(!zar_images(r,NULL,6,p,63));
    assert(!zar_images(r,box,6,NULL,63));
    assert(!zar_images(r,box,6,p,SIZE_MAX));
    assert(!zar_images(r,box,SIZE_MAX,p,63));
    assert(!zar_images(r,(const zar_wall *)p,6,p,63));
    r.source.x=NAN;
    assert(!zar_images(r,box,6,p,63));
    r=room;
    r.listener.z=DBL_MAX;
    assert(!zar_images(r,box,6,p,63));
    r=room;
    r.order=4;
    assert(!zar_images(r,box,6,p,63));
}

static void formulas(void)
{
    zar_times t, prev={INFINITY,INFINITY};
    for (int i=1; i<10; ++i) {
        double a=i/10.0;
        assert(zar_rt60(105,142,a,&t));
        assert(fabs(t.sabine-0.161*105/(142*a))<1e-9);
        assert(fabs(t.eyring-0.161*105/(-142*log(1-a)))<1e-9);
        assert(t.sabine<prev.sabine && t.eyring<prev.eyring);
        prev=t;
        sample(t.eyring);
    }
    assert(!zar_rt60(DBL_MAX,DBL_MIN,0.1,&t));
    assert(!zar_rt60(1,1,NAN,&t));
    assert(!zar_rt60(1,1,0.2,NULL));
    double loss=zar_loss_db(2,2,0.1,0.5);
    assert(loss>0 && zar_loss_db(2,2,0.2,0.5)>loss);
    assert(zar_loss_db(2,2,-1,0.5)==0);
    assert(isnan(zar_loss_db(0,2,1,1)));
    sample(loss);
}

static void binaural(void)
{
    double pi=acos(-1.0);
    zar_stereo l,r;
    assert(zar_head(0,0.09,343,1000,&r) && r.itd==0);
    assert(zar_head(pi,0.09,343,1000,&r) && r.itd==0);
    assert(zar_head(pi/2,0.09,343,1000,&r));
    assert(zar_head(-pi/2,0.09,343,1000,&l));
    assert(fabs(r.itd-0.09/343*(pi/2+1))<1e-15);
    assert(l.itd==-r.itd && l.left==r.right && l.right==r.left);
    assert(r.left<r.right && r.right==1);
    assert(!zar_head(NAN,1,1,1,&r));
    assert(!zar_head(0,1,1,1,NULL));
    sample(r.itd);
    sample(r.left);
}

static void convex(void)
{
    double u=1/sqrt(3);
    zar_wall tetra[]={box[0],box[2],box[4],{{u,u,u},4*u,{{0}}}};
    zar_room r={{1,1,1},{0.5,0.5,0.5},{{0}},1};
    zar_path p[10];
    assert(zar_images(r,tetra,4,p,10)==5);
    assert(fabs(p[4].distance-3.5*u)<1e-10);
    r.listener=(zar_vec){2,2,2};
    assert(!zar_images(r,tetra,4,p,10));
}

static void translated(void)
{
    double x=1e8;
    zar_triangle f={{x,x,x},{x+10,x,x+3},{x,x+10,x+3},{{0}}};
    zar_trace t={{x+2,x+2,x+5},{{0}},1,1,3,1,1};
    zar_energy e[7];
    assert(zar_decay(t,&f,1,e,7));
    assert(e[4].band[0]==1 && e[5].band[0]==0);
}

static void decay(void)
{
    zar_vec v[8];
    for (unsigned i=0; i<8; ++i)
        v[i]=(zar_vec){i&1 ? 1:-1,i&2 ? 1:-1,i&4 ? 1:-1};
    zar_triangle mesh[12];
    for (int i=0; i<6; ++i) {
        int axis=1<<(i/2), a=(i%2)*axis, b=axis==1 ? 2:1, c=7-axis-b;
        zar_energy loss={{0,0.5,1}};
        mesh[2*i]=(zar_triangle){v[a],v[a+b],v[a+c],loss};
        mesh[2*i+1]=(zar_triangle){v[a+b+c],v[a+b],v[a+c],loss};
    }
    zar_trace t={{0,0,0},{{0.01,0,0}},343,0.1/343,123,512,20};
    zar_energy curve[50], copy[50];
    assert(zar_decay(t,mesh,12,curve,50));
    assert(zar_decay(t,mesh,12,copy,50));
    assert(curve[9].band[2]==1 && curve[18].band[2]==0);
    assert(curve[18].band[1]>0 && curve[18].band[1]<=0.5);
    for (int i=0; i<50; ++i) {
        assert(fabs(curve[i].band[0]-exp(-0.001*i))<1e-13);
        for (int j=0; j<3; ++j) {
            assert(copy[i].band[j]==curve[i].band[j]);
            if (i) assert(curve[i].band[j]<=curve[i-1].band[j]);
            sample(curve[i].band[j]);
        }
    }
    assert(!zar_decay(t,mesh,12,curve,SIZE_MAX));
    assert(!zar_decay(t,mesh,12,(zar_energy *)mesh,1));
    assert(!zar_decay(t,mesh,12,NULL,50));
    t.interval=DBL_MAX;
    assert(!zar_decay(t,mesh,12,curve,50));
}

static void rotated(void)
{
    double a=cos(0.3), b=sin(0.3), c=cos(0.61), d=sin(0.61), x=1e8;
    zar_vec axes[]={{a,b,0},{-b*c,a*c,d},{b*d,-a*d,c}};
    zar_wall faces[6];
    for (int i=0; i<6; ++i) {
        double sign=i%2 ? 1:-1;
        zar_vec v=axes[i/2], n={sign*v.x,sign*v.y,sign*v.z};
        faces[i]=(zar_wall){n,5+x*(n.x+n.y+n.z),{{0}}};
    }
    zar_room r={{x+a-2*b*c+3*b*d,x+b+2*a*c-3*a*d,x+2*d+3*c},
                {x-2*a+b*c,x-2*b-a*c,x-d},{{0}},3};
    zar_path paths[63];
    assert(zar_images(r,faces,6,paths,63)==63);
}

int main(void)
{
    images();
    convex();
    guards();
    formulas();
    binaural();
    translated();
    rotated();
    decay();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

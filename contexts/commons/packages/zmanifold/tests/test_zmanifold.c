/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmanifold/zmanifold.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zm_face square={4,{{-1,-1,0},{1,-1,0},{1,1,0},{-1,1,0}}};

static void near(double a, double b)
{
    assert(fabs(a-b)<1e-11);
}

static zm_patch boxes(zm_pose a, zm_vec offset)
{
    zm_pose b=a;
    b.origin=offset;
    zm_contact v[4];
    assert(zm_clip(&square,a,&square,b,v,4)==4);
    unsigned corners=0;
    for (int i=0; i<4; ++i) {
        near(v[i].depth,0.1);
        near(v[i].a.z,0);
        near(v[i].b.z,0);
        near(v[i].a.x-v[i].b.x,0.5);
        near(v[i].a.y-v[i].b.y,0.5);
        near(v[i].normal.x,a.z.x);
        near(v[i].normal.z,a.z.z);
        near(v[i].a.x,v[i].a.x>0 ? 1 : -0.5);
        near(v[i].a.y,v[i].a.y>0 ? 1 : -0.5);
        corners|=1u<<((v[i].a.x>0)+2*(v[i].a.y>0));
        for (int j=0; j<i; ++j) assert(v[i].feature!=v[j].feature);
    }
    assert(corners==15);
    zm_patch p;
    zm_stats s;
    assert(zm_reduce(&p,v,4) && zm_measure(&p,&s));
    near(s.area,2.25);
    near(s.span,sqrt(4.5));
    near(s.centroid.x,0.25);
    near(s.centroid.y,0.25);
    return p;
}

static void rotated(void)
{
    zm_pose a=zm_identity(), b=a;
    b.x=(zm_vec){0.6,0.8,0};
    b.y=(zm_vec){-0.8,0.6,0};
    b.origin.z=-0.2;
    zm_face small=square;
    for (int i=0; i<4; ++i) {
        small.vertex[i].x*=0.5;
        small.vertex[i].y*=0.5;
    }
    zm_contact v[8];
    zm_patch p;
    zm_stats s;
    assert(zm_clip(&square,a,&small,b,v,4)==4);
    assert(zm_reduce(&p,v,4) && zm_measure(&p,&s));
    near(s.area,1);
    assert(zm_clip(&square,a,&square,b,v,8)==8);
    for (int i=0; i<8; ++i) near(v[i].depth,0.2);
    b.origin.z=0.01;
    assert(zm_clip(&square,a,&square,b,v,8)==0);
}

static void octagon(void)
{
    zm_contact v[8]={0};
    double t=sqrt(0.5);
    zm_vec xy[]={{1,0,0},{t,t,0},{0,1,0},{-t,t,0},{-1,0,0},{-t,-t,0},{0,-1,0},{t,-t,0}};
    for (int i=0; i<8; ++i) {
        v[i].a=xy[i];
        v[i].feature=i+1;
        v[i].normal=v[i].local_normal=(zm_vec){0,0,1};
    }
    zm_patch p,q;
    zm_stats s;
    for (int i=0; i<8; ++i) {
        v[i].depth=1;
        assert(zm_reduce(&p,v,8) && p.count==4);
        assert(p.point[0].feature==v[i].feature);
        assert(p.point[1].feature==v[(i+4)%8].feature);
        assert(zm_reduce(&q,v,8) && zm_digest(&p)==zm_digest(&q));
        assert(zm_measure(&p,&s));
        near(s.area,2);
        v[i].depth=0;
    }
    for (int i=0; i<8; ++i) v[i].a=(zm_vec){i,0,0};
    assert(zm_reduce(&p,v,8) && zm_measure(&p,&s));
    near(s.area,0);
    near(s.span,7);
    for (int i=0; i<4; ++i) v[i].a=square.vertex[i];
    v[4].a=(zm_vec){0};
    v[4].depth=2;
    assert(zm_reduce(&p,v,5) && p.point[0].depth==2);
    assert(zm_measure(&p,&s));
    near(s.area,2);
}

static void persistence(zm_patch p)
{
    zm_pose a=zm_identity(), b=a;
    b.origin=(zm_vec){0.501,0.5,-0.09};
    for (int i=0; i<4; ++i) {
        p.point[i].impulse=10+i;
        p.point[i].tangent[0]=-1-i;
        p.point[i].tangent[1]=2+i;
    }
    assert(zm_refresh(&p,a,b,0.01) && p.count==4);
    zm_patch next;
    zm_contact v[4];
    assert(zm_clip(&square,a,&square,b,v,4)==4 && zm_reduce(&next,v,4));
    assert(zm_match(&next,&p,0));
    for (int i=0; i<4; ++i) {
        near(p.point[i].depth,0.09);
        int j=0;
        while (j<4 && next.point[i].feature!=p.point[j].feature) ++j;
        assert(j<4);
        near(next.point[i].impulse,10+j);
        near(next.point[i].tangent[0],-1-j);
        near(next.point[i].tangent[1],2+j);
    }
    next.point[0].feature=0;
    next.point[0].impulse=0;
    assert(zm_match(&next,&p,0.01) && next.point[0].impulse>=10);
    b.origin.z=0.011;
    assert(zm_refresh(&next,a,b,0.01) && next.count==0);
    b.origin=(zm_vec){0.511,0.5,-0.1};
    assert(zm_refresh(&p,a,b,0.01) && p.count==0);
}

static void guards(zm_patch p)
{
    zm_pose a=zm_identity(), b=a;
    zm_face bad=square;
    zm_contact v[4]={0};
    bad.count=8;
    for (int i=0; i<4; ++i) bad.vertex[i+4]=bad.vertex[i];
    assert(zm_clip(&square,a,&bad,b,v,4)<0);
    bad=(zm_face){.count=3};
    assert(zm_clip(&square,a,&bad,b,v,4)<0);
    assert(zm_clip(NULL,a,&square,b,v,4)<0);
    assert(zm_clip(&square,a,&square,b,NULL,4)<0);
    v[0].depth=7;
    assert(zm_clip(&square,a,&square,b,v,3)<0 && v[0].depth==7);
    assert(zm_clip(&square,a,&square,b,v,SIZE_MAX)<0);
    b.origin.x=DBL_MAX;
    assert(zm_clip(&square,a,&square,b,v,4)<0);
    b.origin.x=NAN;
    assert(!zm_refresh(&p,a,b,1));
    assert(!zm_reduce(NULL,v,4) && !zm_reduce(&p,NULL,1));
    assert(!zm_reduce(&p,p.point,4) && !zm_reduce(&p,v,SIZE_MAX));
    assert(!zm_match(&p,&p,1) && !zm_refresh(&p,a,a,NAN));
    assert(!zm_measure(&p,NULL) && zm_digest(NULL)==0);
    uint64_t d=zm_digest(&p);
    p.point[0].impulse=-0.0;
    assert(zm_digest(&p)==d);
    p.point[0].impulse=1;
    assert(zm_digest(&p)!=d);
    p.point[0].depth=NAN;
    assert(!zm_digest(&p));
}

static void tilted(void)
{
    zm_pose a=zm_identity(), b=a;
    b.x=(zm_vec){0.6,0,-0.8};
    b.z=(zm_vec){0.8,0,0.6};
    zm_contact v[4];
    assert(zm_clip(&square,a,&square,b,v,4)==2);
    near(v[0].depth,0.8);
    near(v[1].depth,0.8);
    near(v[0].a.x,0.6);
    near(v[0].b.x,1);
    b=a;
    b.origin.x=2;
    assert(zm_clip(&square,a,&square,b,v,4)==2);
    assert(v[0].feature!=v[1].feature);
    b.origin.y=2;
    assert(zm_clip(&square,a,&square,b,v,4)==1);
    b.origin.y=3;
    assert(zm_clip(&square,a,&square,b,v,4)==0);
}

int main(void)
{
    zm_patch p=boxes(zm_identity(),(zm_vec){0.5,0.5,-0.1});
    zm_pose a={{0,0,0},{0.6,0,-0.8},{0,1,0},{0.8,0,0.6}}, b=a;
    b.origin=(zm_vec){0.22,0.5,-0.46};
    boxes(a,b.origin);
    zm_patch moved=p;
    assert(zm_refresh(&moved,a,b,0.01) && moved.count==4);
    near(moved.point[0].normal.x,0.8);
    near(moved.point[0].depth,0.1);
    rotated();
    tilted();
    octagon();
    persistence(p);
    guards(p);
    printf("%016" PRIx64 "\n",zm_digest(&p));
    return 0;
}

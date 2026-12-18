/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zshellfem/zshellfem.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zsf_vec V;
static const zsf_face faces[]={{{0,1,2}},{{1,0,3}}};
static const V flat[]={{0,0,0},{1,0,0},{0,1,0},{0,-1,0}};

static zsf_shell setup(zsf_node n[4],zsf_hinge *h)
{
    for (int i=0;i<4;i++) n[i]=(zsf_node){flat[i],flat[i]};
    *h=(zsf_hinge){.i={0,1,2,3}};
    return (zsf_shell){n,4,faces,2,h,1,0.3,120,0.25,0.2};
}

static zsf_result eval(zsf_shell s,bool commit,V f[4])
{
    zsf_result r;
    assert(zshellfem_eval(&s,commit,f,4,&r));
    return r;
}

static void near(double x,double y)
{
    assert(fabs(x-y)<1e-12);
}

static void gradient(zsf_shell s,zsf_node n[4])
{
    V f[4],temp[4],sum={0};
    assert(eval(s,false,f).elastic>0);
    for (int i=0;i<4;i++) {
        sum.x+=f[i].x;
        sum.y+=f[i].y;
        sum.z+=f[i].z;
        V *p=&n[i].position;
        double *coord[]={&p->x,&p->y,&p->z};
        double component[]={f[i].x,f[i].y,f[i].z};
        for (int j=0;j<3;j++) {
            double original=*coord[j], step=1e-6;
            *coord[j]=original+step;
            double plus=eval(s,false,temp).elastic;
            *coord[j]=original-step;
            double minus=eval(s,false,temp).elastic;
            *coord[j]=original;
            assert(fabs(component[j]+(plus-minus)/(2*step))<1e-7);
        }
    }
    near(sum.x,0);
    near(sum.y,0);
    near(sum.z,0);
}

static void forces(void)
{
    zsf_node n[4];
    zsf_hinge h;
    zsf_shell s=setup(n,&h);
    V f[4];
    for (int i=0;i<4;i++)
        n[i].position=(V){2,flat[i].x-3,flat[i].y+1};
    near(eval(s,false,f).elastic,0);
    for (int i=0;i<4;i++) {
        near(f[i].x,0);
        near(f[i].y,0);
        near(f[i].z,0);
    }
    n[2].reference=(V){0.23,0.9,0};
    n[3].reference=(V){0.76,-1.2,0};
    n[0].position=(V){0.07,-0.1,0.14};
    n[1].position=(V){1.14,0.1,-0.03};
    n[2].position=(V){0.3,1.1,0.35};
    n[3].position=(V){0.6,-1.05,0.49};
    gradient(s,n);
    s.face_count=0;
    gradient(s,n);
    s.face_count=2;
    s.hinge_count=0;
    gradient(s,n);
}

static V bend(double angle)
{
    return (V){0,-cos(angle),-sin(angle)};
}

static uint64_t dent(void)
{
    zsf_node n[4];
    zsf_hinge h;
    zsf_shell s=setup(n,&h);
    V f[4];
    n[3].position=bend(0.1);
    zsf_result small=eval(s,true,f);
    near(small.bending,0.288*0.01);
    assert(f[3].z>0 && h.rest_angle==0 && small.dissipated==0);
    n[3].position=flat[3];
    near(eval(s,true,f).elastic,0);
    n[3].position=bend(0.7);
    zsf_result impact=eval(s,false,f);
    assert(h.rest_angle==0);
    s.thickness*=2;
    near(eval(s,false,f).bending,8*impact.bending);
    s.thickness/=2;
    zsf_result after=eval(s,true,f);
    near(h.rest_angle,0.5);
    assert(after.dissipated>0 && after.digest!=impact.digest);
    near(after.dissipated,2*0.288*0.2*0.5);
    near(after.bending,0.288*0.04);
    n[3].position=bend(0.5);
    zsf_result relaxed=eval(s,true,f);
    near(relaxed.elastic,0);
    near(relaxed.total,after.dissipated);
    assert(relaxed.digest==eval(s,false,f).digest);
    s=setup(n,&h);
    for (int i=1;i<=7;i++) {
        n[3].position=bend(0.1*i);
        eval(s,true,f);
    }
    near(h.dissipated,after.dissipated);
    near(h.rest_angle,0.5);
    return relaxed.digest;
}

static void stretching(void)
{
    zsf_node n[4];
    zsf_hinge h;
    zsf_shell s=setup(n,&h);
    V f[4];
    n[1].position.x=1.5;
    double energy=eval(s,false,f).membrane;
    near(energy,0.5*38.4*0.625*0.625);
    s.thickness*=2;
    near(eval(s,false,f).membrane,2*energy);
}

static bool fails(zsf_shell s)
{
    V f[4];
    zsf_result r;
    return !zshellfem_eval(&s,true,f,4,&r);
}

static void buffers(void)
{
    zsf_node n[4];
    zsf_hinge h;
    zsf_shell s=setup(n,&h);
    V f[4];
    zsf_result r;
    assert(!zshellfem_eval(NULL,false,f,4,&r));
    assert(!zshellfem_eval(&s,false,NULL,4,&r));
    assert(!zshellfem_eval(&s,false,f,4,NULL));
    assert(!zshellfem_eval(&s,false,f,3,&r));
    assert(!zshellfem_eval(&s,false,f,SIZE_MAX,&r));
    assert(!zshellfem_eval(&s,false,&n[1].position,4,&r));
    s.nodes=NULL;
    assert(fails(s));
    s.nodes=n;
    s.face_count=SIZE_MAX;
    assert(fails(s));
}

static void invalid(void)
{
    zsf_node n[4];
    zsf_hinge h[2];
    zsf_shell s=setup(n,h);
    s.thickness=0;
    assert(fails(s));
    s.thickness=-1;
    assert(fails(s));
    s.thickness=DBL_MAX;
    assert(fails(s));
    s.thickness=1;
    s.young=-1;
    assert(fails(s));
    s.young=0;
    assert(fails(s));
    s=setup(n,h);
    n[2].reference=flat[1];
    assert(fails(s));
    n[2].reference=flat[2];
    n[3].position=flat[0];
    assert(fails(s));
    n[3].position.z=NAN;
    assert(fails(s));
    n[3].position.z=DBL_MAX;
    assert(fails(s));
    n[3].position.z=1;
    s.hinge_count=2;
    h[1]=h[0];
    h[1].i[3]=4;
    assert(fails(s));
    assert(h[0].rest_angle==0 && h[0].dissipated==0);
}

int main(void)
{
    forces();
    stretching();
    buffers();
    invalid();
    uint64_t digest=dent();
    assert(digest==dent());
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

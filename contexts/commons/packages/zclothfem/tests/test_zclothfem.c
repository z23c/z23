/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zclothfem/zclothfem.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static double energy(zcf_mesh *m)
{
    double e;
    assert(zclothfem_energy(m,&e));
    return e;
}

static void differences(zcf_mesh *m)
{
    assert(energy(m)>0);
    zcf_vec force[4];
    for (size_t i=0; i<m->n; ++i) force[i]=m->work[i].force;
    for (size_t i=0; i<m->n; ++i) {
        zcf_vec *p=&m->nodes[i].x;
        double *coord[]={&p->x,&p->y,&p->z};
        double f[]={force[i].x,force[i].y,force[i].z};
        for (int j=0; j<3; ++j) {
            double x=*coord[j], h=1e-6;
            *coord[j]=x+h;
            double plus=energy(m);
            *coord[j]=x-h;
            double minus=energy(m);
            *coord[j]=x;
            assert(fabs(f[j]+(plus-minus)/(2*h))<1e-6);
        }
    }
}

static void gradients(void)
{
    zcf_node n[]={
        {.mass=1,.x={0.1,0.2,-0.1}}, {.mass=1,.x={1.2,-0.1,0.3}},
        {.mass=1,.x={0.4,1.2,0.2}}, {.mass=1,.x={0.6,-1,0.7}}
    };
    zcf_work w[4];
    zcf_face f={{0,1,2},{{0.1,0.2},{1.1,-0.2},{0.3,1.3}},23,9,12};
    zcf_hinge h={{0,1,2,3},1.1,1.3,0.2,2};
    zcf_mesh m={n,3,&f,1,NULL,0,w};
    differences(&m);
    f.k_u=f.k_v=0;
    differences(&m);
    m=(zcf_mesh){n,4,NULL,0,&h,1,w};
    differences(&m);
}

static double extension(bool warp)
{
    zcf_node n[]={
        {.mass=1}, {.mass=1,.x={1,0,0}}, {.mass=1,.x={0,1,0}}
    };
    n[warp?1:2].S[warp?0:1]=n[warp?1:2].x;
    zcf_work w[3];
    zcf_face f={{0,1,2},{{0,0},{1,0},{0,1}},800,400,50};
    zcf_mesh m={n,3,&f,1,NULL,0,w};
    zcf_step s={.dt=0.2,.gravity={2,2,0},.iterations=8};
    for (int j=0; j<50; ++j) assert(zclothfem_step(&m,s));
    double dx=(warp?n[1].x.x:n[2].x.y)-1;
    assert(fabs(dx-2/(0.25*(warp?f.k_u:f.k_v)))<1e-10);
    return dx;
}

enum { C=5, R=6, N=C*R, F=2*(C-1)*(R-1), H=(3*F-2*(C+R-2))/2 };

static zcf_face triangle(size_t i, size_t j, size_t k)
{
    zcf_face f={{i,j,k},{{0}},1e4,1e4,4000};
    for (int a=0; a<3; ++a) {
        f.uv[a][0]=0.25*(f.i[a]%C);
        f.uv[a][1]=0.25*(f.i[a]/C);
    }
    return f;
}

static double length(size_t u, size_t v)
{
    return (u%C==v%C || u/C==v/C)?0.25:sqrt(0.125);
}

static void hinges(zcf_mesh *m, zcf_hinge *out)
{
    for (size_t i=0; i<F; ++i)
        for (size_t j=0; j<i; ++j)
            for (int a=0; a<3; ++a)
                for (int b=0; b<3; ++b) {
                    const size_t *p=m->faces[i].i, *q=m->faces[j].i;
                    size_t u=p[a], v=p[(a+1)%3];
                    if (u!=q[(b+1)%3] || v!=q[b]) continue;
                    assert(m->nh<H);
                    out[m->nh++]=(zcf_hinge){{u,v,p[(a+2)%3],q[(b+2)%3]},
                                              length(u,v),0.0625,0,0.002};
                }
    assert(m->nh==H);
}

static double distance(zcf_vec a, zcf_vec b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static void check_flag(const zcf_mesh *m)
{
    for (size_t i=0; i<C; ++i)
        assert(distance(m->nodes[i].x,(zcf_vec){0.25*i,0,0})==0.0);
    for (size_t i=0; i<F; ++i) {
        const size_t *p=m->faces[i].i;
        for (int j=0; j<3; ++j) {
            size_t a=p[j], b=p[(j+1)%3];
            assert(fabs(distance(m->nodes[a].x,m->nodes[b].x)/length(a,b)-1)<0.01);
        }
    }
}

static uint64_t flag(void)
{
    zcf_node n[N];
    zcf_face f[F];
    zcf_hinge h[H];
    zcf_work w[N];
    zcf_mesh m={n,N,f,0,h,0,w};
    for (size_t i=0; i<N; ++i) {
        n[i]=(zcf_node){.mass=0.001,.x={0.25*(i%C),-0.25*(i/C),0},
                         .S=ZCF_IDENTITY};
        if (i<C) n[i]=(zcf_node){.mass=0.001,.x=n[i].x};
        if (i%C==C-1 || i/C==R-1) continue;
        f[m.nf++]=triangle(i,i+1,i+C);
        f[m.nf++]=triangle(i+C+1,i+C,i+1);
    }
    hinges(&m,h);
    zcf_step s={.dt=1.0/30,.gravity={0,-9.81,0},.wind={0,0,0.3},
                .drag=0.05,.iterations=300};
    uint64_t hash=UINT64_C(14695981039346656037);
    for (int j=0; j<180; ++j) {
        assert(zclothfem_step(&m,s));
        check_flag(&m);
        for (int i=0; i<N; ++i) {
            zcf_vec x=n[i].x;
            double values[]={x.x,x.y,x.z};
            for (int k=0; k<3; ++k)
                hash=(hash^(uint64_t)llround(values[k]*1e6))*UINT64_C(1099511628211);
        }
    }
    assert(n[N-1].x.z>0 && n[N-1].x.y < -1.25);
    return hash;
}

static void guards(void)
{
    zcf_node n[]={{.mass=1,.S=ZCF_IDENTITY},{.mass=1,.x={1,0,0}},
                  {.mass=1,.x={0,1,0}}};
    zcf_work w[3];
    zcf_face f={{0,1,2},{{0,0},{1,0},{0,1}},100,100,10};
    zcf_mesh m={n,3,&f,1,NULL,0,w};
    zcf_step s={.dt=0.1,.iterations=10};
    double e;
    assert(!zclothfem_energy(NULL,&e));
    assert(!zclothfem_energy(&m,NULL));
    assert(!zclothfem_energy(&m,&n[0].mass));
    assert(!zclothfem_step(NULL,s));
    m.work=(void *)n;
    assert(!zclothfem_step(&m,s));
    m.work=w;
    m.n=SIZE_MAX;
    assert(!zclothfem_step(&m,s));
    m.n=3;
    f.k_uv=NAN;
    assert(!zclothfem_step(&m,s));
    f.k_uv=1;
    n[0].x.z=NAN;
    assert(!zclothfem_energy(&m,&e));
    n[0].x.z=0;
    f.i[0]=3;
    assert(!zclothfem_step(&m,s));
    f.i[0]=0;
    s.dt=DBL_MAX;
    assert(!zclothfem_step(&m,s));
    s.dt=0.1;
    f.uv[1][0]=0;
    assert(!zclothfem_step(&m,s));
    assert(n[0].x.x==0);
}

static void kinematic(void)
{
    zcf_node n={.v={1,-1,2},.mass=1,.S={{0.5,0.5,0},{0.5,0.5,0},{0}}};
    zcf_work w;
    zcf_mesh m={&n,1,NULL,0,NULL,0,&w};
    zcf_step s={.dt=0.5,.iterations=2,.gravity={4,0,9}};
    assert(zclothfem_step(&m,s));
    assert(n.v.x==2 && n.v.y==0 && n.v.z==2);
    n.S[0].x=0.25;
    assert(!zclothfem_step(&m,s));
}

static void right_angle(void)
{
    zcf_node n[]={
        {.mass=1},{.mass=1,.x={1,0,0}},
        {.mass=1,.x={0,1,0}},{.mass=1,.x={0,0,-1}}
    };
    zcf_hinge h={{0,1,2,3},1,1,0,2};
    zcf_work w[4];
    zcf_mesh m={n,4,NULL,0,&h,1,w};
    double angle=acos(0);
    assert(fabs(energy(&m)-3*angle*angle)<1e-12);
    h.rest_angle=angle;
    assert(energy(&m)<1e-24);
    h.i[3]=2;
    double e;
    assert(!zclothfem_energy(&m,&e));
}

static void retry(void)
{
    zcf_node n[]={
        {.mass=1,.S=ZCF_IDENTITY},{.mass=1,.x={1,0,0}},
        {.mass=1,.x={0,1,0}}
    };
    zcf_face f={{0,1,2},{{0,0},{1,0},{0,1}},800,400,0};
    zcf_work w[3];
    zcf_mesh m={n,3,&f,1,NULL,0,w};
    zcf_step s={.dt=0.1,.gravity={1,1,0},.iterations=1};
    assert(!zclothfem_step(&m,s));
    assert(n[0].x.x==0 && n[0].x.y==0 && n[0].v.x==0 && n[0].v.y==0);
    s.iterations=4;
    assert(zclothfem_step(&m,s));
    assert(fabs(n[0].v.x-0.1/3)<1e-14);
    assert(fabs(n[0].v.y-0.1/2)<1e-14);
}

int main(void)
{
    gradients();
    right_angle();
    assert(extension(true)<extension(false));
    guards();
    kinematic();
    retry();
    printf("%016" PRIx64 "\n",flag());
    return 0;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zspline3d/zspline3d.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(double x)
{
    assert(isfinite(x));
    digest = (digest ^ (uint64_t)llround(x*1e7))*UINT64_C(1099511628211);
}

static zs_vec diff(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x-b.x,a.y-b.y,a.z-b.z};
}

static double dot(zs_vec a, zs_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static double length(zs_vec a)
{
    return sqrt(dot(a,a));
}

static void derivatives(zs_curve c)
{
    const double h = 2e-6;
    for (size_t i=0; i<zs_spans(c); ++i) {
        double u = i+.37;
        zs_sample a = zs_eval(c,u-h), b = zs_eval(c,u), d = zs_eval(c,u+h);
        assert(a.ok && b.ok && d.ok);
        zs_vec delta[] = {diff(d.p,a.p),diff(d.d1,a.d1),diff(d.d2,a.d2)};
        zs_vec exact[] = {b.d1,b.d2,b.d3};
        for (int j=0; j<3; ++j) {
            zs_vec v = delta[j], fd = {v.x/(2*h),v.y/(2*h),v.z/(2*h)};
            assert(length(diff(fd,exact[j]))<1e-8);
            mix(exact[j].x);
        }
    }
}

static void circle(void)
{
    double w = (1+sqrt(2))/3, q = sqrt(2)/(3*w);
    zs_vec p[] = {{1,0,0},{1,q,0},{q,1,0},{0,1,0}};
    double weights[] = {1,w,w,1};
    zs_curve c = {p,4,ZS_CLAMPED,false,weights,NULL};
    derivatives(c);
    for (int j=0; j<=4096; ++j) {
        zs_sample a = zs_eval(c,j/4096.);
        assert(a.ok && fabs(length(a.p)-1)<1e-12);
        assert(fabs(zs_curvature(a)-1)<1e-12);
        assert(zs_torsion(a)==0);
        mix(a.p.y);
    }
    zs_node nodes[128];
    zs_table table = zs_build(c,nodes,128,1e-12);
    assert(table.count && fabs(nodes[table.count-1].s-acos(0))<1e-12);
    double step = acos(0)/20;
    zs_vec last = p[0];
    for (int i=1; i<=20; ++i) {
        double s = nodes[table.count-1].s*(i/20.);
        zs_vec v = zs_eval(c,zs_inverse(table,s)).p;
        assert(fabs(atan2(v.y,v.x)-step*i)<1e-10);
        assert(fabs(length(diff(v,last))-2*sin(step/2))<1e-10);
        last = v;
    }
    assert(fabs(zs_project(c,(zs_vec){2,2,1},16)-.5)<1e-12);
}

/* Independent composite Simpson integration within a single span. */
static double reference(zs_curve c, double a, double b)
{
    double h = (b-a)/512, sum = 0;
    for (int i=0; i<=512; ++i) {
        double u = i==512 ? nextafter(b,a) : a+h*i;
        int weight = i==0 || i==512 ? 1 : (i%2 ? 4 : 2);
        sum += weight*length(zs_eval(c,u).d1);
    }
    return sum*h/3;
}

static void travel(zs_curve c, bool shallow)
{
    zs_node nodes[512];
    zs_table table = zs_build(c,nodes,512,1e-10);
    assert(table.count>1);
    double total = nodes[table.count-1].s, prev = 0;
    for (size_t i=1; i<table.count; ++i) {
        assert(nodes[i].u>nodes[i-1].u && nodes[i].s>nodes[i-1].s);
        assert(zs_inverse(table,nodes[i].s)==nodes[i].u);
    }
    for (int i=1; i<=20; ++i) {
        double u = zs_inverse(table,total*(i/20.));
        assert(u>prev);
        double arc = 0;
        for (double a=prev; a<u;) {
            double b = fmin(floor(a)+1,u);
            arc += reference(c,a,b);
            a=b;
        }
        assert(fabs(arc-total/20)<1e-6);
        double chord = length(diff(zs_eval(c,u).p,zs_eval(c,prev).p));
        if (shallow) assert(fabs(chord-total/20)<1e-6);
        assert(chord<=arc+1e-6);
        mix(u);
        prev=u;
    }
    assert(isnan(zs_inverse(table,-1)) && isnan(zs_inverse(table,NAN)));
    assert(!zs_build(c,nodes,table.count-1,1e-10).count);
}

static void check_frame(zs_frame f)
{
    zs_vec t = f.tangent, n = f.normal, b = f.binormal;
    assert(f.ok && fabs(dot(t,t)-1)<1e-12 && fabs(dot(n,n)-1)<1e-12);
    assert(fabs(dot(b,b)-1)<1e-12 && fabs(dot(t,n))<1e-12);
    assert(fabs(dot(t,b))<1e-12 && fabs(dot(n,b))<1e-12);
    double det = t.x*(n.y*b.z-n.z*b.y)-t.y*(n.x*b.z-n.z*b.x)
                 +t.z*(n.x*b.y-n.y*b.x);
    assert(fabs(det-1)<1e-12);
}

static void inflection(void)
{
    zs_vec p[] = {{-3,-1,-4},{-1,1,0},{1,-1,0},{3,1,4}};
    zs_curve c = {p,4,ZS_CLAMPED,false,NULL,NULL};
    zs_vec up = {-1,-1,1};
    zs_frame f = zs_start(zs_eval(c,0).d1,up);
    assert(zs_curvature(zs_eval(c,.5))==0);
    assert(isnan(zs_torsion(zs_eval(c,.5))));
    for (int i=0; i<=1000; ++i) {
        zs_sample a = zs_eval(c,i/1000.);
        f = zs_transport(f,a.d1);
        check_frame(f);
        assert(fabs(dot(f.normal,up)-sqrt(3))<1e-12);
        mix(f.tangent.z);
    }
    assert(!zs_start(up,up).ok);
    assert(!zs_transport(f,(zs_vec){0,0,0}).ok);
}

static void spatial_inflection(void)
{
    zs_vec p[] = {{0,-2,0},{1,0,0},{2,0,0},{3,0,0},{4,2,1}};
    zs_curve c = {p,5,ZS_UNIFORM,false,NULL,NULL};
    zs_frame f = zs_start(zs_eval(c,0).d1,(zs_vec){0,0,1});
    assert(zs_curvature(zs_eval(c,1))==0);
    for (int i=1; i<=400; ++i) {
        zs_sample a = zs_eval(c,i/200.);
        zs_frame next = zs_transport(f,a.d1);
        check_frame(next);
        /* A shortest rotation preserves the normal component on its axis. */
        zs_vec x = f.tangent, y = next.tangent;
        zs_vec axis = {x.y*y.z-x.z*y.y,x.z*y.x-x.x*y.z,x.x*y.y-x.y*y.x};
        assert(fabs(dot(diff(next.normal,f.normal),axis))<1e-12*length(axis));
        assert(dot(f.normal,next.normal)>.999);
        mix(next.normal.x);
        f=next;
    }
}

static void loops(zs_curve c)
{
    c.closed = true;
    size_t n = zs_spans(c);
    assert(n==c.count);
    zs_node nodes[512];
    zs_table table = zs_build(c,nodes,512,1e-10);
    assert(table.count>n);
    double total = nodes[table.count-1].s;
    assert(zs_inverse(table,total)==0);
    assert(fabs(zs_inverse(table,-.1)-zs_inverse(table,total-.1))<1e-10);
    assert(length(diff(zs_eval(c,-.2).p,zs_eval(c,n-.2).p))<1e-12);
    zs_sample a = zs_eval(c,n-1e-10), b = zs_eval(c,0);
    assert(length(diff(a.p,b.p))<1e-8);
    assert(dot(a.d1,b.d1)/(length(a.d1)*length(b.d1))>1-1e-12);
    mix(total);
}

static void guards(void)
{
    zs_vec p[] = {{0,0,0},{1,1,2},{2,3,1},{3,1,0}};
    double w[] = {1,1,1,1};
    zs_curve c = {p,4,ZS_CLAMPED,false,w,NULL};
    zs_node buf[32] = {{0,0},{NAN,1}};
    assert(isnan(zs_inverse((zs_table){c,buf,2,1e-8},.1)));
    buf[1].u=1;
    assert(isnan(zs_inverse((zs_table){.nodes=buf,.count=2,.tolerance=1e-8},.1)));
    assert(!zs_eval((zs_curve){0},0).ok);
    assert(!zs_eval(c,NAN).ok && !zs_eval(c,-.1).ok);
    assert(!zs_build(c,NULL,32,1e-6).count);
    assert(!zs_build(c,buf,SIZE_MAX,1e-6).count);
    assert(!zs_build(c,buf,32,NAN).count);
    assert(!zs_build(c,(zs_node *)(void *)p,4,1e-6).count);
    assert(!zs_build(c,(zs_node *)(void *)w,2,1e-6).count);
    assert(isnan(zs_inverse((zs_table){0},0)));
    assert(isnan(zs_project(c,p[0],0)));
    assert(isnan(zs_project(c,(zs_vec){0,NAN,0},4)));
    w[2]=0;
    assert(!zs_eval(c,.5).ok);
    w[2]=-1;
    assert(!zs_eval(c,.5).ok);
    w[2]=NAN;
    assert(!zs_eval(c,.5).ok);
    w[2]=DBL_MAX;
    assert(!zs_eval(c,.5).ok);
    c.weights=NULL;
    c.kind=ZS_CENTRIPETAL;
    p[2]=p[1];
    assert(!zs_eval(c,1).ok);
    p[2].x=NAN;
    assert(!zs_build(c,buf,32,1e-6).count);
    c.count=SIZE_MAX;
    assert(!zs_spans(c));
}

static void projection(zs_curve c)
{
    zs_vec target = {2,.4,-.5};
    double u = zs_project(c,target,32);
    zs_sample a = zs_eval(c,u);
    assert(a.ok && u>1 && u<2 && fabs(dot(diff(target,a.p),a.d1))<1e-9);
    mix(u);
    zs_vec p[] = {{1,0,0},{4./3,0,0},{-1./3,0,0},{0,0,0}};
    c = (zs_curve){p,4,ZS_CLAMPED,false,NULL,NULL};
    u = zs_project(c,(zs_vec){.2,0,0},1);
    assert(fabs(zs_eval(c,u).p.x-.2)<1e-12);
}

int main(void)
{
    zs_vec p[] = {{0,0,0},{.03,.02,.01},{3,1,-1},{4,-1,1},{6,0,3}};
    zs_curve c = {p,5,ZS_CENTRIPETAL,false,NULL,NULL};
    derivatives(c);
    travel(c,false);
    loops(c);
    projection(c);
    c.kind=ZS_UNIFORM;
    derivatives(c);
    loops(c);
    c.kind=ZS_CLAMPED;
    double breaks[] = {0,.7,2}, weights[] = {1,.8,1.1,1,.9};
    c.breaks=breaks;
    c.weights=weights;
    derivatives(c);
    assert(fabs(zs_torsion(zs_eval(c,.4)))>1e-4);
    breaks[1]=0;
    assert(!zs_eval(c,0).ok);
    zs_vec track[] = {{0,0,0},{.001,0,0},{5,.0001,0},{5.01,.0001,0},{12,0,.0001}};
    travel((zs_curve){track,5,ZS_CENTRIPETAL,false,NULL,NULL},true);
    circle();
    inflection();
    spatial_inflection();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

// SPDX-License-Identifier: Apache-2.0
#include <zgarment/zgarment.h>
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zgrm_world w;
static zgrm_work work;
typedef zgrm_vec vec;

static double distance(vec a, vec b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static void edge(unsigned i, unsigned j)
{
    double rest = distance(w.point[i].x,w.point[j].x);
    w.link[w.links++] = (zgrm_link){ZGRM_EDGE,i,j,0,0,rest,1e-7};
}

static void cape(void)
{
    w = (zgrm_world){.count=64,.substeps=4,.iterations=10,
        .gravity.y=-9.81,.damping=6,.drag=.3,.lift=.08,.max_capsules=2};
    for (unsigned i=0; i<64; ++i) {
        unsigned row=i/8, col=i%8;
        vec x = {0,-.12*row,.12*col-.42};
        w.point[i] = (zgrm_point){.x=x,.target=x,.mass=.012,.pinned=!row};
        if (row)
            edge(i-8,i);
        if (col)
            edge(i-1,i);
        if (row && col) {
            edge(i-9,i);
            w.face[w.faces++] = (zgrm_face){i-9,i-8,i};
            w.face[w.faces++] = (zgrm_face){i-9,i,i-1};
            w.link[w.links++] = (zgrm_link){ZGRM_BEND,i-9,i,i-8,i-1,0,.05};
            if (row>1)
                w.link[w.links++] = (zgrm_link){ZGRM_BEND,i-9,i-8,i,i-17,0,.05};
            if (col>1)
                w.link[w.links++] = (zgrm_link){ZGRM_BEND,i-9,i-1,i,i-10,0,.05};
        }
    }
    for (unsigned i=8; i<64; ++i)
        w.link[w.links++] = (zgrm_link){ZGRM_TETHER,i%8,i,0,0,.12*(i/8),0};
}

static double edge_strain(void)
{
    double peak=0;
    for (unsigned i=0; i<w.links; ++i) {
        zgrm_link c=w.link[i];
        if (c.kind==ZGRM_EDGE)
            peak=fmax(peak,fabs(distance(w.point[c.i].x,w.point[c.j].x)/c.rest-1));
    }
    return peak;
}

static void settle(unsigned hz)
{
    cape();
    for (unsigned i=8; i<64; ++i)
        w.point[i].v.x=.1*(i/8);
    double peak=0, window=0, previous=INFINITY;
    for (unsigned frame=1; frame<=2*hz; ++frame) {
        assert(zgrm_step(&w,&work,1.0/hz));
        peak=fmax(peak,edge_strain());
        double energy=0;
        for (unsigned i=0; i<64; ++i) {
            double speed=distance(w.point[i].v,(vec){0});
            energy+=.5*w.point[i].mass*speed*speed;
        }
        assert(energy<.1);
        window=fmax(window,energy);
        if (frame%(hz/2)==0) {
            assert(window<previous);
            previous=window;
            window=0;
        }
    }
    printf("%u Hz gravity strain %.8f final peak %.9g J\n",hz,peak,previous);
    assert(peak<.01);
    assert(previous<1e-5);
}

static double clearance(vec p, zgrm_capsule c)
{
    vec a=c.a, b=c.b;
    double x=b.x-a.x, y=b.y-a.y, z=b.z-a.z;
    double t=((p.x-a.x)*x+(p.y-a.y)*y+(p.z-a.z)*z)/(x*x+y*y+z*z);
    t=fmin(1,fmax(0,t));
    return distance(p,(vec){a.x+t*x,a.y+t*y,a.z+t*z})-c.radius;
}

static void sweep(unsigned hz)
{
    cape();
    w.substeps=32;
    w.capsules=2;
    w.capsule[0]=(zgrm_capsule){.a={-.24,-.27,0},.b={-.24,-.66,0},.radius=.18,.friction=.3};
    w.capsule[1]=(zgrm_capsule){.a={-.18,-.23,.18},.b={-.18,-.62,.38},.radius=.08,.friction=.4};
    double low=INFINITY, peak=0;
    for (unsigned frame=0; frame<120; ++frame) {
        double phase=frame*.05236, x=-.24+.21*sin(phase);
        w.capsule[0].next_a=(vec){x,-.27,0};
        w.capsule[0].next_b=(vec){x,-.66,0};
        w.capsule[1].next_a=(vec){x,-.23,.18};
        w.capsule[1].next_b=(vec){x+.25*sin(phase*2),-.62,.38};
        assert(zgrm_step(&w,&work,1.0/hz));
        peak=fmax(peak,edge_strain());
        for (unsigned i=0; i<64; ++i)
            for (unsigned j=0; j<2; ++j)
                low=fmin(low,clearance(w.point[i].x,w.capsule[j]));
    }
    printf("%u Hz minimum clearance %.9g m strain %.8f\n",hz,low,peak);
    assert(peak<.01);
    assert(low>=0 && low<1e-6);
}

static uint64_t billow(unsigned hz)
{
    cape();
    w.wind.x=10;
    w.frequency=2;
    w.gust.z=.5;
    double peak=0;
    for (unsigned i=0; i<2*hz; ++i) {
        assert(zgrm_step(&w,&work,1.0/hz));
        peak=fmax(peak,edge_strain());
    }
    double mean=0;
    for (unsigned i=56; i<64; ++i)
        mean+=w.point[i].x.x/8;
    printf("%u Hz hem %.6f strain %.8f digest %016" PRIx64 "\n",hz,mean,peak,zgrm_digest(&w));
    assert(peak<.01);
    assert(mean>.35);
    return zgrm_digest(&w);
}

static void invalid(void)
{
    cape();
    assert(!zgrm_step(&w,(void *)&w,.01));
    assert(!zgrm_step(&w,(void *)&w.point[1],.01));
    assert(!zgrm_step(&w,&work,0));
    assert(!zgrm_step(&w,&work,-.01));
    assert(!zgrm_step(&w,&work,NAN));
    w.wind.z=INFINITY;
    assert(!zgrm_step(&w,&work,.01));
    w.wind.z=0;
    w.capsules=1;
    double bad[]={0,-1,INFINITY,NAN};
    for (unsigned i=0; i<4; ++i) {
        w.capsule[0].radius=bad[i];
        assert(!zgrm_step(&w,&work,.01));
        w.capsule[0].radius=.01;
        w.point[0].mass=bad[i];
        assert(!zgrm_step(&w,&work,.01));
        w.point[0].mass=.012;
    }
    w.capsule[0].radius=1;
    static zgrm_world before;
    memcpy(&before,&w,sizeof w);
    assert(!zgrm_step(&w,&work,.01));
    assert(!memcmp(&before,&w,sizeof w));
}

static void overlap(void)
{
    w=(zgrm_world){.count=1,.iterations=1,.substeps=1,.capsules=2,.max_capsules=2};
    w.point[0].mass=1;
    for (unsigned i=0; i<2; ++i) {
        vec center={i ? .75 : -.75,0,0};
        w.capsule[i]=(zgrm_capsule){center,center,center,center,1,.5};
    }
    assert(zgrm_step(&w,&work,.01));
    for (unsigned i=0; i<2; ++i)
        assert(distance(w.point[0].x,w.capsule[i].a)>=1-1e-6);
}

static void constraints(void)
{
    w=(zgrm_world){.count=4,.iterations=6,.substeps=1,.links=1};
    for (unsigned i=0; i<4; ++i)
        w.point[i]=(zgrm_point){.mass=1,.pinned=i<3};
    w.point[1].target.x=1;
    w.point[2].target.y=1;
    w.point[3].x=(vec){0,-1,.5};
    w.link[0]=(zgrm_link){ZGRM_BEND,0,1,2,3,0,0};
    assert(zgrm_step(&w,&work,.01));
    assert(fabs(w.point[3].x.z)<1e-9);
    w.point[3].x=(vec){2,0,0};
    w.point[3].v=(vec){0};
    w.link[0]=(zgrm_link){ZGRM_EDGE,0,3,0,0,1,.0001};
    assert(zgrm_step(&w,&work,.01));
    assert(fabs(w.point[3].x.x-1.5)<1e-12);
    w.point[3].v=(vec){0};
    w.link[0]=(zgrm_link){ZGRM_TETHER,0,3,0,0,1,0};
    w.substeps=4;
    w.point[0].target.x=-.8;
    w.point[3].v.x=100;
    assert(zgrm_step(&w,&work,.01));
    assert(distance(w.point[0].x,w.point[3].x)<=1+1e-12);
}

static void friction(void)
{
    w=(zgrm_world){.count=1,.iterations=1,.substeps=1,.capsules=1,.max_capsules=1};
    w.point[0]=(zgrm_point){.x={.8,0,0},.mass=1};
    w.capsule[0]=(zgrm_capsule){{0,-1,0},{0,1,0},{0,-.7,0},{0,1.3,0},1,.5};
    assert(zgrm_step(&w,&work,.1));
    // Surface moves 0.3 m, friction clips tangential motion to 0.5 * 0.2 m.
    assert(fabs(w.point[0].x.y-.1)<1e-12);
    assert(fabs(w.point[0].x.x-1)<1e-6);
}

static void topology(void)
{
    cape();
    w.face[0].k=w.count;
    assert(!zgrm_step(&w,&work,.01));
    cape();
    w.link[0].j=w.count;
    assert(!zgrm_step(&w,&work,.01));
    cape();
    w.link[0].compliance=NAN;
    assert(!zgrm_step(&w,&work,.01));
    cape();
    w.capsules=w.max_capsules+1;
    assert(!zgrm_step(&w,&work,.01));
    cape();
    w.point[0].target.y=INFINITY;
    assert(!zgrm_step(&w,&work,.01));
}

int main(void)
{
    setbuf(stdout,NULL);
    invalid();
    friction();
    topology();
    overlap();
    constraints();
    for (unsigned hz=30; hz<=120; hz*=2) {
        settle(hz);
        sweep(hz);
        uint64_t first=billow(hz);
        assert(first==billow(hz));
    }
    return 0;
}

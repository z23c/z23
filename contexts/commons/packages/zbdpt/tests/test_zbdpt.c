/* Copyright 2026 Rhett Creighton. */
#undef NDEBUG
#include <assert.h>
#include "zbdpt/zbdpt.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static void remember(double x)
{
    uint64_t bits;
    memcpy(&bits,&x,sizeof(bits));
    for (unsigned i = 0; i<8; ++i)
        digest = (digest^((bits>>(8*i))&255))*UINT64_C(1099511628211);
}

static zb_face face(zb_vec p,zb_vec u,zb_vec v,double rho,double emission)
{
    return (zb_face) {.origin = p,.u = u,.v = v,.rho = rho,.emission = emission};
}

static zb_scene box(double rho,double emission)
{
    zb_scene s = {.count = 6,.camera = 0,.depth = 12};
    s.face[0] = face((zb_vec) {0,0,0},(zb_vec) {1,0,0},(zb_vec) {0,1,0},rho,emission);
    s.face[1] = face((zb_vec) {0,0,1},(zb_vec) {0,1,0},(zb_vec) {1,0,0},rho,emission);
    s.face[2] = face((zb_vec) {0,0,0},(zb_vec) {0,0,1},(zb_vec) {1,0,0},rho,emission);
    s.face[3] = face((zb_vec) {0,1,0},(zb_vec) {1,0,0},(zb_vec) {0,0,1},rho,emission);
    s.face[4] = face((zb_vec) {0,0,0},(zb_vec) {0,1,0},(zb_vec) {0,0,1},rho,emission);
    s.face[5] = face((zb_vec) {1,0,0},(zb_vec) {0,0,1},(zb_vec) {0,1,0},rho,emission);
    return s;
}

typedef struct {double mean,variance,pt,pt_variance;} moments;
static moments measure(const zb_scene *s,size_t n,uint64_t seed)
{
    moments m = {0};
    double b2 = 0,p2 = 0;
    for (size_t i = 0; i<n; ++i) {
        zb_sample sample;
        assert(zb_trace(s,&seed,&sample));
        assert(isfinite(sample.bdpt)&&sample.bdpt>=0);
        assert(isfinite(sample.pt)&&sample.pt>=0);
        assert(sample.camera.count<=s->depth);
        assert(sample.light.count<=s->depth);
        double b = sample.bdpt-m.mean,p = sample.pt-m.pt;
        m.mean += b/(double)(i+1);
        m.pt += p/(double)(i+1);
        b2 += b*(sample.bdpt-m.mean);
        p2 += p*(sample.pt-m.pt);
    }
    m.variance = b2/(double)(n-1);
    m.pt_variance = p2/(double)(n-1);
    remember(m.mean);
    remember(m.pt);
    return m;
}

static void partitions(void)
{
    zb_pdf p[4] = {{2,3,false},{5,7,false},{11,13,false},{17,19,false}};
    double w[5],raw[5],sum = 0,total = 0;
    assert(zb_weights(p,4,w));
    for (size_t split = 0; split<=4; ++split) {
        raw[split] = 1;
        for (size_t j = 0; j<4; ++j) raw[split]*=j<split?p[j].forward:p[j].reverse;
        raw[split]*=raw[split];
        sum += raw[split];
    }
    for (size_t i = 0; i<=4; ++i) {
        assert(fabs(w[i]-raw[i]/sum)<1e-12);
        total += w[i]; remember(w[i]);
    }
    assert(fabs(total-1)<1e-12);
    p[1].delta = true;
    assert(zb_weights(p,4,w));
    total = 0;
    for (size_t i = 0; i<=4; ++i) {assert(isfinite(w[i])&&w[i]>=0); total += w[i];}
    assert(fabs(total-1)<1e-12);
    assert(w[1]==0 && w[2]==0);
}

static void lengths(void)
{
    zb_pdf p[ZB_DEPTH];
    double w[ZB_DEPTH+1];
    for (size_t i = 0; i<ZB_DEPTH; ++i) {
        p[i] = (zb_pdf) {1.0/(double)(i+1),.25,false};
        if (i==0) continue;
        assert(zb_weights(p,i+1,w));
        double sum = 0;
        for (size_t j = 0; j<=i+1; ++j) sum += w[j];
        assert(fabs(sum-1)<1e-12);
    }
    for (size_t i = 0; i<ZB_DEPTH; ++i) p[i] = (zb_pdf) {1e300,1e300,false};
    assert(zb_weights(p,ZB_DEPTH,w));
    for (size_t i = 0; i<=ZB_DEPTH; ++i) assert(fabs(w[i]-1.0/(ZB_DEPTH+1))<1e-12);
    p[0].forward = 0;
    assert(zb_weights(p,ZB_DEPTH,w) && w[0]==1);
    p[0].reverse = 0;
    assert(!zb_weights(p,ZB_DEPTH,w));
}

static void furnace(void)
{
    zb_scene s = box(.5,.5);
    moments m = measure(&s,60000,17);
    assert(fabs(m.mean-1)<.02);
    assert(fabs(m.pt-1)<.02);
}

static void panels(void)
{
    zb_scene s = box(0,0);
    s.count = 2;
    s.depth = 2;
    s.face[1].emission = 1;
    moments m = measure(&s,100000,29);
    /* Exact view factor of aligned unit squares a unit apart. */
    double pi = acos(-1.0);
    double expected = 2*(log(2/sqrt(3.0)) + 2*sqrt(2.0)*atan(1/sqrt(2.0)) - pi/2)/pi;
    assert(fabs(m.mean-expected)<.004);
    assert(fabs(m.pt-expected)<.004);
}

static void triangles(void)
{
    zb_scene s = box(0,0);
    s.count = 3;
    s.depth = 2;
    s.face[1].triangle = true;
    s.face[1].emission = 1;
    s.face[2] = face((zb_vec) {1,1,1},(zb_vec) {0,-1,0},(zb_vec) {-1,0,0},0,1);
    s.face[2].triangle = true;
    moments m = measure(&s,30000,37);
    assert(fabs(m.mean-.19982489569838746)<.004);
}

static void indirect(void)
{
    zb_scene s = box(0,0);
    /* Every direct segment from the left wall to the ceiling strip
       crosses the upper half of the central divider. */
    s.camera = 4;
    s.count = 8;
    s.face[0].rho = .8;
    s.face[1].v.x = .95;
    s.face[6] = face((zb_vec) {.95,0,1},(zb_vec) {0,1,0},(zb_vec) {.05,0,0},0,20);
    s.face[7] = face((zb_vec) {.5,0,.5},(zb_vec) {0,1,0},(zb_vec) {0,0,.5},0,0);
    s.depth = 2;
    moments direct = measure(&s,1000,40);
    assert(direct.mean==0 && direct.pt==0);
    s.depth = 4;
    moments m = measure(&s,200000,41);
    double error = 6*sqrt((m.variance+m.pt_variance)/200000.0);
    assert(m.mean>0 && m.pt>0);
    assert(fabs(m.mean-m.pt)<error);
    assert(m.pt_variance>4*m.variance);
}

static void mirror(void)
{
    zb_scene s = box(0,0);
    s.camera = 1;
    s.depth = 3;
    s.face[0].mirror = true;
    s.face[0].rho = 1;
    s.face[1].emission = 1;
    moments m = measure(&s,30000,53);
    assert(m.mean>0 && m.pt>0);
    assert(fabs(m.mean-m.pt)<.02);
}

static void unequal_mirror(void)
{
    zb_scene s = box(0,0);
    s.camera = 1;
    s.depth = 3;
    s.count = 7;
    s.face[0].mirror = true;
    s.face[0].rho = 1;
    s.face[1].v.x = .25;
    s.face[6] = face((zb_vec) {.25,0,1},(zb_vec) {0,1,0},(zb_vec) {.75,0,0},0,1);
    uint64_t state = 71;
    size_t camera_hits = 0, light_hits = 0;
    for (size_t i = 0; i < 10000; ++i) {
        zb_sample a;
        assert(zb_trace(&s,&state,&a));
        bool hit = a.light.count == 3 && a.light.vertex[2].face == 1;
        /* Endpoint densities 4 and 4/3 give weights .9 and .1.
           A light hit carries the area ratio 3. */
        assert(fabs(a.bdpt - (.9*a.pt + .3*hit)) < 1e-12);
        camera_hits += a.pt > 0;
        light_hits += hit;
    }
    assert(camera_hits > 0 && light_hits > 0);
}

static void guards(void)
{
    zb_scene s = box(0,1);
    zb_sample sample;
    uint64_t state = 59;
    zb_pdf p[2] = {{1,1,false},{1,1,false}};
    double w[3];
    assert(!zb_weights(NULL,2,w));
    assert(!zb_weights(p,2,NULL));
    assert(!zb_weights(p,SIZE_MAX,w));
    assert(!zb_weights(p,2,(double *)p));
    p[0].forward = NAN;
    assert(!zb_weights(p,2,w));
    p[0].forward = INFINITY;
    assert(!zb_weights(p,2,w));
    assert(!zb_trace(NULL,&state,&sample));
    assert(!zb_trace(&s,NULL,&sample));
    assert(!zb_trace(&s,&state,NULL));
    assert(!zb_trace(&s,&state,(zb_sample *)&s));
    s.count = SIZE_MAX;
    assert(!zb_trace(&s,&state,&sample));
    s = box(0,1);
    s.depth = SIZE_MAX;
    assert(!zb_trace(&s,&state,&sample));
    s = box(0,1);
    s.face[0].rho = NAN;
    assert(!zb_trace(&s,&state,&sample));
    s = box(0,1);
    s.face[0].origin.x = NAN;
    assert(!zb_trace(&s,&state,&sample));
}

int main(void)
{
    partitions();
    lengths();
    guards();
    furnace();
    panels();
    triangles();
    indirect();
    mirror();
    unequal_mirror();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

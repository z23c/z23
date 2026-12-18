/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zfftsea/zfftsea.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define TAU 6.28318530717958647693
enum { N=16, AREA=N*N, CAP=AREA*SEA_PLANES };
static sea_complex scratch[CAP], v[AREA];
static sea_point points[AREA];
static const sea_buffers buffers={points,AREA,scratch,CAP};
static const sea_config config={N,80,9.81,10,0.4,1,1,0.8,17,SEA_JONSWAP};
static const sea_box box={{4,3,1.5},600,1000,9.81,3,0.2,8};
static uint64_t digest=UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t value=(uint64_t)llround(x*1e7);
    for (unsigned i=0;i<8;++i) {
        digest=(digest^(value&255))*UINT64_C(1099511628211);
        value>>=8;
    }
}

static double power(sea_complex z)
{
    return z.re*z.re+z.im*z.im;
}

static void fft_test(void)
{
    sea_complex original[AREA];
    double energy=0, transformed=0;
    for (int i=0;i<AREA;++i) {
        original[i]=v[i]=(sea_complex){cos(i*0.5),sin(i*0.2)};
        energy+=power(v[i]);
    }
    assert(sea_fft(v,AREA,N,false));
    for (int i=0;i<AREA;++i) transformed+=power(v[i]);
    assert(fabs(transformed/AREA-energy)<1e-10);
    record(transformed);
    assert(sea_fft(v,AREA,N,true));
    for (int i=0;i<AREA;++i)
        assert(hypot(v[i].re-original[i].re,v[i].im-original[i].im)<1e-10);
}

static sea_complex wave(sea_config c, double time)
{
    assert(sea_frame(c,time,buffers));
    double sum=0;
    for (size_t i=0;i<c.n*c.n;++i) {
        assert(fabs(scratch[i].im)<1e-10);
        sum+=points[i].displacement.z;
        record(points[i].displacement.z);
        record(points[i].velocity.z);
        record(points[i].jacobian);
        v[i]=scratch[i];
    }
    assert(fabs(sum)<1e-10);
    assert(sea_fft(v,AREA,c.n,false));
    assert(fabs(v[1].re-v[c.n-1].re)<1e-10);
    assert(fabs(v[1].im+v[c.n-1].im)<1e-10);
    return v[1];
}

static void dispersion_test(void)
{
    double k=TAU/config.length, dt=0.125;
    assert(fabs(sea_omega(config.gravity,k)/k-sqrt(config.gravity/k))<1e-12);
    sea_complex a=wave(config,0), b=wave(config,dt);
    assert(power(a)>1e-8);
    double shift=atan2(a.im*b.re-a.re*b.im,a.re*b.re+a.im*b.im);
    assert(fabs(shift/(dt*k)-sqrt(config.gravity/k))<1e-10);
    sea_point s;
    assert(sea_sample(points,AREA,N,80,-2.5,2.5,&s));
    double h=0, vz=0;
    for (int j=0;j<2;++j) {
        h+=points[j*N+N-1].displacement.z+points[j*N].displacement.z;
        vz+=points[j*N+N-1].velocity.z+points[j*N].velocity.z;
    }
    assert(fabs(s.displacement.z-h/4)<1e-12);
    assert(fabs(s.velocity.z-vz/4)<1e-12);
}

static void crest_test(void)
{
    sea_config c={4,TAU,9.81,10,0,1,0,0,23,SEA_PHILLIPS};
    sea_complex a=wave(c,0);
    double w=sqrt(c.gravity), t=atan2(a.im,a.re)/w;
    double height=2*exp(-0.5*pow(c.gravity/100,2));
    wave(c,t);
    assert(!points[0].foam && points[0].jacobian==1);
    c.chop=0.75;
    wave(c,t);
    /* The transverse average isolates the axial mode from both diagonals. */
    double z=0, dx=0, vz=0;
    size_t crest=0;
    for (size_t i=0;i<16;i+=4) {
        z+=points[i].displacement.z/4;
        dx+=points[i+1].displacement.x/4;
        vz+=points[i+1].velocity.z/4;
        if (points[i].displacement.z>points[crest].displacement.z) crest=i;
    }
    assert(fabs(z-height)<1e-12);
    assert(fabs(dx+c.chop*height)<1e-12);
    assert(fabs(vz-w*height)<1e-12);
    assert(points[crest].foam && !points[crest+2].foam);
    double sum=c.chop*(v[5].re+v[7].re)/(8*sqrt(2));
    double diff=c.chop*(v[5].re-v[7].re)/(8*sqrt(2));
    double jac=(1-c.chop*height-sum)*(1-sum)-diff*diff;
    assert(fabs(points[0].jacobian-jac)<1e-12);
    double sx=(v[7].im-v[5].im)/8, sy=-(v[7].im+v[5].im)/8;
    sea_vec normal=points[0].normal;
    assert(fabs(normal.x*(1-c.chop*height-sum)-normal.y*diff+normal.z*sx)<1e-12);
    assert(fabs(normal.y*(1-sum)-normal.x*diff+normal.z*sy)<1e-12);
    assert(fabs(hypot(hypot(normal.x,normal.y),normal.z)-1)<1e-12);
}

static void heave_test(void)
{
    double draft=box.density/box.water_density*box.size.z;
    double equilibrium=box.size.z/2-draft;
    sea_body s={.position={0,0,equilibrium},.q={1}};
    sea_water still={0};
    assert(sea_step(&s,box,still,0.01));
    assert(fabs(s.velocity.z)<1e-12);
    s.position.z+=0.25;
    bool crossed=false;
    for (int i=0;i<2000;++i) {
        assert(sea_step(&s,box,still,0.01));
        if (s.position.z<equilibrium-0.01) crossed=true;
        if (i%100==0) record(s.position.z);
    }
    assert(crossed);
    assert(fabs(box.size.z/2-s.position.z-draft)<1e-4);
    assert(fabs(s.velocity.z)<1e-4);
}

static void motion_test(void)
{
    sea_body s={.velocity={1,-1,0},.spin={0,0,0.5},.q={1}};
    sea_body light=s;
    sea_box bare=box;
    bare.added_mass=0;
    assert(sea_step(&light,bare,(sea_water){0},0.01));
    assert(sea_step(&s,box,(sea_water){0},0.01));
    assert(s.velocity.x<1 && s.velocity.x>light.velocity.x && s.velocity.y>-1);
    assert(s.spin.z<0.5 && s.q[3]>0);
    assert(sea_frame(config,0,buffers));
    sea_water water={points,AREA,N,config.length};
    s=(sea_body){.q={1}};
    assert(sea_step(&s,box,water,0.01));
    assert(fabs(s.spin.x)>1e-10 && fabs(s.spin.y)>1e-10);
    record(s.spin.x);
    record(s.spin.y);
}

static void immersion_test(void)
{
    sea_body s={.position={1,0,5},.q={1}};
    assert(sea_step(&s,box,(sea_water){0},0.01));
    assert(fabs(s.velocity.z+box.gravity*0.01)<1e-12);
    sea_point grid[4]={0};
    for (int i=0;i<4;++i) grid[i].displacement=(sea_vec){1,0,i%2};
    sea_box single=box;
    single.divisions=1;
    s=(sea_body){.position={1,0,-0.15},.q={1}};
    assert(sea_step(&s,single,(sea_water){grid,4,2,2},0.01));
    assert(fabs(s.velocity.z)<1e-12);
    for (int i=0;i<4;++i) grid[i].displacement.x=i%2;
    assert(!sea_step(&s,single,(sea_water){grid,4,2,2},0.01));
    assert(s.position.x==1);
}

static void guards(void)
{
    assert(!sea_fft(NULL,AREA,N,true));
    assert(!sea_fft(v,AREA,3,false));
    assert(!sea_fft(v,AREA-1,N,false));
    assert(!sea_fft(v,SIZE_MAX,SIZE_MAX/2+1,false));
    v[0].im=NAN;
    assert(!sea_fft(v,AREA,N,true));
    assert(!sea_frame(config,NAN,buffers));
    sea_buffers b=buffers;
    b.capacity--;
    assert(!sea_frame(config,0,b));
    b=buffers;
    b.points=(void *)scratch;
    assert(!sea_frame(config,0,b));
    b.points=NULL;
    assert(!sea_frame(config,0,b));
    sea_config c=config;
    c.scale=NAN;
    assert(!sea_frame(c,0,buffers));
    assert(!sea_sample(points,AREA,N,80,0,0,points+1));
    sea_point out;
    assert(!sea_sample(points,AREA,N,80,NAN,0,&out));
    assert(!sea_step(NULL,box,(sea_water){0},0.01));
    sea_body s={.q={1}};
    assert(!sea_step(&s,box,(sea_water){0},NAN));
    assert(!sea_step(&s,box,(sea_water){points,SIZE_MAX,N,80},0.01));
}

int main(void)
{
    fft_test();
    dispersion_test();
    crest_test();
    heave_test();
    motion_test();
    immersion_test();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zpinphys/zpinphys.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void shape(bool cone)
{
    double r=.17, h=.49, density=735;
    zp_station p[]={{0,r},{h/2,cone?r/2:r},{h,cone?0:r}};
    zp_solid s;
    assert(zp_integrate(p,3,density,&s));
    double m=density*acos(-1.0)*r*r*h/(cone?3:1);
    double i=cone ? 3*m*(4*r*r+h*h)/80 : m*(3*r*r+h*h)/12;
    assert(fabs(s.mass-m)<1e-10);
    assert(fabs(s.cm-h/(cone?4:2))<1e-10);
    assert(fabs(s.axial-m*r*r*(cone?.3:.5))<1e-10);
    assert(fabs(s.transverse-i)<1e-10);
}

static void rock(bool strong)
{
    zp_deck d;
    assert(zp_setup(&d,ZP_SPACING,7,0,(zp_vec){0}));
    zp_solid p=d.pin;
    double critical=atan2(p.base,p.cm);
    assert(fabs(zp_critical(p)-critical)<1e-14);
    double moment=p.transverse+p.mass*(p.cm*p.cm+p.base*p.base);
    double speed=sqrt(2*p.mass*9.80665*(hypot(p.cm,p.base)-p.cm)/moment);
    double j=(strong?1.01:.99)*speed*moment/(p.cm+.1);
    assert(zp_impulse(&d,0,(zp_vec){0,0,.1},(zp_vec){0,-j,0}));
    double peak=0;
    for (int i=0; i<240; ++i) {
        assert(zp_step(&d,.005));
        if (!d.body[0].fallen) {
            zp_body b=d.body[0];
            double rim_y=b.position.y-p.cm*b.axis.y-p.base*b.axis.z;
            assert(fabs(rim_y+p.base)<1e-11);
            if (b.axis.z<1) {
                double w=b.angular_momentum.x/p.transverse;
                double energy=.5*moment*w*w+p.mass*9.80665*(b.position.z-p.cm);
                assert(fabs(energy-.5*j*j*(p.cm+.1)*(p.cm+.1)/moment)<1e-10);
            }
        }
        peak=fmax(peak,acos(d.body[0].axis.z));
    }
    assert(peak>.01);
    assert((peak>critical)==strong);
    assert(((zp_standing(&d)&1)==0)==strong);
    if (!strong) {
        assert(d.body[0].axis.z==1);
        assert(d.body[0].angular_momentum.x==0);
    }
}

static uint64_t pocket(void)
{
    zp_deck d;
    assert(zp_setup(&d,ZP_SPACING,7.1,.105,(zp_vec){-.65,9,0}));
    assert(zp_standing(&d)==ZP_ALL);
    for (int i=0; i<10; ++i)
        for (int k=0; k<i; ++k) {
            zp_vec a=d.body[i].position,b=d.body[k].position;
            assert(hypot(a.x-b.x,a.y-b.y)>=ZP_SPACING-1e-14);
        }
    assert(fabs(d.body[9].position.x-1.5*ZP_SPACING)<1e-14);
    assert(fabs(zp_account(&d).linear.y-7.1*9)<1e-12);
    for (int i=0; i<100; ++i) assert(zp_step(&d,.01));
    unsigned standing=0;
    for (unsigned mask=zp_standing(&d); mask; mask>>=1) standing+=mask&1;
    assert(standing<=2);
    assert(d.audit.ball_hits>0 && d.audit.pin_hits>=5 && d.audit.wall_hits>0);
    assert(d.audit.linear_error<1e-10 && d.audit.angular_error<1e-10);
    assert(d.audit.energy_gain<1e-10 && d.audit.dissipated>0);
    assert(zp_account(&d).kinetic<.5*7.1*(81+.65*.65));
    return zp_digest(&d);
}

static void profiles(void)
{
    zp_solid s;
    zp_station p[]={{0,.1},{1,.2}};
    assert(!zp_integrate(NULL,2,1,&s));
    assert(!zp_integrate(p,2,1,NULL));
    assert(!zp_integrate(p,1,1,&s));
    assert(!zp_integrate(p,SIZE_MAX,1,&s));
    assert(!zp_integrate(p,2,0,&s));
    assert(!zp_integrate(p,2,DBL_MAX,&s));
    union { zp_station a[2]; zp_solid b; } u={.a={{0,1},{1,1}}};
    assert(!zp_integrate(u.a,2,1,&u.b));
    p[1].z=0;
    assert(!zp_integrate(p,2,1,&s));
    p[1].z=DBL_MAX;
    assert(!zp_integrate(p,2,1,&s));
    p[1]=(zp_station){1,-.1};
    assert(!zp_integrate(p,2,1,&s));
    p[0].radius=p[1].radius=0;
    assert(!zp_integrate(p,2,1,&s));
    p[1].radius=NAN;
    assert(!zp_integrate(p,2,1,&s));
}

static void grazing(void)
{
    zp_deck d;
    assert(zp_setup(&d,ZP_SPACING,7,0,(zp_vec){0}));
    zp_body *b=d.body;
    b->position=(zp_vec){.61-.03235-(.348-d.pin.cm)-.00001,0,1};
    b->axis=(zp_vec){cos(.02),0,sin(.02)};
    b->meridian=(zp_vec){sin(.02),0,-cos(.02)};
    b->angular_momentum.y=100*b->transverse;
    assert(zp_step(&d,.0005));
    assert(d.audit.wall_hits==0);
}

static void guards(void)
{
    zp_deck d;
    zp_vec v={0};
    assert(!zp_setup(NULL,ZP_SPACING,7,0,v));
    assert(!zp_setup(&d,.3,7,0,v));
    assert(!zp_setup(&d,ZP_SPACING,0,0,v));
    assert(!zp_setup(&d,ZP_SPACING,7,NAN,v));
    assert(zp_setup(&d,ZP_SPACING,7,0,v));
    uint64_t h=zp_digest(&d);
    assert(!zp_impulse(&d,11,v,v));
    assert(!zp_impulse(&d,1,v,(zp_vec){DBL_MAX,0,0}));
    assert(!zp_step(NULL,.01) && !zp_step(&d,NAN));
    assert(!zp_step(&d,0) && !zp_step(&d,-1) && !zp_step(&d,DBL_MAX));
    assert(h && h==zp_digest(&d));
    d.audit.pin_hits=UINT64_MAX;
    assert(!zp_step(&d,.01));
    d.audit.pin_hits=0;
    d.body[0].mass=0;
    assert(!zp_step(&d,.01));
    d.body[0].mass=d.pin.mass;
    d.body[0].velocity.z=NAN;
    assert(!zp_step(&d,.01));
}

int main(void)
{
    shape(false);
    shape(true);
    profiles();
    guards();
    grazing();
    rock(false);
    rock(true);
    assert(zp_classify(0,1)==ZP_STRIKE);
    assert(zp_classify(0,2)==ZP_SPARE);
    assert(zp_classify(64|512,1)==ZP_SPLIT);
    assert(zp_classify(2|4,1)==ZP_SPLIT);
    assert(zp_classify(16|32|256,1)==ZP_SPLIT);
    assert(zp_classify(2|8,1)==ZP_OPEN);
    assert(zp_classify(1|512,1)==ZP_OPEN);
    assert(zp_classify(1024,1)==ZP_INVALID);
    uint64_t digest=pocket();
    assert(digest && digest==pocket());
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

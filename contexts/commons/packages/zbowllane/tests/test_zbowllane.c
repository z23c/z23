/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbowllane/zbowllane.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zb_design uniform={.radius=.108,.filler=1300,.cover_density=1300};
static const zb_launch shot={{0,-.235,.108},{8,-.34,0},{-27,31,9}};
static zb_lane lane;
static zb_sample path[1001];

static zb_ball sphere(void)
{
    zb_ball b;
    assert(zb_build(&uniform,&b));
    double r=b.radius;
    assert(fabs(b.mass-4*acos(-1)*r*r*r*1300/3)<1e-12);
    for (int i=0;i<3;i++) {
        assert(fabs(b.moment[i]-.4*b.mass*r*r)<1e-12);
        assert(fabs(b.rg[i]-sqrt(.4)*r)<1e-12);
    }
    return b;
}

static zb_ball asymmetric(void)
{
    zb_design d=uniform;
    d.axes=(zb_vec){.07,.05,.033};
    d.core_density=3800;
    zb_ball b;
    assert(zb_build(&d,&b));
    assert(b.moment[0]<b.moment[1] && b.moment[1]<b.moment[2]);
    assert(b.differential>0 && b.differential==b.rg[2]-b.rg[0]);
    return b;
}

static void drilling(void)
{
    zb_design d=uniform;
    d.count=1;
    d.holes[0]=(zb_hole){{.032,.015,.065},{0,0,1},.009,.04};
    zb_ball b,full=sphere();
    assert(zb_build(&d,&b));
    double dm=acos(-1)*.009*.009*.04*d.filler;
    assert(fabs(b.mass-full.mass+dm)<1e-12);
    assert(fabs(b.com.x+dm*.032/b.mass)<1e-12 && b.com.x<0 && b.com.z<0);
    assert(fabs(b.inertia.a[0][2]-dm*.032*.065*full.mass/b.mass)<1e-12);
    assert(b.moment[0]>0 && b.inertia.a[0][2]==b.inertia.a[2][0]);
    d.shell=.006;
    d.cover_density=1500;
    d.axes=(zb_vec){.05,.04,.02};
    d.core_density=3000;
    d.holes[0]=(zb_hole){{0,0,.09},{0,0,1},.009,.036};
    assert(zb_build(&d,&b) && b.com.z<0 && b.moment[0]>0);
    d.count=2;
    d.holes[1]=d.holes[0];
    assert(!zb_build(&d,&b));
}

static zb_result play(zb_ball b,zb_launch s)
{
    zb_result r;
    assert(zb_oil(&lane,ZB_SPORT,12.192,1));
    assert(zb_throw(&b,&lane,&s,path,1001,&r));
    return r;
}

static void precession(void)
{
    zb_launch s=shot;
    s.position=(zb_vec){16.4,0,.8};
    s.velocity=(zb_vec){8,0,0};
    zb_result r=play(sphere(),s);
    assert(r.count>20 && path[20].flare<1e-10);
    assert(fabs(path[20].center.z-(.8-9.81*.201*.2/2))<1e-10);
    zb_ball b=asymmetric();
    r=play(b,s);
    assert(r.count>20 && path[20].flare>.01);
    assert(path[20].absorbed==0);
    double initial=0,final=0;
    zb_vec axis=path[20].axis_body, w=path[20].omega;
    double norm2=w.x*w.x+w.y*w.y+w.z*w.z;
    double a[]={axis.x,axis.y,axis.z}, v[]={s.omega.x,s.omega.y,s.omega.z};
    for (int i=0;i<3;i++) {
        initial+=b.inertia.a[i][i]*v[i]*v[i];
        final+=b.inertia.a[i][i]*norm2*a[i]*a[i];
    }
    assert(fabs(final-initial)<.001*initial);
}

static void pattern(void)
{
    assert(zb_oil(&lane,ZB_HOUSE,12.192,1));
    assert(zb_mu(&lane,5,0)<zb_mu(&lane,5,.45));
    assert(zb_oil(&lane,ZB_SPORT,12.192,1));
    assert(zb_mu(&lane,5,0)==zb_mu(&lane,5,.45));
    assert(fabs(zb_mu(&lane,12,0)-.04)<1e-14 && zb_mu(&lane,13,0)==.22);
}

static void transfer(size_t count)
{
    double front=0,back=0;
    for (int i=0;i<ZB_ROWS;i++)
        for (int j=0;j<ZB_BOARDS;j++) {
            if (i<160) front+=1-lane.film[i][j];
            else back+=lane.film[i][j];
        }
    assert(back>.01 && front>back);
    assert(fabs(front-back-path[count-1].absorbed)<1e-9);
}

static uint64_t trajectory(void)
{
    zb_ball b=sphere();
    zb_result r=play(b,shot);
    assert(r.count>240 && r.angle>4 && r.angle<6);
    assert(r.fallen==10 && r.mask==1023);
    assert(path[140].slip>3 && fabs(path[140].velocity.y)<.03);
    assert(fabs(path[140].center.y-shot.position.y)<.25);
    double wet=path[140].velocity.y-path[120].velocity.y;
    double dry=path[180].velocity.y-path[160].velocity.y;
    assert(wet>0 && dry>4*wet && path[220].velocity.y>.5);
    for (size_t i=1;i<r.count;i++) {
        double diff=path[i-1].slip-path[i].slip;
        assert(diff>=-1e-10 && diff<.08);
    }
    assert(fabs(path[r.count-1].center.x-ZB_LENGTH)<1e-12);
    assert(path[r.count-1].slip<1e-10);
    transfer(r.count);
    double flare=path[240].flare;
    assert(play(b,shot).digest==r.digest);
    zb_result other=play(asymmetric(),shot);
    assert(other.count>240 && path[240].flare>flare+.1);
    assert(other.digest!=r.digest);
    zb_launch graze={{17.9,.48,.108},{7,.79,0},{0,60,0}};
    zb_result thin=play(b,graze);
    assert(thin.mask==512 && thin.fallen==1 && r.fallen>thin.fallen);
    return r.digest;
}

static void finite_vector(zb_vec v)
{
    assert(isfinite(v.x) && isfinite(v.y) && isfinite(v.z));
}

static void eccentric_slide(void)
{
    zb_design d={.radius=.13,.shell=.005,.cover_density=1e-6,.filler=1e-6,
                 .axes={.02,.11,.02},.core_density=30000,.offset={.0143,0,0}};
    zb_ball b;
    assert(zb_build(&d,&b));
    assert(zb_oil(&lane,ZB_SPORT,0,0));
    /* Reverse slip with lateral motion forces sliding. Exit at the side
       after one millisecond to isolate the first normal impulse. */
    zb_launch s={{0,ZB_WIDTH/2-.0001,.13},{8,1,-1.15},{0,80,0}};
    zb_result r,repeat;
    assert(zb_throw(&b,&lane,&s,path,1001,&r) && r.count==2);
    double jz=b.mass*(path[1].velocity.z-s.velocity.z+.00981);
    assert(isfinite(jz) && jz>0);
    assert(path[1].velocity.x==s.velocity.x && path[1].velocity.y==s.velocity.y);

    s.position.y=0;
    assert(zb_throw(&b,&lane,&s,path,1001,&r) && r.count>10);
    for (size_t i=0;i<r.count;i++) {
        zb_sample p=path[i];
        finite_vector(p.center);
        finite_vector(p.velocity);
        finite_vector(p.omega);
        finite_vector(p.axis_body);
        assert(isfinite(p.slip) && isfinite(p.flare) && p.friction==.22 && p.absorbed==0);
    }
    assert(isfinite(r.angle) && isfinite(r.entry_y) && isfinite(r.exit_angle));
    assert(zb_throw(&b,&lane,&s,path,1001,&repeat) && repeat.digest==r.digest);
}

static void guards(void)
{
    zb_ball b=sphere();
    zb_design d=uniform;
    d.radius=-1;
    assert(!zb_build(&d,&b) && !zb_build(NULL,&b) && !zb_build(&uniform,NULL));
    d=uniform;
    d.count=ZB_HOLES+1;
    assert(!zb_build(&d,&b));
    d=uniform;
    d.filler=DBL_MAX;
    assert(!zb_build(&d,&b));
    assert(!zb_oil(&lane,ZB_HOUSE,10,-1) && !zb_oil(NULL,ZB_SPORT,0,0));
    assert(zb_oil(&lane,ZB_SPORT,12.192,1));
    zb_result r={.count=42};
    path[0].slip=-1;
    assert(!zb_throw(&b,&lane,&shot,path,1,&r) && r.count==42);
    assert(lane.film[0][10]==1);
    assert(path[0].slip==-1);
    assert(!zb_throw(&b,&lane,&shot,path,SIZE_MAX,&r));
    assert(!zb_throw(&b,&lane,&shot,path,1001,(zb_result *)(void *)&path[1]));
    assert(!zb_throw(&b,&lane,&shot,NULL,1001,&r));
    zb_launch s=shot;
    s.omega.x=NAN;
    assert(!zb_throw(&b,&lane,&s,path,1001,&r));
    lane.film[2][3]=-.01;
    assert(!zb_throw(&b,&lane,&shot,path,1001,&r));
    lane.film[2][3]=1;
    b.mass=0;
    assert(!zb_throw(&b,&lane,&shot,path,1001,&r));
}

int main(void)
{
    drilling();
    pattern();
    precession();
    guards();
    eccentric_slide();
    printf("%016" PRIx64 "\n",trajectory());
    return 0;
}

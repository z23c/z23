/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPW_SCENARIO_H
#define ZPW_SCENARIO_H
#include "zposewarp/zposewarp.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { N = 17 };
typedef struct {
    zanim_bone bones[N];
    zanim_trs pose[N], world[N];
    zanim_key keys[N][3];
    zanim_channel channels[N];
    uint64_t digest;
    unsigned failures;
} scenario;

static void check(scenario *s, bool ok, const char *what)
{
    if (!ok) { fprintf(stderr, "FAIL: %s\n", what); ++s->failures; }
}
static double distance(zanim_vec3 a, zanim_vec3 b)
{
    return hypot(hypot(a.x-b.x, a.y-b.y), a.z-b.z);
}
static void hash_number(scenario *s, double value)
{
    int64_t q = isfinite(value) ? (int64_t)llround(value*100000.0) : INT64_MIN;
    uint64_t u = (uint64_t)q;
    for (unsigned i=0; i<8; ++i) {
        s->digest = (s->digest ^ (u & 255)) * UINT64_C(1099511628211);
        u >>= 8;
    }
}
static bool evaluate(scenario *s)
{
    bool ok = zanim_eval_world_poses(s->bones,s->pose,N,s->world)==0;
    check(s,ok,"forward kinematics");
    return ok;
}
static void observe(scenario *s)
{
    if (!evaluate(s)) return;
    for (unsigned i=0; i<N; ++i) {
        zanim_trs p=s->world[i];
        double norm=p.r.x*p.r.x+p.r.y*p.r.y+p.r.z*p.r.z+p.r.w*p.r.w;
        check(s,isfinite(norm) && fabs(norm-1)<.00001,"unit world quaternion");
        hash_number(s,p.t.x); hash_number(s,p.t.y); hash_number(s,p.t.z);
        hash_number(s,p.r.x); hash_number(s,p.r.y);
        hash_number(s,p.r.z); hash_number(s,p.r.w);
        int parent=s->bones[i].parent_idx;
        if (parent>=0) check(s,fabs(distance(p.t,s->world[parent].t)-
            distance(s->bones[i].bind.t,(zanim_vec3){0}))<.0001,
            "bone length invariant");
    }
}
static void initialize(scenario *s)
{
    static const int parent[N]={-1,0,1,2,3,2,5,6,2,8,9,0,11,12,0,14,15};
    static const zanim_vec3 offsets[N]={
        {0,1.15f,0},{0,.15f,0},{0,.15f,0},{0,.12f,0},{0,.12f,0},
        {-.2f,.08f,0},{-.3f,0,.03f},{-.25f,0,-.03f},
        {.2f,.08f,0},{.3f,0,.03f},{.25f,0,-.03f},
        {-.13f,-.1f,0},{0,-.48f,.08f},{0,-.47f,-.08f},
        {.13f,-.1f,0},{0,-.48f,.08f},{0,-.47f,-.08f}};
    memset(s,0,sizeof(*s)); s->digest=UINT64_C(14695981039346656037);
    for (unsigned i=0; i<N; ++i) {
        zanim_trs p={offsets[i],{0,0,0,1},{1,1,1}};
        s->bones[i]=(zanim_bone){parent[i],p};
        for (unsigned k=0; k<3; ++k) s->keys[i][k]=(zanim_key){k*.5f,p};
        s->channels[i]=(zanim_channel){s->keys[i],3};
    }
    /* Opposite hip rotations form a real sampled forward walk cycle. */
    for (unsigned k=0; k<3; ++k) {
        double a=k==1 ? -.16 : .16;
        s->keys[11][k].pose.r=(zanim_quat){sin(a/2),0,0,cos(a/2)};
        s->keys[14][k].pose.r=(zanim_quat){-sin(a/2),0,0,cos(a/2)};
    }
}
static void sample(scenario *s, double time)
{
    check(s,zanim_sample_clip(s->channels,N,time,ZANIM_SAMPLE_LOOP,s->pose)==0,
          "sample walk clip");
}
static double yaw(zanim_quat q)
{
    return atan2(2*(q.w*q.y+q.x*q.z),1-2*(q.y*q.y+q.x*q.x));
}
static void walk_edges(scenario *s)
{
    const uint32_t spine[]={1,2,3};
    const double invalid_weights[]={.2,.3,.4}, weights[]={.2,.3,.5};
    zpw_orientation map={0,4,spine,invalid_weights,3};
    zpw_rig rig={s->bones,s->pose,N};
    sample(s,.17);
    s->pose[0].r=(zanim_quat){0,sin(.2),0,cos(.2)};
    zanim_trs before[N];
    memcpy(before,s->pose,sizeof before);
    check(s,zpw_orientation_warp(rig,&map,(zanim_vec3){1,0,1},-.3,1)==ZPW_INVALID,
          "spine weights must sum to one");
    check(s,memcmp(before,s->pose,sizeof before)==0,"invalid spine leaves pose unchanged");

    map.weights=weights;
    check(s,zpw_orientation_warp(rig,&map,(zanim_vec3){0},-.3,1)==ZPW_OK,
          "orientation at zero velocity");
    evaluate(s);
    check(s,fabs(yaw(s->world[0].r)-.4)<.00001,"zero velocity keeps sampled pelvis heading");
    check(s,fabs(yaw(s->world[4].r)+.3)<.00001,"zero velocity still aims the head");

    sample(s,.17);
    check(s,zpw_stride_warp(rig,(zpw_leg){11,12,13},(zanim_vec3){0,0,1},100,1,.02)
          ==ZPW_LIMIT,"overspeed stride limited");
    evaluate(s);
    double extent=distance(s->bones[12].bind.t,(zanim_vec3){0})+
                  distance(s->bones[13].bind.t,(zanim_vec3){0});
    double reach=distance(s->world[11].t,s->world[13].t);
    check(s,reach<=extent-.02 && reach>extent-.02001,"limited stride reaches margin");
}
static void walk(scenario *s)
{
    const uint32_t spine[]={1,2,3}; const double weights[]={.2,.3,.5};
    zpw_orientation map={0,4,spine,weights,3};
    const double speeds[]={.5,1.4};
    for (unsigned k=0; k<2; ++k) {
        sample(s,.17); evaluate(s);
        zanim_vec3 before=s->world[13].t;
        zanim_vec3 hip=s->world[11].t;
        double original=((before.x-hip.x)+(before.z-hip.z))/sqrt(2.0);
        check(s,zpw_stride_warp((zpw_rig){s->bones,s->pose,N},
            (zpw_leg){11,12,13},(zanim_vec3){1,0,1},speeds[k],1,.001)!=ZPW_INVALID,
            "stride solve");
        evaluate(s);
        double projected=((s->world[13].t.x-s->world[11].t.x)+
                          (s->world[13].t.z-s->world[11].t.z))/sqrt(2.0);
        check(s,fabs(projected-original*speeds[k])<.002,
              "stride speed scales forward displacement");
        double extent=distance(s->bones[12].bind.t,(zanim_vec3){0})+
                      distance(s->bones[13].bind.t,(zanim_vec3){0});
        check(s,distance(s->world[11].t,s->world[13].t)<=extent-.001+.000001,
              "stride preserves maximum reach margin");
        check(s,zpw_orientation_warp((zpw_rig){s->bones,s->pose,N},&map,
            (zanim_vec3){1,0,1},-.3,1)==ZPW_OK,"orientation solve");
        evaluate(s);
        check(s,fabs(yaw(s->world[0].r)-.7853981633974483)<.001,"pelvis travel yaw");
        check(s,fabs(yaw(s->world[4].r)+.3)<.0174532925199433,"head aim yaw");
        observe(s);
    }
    walk_edges(s);
}
static void ground(scenario *s)
{
    zpw_ground settings={0,{{11,12,13},{14,15,16}},.001,.3,8};
    zpw_contact contacts[2]={{{-.13f,.25f,0},{0,1,.2f},true},
                             {{.13f,0,0},{0,1,0},true}};
    const zanim_vec3 anchors[]={contacts[0].point,contacts[1].point};
    zpw_lock locks[2]={0}; double drop=0; zanim_vec3 first[2];
    for (unsigned tick=0; tick<20; ++tick) {
        sample(s,.25); s->pose[0].t.x+=tick*.0005f;
        check(s,zpw_ground_and_lock((zpw_rig){s->bones,s->pose,N},&settings,
            contacts,locks,.02,&drop)!=ZPW_INVALID,"ground and lock solve");
        evaluate(s);
        if (tick==0) { first[0]=s->world[13].t; first[1]=s->world[16].t; }
        check(s,distance(first[0],s->world[13].t)<.001, "left world lock drift");
        check(s,distance(first[1],s->world[16].t)<.001, "right world lock drift");
        check(s,distance(s->world[13].t,anchors[0])<.002,"left stair contact");
        check(s,distance(s->world[16].t,anchors[1])<.002,"right floor contact");
        check(s,drop>0 && drop<=.3,"pelvis drops within allowance");
        for (unsigned foot=0; foot<2; ++foot) {
            zpw_leg leg=settings.legs[foot];
            double extent=distance(s->bones[leg.knee].bind.t,(zanim_vec3){0})+
                          distance(s->bones[leg.ankle].bind.t,(zanim_vec3){0});
            check(s,distance(s->world[leg.hip].t,s->world[leg.ankle].t)<=extent-settings.margin,
                  "ground preserves maximum reach margin");
        }
        zanim_quat q=s->world[13].r;
        double up_z=2*(q.y*q.z+q.w*q.x);
        check(s,fabs(up_z-.2/sqrt(1.04))<.00001,"ground aligns foot on slope");
        observe(s); hash_number(s,drop);
        contacts[0].point.x+=.004f; contacts[1].point.z+=.004f;
        contacts[0].normal=(zanim_vec3){0,1,0};
    }
    contacts[0].stance=false; contacts[1].stance=false;
    sample(s,.25);
    double old=locks[0].weight;
    check(s,zpw_ground_and_lock((zpw_rig){s->bones,s->pose,N},&settings,
        contacts,locks,.02,&drop)!=ZPW_INVALID,"release contact");
    check(s,!locks[0].contact.locked,"swing unlocks before the weight decays to zero");
    check(s,fabs(locks[0].weight-old*exp(-settings.release_rate*.02))<1e-12,
          "lock release follows exponential weight");

    sample(s,.25);
    locks[0]=(zpw_lock){0};
    locks[1]=(zpw_lock){0};
    contacts[0]=(zpw_contact){{-.13f,-2,0},{0,1,0},true};
    check(s,zpw_ground_and_lock((zpw_rig){s->bones,s->pose,N},&settings,
        contacts,locks,.02,&drop)==ZPW_LIMIT,"ground target below drop allowance limited");
    evaluate(s);
    check(s,drop==settings.max_drop && s->world[13].t.y>contacts[0].point.y,
          "limited ground pose respects maximum drop");
}
static void release_lock(scenario *s)
{
    zpw_rig rig={s->bones,s->pose,N};
    zpw_ground settings={0,{{11,12,13},{14,15,16}},.02,.3,8};
    zpw_contact contacts[2]={{{-.13f,0,0},{0,1,0},true},
                             {{.13f,.104f,0},{0,1,0},true}};
    zpw_lock locks[2]={0};
    double drop=0, planted_drop=0;
    sample(s,.25); evaluate(s);
    zanim_vec3 sampled=s->world[13].t;
    check(s,zpw_ground_and_lock(rig,&settings,contacts,locks,.02,&drop)!=ZPW_INVALID,
          "plant both feet before release");
    evaluate(s);
    double planted_gap=distance(s->world[13].t,sampled);
    check(s,locks[0].contact.locked && locks[0].weight==1 && planted_gap>.05,
          "left ankle held away from sampled pose");

    contacts[0].stance=false;
    for (unsigned tick=0; tick<60; ++tick) {
        sample(s,.25);
        check(s,zpw_ground_and_lock(rig,&settings,contacts,locks,.02,&drop)!=ZPW_INVALID,
              "release left contact during swing");
    }
    evaluate(s);
    double released_gap=distance(s->world[13].t,sampled);
    check(s,!locks[0].contact.locked && locks[0].weight==0,"released lock is cleared");
    check(s,released_gap<.01 && released_gap<planted_gap,"released ankle returns toward sample");

    zpw_lock single[2]={0};
    single[1]=locks[1];
    sample(s,.25);
    check(s,zpw_ground_and_lock(rig,&settings,contacts,single,.02,&planted_drop)!=ZPW_INVALID,
          "single planted foot reference");
    check(s,planted_drop>0 && fabs(drop-planted_drop)<1e-9,
          "released foot does not constrain pelvis drop");

    contacts[0]=(zpw_contact){{-.13f,.25f,.1f},{0,1,0},true};
    sample(s,.25);
    check(s,zpw_ground_and_lock(rig,&settings,contacts,locks,.02,&drop)==ZPW_OK,
          "next stance with fresh left contact");
    evaluate(s);
    check(s,locks[0].contact.locked && locks[0].weight==1 &&
          distance(s->world[13].t,contacts[0].point)<.0001,"left ankle locks to fresh anchor");
}
static void hands(scenario *s)
{
    const uint32_t chain[]={8,9,10};
    sample(s,.25); evaluate(s);
    zanim_vec3 root=s->world[8].t, target={root.x+.35f,root.y+.1f,root.z+.2f};
    zanim_trs before[N];
    memcpy(before,s->pose,sizeof before);
    check(s,zpw_hand_reach((zpw_rig){s->bones,s->pose,N},chain,3,
        (zanim_vec3){root.x+3,root.y+1,root.z+2},0)==ZPW_OK,"zero hand weight succeeds");
    check(s,memcmp(before,s->pose,sizeof before)==0,"zero hand weight leaves pose unchanged");
    double gap=distance(s->world[10].t,target);
    check(s,zpw_hand_reach((zpw_rig){s->bones,s->pose,N},chain,3,target,.5)==ZPW_OK,
          "partial hand weight");
    evaluate(s);
    check(s,distance(s->world[10].t,target)>.002 && distance(s->world[10].t,target)<gap,
          "partial hand blend approaches target");
    observe(s); sample(s,.25);
    check(s,zpw_hand_reach((zpw_rig){s->bones,s->pose,N},chain,3,target,1)==ZPW_OK,
          "reachable hand status");
    evaluate(s);
    check(s,distance(s->world[10].t,target)<.002,"reachable hand accuracy");
    observe(s); sample(s,.25); evaluate(s); root=s->world[8].t;
    target=(zanim_vec3){root.x+3,root.y+1,root.z+2};
    check(s,zpw_hand_reach((zpw_rig){s->bones,s->pose,N},chain,3,target,1)==ZPW_LIMIT,
          "unreachable hand limited");
    evaluate(s);
    double extent=distance(s->bones[9].bind.t,(zanim_vec3){0})+
                  distance(s->bones[10].bind.t,(zanim_vec3){0});
    double reach=distance(root,s->world[10].t), goal=distance(root,target);
    check(s,fabs(reach-extent)<.002,"unreachable full arm extent");
    zanim_vec3 expected={root.x+(target.x-root.x)*reach/goal,
        root.y+(target.y-root.y)*reach/goal,root.z+(target.z-root.z)*reach/goal};
    check(s,distance(expected,s->world[10].t)<.002,"unreachable arm alignment");
    observe(s);
}
static void trajectory(scenario *s)
{
    zpw_root end={{0,0,1},.2}, target={{1,.1f,1.5f},.7}, out;
    for (unsigned i=0; i<=20; ++i) {
        double t=i/20.0;
        zpw_root p={{0,0,t},.2*t};
        check(s,zpw_trajectory_warp(p,end,target,t,1,&out)==ZPW_OK,"trajectory solve");
        check(s,isfinite(out.position.x) && isfinite(out.yaw),"finite trajectory");
        if (i==0) check(s,distance(out.position,p.position)<.001 &&
            fabs(out.yaw-p.yaw)<.01,"trajectory start unchanged");
        if (i==10) check(s,fabs(out.position.x-.5)<.001 &&
            fabs(out.position.z-.75)<.001 && fabs(out.yaw-.35)<.001,
            "trajectory midpoint correction");
        if (i==20) check(s,distance(out.position,target.position)<.001 &&
            fabs(out.yaw-target.yaw)<.01,"one second trajectory target");
        hash_number(s,out.position.x); hash_number(s,out.position.z); hash_number(s,out.yaw);
    }
    check(s,zpw_trajectory_warp(end,end,target,.5,0,&out)==ZPW_INVALID,
          "zero duration rejected");
}
static void long_chain(scenario *s, bool short_link)
{
    zanim_bone bones[5]; zanim_trs pose[5],world[5];
    const uint32_t chain[]={0,1,2,3,4};
    uint32_t count=short_link ? 5 : 4, start=short_link ? 2 : 1;
    for (uint32_t i=0; i<count; ++i) {
        zanim_vec3 link={0};
        if (i>=start)
            link=(zanim_vec3){i==start+1 ? -.1f : .1f,0,sqrt(.99)};
        if (short_link && i==1)
            link.z=1e-7f;
        pose[i]=(zanim_trs){link,{0,0,0,1},{1,1,1}};
        bones[i]=(zanim_bone){(int)i-1,pose[i]};
    }
    zanim_vec3 target={0,0,2.999f};
    check(s,zpw_hand_reach((zpw_rig){bones,pose,count},chain,count,target,1)==ZPW_OK,
          "multi-joint near full reach status");
    check(s,zanim_eval_world_poses(bones,pose,count,world)==0,"multi-joint FK");
    check(s,distance(world[count-1].t,target)<.002,"multi-joint near full reach accuracy");
    hash_number(s,world[count-1].t.z);
}
static void skin(scenario *s)
{
    zanim_trs bind[N],world[N]; zsk_bone palette[N];
    for (unsigned i=0; i<N; ++i) bind[i]=s->bones[i].bind;
    check(s,zanim_eval_world_poses(s->bones,bind,N,world)==0,"bind FK");
    check(s,zpw_skin_palette((zpw_rig){s->bones,s->pose,N},palette,N)==ZPW_OK,
          "skin palette");
    evaluate(s);
    zsk_vec3 p={world[10].t.x,world[10].t.y,world[10].t.z};
    zsk_vec3 normal={0,1,0},out,normal_out;
    zsk_influence influence={{10,0,0,0},{65535,0,0,0}};
    zsk_rig rig={palette,N,&influence};
    zsk_vertices in={&p,&normal,1}; zsk_output result={&out,&normal_out};
    check(s,zsk_skin_lbs(&rig,&in,&result)==ZSK_OK,"palette LBS");
    check(s,distance((zanim_vec3){out.x,out.y,out.z},s->world[10].t)<.0001,
          "palette maps bind hand to posed hand");
    check(s,zsk_skin_dqs(&rig,&in,&result)==ZSK_OK,"palette DQS");
    check(s,distance((zanim_vec3){out.x,out.y,out.z},s->world[10].t)<.0001,
          "DQS maps bind hand to posed hand");
    hash_number(s,out.x); hash_number(s,out.y); hash_number(s,out.z);
}
static int run_scenario(uint64_t *digest)
{
    scenario s; initialize(&s);
    check(&s,zanim_validate_skeleton(s.bones,N)==0,"17 joint skeleton");
    walk(&s); ground(&s); hands(&s); trajectory(&s);
    long_chain(&s,false); long_chain(&s,true); skin(&s); release_lock(&s);
    *digest=s.digest; return s.failures ? 1 : 0;
}
#endif

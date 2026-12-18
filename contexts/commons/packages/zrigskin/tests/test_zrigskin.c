/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zrigskin/zrigskin.h"
#include <inttypes.h>
#include <stdio.h>

#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <math.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static const zr_vertex bind = {{1,0,0},{1,0,0},{0,1,0}};

static void check(double actual, double expected)
{
    assert(fabs(actual-expected) < 1e-12);
    uint64_t bits = (uint64_t)llround(actual*1e9);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits) * UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void vector(zr_vec a, double x, double y, double z)
{
    check(a.x,x);
    check(a.y,y);
    check(a.z,z);
}

static void cylinder(void)
{
    zr_vertex in[80], out[80];
    zr_skin skin[80];
    zr_bone bones[] = {{.rotation.w=1}, {.rotation.v.z=1}};
    zr_mesh m = {in,skin,80,bones,2,NULL,0,NULL,0};
    for (int i = 0; i < 80; ++i) {
        double theta = (i%16)*acos(-1)/8;
        double t = (i/16)*0.25;
        double x = cos(theta), y = sin(theta);
        in[i] = (zr_vertex){{x,y,t},{x,y,0},{-y,x,0}};
        skin[i] = (zr_skin){{0,1},{1-t,t}};
    }
    assert(zr_deform(&m,ZR_DQS,out,80));
    for (int i = 0; i < 80; ++i) {
        zr_vec p = out[i].position;
        assert(fabs(hypot(p.x,p.y)-1) < 1e-6);
        check(p.z,in[i].position.z);
        vector(out[i].normal,p.x,p.y,0);
        vector(out[i].tangent,-p.y,p.x,0);
    }
    vector(out[32].position,0,1,0.5);
    assert(zr_deform(&m,ZR_LBS,out,80));
    for (int i = 32; i < 48; ++i) vector(out[i].position,0,0,0.5);
}

static void rigid(void)
{
    zr_bone bones[] = {{{1,{0,0,1}},{2,-3,4}}, {{-1,{0,0,-1}},{4,-1,2}}};
    zr_skin skin = {{0,1},{1,0}};
    zr_mesh m = {&bind,&skin,1,bones,2,NULL,0,NULL,0};
    zr_vertex out;
    for (int i = 0; i < 2; ++i) {
        assert(zr_deform(&m,i ? ZR_LBS : ZR_DQS,&out,1));
        vector(out.position,2,-2,4);
        vector(out.normal,0,1,0);
        vector(out.tangent,-1,0,0);
    }
    skin.weight[1] = 1;
    assert(zr_deform(&m,ZR_DQS,&out,1));
    vector(out.position,3,-1,3);
    vector(out.normal,0,1,0);

    /* Half of a quarter turn about (1,0,0) keeps that point fixed. */
    bones[0] = (zr_bone){.rotation.w=1};
    bones[1].translation = (zr_vec){1,-1,0};
    assert(zr_deform(&m,ZR_DQS,&out,1));
    vector(out.position,1,0,0);
    vector(out.normal,sqrt(0.5),sqrt(0.5),0);
}

static void morphs(void)
{
    zr_vertex in[] = {bind,bind}, out[2];
    zr_skin skin[2] = {{.weight={1}}, {.weight={1}}};
    zr_bone bone = {.rotation.w=1};
    zr_delta d[] = {{1,{0,2,0},{0,1,0}}, {1,{0,0,4},{0,0,0}}};
    zr_shape shapes[54] = {};
    zr_mesh m = {in,skin,2,&bone,1,shapes,54,d,2};
    zr_quat q = {1,{0,0,1}}, mirrored = {-1,{0,0,-1}};
    double pi = acos(-1);
    check(zr_pose(q,mirrored,0.1,ZR_GAUSSIAN),1);
    check(zr_pose(q,bone.rotation,pi/2,ZR_GAUSSIAN),exp(-0.5));
    check(zr_pose(q,bone.rotation,1,ZR_CONE),0);
    shapes[0] = (zr_shape){0,1,-1};
    shapes[51] = (zr_shape){0,1,2};
    shapes[52] = (zr_shape){1,1,0.25};
    shapes[53] = (zr_shape){1,1,zr_pose(q,bone.rotation,pi,ZR_CONE)};
    assert(zr_deform(&m,ZR_DQS,out,2));
    vector(out[0].position,1,0,0);
    vector(out[1].position,1,2,3);
    vector(out[1].normal,sqrt(0.5),sqrt(0.5),0);
    vector(out[1].tangent,-sqrt(0.5),sqrt(0.5),0);
    shapes[0].weight = NAN;
    assert(!zr_deform(&m,ZR_DQS,out,2));
    shapes[0] = (zr_shape){1,SIZE_MAX,1};
    assert(!zr_deform(&m,ZR_DQS,out,2));
    shapes[0].count = 1;
    d[1].vertex = 2;
    assert(!zr_deform(&m,ZR_DQS,out,2));
    d[1].vertex = 0;
    d[1].position.z = DBL_MAX;
    assert(!zr_deform(&m,ZR_DQS,out,2));
}

static void guards(void)
{
    zr_vertex in[3] = {bind,bind,bind}, out[2];
    zr_skin skin[2] = {{.weight={1}}, {.weight={1}}};
    zr_bone bone = {.rotation.w=1};
    zr_mesh m = {in,skin,2,&bone,1,NULL,0,NULL,0};
    assert(!zr_deform(NULL,ZR_DQS,out,2));
    assert(!zr_deform(&m,ZR_DQS,NULL,2));
    assert(!zr_deform(&m,ZR_DQS,out,1));
    assert(!zr_deform(&m,ZR_DQS,in,2));
    assert(!zr_deform(&m,ZR_DQS,in+1,2));
    m.shape_count = 1;
    assert(!zr_deform(&m,ZR_DQS,out,2));
    m.shape_count = 0;
    m.count = SIZE_MAX;
    assert(!zr_deform(&m,ZR_DQS,out,SIZE_MAX));
    m.count = 2;
    skin[0].weight[0] = NAN;
    assert(!zr_deform(&m,ZR_LBS,out,2));
    skin[0].weight[0] = 0;
    assert(!zr_deform(&m,ZR_DQS,out,2));
    skin[0].weight[0] = 1;
    skin[0].bone[0] = 1;
    assert(!zr_deform(&m,ZR_LBS,out,2));
    skin[0].bone[0] = 0;
    bone.rotation.w = NAN;
    assert(!zr_deform(&m,ZR_DQS,out,2));
    assert(zr_pose(bone.rotation,bone.rotation,1,ZR_CONE) < 0);
    bone.rotation.w = 1;
    assert(zr_pose(bone.rotation,bone.rotation,0,ZR_CONE) < 0);
    in[0].normal.z = NAN;
    assert(!zr_deform(&m,ZR_LBS,out,2));
}

int main(void)
{
    cylinder();
    rigid();
    morphs();
    guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlightfield/zlightfield.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N=128, A=N*N };
static zl_texel atlas[2*A];
static double mip[2*A/16];
static zl_vec centers[2];
static zl_volume volume;
static const zl_vec colors[] = {{1,0,0},{0,1,0},{0,0,1},{1,1,0},{1,0,1},{0,1,1}};
static const zl_vec normals[] = {{-1,0,0},{1,0,0},{0,-1,0},{0,1,0},{0,0,-1},{0,0,1}};

static double error(zl_vec a, zl_vec b)
{
    return hypot(hypot(a.x-b.x,a.y-b.y),a.z-b.z);
}

static void roundtrip(zl_vec d)
{
    zl_uv uv;
    zl_vec e;
    assert(zl_encode(d,&uv));
    assert(zl_decode(uv,&e));
    assert(error(d,e)<1e-12);
}

static void mapping(void)
{
    for (int i=0; i<6; ++i) roundtrip(normals[i]);
    for (int i=0; i<1024; ++i) {
        double z = (i+0.5)/512-1;
        double a = i*2.399963229728653, r = sqrt(1-z*z);
        roundtrip((zl_vec){r*cos(a),r*sin(a),z});
        roundtrip((zl_vec){cos(a),sin(a),0});
    }
    roundtrip((zl_vec){1e-10,0,-1});
}

static zl_vec direction(int k)
{
    zl_vec v;
    assert(zl_decode((zl_uv){(k%N+0.5)/N,(k/N+0.5)/N},&v));
    return v;
}

static void room(int probe)
{
    for (int k=0; k<A; ++k) {
        zl_vec v = direction(k);
        double d[] = {v.x,v.y,v.z};
        int axis = 0;
        for (int j=1; j<3; ++j)
            if (fabs(d[j])>fabs(d[axis])) axis = j;
        int face = 2*axis+(d[axis]<0);
        atlas[probe*A+k] = (zl_texel){colors[face],normals[face],2/fabs(d[axis])};
    }
}

static void build(size_t count)
{
    assert(zl_build(&volume,centers,count,N,atlas,2*A,mip,2*A/16));
}

static uint64_t walls(void)
{
    room(0);
    build(1);
    uint64_t digest = 0;
    for (int i=0; i<6; ++i) {
        zl_vec o = {0.37,-0.57,0.28};
        zl_vec d = normals[i^1];
        d.x += 0.18;
        d.y += 0.12;
        d.z -= 0.21;
        double p[] = {o.x,o.y,o.z}, s[] = {d.x,d.y,d.z};
        double t = ((i%2 ? -2 : 2)-p[i/2])/s[i/2];
        zl_vec exact = {o.x+t*d.x,o.y+t*d.y,o.z+t*d.z};
        zl_ray ray = {o,d,8,0.15};
        zl_hit h = zl_trace(&volume,ray);
        assert(h.contributors==1 && error(h.rgb,colors[i])==0);
        assert(error(h.position,exact)<1e-12);
        assert(error(h.normal,normals[i])==0);
        assert(zl_digest(h)==zl_digest(zl_trace(&volume,ray)));
        digest ^= zl_digest(h);
    }
    return digest;
}

static void lighting(void)
{
    zl_ray ray = {{0,0,0},{-1,0,0},8,0.15};
    zl_vec n = {1,0,0};
    zl_vec spec = zl_gather(&volume,ray,n,0,1,2,0.5);
    assert(error(spec,(zl_vec){1,0.5,0})<1e-12);
    zl_vec diffuse = zl_gather(&volume,ray,n,1,128,1,1);
    assert(diffuse.x>0 && diffuse.y>0 && diffuse.z>0);
    room(1);
    for (int i=A; i<2*A; ++i) atlas[i].rgb = colors[2];
    build(2);
    ray.direction = n;
    zl_hit h = zl_trace(&volume,ray);
    assert(h.contributors==2 && error(h.rgb,(zl_vec){0.5,0,0.5})==0);
    centers[0].x = -1;
    build(2);
    h = zl_trace(&volume,ray);
    assert(h.contributors==1 && fabs(h.position.x-1)<1e-12);
    centers[0].x = 0;
}

static void pillar(void)
{
    room(0);
    for (int i=0; i<A; ++i) {
        zl_vec d = direction(i);
        if (d.x>0 && fabs(d.y)<0.2*d.x)
            atlas[i] = (zl_texel){colors[4],{-1,0,0},1/d.x};
    }
    build(1);
    zl_ray ray = {{1.3,0,0},{1,0,0},4,0.1};
    assert(!zl_trace(&volume,ray).contributors);
    ray.origin = (zl_vec){0,0,0};
    ray.thickness = 1e-6;
    assert(!zl_trace(&volume,ray).contributors);
    ray.thickness = 0.1;
    zl_hit hit = zl_trace(&volume,ray);
    assert(error(hit.rgb,colors[4])==0 && fabs(hit.position.x-1)<1e-12);
    ray.origin.y = 0.7;
    hit = zl_trace(&volume,ray);
    assert(error(hit.rgb,colors[0])==0 && fabs(hit.position.x-2)<1e-12);
    ray.origin = (zl_vec){1.3,0,0};
    room(1);
    build(2);
    assert(fabs(zl_trace(&volume,ray).position.x-2)<1e-12);
}

static void grazing(void)
{
    room(0);
    for (int i=0; i<A; ++i) {
        zl_vec d = direction(i);
        if (d.y>0.65 && d.x>0.6)
            atlas[i] = (zl_texel){colors[3],{1,0,0},0x1p-47/d.x};
    }
    build(1);
    zl_ray ray = {{1,0x1p-47,0},{-1,0,0},2,1e-15};
    zl_hit h = zl_trace(&volume,ray);
    assert(h.contributors && h.position.x==0x1p-47);
}

static void seams(void)
{
    for (int i=0; i<A; ++i) atlas[i].rgb = direction(i).x>0 ? colors[0] : colors[1];
    build(1);
    zl_vec a = zl_sample(&volume,0,(zl_vec){1e-10,1,-1});
    zl_vec b = zl_sample(&volume,0,(zl_vec){-1e-10,1,-1});
    assert(error(a,b)<1e-7 && fabs(a.x-0.5)<1e-7);
    assert(error(zl_sample(&volume,0,(zl_vec){0,0,-1}),(zl_vec){0.5,0.5,0})<1e-12);
}

static void guards(void)
{
    zl_volume v;
    zl_ray ray = {{0,0,0},{0,0,0},5,0.1};
    assert(!zl_trace(&volume,ray).contributors);
    ray.direction.x = NAN;
    assert(!zl_trace(&volume,ray).contributors);
    assert(!zl_trace(NULL,ray).contributors);
    assert(!zl_encode((zl_vec){0,0,0},&(zl_uv){0}));
    assert(!zl_decode((zl_uv){NAN,0},&(zl_vec){0}));
    assert(!zl_build(&v,centers,1,0,atlas,A,mip,A));
    assert(!zl_build(&v,centers,SIZE_MAX,N,atlas,SIZE_MAX,mip,SIZE_MAX));
    assert(!zl_build(&v,centers,1,SIZE_MAX,atlas,SIZE_MAX,mip,SIZE_MAX));
    assert(!zl_build(&v,centers,1,N,atlas,A-1,mip,A));
    assert(!zl_build(&v,centers,1,N,atlas,A,mip,A/16-1));
    assert(!zl_build(&v,centers,1,N,atlas,A,&atlas[5].depth,A));
    assert(!zl_build(&v,NULL,1,N,atlas,A,mip,A));
    assert(!zl_build(NULL,centers,1,N,atlas,A,mip,A));
    atlas[0].depth = NAN;
    assert(!zl_build(&v,centers,1,N,atlas,A,mip,A));
}

static void occlusion(void)
{
    uint8_t occupied[27] = {[13]=1, [12]=1, [14]=1, [10]=1, [16]=1, [4]=1, [22]=1};
    uint32_t links[27][6];
    const uint32_t near[6] = {14, 12, 16, 10, 22, 4};
    assert(zl_visibility(3,3,3,27,occupied,links));
    for (unsigned d = 0; d < 6; ++d) {
        assert(links[13][d] == near[d]);
        assert(links[near[d]][d ^ 1] == 13);
        assert(links[0][d] == UINT32_MAX);
    }
    occupied[13] = 0;
    assert(zl_visibility(3,3,3,27,occupied,links));
    assert(links[12][0] == 14 && links[4][4] == 22);
    assert(!zl_visibility(3,3,3,26,occupied,links));
    assert(!zl_visibility(UINT32_MAX,2,2,27,occupied,links));
}

int main(void)
{
    occlusion();
    mapping();
    uint64_t digest = walls();
    lighting();
    pillar();
    grazing();
    seams();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}

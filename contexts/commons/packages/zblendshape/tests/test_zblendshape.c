/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zblendshape/zblendshape.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zb_vertex base[] = {
    {{1,2,3}, {0,0,1}}, {{-1,0,2}, {0,1,0}}, {{0,1,2}, {1,0,0}}
};
static const size_t ids[] = {0,1,2};

static void close_vec(zb_vec a, zb_vec b)
{
    assert(hypot(hypot(a.x-b.x, a.y-b.y), a.z-b.z) < 1e-12);
}

static void dense(void)
{
    const zb_delta d[] = {
        {0, {{1,2,-3}, {1,1,0}}}, {2, {{0,-1,2}, {0,0,1}}},
        {0, {{-1,2,4}, {0,1,1}}}, {1, {{1,1,1}, {1,0,1}}}
    };
    const zb_shape s[] = {{d,2,ids,1,ZB_PRODUCT}, {d+2,2,ids+1,1,ZB_PRODUCT}};
    zb_vertex full[2][3] = {}, out[3];
    for (size_t i = 0; i < 4; ++i) full[i/2][d[i].index] = d[i].offset;
    double w[] = {0,0};
    assert(zb_compose(base,3,s,2,w,2,out,3));
    assert(memcmp(base,out,sizeof base) == 0);
    w[0] = 0.37;
    w[1] = 2;
    assert(zb_compose(base,3,s,2,w,2,out,3));
    for (size_t i = 0; i < 3; ++i) {
        zb_vertex a = full[0][i], b = full[1][i];
        zb_vec p = base[i].position, n = base[i].normal;
        p.x += w[0]*a.position.x + b.position.x;
        p.y += w[0]*a.position.y + b.position.y;
        p.z += w[0]*a.position.z + b.position.z;
        n.x += w[0]*a.normal.x + b.normal.x;
        n.y += w[0]*a.normal.y + b.normal.y;
        n.z += w[0]*a.normal.z + b.normal.z;
        double len = hypot(hypot(n.x,n.y),n.z);
        close_vec(out[i].position,p);
        close_vec(out[i].normal,(zb_vec){n.x/len,n.y/len,n.z/len});
        n = out[i].normal;
        assert(fabs(n.x*n.x+n.y*n.y+n.z*n.z-1) < 4*DBL_EPSILON);
    }
}

static void corrective(void)
{
    const zb_delta d = {0, {{0,1,0},{0,0,0}}};
    zb_shape s = {&d,1,ids,2,ZB_PRODUCT};
    zb_vertex out;
    double w[] = {0.3,0.7,0.2};
    for (; s.arity <= 3; ++s.arity) {
        assert(zb_compose(base+1,1,&s,1,w,3,&out,1));
        double expected = w[0]*w[1]*(s.arity == 3 ? w[2] : 1);
        assert(out.position.y == expected);
        for (size_t j = 0; j < s.arity; ++j) {
            double saved = w[j];
            w[j] = 0;
            assert(zb_compose(base+1,1,&s,1,w,3,&out,1));
            assert(out.position.y == 0);
            w[j] = saved;
        }
        s.mode = ZB_MIN;
        assert(zb_compose(base+1,1,&s,1,w,3,&out,1));
        assert(out.position.y == (s.arity == 3 ? 0.2 : 0.3));
        s.mode = ZB_PRODUCT;
    }
}

static const zb_cue cues[] = {{0,0,1,2,1}, {1,1,2,3,1}, {0,1,2,3,1}};

static void speech(void)
{
    double w[2], l[2], r[2];
    for (int i = 0; i <= 1000; ++i) {
        double t = 1 + i/1000.0;
        assert(zb_visemes(cues,2,t,w,2));
        assert(fabs(w[0]+w[1]-1) < 1e-14);
        assert(w[1] >= 0 && w[1] <= 1);
        assert(zb_visemes(cues,3,t,w,2));
        assert(w[0] >= 0 && w[0] <= 1);
    }
    assert(zb_visemes(cues,3,1.5,w,2));
    assert(w[0] == 0.75 && w[1] == 0.5);
    const double h = 1e-6;
    for (int t = 0; t <= 3; ++t) {
        assert(zb_visemes(cues,3,t-h,l,2));
        assert(zb_visemes(cues,3,t,w,2));
        assert(zb_visemes(cues,3,t+h,r,2));
        for (int i = 0; i < 2; ++i) {
            assert(fabs((w[i]-l[i])/h) < 4e-6);
            assert(fabs((r[i]-w[i])/h) < 4e-6);
        }
    }
}

static zb_eyes sample(zb_vec p, double progress, double t)
{
    zb_eyes e;
    assert(zb_track((zb_eyes){},p,0.064,progress,t,&e));
    return e;
}

static zb_eyes eyes(void)
{
    zb_vec p = {0,0,0.5};
    zb_eyes e = sample(p,1,0);
    double rad = acos(-1)/180;
    assert(e.left.yaw > 0 && e.right.yaw < 0);
    assert(fabs(tan(e.left.yaw*rad)*0.5 - 0.032) < 1e-14);
    assert(fabs(tan(e.right.yaw*rad)*0.5 + 0.032) < 1e-14);
    assert(sample(p,0.5,0).left.yaw == e.left.yaw/2);
    zb_eyes near = sample((zb_vec){0,0,0.01},1,0);
    assert(near.left.yaw == 35 && near.right.yaw == -35);
    for (int sign = -1; sign <= 1; sign += 2) {
        zb_eyes rear = sample((zb_vec){sign*0.0,0,-1},1,0);
        assert(rear.left.yaw == 0 && rear.right.yaw == 0);
        rear = sample((zb_vec){sign*1e-12,0,-1},1,0);
        assert(rear.left.yaw == 0 && rear.right.yaw == 0);
        rear = sample((zb_vec){sign*2e-12,0,-1},1,0);
        assert(rear.left.yaw == sign*35 && rear.right.yaw == sign*35);
        zb_eyes plane = sample((zb_vec){sign*0.01,0,0},1,0);
        assert(plane.left.yaw == sign*35 && plane.right.yaw == sign*35);
    }
    zb_eyes up = sample((zb_vec){0,2,-1},1,0);
    assert(up.left.yaw == 0 && up.right.yaw == 0);
    assert(up.left.pitch == 25 && up.left.closure < e.left.closure);
    zb_eye down = sample((zb_vec){0,-2,-1},1,0).left;
    assert(down.pitch == -25 && down.closure > e.left.closure);
    assert(sample(p,1,0.05).left.closure == 1);
    assert(sample(p,1,0.2).left.closure == e.left.closure);
    assert(sample(p,1,0.025).left.closure > sample(p,1,0.175).left.closure);
    assert(fabs(sample(p,1,0.125).left.closure - sample(p,1,0.025).left.closure) < 1e-14);
    assert(1-sample(p,1,0.050001).left.closure < 2e-10);
    return e;
}

static void mesh_guards(void)
{
    zb_vertex out[3];
    zb_delta d = {.index = 3};
    zb_shape s = {&d,1,ids,1,ZB_PRODUCT};
    double w = -1;
    assert(zb_compose(base,3,&s,1,&w,1,out,3));
    assert(!memcmp(out,base,sizeof base));
    w = 1;
    assert(!zb_compose(base,3,&s,1,&w,1,out,3));
    d.index = 0;
    assert(!zb_compose(base,3,&s,1,&w,1,out,2));
    assert(!zb_compose(NULL,3,&s,1,&w,1,out,3));
    assert(!zb_compose(base,SIZE_MAX,&s,1,&w,1,out,SIZE_MAX));
    assert(!zb_compose(out,2,&s,1,&w,1,out+1,2));
    assert(!zb_compose(base,3,&s,1,&out->position.x,1,out,3));
    d.offset.normal.z = -1;
    assert(!zb_compose(base,3,&s,1,&w,1,out,3));
    d.offset.normal.z = NAN;
    assert(!zb_compose(base,3,&s,1,&w,1,out,3));
    d.offset.normal.z = 0;
    w = NAN;
    assert(!zb_compose(base,3,&s,1,&w,1,out,3));
    w = 1;
    d.offset.position.x = DBL_MAX;
    zb_vertex huge = base[0];
    huge.position.x = DBL_MAX;
    assert(!zb_compose(&huge,1,&s,1,&w,1,out,1));
}

static void guards(void)
{
    double w[2];
    zb_cue c = {0,-DBL_MAX,0,DBL_MAX,1};
    assert(!zb_visemes(&c,1,0,w,2));
    assert(!zb_visemes(cues,2,0,w,1));
    assert(!zb_visemes(cues,2,NAN,w,2));
    assert(!zb_visemes(cues,2,0,NULL,2));
    assert(!zb_visemes(cues,SIZE_MAX,0,w,2));
    c = cues[0];
    assert(!zb_visemes(&c,1,0,&c.start,1));
    zb_eyes e = {};
    assert(!zb_track(e,(zb_vec){NAN,0,1},0.06,1,0,&e));
    assert(!zb_track(e,(zb_vec){0,0,1},0.06,1,0,NULL));
    assert(!zb_track(e,(zb_vec){0.03,0,0},0.06,1,0,&e));
    assert(!zb_digest(base,3,e,NULL));
}

int main(void)
{
    dense();
    corrective();
    speech();
    mesh_guards();
    guards();
    zb_eyes e = eyes();
    uint64_t a, b;
    assert(zb_digest(base,3,e,&a));
    assert(zb_digest(base,3,eyes(),&b) && a == b);
    e.left.closure = 1;
    assert(zb_digest(base,3,e,&b) && a != b);
    printf("%016" PRIx64 "\n", a);
    return 0;
}

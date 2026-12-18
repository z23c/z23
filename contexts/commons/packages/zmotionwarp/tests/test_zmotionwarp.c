/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionwarp/zmotionwarp.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void record(uint64_t v)
{
    digest = (digest ^ v) * UINT64_C(1099511628211);
}

enum { N = 2000 };
static zmw_block storage[N/ZMW_BLOCK];
static zmw_features raw[N];

static zmw_features features(unsigned i)
{
    zmw_features p;
    for (unsigned j = 0; j < ZMW_DIM; ++j)
        p.v[j] = (double)(i/32)*3 + ((i*17 + j*j + i*j)%97)/32.0;
    return p;
}

static zmw_match oracle(const zmw_metric *m, zmw_features q)
{
    zmw_match best = {.cost = INFINITY};
    for (size_t i = 0; i < N; ++i) {
        double cost = 0;
        for (int j = 0; j < ZMW_DIM; ++j) {
            double a = (q.v[j]-m->mean.v[j])*m->inverse_sigma.v[j];
            double b = (raw[i].v[j]-m->mean.v[j])*m->inverse_sigma.v[j];
            double d = a-b;
            cost += m->weight.v[j]*d*d;
        }
        if (cost < best.cost)
            best = (zmw_match){i,N,cost};
    }
    return best;
}

static void guards(zmw_db *db, zmw_metric metric)
{
    zmw_match result;
    zmw_features p = features(1);
    assert(!zmw_init(NULL,storage,1,&metric));
    assert(!zmw_init(db,NULL,1,&metric));
    assert(!zmw_init(db,storage,0,&metric));
    assert(!zmw_init(db,storage,SIZE_MAX,&metric));
    assert(!zmw_init((zmw_db *)storage,storage,1,&metric));
    metric.weight.v[0] = -1;
    assert(!zmw_init(db,storage,1,&metric));
    assert(!zmw_search(db,&p,&result));
    assert(!zmw_append(db,NULL));
    p.v[3] = NAN;
    assert(!zmw_append(db,&p));
    p.v[3] = DBL_MAX;
    assert(!zmw_append(db,&p));
    assert(db->count == 0);
}

static void search_test(void)
{
    zmw_metric m = {0};
    for (int j = 0; j < ZMW_DIM; ++j) {
        m.mean.v[j] = j/2.0;
        m.inverse_sigma.v[j] = (j%5+1)/8.0;
        m.weight.v[j] = j%7;
    }
    zmw_db db;
    assert(zmw_init(&db,storage,N/ZMW_BLOCK,&m));
    guards(&db,m);
    zmw_match hit;
    for (unsigned i = 0; i < N; ++i) {
        raw[i] = features(i == N-1 ? 0 : i);
        assert(zmw_append(&db,&raw[i]));
        if (i == ZMW_BLOCK) {
            assert(zmw_search(&db,&raw[i],&hit));
            assert(hit.index == i && hit.cost == 0 && hit.evaluated == i+1);
        }
    }
    assert(!zmw_append(&db,raw));
    assert(!zmw_search(&db,raw,(zmw_match *)storage));
    assert(zmw_search(&db,raw,&hit));
    assert(hit.index == 0 && hit.cost == 0 && hit.evaluated == ZMW_BLOCK);
    for (unsigned i = 0; i < 100; ++i) {
        zmw_features q = features(i*19);
        if (i % 2) {
            zmw_features other = features(i*19+7);
            for (int j = 0; j < ZMW_DIM; ++j)
                q.v[j] = (q.v[j]+other.v[j])/2;
        }
        q.v[1] += 0.375;
        q.v[12] -= 1.25;
        q.v[25] += 0.75;
        zmw_match ref = oracle(&m,q);
        assert(zmw_search(&db,&q,&hit));
        assert(hit.index == ref.index && hit.cost == ref.cost);
        assert(hit.evaluated < N);
        record(hit.index);
        record((uint64_t)(hit.cost*65536));
    }
}

static double norm(zmw_quat q)
{
    return hypot(hypot(q.w,q.x),hypot(q.y,q.z));
}

static void decay_test(void)
{
    zmw_pose a = {.position={3,-2,1}, .rotation={0.8,0,0.6,0}};
    zmw_pose b = {.rotation={-1,0,0,0}};
    zmw_pose p;
    double last = 4, angle = 2;
    for (int i = 0; i <= 200; ++i) {
        double t = i*0.01;
        assert(zmw_blend(&a,&b,&b,10,t,&p));
        double factor = (1+10*t)*exp(-10*t);
        double r = 2*atan2(fabs(p.rotation.y),fabs(p.rotation.w));
        assert(fabs(r-2*atan2(0.6,0.8)*factor) < 1e-12 && r <= angle);
        assert(fabs(norm(p.rotation)-1) < 1e-12);
        assert(p.rotation.w > 0 && p.rotation.y >= 0);
        assert(p.position.x >= 0 && p.position.x <= last);
        assert(fabs(p.position.x-3*factor) < 1e-13);
        assert(fabs(p.position.y+2*factor) < 1e-13);
        assert(fabs(p.position.z-factor) < 1e-13);
        last = p.position.x;
        angle = r;
        record((uint64_t)llround(r*1e8));
    }
    assert(last < 1e-4 && angle < 1e-4);
    assert(!zmw_blend(NULL,&b,&b,1,0,&p));
    assert(!zmw_blend(&a,&b,&b,1,NAN,&p));
    assert(!zmw_blend(&a,&b,&b,DBL_MAX,1,&p));
    b.rotation.w = 0;
    assert(!zmw_blend(&a,&b,&b,1,0,&p));
}

static void continuity_test(void)
{
    zmw_pose a = {{1,2,3},{4,-1,2},{0.8,0,0.6,0},{0,0,2}};
    zmw_pose b = {{3,2,1},{-2,1,3},{1,0,0,0},{2,0,0}};
    zmw_pose p;
    assert(zmw_blend(&a,&b,&b,5,0,&p));
    assert(p.position.x == 1 && p.position.y == 2 && p.position.z == 3);
    assert(p.velocity.x == 4 && p.velocity.y == -1 && p.velocity.z == 2);
    assert(p.rotation.y == 0.6 && p.angular.z == 2);
    double h = 1e-8;
    zmw_pose moving = b;
    moving.rotation = (zmw_quat){cos(h),sin(h),0,0};
    moving.position = (zmw_vec){3-2*h,2+h,1+3*h};
    assert(zmw_blend(&a,&b,&moving,5,h,&moving));
    assert(fabs((moving.position.x-1)/h-4) < 1e-6);
    assert(fabs(moving.velocity.x-4) < 1e-6);
    assert(fabs(moving.rotation.x/h+0.6) < 1e-6);
    assert(fabs(moving.rotation.z/h-0.8) < 1e-6);
    assert(fabs(moving.angular.z-2) < 1e-6);
}

static void short_travel_test(void)
{
    zmw_root start = {0}, goal = {{0,0,8},0}, sample = {{1,0,0},0}, out;
    const double travel[] = {1e-7, 9e-9, 2.5};
    for (size_t i = 0; i < sizeof travel / sizeof travel[0]; ++i) {
        zmw_root end = {{travel[i],0,0},0};
        assert(zmw_warp(&start,&end,&goal,&sample,0.5,&out));
        assert(hypot(out.position.x,out.position.z) <= 8);
        assert(zmw_warp(&start,&end,&goal,&sample,1,&out));
        assert(hypot(out.position.x,out.position.z) <= 9);
        assert(zmw_warp(&start,&end,&goal,&end,1,&out));
        assert(hypot(out.position.x,out.position.z-8) < 1e-12);
    }
    /* Smooth threshold fade across [1e-8, 2e-8]: zero jump at n = 1e-8. */
    zmw_root g2 = {{0,0,2e-8},0}, e_lo = {{9.99e-9,0,0},0}, e_hi = {{1.001e-8,0,0},0};
    zmw_root o_lo, o_hi;
    assert(zmw_warp(&start,&e_lo,&g2,&sample,0.5,&o_lo));
    assert(zmw_warp(&start,&e_hi,&g2,&sample,0.5,&o_hi));
    assert(hypot(o_hi.position.x-o_lo.position.x,
                 o_hi.position.z-o_lo.position.z) < 1e-4);
}

static void warp_test(void)
{
    zmw_root a = {{1,2,3},0.25}, b = {{3,2,3},3}, goal = {{1,4,7},-3};
    zmw_root p = {{2,2,3},1};
    zmw_root out;
    const double phases[] = {0, 1e-9, 1-1e-9, 1};
    for (int i = 0; i < 4; ++i) {
        assert(zmw_warp(&a,&b,&goal,&p,phases[i],&out));
        assert(fabs(out.position.x - (i < 2 ? 2 : 1)) < 1e-12);
        assert(fabs(out.position.y - (i < 2 ? 2 : 4)) < 1e-12);
        assert(fabs(out.position.z - (i < 2 ? 3 : 5)) < 1e-12);
        assert(fabs(out.yaw - (i < 2 ? 1 : 1+2*acos(-1)-6)) < 1e-12);
    }
    assert(zmw_warp(&a,&b,&goal,&a,0,&out));
    assert(out.position.x == 1 && out.position.y == 2 && out.position.z == 3);
    assert(out.yaw == a.yaw);
    assert(zmw_warp(&a,&b,&goal,&p,0.5,&p));
    assert(fabs(p.position.x-1-1.5/sqrt(2)) < 1e-12);
    assert(fabs(p.position.z-3-1.5/sqrt(2)) < 1e-12 && p.position.y == 3);
    assert(fabs(p.yaw-1-(acos(-1)-3)) < 1e-12);
    record((uint64_t)llround(p.position.z*1e6));
    assert(zmw_warp(&a,&b,&goal,&b,1-1e-7,&out));
    assert(fabs(out.yaw-goal.yaw) < 1e-12);
    assert(fabs(out.position.z-7) < 1e-12);
    assert(zmw_warp(&a,&b,&goal,&b,1,&out));
    assert(fabs(out.position.x-1)+fabs(out.position.y-4)+fabs(out.position.z-7) < 1e-6);
    assert(fabs(out.yaw+3) < 1e-6);
    assert(zmw_warp(&a,&a,&goal,&a,0.5,&out) && out.position.z == 5);
    assert(!zmw_warp(&a,&b,&goal,&a,NAN,&out));
    assert(!zmw_warp(&a,&b,&goal,&a,1,NULL));
    goal.position.y = DBL_MAX;
    assert(!zmw_warp(&a,&b,&goal,&a,1,&out));
}

int main(void)
{
    search_test();
    decay_test();
    continuity_test();
    warp_test();
    short_travel_test();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

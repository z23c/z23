// SPDX-License-Identifier: Apache-2.0
#include "../app/world.h"
#include <assert.h>
#include <math.h>
#include <string.h>

static void check_hash(const char *expected)
{
    uint8_t digest[32];
    char hex[65];
    assert(zins_digest(&out, digest));
    for (unsigned i = 0; i < 32; ++i)
        snprintf(hex+2*i, 3, "%02x", digest[i]);
    assert(!strcmp(expected, hex));
}

static void deterministic(void)
{
    const char *expected = "9abc33e00c83dc5970ae413c8ab4011bea423fd575e61a5dd571caf37a035b37";
    assert(qualify(100000));
    check_hash(expected);
    memset(ids, 0xff, sizeof ids);
    memset(cursor, 0xff, sizeof cursor);
    assert(zins_cull(&world, &view, &out));
    check_hash(expected);
    assert(!zins_digest(&out, (uint8_t *)ids));
}

static void single(float distance)
{
    world.count = world.clusters = 1;
    start[1] = 1;
    x[0] = y[0] = 0;
    z[0] = distance;
    radius[0] = 1;
    clusters[0] = (zins_sphere){0,0,distance,2};
}

static void coverage(void)
{
    single(11);
    for (unsigned i = 0; i < side*side; ++i)
        depth[i] = 0.125f;
    assert(zins_build_hiz(depth, samples, side));
    assert(zins_cull(&world, &view, &out));
    assert(out.visible == 0 && out.clusters_skipped == 1);
    check_hash("48dda5bbe9171a6656206ec56c595c5834b6cf38c5fe71bcb44fe43833aee9df");
    single(9);
    assert(zins_cull(&world, &view, &out) && out.visible == 1);
    single(6);
    assert(zins_cull(&world, &view, &out) && out.visible == 1);
    single(1);
    assert(zins_cull(&world, &view, &out) && out.visible == 1);
    single(11);
    depth[side*side/2 + side/2] = 0;
    assert(zins_build_hiz(depth, samples, side));
    assert(zins_cull(&world, &view, &out) && out.visible == 1);
}

static void hysteresis(void)
{
    zins_tier tier = SIM_FULL_60HZ;
    uint32_t id;
    zins_sim s = {.distance = {10,30,90}, .margin = 2,
                  .capacity = 1, .tier = &tier, .ids = &id};
    for (unsigned t = 0; t < 3; ++t) {
        for (unsigned j = 0; j < 100; ++j) {
            single(s.distance[t] + (j%2 ? 2 : -2));
            assert(zins_partition(&world, &s) && tier == t);
            assert(id == 0 && s.start[t] == 0 && s.start[t+1] == 1);
        }
        single(s.distance[t]+3);
        assert(zins_partition(&world, &s) && tier == t+1);
        single(s.distance[t]-2);
        assert(zins_partition(&world, &s) && tier == t+1);
    }
    single(3);
    assert(zins_partition(&world, &s) && tier == SIM_FULL_60HZ);
    single(100);
    assert(zins_partition(&world, &s) && tier == SIM_SLEEP);
    s.margin = NAN;
    assert(!zins_partition(&world, &s));
    s.margin = 2;
    s.ids = mesh;
    assert(!zins_partition(&world, &s));
}

static void invalid(void)
{
    single(11);
    zins_view bad = view;
    bad.plane[2].d = NAN;
    assert(!zins_cull(&world, &bad, &out));
    bad.plane[2].d = INFINITY;
    assert(!zins_cull(&world, &bad, &out));
    radius[0] = NAN;
    assert(!zins_cull(&world, &view, &out));
    radius[0] = 1;
    clusters[0].radius = INFINITY;
    assert(!zins_cull(&world, &view, &out));
    clusters[0].radius = 0.5f;
    assert(!zins_cull(&world, &view, &out));
    single(11);
    zins_output bad_out = out;
    bad_out.capacity = 0;
    assert(!zins_cull(&world, &view, &bad_out));
    bad_out = out;
    bad_out.buckets = buckets-1;
    assert(!zins_cull(&world, &view, &bad_out));
    bad_out = out;
    bad_out.cursor = ids+1;
    assert(!zins_cull(&world, &view, &bad_out));
    bad_out = out;
    bad_out.ids = mesh;
    assert(!zins_cull(&world, &view, &bad_out));
    depth[samples-1] = 1;
    assert(!zins_cull(&world, &view, &out));
    depth[samples-1] = INFINITY;
    assert(!zins_cull(&world, &view, &out));
    depth[0] = NAN;
    assert(!zins_build_hiz(depth, samples, side));
    assert(!zins_cull(&world, &view, &out));
    assert(!zins_build_hiz(depth, samples-1, side));
}

static void pass_lod(void)
{
    zins_bound b[] = {{{0,0,4,1}, 4, 8, 1, 0}, {{0,0,8,1}, 0, 8, 1, 0}};
    zins_geometry g[] = {{12,0,1}, {9,12,2}, {6,21,3}, {3,27,4}};
    zins_stream s = {.bounds=b, .geometry=g, .count=2, .group=8, .families=1};
    zins_pass v = {.mask=1, .bias=1, .lod={2,4,6}, .far_distance=3};
    assert(zins_classify(&s, &v, &out));
    assert(out.visible == 1 && ids[0] == 0 && keys[0] == 2);
    assert(draw[0].index_count == 6 && draw[0].first_index == 21);
    v.bias = 0;
    assert(zins_classify(&s, &v, &out));
    assert(out.draws == 1 && draw[0].instance_count == 2 && keys[0] == 0);
    v.bias = 0.5f;
    assert(zins_classify(&s, &v, &out));
    assert(out.visible == 1 && ids[0] == 1);
    b[0].family = 1;
    assert(!zins_classify(&s, &v, &out));
    b[0].family = 0;
    v.lod[1] = NAN;
    assert(!zins_classify(&s, &v, &out));
}

int main(void)
{
    deterministic();
    coverage();
    hysteresis();
    invalid();
    pass_lod();
    puts("zinstancing tests passed");
    return 0;
}

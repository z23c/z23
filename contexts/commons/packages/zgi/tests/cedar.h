/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Adapted from https://github.com/nim442/cdmx-eagle (MIT, Copyright (c) 2026 nim442)
 * 94d5096d864e3847968b1efdf0bc9f74d928d27a, src/native/transport.js and
 * src/native/shaders/{nearby,gather,injection}.wgsl. See LICENSE. */
#include <time.h>
#ifdef ZGI_WITH_LIGHTFIELD
#include "zlightfield/zlightfield.h"
#endif

enum {
    NX = 8, NY = 4, NZ = 8, N = NX * NY * NZ,
    SNOW = 2 + NX + 2 * NX * NY, SHOP = SNOW - 1,
    WALL = SNOW + 2 * NX, CAR = SNOW + NX * NY, BLOCK = SNOW + NX
};

static struct zgi_cell street[N];
static uint32_t hits[N][6];
static struct zgi_vec3 work[N], light[N];

static void visibility(bool blocked)
{
#ifdef ZGI_WITH_LIGHTFIELD
    uint8_t opaque[N] = {[SHOP]=1, [SNOW]=1, [CAR]=1, [WALL]=1};
    opaque[BLOCK] = blocked;
    CHECK(zl_visibility(NX, NY, NZ, N, opaque, hits));
#else
    memset(hits, 0xff, sizeof hits);
    hits[SHOP][0] = SNOW;
    hits[SNOW][1] = SHOP;
    hits[SNOW][4] = CAR;
    hits[CAR][5] = SNOW;
    hits[SNOW][2] = blocked ? BLOCK : WALL;
    hits[WALL][3] = blocked ? BLOCK : SNOW;
    if (blocked) {
        hits[BLOCK][3] = SNOW;
        hits[BLOCK][2] = WALL;
    }
#endif
}

static void solve(unsigned bounces)
{
    CHECK(zgi_near(NX, NY, NZ, hits, street, bounces, work, light));
}

static void cedar(void)
{
    struct zgi_vec3 black = {0}, warm = {9, 6, 3}, white = {1, 1, 1};
    struct zgi_vec3 snow = {.9f, .9f, .9f};
    CHECK(zgi_inject(&street[SHOP], zgi_v3(1,0,0), warm, black));
    CHECK(zgi_inject(&street[SNOW], zgi_v3(-1,1,1), black, snow));
    CHECK(zgi_inject(&street[WALL], zgi_v3(0,-1,0), black, white));
    CHECK(zgi_inject(&street[CAR], zgi_v3(0,0,-1), black, zgi_scale(white, .5f)));
    visibility(false);
    solve(0);
    CHECK(light[SHOP].x == 9 && light[SNOW].x == 0);
    solve(1);
    CHECK(near(light[SNOW].x, 2.7f, 1e-6f));
    CHECK(light[WALL].x == 0 && light[CAR].x == 0);
    solve(2);
    CHECK(near(light[WALL].x, .225f, 1e-6f));
    CHECK(near(light[CAR].x, .45f, 1e-6f));
    CHECK(near(light[CAR].y, .30f, 1e-6f) && near(light[WALL].z, .075f, 1e-6f));
    float second = light[SNOW].x;
    solve(3);
    CHECK(light[SNOW].x > second);
    visibility(true);
    solve(6);
    CHECK(light[WALL].x == 0 && light[CAR].x > 0);
    visibility(false);
    street[SNOW].albedo = black;
    solve(3);
    CHECK(light[WALL].x == 0 && light[CAR].x == 0);
    street[SNOW].albedo = snow;
    street[SHOP].axis.x = -1;
    solve(3);
    CHECK(light[SNOW].x == 0);
    street[SHOP].axis.x = 1;
}

static void energy(void)
{
    struct zgi_vec3 previous[N] = {0};
    struct zgi_vec3 budget = street[SHOP].emission;
    for (unsigned k = 0; k <= 8; ++k) {
        solve(k);
        struct zgi_vec3 sum = {0};
        for (unsigned i = 0; i < N; ++i) {
            struct zgi_vec3 delta = zgi_sub(light[i], previous[i]);
            CHECK(delta.x >= 0 && delta.y >= 0 && delta.z >= 0);
            sum = zgi_add(sum, delta);
            previous[i] = light[i];
        }
        CHECK(sum.x <= budget.x + 1e-6f && sum.y <= budget.y + 1e-6f &&
              sum.z <= budget.z + 1e-6f);
        budget = sum;
    }
    solve(8);
    CHECK(memcmp(previous, light, sizeof light) == 0);
}

static void near_guards(void)
{
    struct zgi_vec3 zero = {0};
    CHECK(!zgi_inject(&street[SHOP], zero, zero, zero));
    CHECK(!zgi_inject(&street[SHOP], zgi_v3(1,0,0), zero, zgi_v3(1,2,1)));
    CHECK(!zgi_near(UINT32_MAX, 2, 1, hits, street, 2, work, light));
    CHECK(!zgi_near(NX, NY, NZ, hits, street, 2, light, light));
    street[SHOP].axis = zgi_v3(.5000004f, .5000004f, 0);
    CHECK(!zgi_near(NX, NY, NZ, hits, street, 2, work, light));
    street[SHOP].axis = zgi_v3(1, 0, 0);
    hits[SHOP][0] = N;
    CHECK(!zgi_near(NX, NY, NZ, hits, street, 2, work, light));
    visibility(false);
}

static void lossless(void)
{
    /* A closed, perfectly reflecting pair retains exactly one unit per order. */
    struct zgi_cell pair[2] = {
        {{1,0,0}, {1,1,1}, {1,0,0}}, {{0,0,0}, {1,1,1}, {-1,0,0}}
    };
    uint32_t edge[2][6];
    memset(edge, 0xff, sizeof edge);
    edge[0][0] = 1;
    edge[1][1] = 0;
    CHECK(zgi_near(2, 1, 1, edge, pair, 31, work, light));
    CHECK(light[0].x == 16 && light[1].x == 16);
}

static void benchmark(void)
{
    enum { runs = 2000 };
    clock_t start = clock();
    for (unsigned i = 0; i < runs; ++i) {
        visibility(false);
        solve(4);
    }
    clock_t end = clock();
    CHECK(start != (clock_t)-1 && end > start);
    double us = 1e6 * (end - start) / CLOCKS_PER_SEC / runs;
    printf("Cedar Street, %u cells, 4 bounces, %u runs: %.3f us CPU mean\n", N, runs, us);
    CHECK(us < 1000);
}

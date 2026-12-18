/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zraytrace/zraytrace.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static zrt_triangle scene[ZRT_MAX_TRIANGLES];
static zrt_bvh tree;
static float image[32*32*3];
static int failures;

static void check(bool ok, const char *what, int line)
{
    if (ok) return;
    fprintf(stderr, "test_zraytrace.c:%d failed %s\n", line, what);
    ++failures;
}
#define CHECK(expr) check((expr), #expr, __LINE__)

static size_t room(void)
{
    size_t n = 0;
    for (int x = -4; x < 4; ++x) {
        for (int z = -4; z < 4; ++z) {
            scene[n++] = (zrt_triangle){{x,0,z},{x,0,z+1},{x+1,0,z},{.7,.7,.7},.2};
            scene[n++] = (zrt_triangle){{x+1,0,z+1},{x+1,0,z},{x,0,z+1},{.7,.7,.7},.2};
        }
    }
    scene[n++] = (zrt_triangle){{-4,0,-4},{4,0,-4},{4,5,-4},{.8,.1,.1},.03};
    scene[n++] = (zrt_triangle){{-4,0,-4},{4,5,-4},{-4,5,-4},{.8,.1,.1},.03};
    const int ring[4][2] = {{1,0},{0,1},{-1,0},{0,-1}};
    for (int i = 0; i < 4; ++i) {
        int j = (i+1)%4;
        for (int sign = -1; sign <= 1; sign += 2)
            scene[n++] = (zrt_triangle){{0,1.5+sign,0},{ring[i][0],1.5,ring[i][1]},
                {ring[j][0],1.5,ring[j][1]},{.8,.85,.9},.9};
    }
    return n;
}

static double random_coord(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state * 0x1p-29 - 4;
}

static bool linear(size_t n, const zrt_ray *r, zrt_hit *best)
{
    bool found = false;
    for (size_t i = 0; i < n; ++i) {
        zrt_hit h;
        if (!zrt_intersect(scene+i, r, &h)) continue;
        if (found && h.t >= best->t) continue;
        *best = h;
        best->tri_idx = i;
        found = true;
    }
    return found;
}

static void compare(size_t n)
{
    uint32_t seed = 17;
    unsigned hits = 0;
    for (int i = 0; i < 256; ++i) {
        zrt_ray r = {{0,2,5},{0,0,-6},0,100};
        r.dir[0] = random_coord(&seed);
        r.dir[1] = random_coord(&seed);
        r.dir[2] += random_coord(&seed);
        zrt_hit ref = {0}, h;
        bool found = linear(n, &r, &ref);
        CHECK(zrt_trace_closest(&tree, &r, &h) == found);
        CHECK(zrt_trace_any_hit(&tree, &r) == found);
        if (!found) continue;
        ++hits;
        CHECK(fabs(h.t-ref.t) < 1e-12);
        CHECK(h.tri_idx == ref.tri_idx);
        CHECK(memcmp(&h.t, &ref.t, sizeof(double)) == 0);
        CHECK(memcmp(&h.u, &ref.u, sizeof(double)) == 0);
        CHECK(memcmp(&h.v, &ref.v, sizeof(double)) == 0);
        CHECK(memcmp(h.pos, ref.pos, sizeof h.pos) == 0);
        CHECK(memcmp(h.normal, ref.normal, sizeof h.normal) == 0);
    }
    CHECK(hits > 64 && hits < 256);
}

static void tile(void)
{
    zrt_camera c = {{0,2,5},{0,-.22,-1},{0,1,0},{1,2,1},55,2,16,123};
    CHECK(zrt_render_tile(&tree, &c, 32, 32, image, 3072));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < 3072; ++i) {
        CHECK(isfinite(image[i]) && image[i] >= 0);
        uint32_t bits;
        static_assert(sizeof bits == sizeof(float));
        memcpy(&bits, image+i, sizeof bits);
        for (int j = 0; j < 4; ++j) {
            hash ^= (bits >> (8*j)) & 255u;
            hash *= UINT64_C(1099511628211);
        }
    }
    printf("32x32 FNV-1a-64 %016" PRIx64 "\n", hash);
    CHECK(hash == UINT64_C(0x7e95e603e285add6));
    float small[3] = {1,1,42};
    CHECK(!zrt_render_tile(&tree, &c, 32, 32, small, 2));
    CHECK(!small[0] && !small[1] && small[2] == 42);
    CHECK(!zrt_render_tile(&tree, &c, SIZE_MAX, SIZE_MAX, small, 2));
    c.forward[1] = (double)NAN;
    CHECK(!zrt_render_tile(&tree, &c, 32, 32, image, 3072));
    for (size_t i = 0; i < 3072; ++i) CHECK(image[i] == 0);
}

static void panel(void)
{
    scene[0] = (zrt_triangle){{-12,0,-12},{0,0,12},{12,0,-12},{1,1,1},.9};
    scene[1] = (zrt_triangle){{-5,1,-5},{5,1,-5},{0,1,5},{1,.2,0},0};
    CHECK(zrt_bvh_build(&tree, scene, 2));
    zrt_ray r = {{0,.5,0},{0,-1,0},0,10};
    zrt_hit h;
    CHECK(zrt_trace_closest(&tree, &r, &h));
    CHECK(h.t == .5 && h.tri_idx == 0 && h.normal[1] == 1);
    zrt_vec diffuse = {0,0,1}, out;
    CHECK(zrt_trace_reflection(&tree, &h, r.dir, diffuse, out));
    CHECK(out[0] == .9 && fabs(out[1]-.18) < 1e-12 && fabs(out[2]-.1) < 1e-12);
    zrt_vec oblique = {sqrt(3),-1,0};
    CHECK(zrt_trace_reflection(&tree, &h, oblique, diffuse, out));
    CHECK(fabs(out[0]-(.9+.1/32)) < 1e-12);
    r.dir[1] = 1;
    CHECK(zrt_trace_any_hit(&tree, &r));
    double ao;
    CHECK(zrt_eval_ao(&tree, &h, 10, 256, 87, &ao) && ao < .5);
    CHECK(zrt_eval_ao(&tree, &h, .5, 256, 87, &ao) && ao == 1);
    h.pos[1] = r.origin[1] = 2;
    CHECK(!zrt_trace_any_hit(&tree, &r));
    CHECK(zrt_eval_ao(&tree, &h, 10, 256, 87, &ao) && ao == 1);
    CHECK(!zrt_eval_ao(&tree, &h, (double)NAN, 256, 87, &ao) && ao == 0);
    CHECK(!zrt_eval_ao(&tree, &h, 1, 0, 87, &ao));
}

static void limits(void)
{
    for (size_t i = 1; i < ZRT_MAX_TRIANGLES; ++i) scene[i] = scene[0];
    CHECK(zrt_bvh_build(&tree, scene, ZRT_MAX_TRIANGLES));
    zrt_ray r = {{0,1,0},{0,-1,0},0,1};
    zrt_hit h;
    CHECK(zrt_trace_closest(&tree, &r, &h) && h.tri_idx == 0);
    r.dir[1] = 0;
    CHECK(!zrt_trace_closest(&tree, &r, &h));
    CHECK(h.t == 0 && h.normal[1] == 0);
    r.dir[1] = (double)NAN;
    CHECK(!zrt_trace_any_hit(&tree, &r));
    CHECK(!zrt_bvh_build(&tree, scene, ZRT_MAX_TRIANGLES+1));
    CHECK(!zrt_bvh_build(&tree, scene, 0));
    scene[0].a[0] = (double)NAN;
    CHECK(!zrt_bvh_build(&tree, scene, 1));
    CHECK(!tree.backend && !tree.count && !tree.used);
}

static void acceleration(void)
{
    for (int i = 0; i < 1024; ++i) {
        int x = i%32, z = i/32;
        scene[i] = (zrt_triangle){{x,0,z},{x,0,z+1},{x+1,0,z},{1,1,1},0};
    }
    CHECK(zrt_bvh_build(&tree,scene,1024));
    size_t total = 0;
    for (int i = 0; i < 1024; ++i) {
        zrt_ray r = {{i%32+.2,2,i/32+.2},{.05,-1,.05},0,4};
        zrt_hit ref = {0}, h;
        size_t tests;
        CHECK(linear(1024,&r,&ref));
        CHECK(zrt_bvh_intersect(&tree,&r,&h,&tests));
        CHECK(zrt_bvh_occluded(&tree,&r));
        CHECK(h.tri_idx == ref.tri_idx && fabs(h.t-ref.t) <= 1e-5);
        total += tests;
    }
    printf("BVH %zu of 1048576 triangle tests\n",total);
    CHECK(total >= 1024 && total*10 <= 1024*1024);
}

static zrt_material mats[ZRT_MAX_TRIANGLES];
static zrt_path_scene world;

static void sphere_point(zrt_vec p, int i, int j)
{
    double a = (i-6)*acos(-1)/12, b = j*acos(-1)/12;
    p[0] = .65*cos(a)*cos(b);
    p[1] = .65*sin(a)-.3;
    p[2] = .65*cos(a)*sin(b);
}

static size_t box(void)
{
    const zrt_triangle walls[] = {
        {{-2,-1,-2},{2,-1,-2},{2,-1,2},{.8,.8,.8},0},
        {{-2,-1,-2},{2,-1,2},{-2,-1,2},{.8,.8,.8},0},
        {{-2,-1,-2},{2,-1,-2},{2,2,-2},{.7,.7,.7},.04},
        {{-2,-1,-2},{2,2,-2},{-2,2,-2},{.7,.7,.7},.04},
        {{-2,-1,-2},{-2,-1,2},{-2,2,2},{.8,.1,.1},0},
        {{-2,-1,-2},{-2,2,2},{-2,2,-2},{.8,.1,.1},0},
        {{2,-1,-2},{2,-1,2},{2,2,2},{.1,.8,.1},0},
        {{2,-1,-2},{2,2,2},{2,2,-2},{.1,.8,.1},0},
        {{-2,2,-2},{2,2,-2},{2,2,2},{.7,.7,.7},0},
        {{-2,2,-2},{2,2,2},{-2,2,2},{.7,.7,.7},0},
        {{-1,1.9,-1},{1,1.9,-1},{0,1.9,1},{0},0}
    };
    memcpy(scene,walls,sizeof walls);
    mats[2] = mats[3] = (zrt_material){.kind=ZRT_GGX_METAL,.roughness=.55};
    mats[10] = (zrt_material){.emission={8,8,8}};
    size_t n = 11;
    for (int i = 0; i < 12; ++i)
        for (int j = 0; j < 24; ++j)
            for (int side = 0; side < 2; ++side) {
                if ((!side && !i) || (side && i == 11)) continue;
                zrt_triangle t = {.rgb={1,1,1}};
                sphere_point(t.a,i+side,j+side);
                sphere_point(t.b,i+1-side,j+side);
                sphere_point(t.c,i+side,j+1-side);
                mats[n] = (zrt_material){.kind=ZRT_GLASS,.ior=1.5};
                scene[n++] = t;
            }
    return n;
}

static void convergence(void)
{
    size_t n = box();
    CHECK(zrt_bvh_build(&tree,scene,n));
    CHECK(zrt_path_init(&world,&tree,mats,n,(zrt_vec){0}));
    zrt_ray inside = {{0,-.3,.55},{1,0,0},0,10};
    zrt_hit h;
    zrt_vec out;
    CHECK(zrt_trace_closest(&tree,&inside,&h) && h.tri_idx >= 11);
    CHECK(zrt_glass(inside.dir,h.normal,1.5,out) == 1 && out[2] < 0);
    CHECK(fabs(zrt_glass((zrt_vec){0,0,-1},(zrt_vec){0,0,1},1/1.5,out)-.04) < 1e-12);
    CHECK(out[2] == -1);
    double error[2] = {0};
    for (int x = -3; x <= 3; ++x) {
        zrt_ray r = {{0,0,3},{x*.55,-.65,-3},0,10};
        zrt_vec ref = {0};
        for (unsigned i = 0; i < 16; ++i) {
            CHECK(zrt_path_trace(&world,&r,256,1000+i,out));
            for (int k = 0; k < 3; ++k) ref[k] += out[k]/16;
        }
        CHECK(ref[0] > 0 && ref[1] > 0 && ref[2] > 0);
        for (unsigned seed = 0; seed < 48; ++seed)
            for (int j = 0; j < 2; ++j) {
                CHECK(zrt_path_trace(&world,&r,j ? 64 : 4,seed,out));
                for (int k = 0; k < 3; ++k) error[j] += pow(out[k]-ref[k],2);
            }
    }
    printf("box RMSE 4/64 spp %.6f %.6f\n",sqrt(error[0]/1008),sqrt(error[1]/1008));
    CHECK(error[0] > 0 && sqrt(error[1]/error[0]) < .35);
}

static void furnace(void)
{
    scene[0] = (zrt_triangle){{-2,-2,0},{2,-2,0},{0,2,0},{1,1,1},.04};
    CHECK(zrt_bvh_build(&tree,scene,1));
    zrt_ray r = {{0,0,1},{0,0,-1},0,2};
    for (unsigned kind = 0; kind <= ZRT_GGX_DIELECTRIC; ++kind) {
        mats[0] = (zrt_material){.kind=kind,.roughness=.4};
        CHECK(zrt_path_init(&world,&tree,mats,1,(zrt_vec){1,1,1}));
        zrt_vec a,b;
        CHECK(zrt_path_trace(&world,&r,256,17,a));
        CHECK(zrt_path_trace(&world,&r,256,17,b) && !memcmp(a,b,sizeof a));
        for (int k = 0; k < 3; ++k)
            CHECK(a[k] <= 1.05 && a[k] > (kind == ZRT_GGX_DIELECTRIC ? .03 : .9));
    }
}

/* Projected solid angle of a 2 m square at unit distance, viewed
 * from a white diffuse surface directly below the center. */
static void square_light(void)
{
    scene[0] = (zrt_triangle){{-2,-2,0},{2,-2,0},{0,2,0},{1,1,1},0};
    scene[1] = (zrt_triangle){{-1,-1,1},{1,-1,1},{1,1,1},{0},0};
    scene[2] = (zrt_triangle){{-1,-1,1},{1,1,1},{-1,1,1},{0},0};
    mats[0] = (zrt_material){0};
    mats[1] = mats[2] = (zrt_material){.emission={1,1,1}};
    CHECK(zrt_bvh_build(&tree,scene,3));
    CHECK(zrt_path_init(&world,&tree,mats,3,(zrt_vec){0}));
    const zrt_ray r = {{0,0,.5},{0,0,-1},0,2};
    zrt_vec bounce = {0};
    for (unsigned i = 0; i < 16; ++i) {
        zrt_vec rgb;
        CHECK(zrt_path_trace(&world,&r,256,i,rgb));
        for (int k = 0; k < 3; ++k) bounce[k] += rgb[k]/16;
    }
    double exact = 4*atan(1/sqrt(2))/(sqrt(2)*acos(-1));
    printf("square emitter %.6f expected %.6f\n",bounce[0],exact);
    zrt_rcache c;
    zrt_probe p[8];
    zrt_vec nearby;
    CHECK(zrt_rcache_init(&c,p,8,1,.5));
    CHECK(zrt_rcache_insert(&c,(zrt_vec){0},bounce));
    CHECK(zrt_rcache_query(&c,(zrt_vec){.25,0,0},nearby));
    for (int k = 0; k < 3; ++k) {
        CHECK(fabs(bounce[k]-exact) < .015);
        CHECK(fabs(nearby[k]-.75*exact) < .012);
    }
}

static void cache(void)
{
    zrt_vec previous = {0};
    for (int pass = 0; pass < 2; ++pass) {
        zrt_rcache c;
        zrt_probe p[2];
        zrt_vec origin = {0}, near = {-.25,0,0}, out;
        CHECK(zrt_rcache_init(&c,p,2,1,.25));
        CHECK(!zrt_rcache_query(&c,near,out));
        CHECK(zrt_rcache_insert(&c,origin,(zrt_vec){0}));
        CHECK(zrt_rcache_insert(&c,(zrt_vec){-1,0,0},(zrt_vec){0}));
        CHECK(!zrt_rcache_insert(&c,(zrt_vec){1,0,0},origin));
        for (int j = 0; j < 12; ++j) {
            CHECK(zrt_rcache_insert(&c,origin,(zrt_vec){4,2,1}));
            CHECK(zrt_rcache_query(&c,near,out));
            for (int k = 0; k < 3; ++k)
                CHECK(fabs(out[k]-3*(1-pow(.75,j+1))/(1<<k)) < 1e-12);
        }
        if (pass) CHECK(!memcmp(previous,out,sizeof out));
        memcpy(previous,out,sizeof out);
        CHECK(!zrt_rcache_insert(&c,origin,(zrt_vec){(double)NAN,0,0}));
    }
}

int main(void)
{
    size_t n = room();
    CHECK(zrt_bvh_build(&tree, scene, n));
    CHECK(tree.backend == ZRT_BACKEND_CPU_REF && tree.used > 1);
    compare(n);
    tile();
    panel();
    limits();
    acceleration();
    convergence();
    furnace();
    square_light();
    cache();
    return failures != 0;
}

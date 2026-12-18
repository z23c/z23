/* SPDX-License-Identifier: Apache-2.0 */
/* purpose: Analytical qualification of the rendering contract. */
#include "zrendercfg/zrendercfg.h"
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.14159265358979323846;

static void close3(zrc_vec3 a, zrc_vec3 b)
{
    assert(fabs(a.x - b.x) < 1e-6);
    assert(fabs(a.y - b.y) < 1e-6);
    assert(fabs(a.z - b.z) < 1e-6);
}

static void colors(void)
{
    zrc_vec3 c = {0.04045, 0.5, 1}, a, b;
    assert(zrc_convert(ZRC_SRGB, ZRC_REC709, c, &a));
    close3(a, (zrc_vec3){0.04045 / 12.92, 0.214041140482, 1});
    assert(zrc_convert(ZRC_REC709, ZRC_ACESCG, a, &b));
    assert(zrc_convert(ZRC_ACESCG, ZRC_REC2020, b, &a));
    assert(zrc_convert(ZRC_REC2020, ZRC_SRGB, a, &b));
    close3(c, b);
    zrc_vec3 red = {1, 0, 0};
    assert(zrc_convert(ZRC_REC709, ZRC_REC2020, red, &a));
    close3(a, (zrc_vec3){0.6274039, 0.0690973, 0.01639144});
    assert(zrc_convert(ZRC_REC709, ZRC_ACESCG, red, &a));
    close3(a, (zrc_vec3){0.6130974, 0.07019372, 0.02061559});
    c = (zrc_vec3){-0.1, 0.0031308, 16};
    for (int i = 0; i <= ZRC_ACESCG; ++i)
        for (int j = 0; j <= ZRC_ACESCG; ++j) {
            assert(zrc_convert(i, j, c, &a));
            assert(zrc_convert(j, i, a, &b));
            close3(c, b);
        }
    assert(!zrc_convert(99, ZRC_REC709, c, &a));
    c.y = NAN;
    assert(!zrc_convert(ZRC_SRGB, ZRC_REC709, c, &a));
}

static void lighting(void)
{
    double x;
    assert(zrc_point_cd(1000, &x));
    assert(fabs(x - 79.57747154594767) < 1e-12);
    assert(zrc_spot_cd(1000, pi / 2, &x));
    assert(fabs(x - 1000 / (2 * pi * (1 - cos(pi / 4)))) < 1e-12);
    assert(zrc_area_nits(20 * pi, 2, &x));
    assert(fabs(x - 10) < 1e-12);
    assert(zrc_sun_radiance(100000, 0.001, &x));
    assert(fabs(x - 100 / pi) < 1e-12);
    assert(!zrc_point_cd(-DBL_TRUE_MIN, &x));
    assert(!zrc_point_cd(INFINITY, &x));
    assert(!zrc_spot_cd(1, 0, &x));
    assert(!zrc_spot_cd(1, NAN, &x));
    assert(!zrc_area_nits(1, INFINITY, &x));
    assert(!zrc_sun_radiance(1, NAN, &x));
    assert(!zrc_point_cd(0, NULL));
}

static void surface(void)
{
    zrc_material m = {{0.02, 0.98, 0.5}, {0, 1, 0}, {0, 50, 0}, 0.04, 1, 0};
    assert(zrc_material_valid(&m));
    m.albedo.x = 1.1;
    assert(!zrc_material_valid(&m));
    m.albedo.x = 0.5;
    m.normal.x = 1;
    assert(!zrc_material_valid(&m));
    m.normal.x = 0;
    m.roughness = 0.039;
    assert(!zrc_material_valid(&m));
    m.roughness = 1;
    m.metallic = -0.01;
    assert(!zrc_material_valid(&m));
    m.metallic = 0;
    m.ao = 1.1;
    assert(!zrc_material_valid(&m));
    m.ao = 1;
    m.emissive.z = INFINITY;
    assert(!zrc_material_valid(&m));
}

static void precision(void)
{
    zrc_vec3 cam = {6.371e6, 100, -4.2e6};
    zrc_vec3 world = {cam.x + 1.2, cam.y, cam.z - 1.6};
    zrc_gpu3 rel;
    assert(zrc_relative(world, cam, &rel));
    assert(hypot(rel.x - 1.2, rel.z + 1.6) < 1e-6);
    assert(rel.y == 0);
    cam = (zrc_vec3){10000000.49, 0, 0};
    world = (zrc_vec3){cam.x + 0.02, sqrt(4 - 0.02 * 0.02), 0};
    assert(zrc_relative(world, cam, &rel));
    assert(hypot(rel.x - 0.02, rel.y - world.y) < 1e-6);
    assert(fabs(((float)world.x - (float)cam.x) - 0.02) > 0.5);
    world.x = DBL_MAX;
    assert(!zrc_relative(world, cam, &rel));
    world.x = NAN;
    assert(!zrc_relative(world, cam, &rel));
}

static void projection(void)
{
    zrc_mat4 p;
    assert(zrc_projection(pi / 2, 2, 0.1, &p));
    assert(fabs(p.m[0][0] - 0.5) < 1e-14);
    assert(fabs(p.m[1][1] - 1) < 1e-14);
    assert(p.m[2][3] == 0.1 && p.m[3][2] == -1);
    assert(p.m[2][2] == 0 && p.m[3][3] == 0);
    double z;
    assert(zrc_depth(0.1, -0.1, &z) && z == 1);
    assert(zrc_depth(0.1, -100, &z) && z == 0.001);
    assert(zrc_depth(0.1, -INFINITY, &z) && z == 0);
    assert(!zrc_depth(0, -1, &z));
    assert(!zrc_depth(1, NAN, &z));
    assert(!zrc_projection(0, 1, 1, &p));
    assert(!zrc_projection(1, 1, 0, &p));
    assert(!zrc_projection(pi, 1, 1, &p));
    assert(!zrc_projection(1, INFINITY, 1, &p));
}

static void motion(void)
{
    const zrc_mat3 id = {{{1,0,0}, {0,1,0}, {0,0,1}}};
    zrc_frame a = {{0,0,0}, {0,0,-2}, id, id, pi / 2, 1, 0.1}, b = a;
    zrc_vec3 origin = {0};
    zrc_motion mv;
    assert(zrc_velocity(&a, &a, origin, &mv));
    assert(mv.x == 0 && mv.y == 0 && mv.depth_delta == 0);
    b.camera_world.x = -4.0 / 1920;
    assert(zrc_velocity(&a, &b, origin, &mv));
    assert(fabs(mv.x - 2.0 / 1920) < 1e-15 && mv.y == 0);
    b.model_world = (zrc_vec3){b.camera_world.x, 1, -4};
    assert(zrc_velocity(&a, &b, origin, &mv));
    assert(mv.x == 0 && fabs(mv.y - 0.25) < 1e-15);
    assert(mv.depth == 0.025 && mv.depth_delta == -0.025);
    b = a;
    b.model_to_world = (zrc_mat3){{{0,-1,0}, {1,0,0}, {0,0,1}}};
    assert(zrc_velocity(&a, &b, (zrc_vec3){1,0,0}, &mv));
    assert(fabs(mv.x + 0.5) < 1e-15 && fabs(mv.y - 0.5) < 1e-15);
    b.model_world.z = 0;
    assert(!zrc_velocity(&a, &b, origin, &mv));
    b.camera_world.x = INFINITY;
    assert(!zrc_velocity(&a, &b, origin, &mv));
    union { zrc_frame frame; zrc_motion velocity; } u = {.frame = a};
    assert(!zrc_velocity(&a, &u.frame, origin, &u.velocity));
}

static void reflection(void)
{
    zrc_schema a = {
        .descriptors = 2, .pushes = 2, .attributes = 2,
        .descriptor = {{0, 0, ZRC_VERTEX, 16, ZRC_UNIFORM},
                       {1, 0, ZRC_FRAGMENT, 0, ZRC_TEXTURE}},
        .push = {{0, 16, ZRC_VERTEX}, {16, 4, ZRC_FRAGMENT}},
        .attribute = {{0, 0, 0, 20, ZRC_F32X3}, {1, 0, 12, 20, ZRC_F32X2}}
    }, b = a;
    assert(zrc_compatible(&a, &b));
    b.descriptor[0] = a.descriptor[1];
    assert(!zrc_compatible(&b, &b));
    b.descriptor[1] = a.descriptor[0];
    assert(zrc_compatible(&a, &b));
    b = a;
    b.descriptor[0].kind = ZRC_STORAGE;
    assert(!zrc_compatible(&a, &b));
    b = a;
    b.descriptor[0].stride = 32;
    assert(!zrc_compatible(&a, &b));
    b = a;
    b.descriptor[0].stages = 128;
    assert(!zrc_compatible(&b, &b));
    b = a;
    b.push[1].offset = 12;
    assert(!zrc_compatible(&b, &b));
    b.push[1].offset = UINT32_MAX - 3;
    assert(!zrc_compatible(&b, &b));
    b = a;
    b.attribute[1].offset = 8;
    assert(!zrc_compatible(&b, &b));
    b.attribute[1].offset = 13;
    assert(!zrc_compatible(&b, &b));
    b = a;
    b.attribute[0].stride = b.attribute[1].stride = 24;
    assert(!zrc_compatible(&a, &b));
    b.attributes = UINT32_MAX;
    assert(!zrc_compatible(&b, &a));
}

static void tiers(void)
{
    const zrc_caps profiles[] = {
        {512, 1024, false, false, false, false, false},
        {2048, 2048, false, false, false, false, true},
        {6144, 4096, false, false, true, true, true},
        {12288, 8192, true, true, true, true, true}
    };
    const uint64_t hashes[] = {
        UINT64_C(0xa3cce275a3019848), UINT64_C(0xaa8a58c2cfb52a3c),
        UINT64_C(0x40795b51274f6140), UINT64_C(0xd67935b31d0d30cc)
    };
    zrc_budget b;
    uint64_t hash;
    for (unsigned i = 0; i < 4; ++i) {
        assert(zrc_select(&profiles[i], &b));
        assert((unsigned)b.tier == i);
        assert(b.frame_mb == (256u << i));
        assert(b.shadow_px == (1024u << i));
        assert(b.probe_px == (64u << i));
        assert(b.reflection_px == (256u << i));
        assert(zrc_digest(&profiles[i], &hash));
        assert(hash == hashes[i]);
    }
    zrc_caps tiny = { .vram_mb = 32, .max_texture_dim = 256 };
    assert(zrc_select(&tiny, &b));
    assert(b.frame_mb == 32 && b.shadow_px == 256);
    tiny.vram_mb = 0;
    assert(!zrc_select(&tiny, &b));
    assert(b.frame_mb == 32);
    union { zrc_caps caps; zrc_budget budget; uint64_t digest; } u = {.caps = profiles[3]};
    assert(!zrc_select(&u.caps, &u.budget));
    assert(!zrc_digest(&u.caps, &u.digest));
}

int main(void)
{
    colors();
    lighting();
    surface();
    precision();
    projection();
    motion();
    reflection();
    tiers();
    puts("zrendercfg qualification passed");
    return 0;
}

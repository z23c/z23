/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: sky colors, probe lighting, interpolation, tone curve, replay. */
#include "zgi/zgi.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define RAD 0.01745329252f

static int failures;

#define CHECK(cond)                                                                               \
    do {                                                                                          \
        if (!(cond)) {                                                                            \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond);                              \
            ++failures;                                                                           \
        }                                                                                         \
    } while (0)

static bool near(float a, float b, float tol)
{
    return fabsf(a - b) <= tol;
}

static bool black(struct zgi_vec3 v)
{
    return v.x == 0 && v.y == 0 && v.z == 0;
}

static struct zgi_sky sky_at(float elevation_deg)
{
    struct zgi_sky sky;
    CHECK(zgi_sky_init(&sky, elevation_deg * RAD, 0));
    return sky;
}

static float luma(struct zgi_vec3 v)
{
    return 0.2126f * v.x + 0.7152f * v.y + 0.0722f * v.z;
}

static void test_sky_colors(void)
{
    struct zgi_sky noon = sky_at(58), gold = sky_at(4), dusk = sky_at(-4), night = sky_at(-15);
    struct zgi_vec3 up = {0, 1, 0}, low = {0, sinf(3 * RAD), cosf(3 * RAD)};
    struct zgi_vec3 zn = zgi_sky_eval(&noon, up), hg = zgi_sky_eval(&gold, low);
    CHECK(zn.z > zn.x * 1.4f);
    CHECK(hg.x > hg.z * 1.5f);
    CHECK(hg.x > hg.y && hg.y > hg.z);
    float ln = luma(zn), lg = luma(zgi_sky_eval(&gold, up));
    float ld = luma(zgi_sky_eval(&dusk, up)), lk = luma(zgi_sky_eval(&night, up));
    CHECK(ln > lg && lg > ld && ld > lk && lk > 0);
    /* The aerosol halo and the disk brighten the sun side. */
    struct zgi_vec3 away = {0, low.y, -low.z};
    CHECK(luma(hg) > 2 * luma(zgi_sky_eval(&gold, away)));
    CHECK(luma(zgi_sky_eval(&noon, noon.sun_dir)) > 100 * ln);
    struct zgi_vec3 sn = zgi_sun_at_eye(&noon), sg = zgi_sun_at_eye(&gold);
    CHECK(luma(sn) > luma(sg) && sg.x > sg.z * 1.5f);
    CHECK(black(zgi_sun_at_eye(&night)));
}

static void test_fog(void)
{
    struct zgi_sky noon = sky_at(58);
    struct zgi_vec3 dark = {0, 0, 0}, white = {1, 1, 1}, ahead = {0, 0, 1};
    struct zgi_vec3 same = zgi_aerial_fog(&noon, white, ahead, 0);
    CHECK(same.x == 1 && same.y == 1 && same.z == 1);
    struct zgi_vec3 near_f = zgi_aerial_fog(&noon, dark, ahead, 500);
    struct zgi_vec3 far_f = zgi_aerial_fog(&noon, dark, ahead, 20000);
    CHECK(luma(near_f) > 0 && luma(far_f) > luma(near_f));
    CHECK(far_f.z > far_f.x);
    noon.sun_irradiance = 0;
    struct zgi_vec3 dim = zgi_aerial_fog(&noon, white, ahead, 20000);
    CHECK(dim.x < 1 && dim.z < dim.x && dim.z > 0);
}

/* Nine terms approximate the cosine lobe: 1.0625 facing, 0.0625 behind. */
static void test_sh_directional(void)
{
    struct zgi_vec3 dirs[] = {{0, 1, 0}, {1, 0, 0}, {0, 0, -1}, {1, 2, 3}, {-3, 1, -2}};
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; ++i) {
        struct zgi_sh9 sh = {0};
        struct zgi_vec3 d = dirs[i], back = zgi_scale(d, -1);
        struct zgi_vec3 side = {d.y - d.z, d.z - d.x, d.x - d.y};
        CHECK(zgi_sh9_add_dir_light(&sh, d, zgi_v3(1, 2, 4)));
        struct zgi_vec3 f = zgi_sh9_eval_irradiance(&sh, d);
        CHECK(near(f.x, 1.0625f, 0.002f) && near(f.y, 2.125f, 0.004f) && near(f.z, 4.25f, 0.008f));
        CHECK(near(zgi_sh9_eval_irradiance(&sh, side).x, 0.09375f, 0.002f));
        CHECK(near(zgi_sh9_eval_irradiance(&sh, back).x, 0.0625f, 0.002f));
    }
}

static void test_sh_sky(void)
{
    struct zgi_sky noon = sky_at(58), night = sky_at(-15);
    struct zgi_sh9 day = {0}, dark = {0};
    CHECK(zgi_sh9_project_sky(&day, &noon));
    CHECK(zgi_sh9_project_sky(&dark, &night));
    struct zgi_vec3 up = {0, 1, 0}, down = {0, -1, 0};
    struct zgi_vec3 u = zgi_sh9_eval_irradiance(&day, up);
    CHECK(luma(u) > 10 && luma(u) < 2 * noon.sun_irradiance);
    CHECK(luma(u) > 4 * luma(zgi_sh9_eval_irradiance(&day, down)));
    CHECK(luma(u) > 1000 * luma(zgi_sh9_eval_irradiance(&dark, up)));
}

static float facing_x(const struct zgi_probe_grid *g, struct zgi_vec3 pos)
{
    struct zgi_sh9 sh;
    CHECK(zgi_grid_sample(g, pos, &sh));
    return zgi_sh9_eval_irradiance(&sh, zgi_v3(-1, 0, 0)).x;
}

static bool bake(struct zgi_probe_grid *g, struct zgi_vec3 emission)
{
    struct zgi_patch wall = {.pos = {-0.5f, 0, 1}, .normal = {1, 0, 0}, .area_m2 = 2};
    wall.emission = emission;
    return zgi_grid_init(g, 4, 2, 4, zgi_v3(0, 0, 0), zgi_v3(1, 1, 1)) &&
           zgi_grid_add_patch(g, &wall, zgi_v3(0, 0, 0));
}

static void test_bounce_gradient(void)
{
    static struct zgi_probe_grid g;
    CHECK(bake(&g, zgi_v3(4, 2, 1)));
    for (int x = 0; x < 3; ++x)
        CHECK(facing_x(&g, zgi_v3((float)x, 0, 1)) > facing_x(&g, zgi_v3((float)x + 1, 0, 1)));
    CHECK(facing_x(&g, zgi_v3(3, 0, 1)) > 0);
    /* Reflection alone: albedo times incident over pi equals that emission. */
    static struct zgi_probe_grid r, e;
    struct zgi_patch mirror = {.pos = {-0.5f, 0, 1}, .normal = {1, 0, 0}, .area_m2 = 2,
                               .albedo = {0.5f, 0.5f, 0.5f}};
    CHECK(zgi_grid_init(&r, 4, 2, 4, zgi_v3(0, 0, 0), zgi_v3(1, 1, 1)));
    CHECK(zgi_grid_add_patch(&r, &mirror, zgi_v3(8 * 3.14159265f, 0, 0)));
    CHECK(bake(&e, zgi_v3(4, 0, 0)));
    CHECK(near(facing_x(&r, zgi_v3(1, 0, 1)), facing_x(&e, zgi_v3(1, 0, 1)), 1e-4f));
    /* The back of a one-sided patch lights nothing. */
    mirror.normal.x = -1;
    CHECK(zgi_grid_init(&r, 4, 2, 4, zgi_v3(0, 0, 0), zgi_v3(1, 1, 1)));
    CHECK(zgi_grid_add_patch(&r, &mirror, zgi_v3(10, 10, 10)));
    CHECK(facing_x(&r, zgi_v3(1, 0, 1)) == 0);
}

static void test_trilinear(void)
{
    static struct zgi_probe_grid g;
    CHECK(bake(&g, zgi_v3(4, 2, 1)));
    struct zgi_sh9 mid;
    CHECK(zgi_grid_sample(&g, zgi_v3(0.5f, 0.5f, 0.5f), &mid));
    float sum = 0;
    for (int k = 0; k < 8; ++k)
        sum += g.probes[(k & 1) + 4 * (((k >> 1) & 1) + 2 * (k >> 2))].c[0].x;
    CHECK(near(mid.c[0].x, sum / 8, 1e-5f));
    /* Exact at probes, continuous across cells, clamped outside. */
    CHECK(zgi_grid_sample(&g, zgi_v3(2, 1, 3), &mid));
    CHECK(near(mid.c[0].x, g.probes[2 + 4 * (1 + 2 * 3)].c[0].x, 1e-6f));
    CHECK(near(facing_x(&g, zgi_v3(0.999f, 0.3f, 1.2f)),
               facing_x(&g, zgi_v3(1.001f, 0.3f, 1.2f)), 0.01f));
    CHECK(facing_x(&g, zgi_v3(-9, -9, -9)) == facing_x(&g, zgi_v3(0, 0, 0)));
    CHECK(facing_x(&g, zgi_v3(1e30f, 9, 9)) == facing_x(&g, zgi_v3(3, 1, 3)));
}

static void test_tonemap(void)
{
    float prev = -1;
    for (int i = 0; i <= 4000; ++i) {
        float x = (float)i * 0.005f, y = zgi_tonemap_aces(zgi_v3(x, x, x)).x;
        CHECK(y > prev && y >= 0 && y < 1);
        prev = y;
    }
    for (float x = 20; x < 1e38f; x *= 1.5f) {
        float y = zgi_tonemap_aces(zgi_v3(x, x, x)).y;
        CHECK(y >= prev && y < 1);
        prev = y;
    }
    struct zgi_vec3 odd = zgi_tonemap_aces(zgi_v3(-3, NAN, INFINITY));
    CHECK(odd.x == 0 && odd.y == 0 && odd.z < 1 && odd.z > 0.99f);
}

static void test_rejects(void)
{
    static struct zgi_probe_grid g;
    struct zgi_vec3 o = {0, 0, 0}, one = {1, 1, 1};
    CHECK(!zgi_grid_init(&g, 9, 4, 8, o, one) && !zgi_grid_init(&g, 8, 5, 8, o, one));
    CHECK(!zgi_grid_init(&g, 0, 1, 1, o, one) && !zgi_grid_init(&g, 1, 1, 1, o, o));
    CHECK(zgi_digest(&g) == 0 && zgi_digest(NULL) == 0);
    CHECK(zgi_grid_init(&g, 8, 4, 8, o, one));
    uint64_t empty = zgi_digest(&g);
    CHECK(!zgi_grid_add_point_light(&g, o, zgi_v3(-1, 0, 0)));
    CHECK(!zgi_grid_add_point_light(&g, zgi_v3(NAN, 0, 0), one));
    struct zgi_patch bad = {.normal = {1, 0, 0}, .albedo = {2, 0, 0}, .area_m2 = 1};
    CHECK(!zgi_grid_add_patch(&g, &bad, one) && zgi_digest(&g) == empty);
    struct zgi_sh9 sh = {0};
    CHECK(!zgi_sh9_add_dir_light(&sh, o, one));
    struct zgi_sky sky = sky_at(30);
    CHECK(black(zgi_sky_eval(&sky, o)) && black(zgi_sky_eval(NULL, one)));
    CHECK(!zgi_sky_init(&sky, NAN, 0));
}

static bool finite_v(struct zgi_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

/* Huge but finite sun and haze must not turn 0 * inf into NaN. */
static void test_extreme_sky(void)
{
    static const float mix[][2] = {{FLT_MAX, FLT_MAX}, {FLT_MAX, 0}, {0, FLT_MAX}, {FLT_MAX, 1}};
    for (size_t i = 0; i < sizeof mix / sizeof mix[0]; ++i) {
        struct zgi_sky sky = sky_at(58);
        sky.sun_irradiance = mix[i][0];
        sky.haze = mix[i][1];
        struct zgi_vec3 views[] = {sky.sun_dir, {0, 1, 0}, {1, 0, 0}, {0, -1, 0}};
        for (size_t v = 0; v < sizeof views / sizeof views[0]; ++v) {
            CHECK(finite_v(zgi_sky_eval(&sky, views[v])));
            CHECK(finite_v(zgi_aerial_fog(&sky, zgi_v3(1, 1, 1), views[v], 20000)));
        }
        CHECK(finite_v(zgi_sun_at_eye(&sky)));
        struct zgi_sh9 sh = {0};
        CHECK(zgi_sh9_project_sky(&sh, &sky));
        CHECK(finite_v(zgi_sh9_eval_irradiance(&sh, zgi_v3(0, 1, 0))));
    }
}

static void test_project_rejects(void)
{
    static const float bad_haze[] = {NAN, INFINITY, -INFINITY, -1};
    const struct zgi_sh9 zero = {0};
    struct zgi_sh9 sh = {0};
    for (size_t i = 0; i < sizeof bad_haze / sizeof bad_haze[0]; ++i) {
        struct zgi_sky sky = sky_at(30);
        sky.haze = bad_haze[i];
        CHECK(!zgi_sh9_project_sky(&sh, &sky));
    }
    struct zgi_sky sky = sky_at(30);
    sky.sun_irradiance = -1;
    CHECK(!zgi_sh9_project_sky(&sh, &sky));
    sky = sky_at(30);
    sky.eye_height_m = NAN;
    CHECK(!zgi_sh9_project_sky(&sh, &sky));
    CHECK(memcmp(&sh, &zero, sizeof sh) == 0);
}

static float tone(float x)
{
    return zgi_tonemap_aces(zgi_v3(x, x, x)).x;
}

/* Neighboring floats never go down, though they may share an output. */
static void test_tonemap_adjacent(void)
{
    CHECK(tone(0x1.00000ap0f) >= tone(0x1.000008p0f));
    static const float starts[] = {0.001f, 0.18f, 0.5f, 1.0f, 2.0f, 16.0f, 1000.0f};
    for (size_t i = 0; i < sizeof starts / sizeof starts[0]; ++i) {
        float x = starts[i], prev = tone(x);
        for (int k = 0; k < 20000; ++k) {
            x = nextafterf(x, INFINITY);
            float y = tone(x);
            CHECK(y >= prev);
            if (y < prev)
                break;
            prev = y;
        }
    }
}

static void test_digest_spacing(void)
{
    static const float bad[] = {0, -1, NAN, INFINITY, -INFINITY};
    static struct zgi_probe_grid g;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        CHECK(zgi_grid_init(&g, 2, 2, 2, zgi_v3(0, 0, 0), zgi_v3(1, 1, 1)));
        CHECK(zgi_digest(&g) != 0);
        g.spacing.x = bad[i];
        CHECK(zgi_digest(&g) == 0);
        g.spacing = zgi_v3(1, bad[i], 1);
        CHECK(zgi_digest(&g) == 0);
        g.spacing = zgi_v3(1, 1, bad[i]);
        CHECK(zgi_digest(&g) == 0);
    }
}

static uint64_t bake_digest(float lamp)
{
    static struct zgi_probe_grid g;
    struct zgi_sky sky = sky_at(4);
    struct zgi_sh9 dome = {0};
    CHECK(bake(&g, zgi_v3(4, 2, 1)));
    CHECK(zgi_sh9_project_sky(&dome, &sky) && zgi_grid_add_sh(&g, &dome));
    CHECK(zgi_grid_add_point_light(&g, zgi_v3(1.5f, 2, 1.5f), zgi_v3(lamp, 2, 1)));
    return zgi_digest(&g);
}

static void test_determinism(void)
{
    uint64_t a = bake_digest(3), b = bake_digest(3);
    CHECK(a != 0 && a == b);
    CHECK(bake_digest(3.001f) != a);
    printf("digest %016" PRIx64 "\n", a);
}

#include "cedar.h"

int main(void)
{
    cedar();
    energy();
    near_guards();
    lossless();
    benchmark();
    test_sky_colors();
    test_fog();
    test_sh_directional();
    test_sh_sky();
    test_bounce_gradient();
    test_trilinear();
    test_tonemap();
    test_rejects();
    test_extreme_sky();
    test_project_rejects();
    test_tonemap_adjacent();
    test_digest_spacing();
    test_determinism();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    return puts("ok: zgi") < 0;
}

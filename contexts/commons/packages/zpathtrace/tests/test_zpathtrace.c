/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpathtrace/zpathtrace.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zpt_camera camera = {{0,0,0}, {0,0,-1}, {0,1,0}, 45};

static void sky_and_furnace(void)
{
    struct zpt_scene s = {.sky_color = {.25f,.5f,1}, .max_bounces = 8};
    float rgb[3] = {0};
    uint32_t count = 0;
    assert(zpt_render_tile(&s, &camera, 1, 1, 0, 0, 1, 1, 8, 0, rgb, &count));
    assert(count == 8);
    for (int c = 0; c < 3; ++c)
        assert(rgb[c] / count == s.sky_color[c]);

    struct zpt_material white = {.albedo = {1,1,1}, .emission = {.125f,.125f,.125f}};
    struct zpt_sphere shell = {{0,0,0}, 2, 0};
    s = (struct zpt_scene){NULL, 0, &shell, 1, &white, 1, {0}, 8};
    memset(rgb, 0, sizeof rgb);
    count = 0;
    assert(zpt_render_tile(&s, &camera, 1, 1, 0, 0, 1, 1, 64, 17, rgb, &count));
    for (int c = 0; c < 3; ++c)
        assert(rgb[c] / count == 1);
}

static void reflection(void)
{
    struct zpt_material mat[] = {
        {.albedo = {.5f,1,.25f}, .metallic = 1}, {.emission = {2,1,4}}
    };
    struct zpt_tri faces[] = {
        {{-8,-8,-1}, {8,-8,-1}, {0,8,-1}, 0},
        {{-8,-8,1}, {8,-8,1}, {0,8,1}, 1}
    };
    struct zpt_scene s = {faces, 2, NULL, 0, mat, 2, {0}, 2};
    float rgb[3] = {0};
    uint32_t n = 0;
    assert(zpt_render_tile(&s, &camera, 1, 1, 0, 0, 1, 1, 16, 23, rgb, &n));
    assert(rgb[0] == 16 && rgb[1] == 16 && rgb[2] == 16);
    struct zpt_camera translated = camera;
    translated.origin.x = translated.look_at.x = 1e12f;
    for (int i = 0; i < 2; ++i) {
        faces[i].v0.x = 1e12f - 1e6f;
        faces[i].v1.x = 1e12f + 1e6f;
        faces[i].v2.x = 1e12f;
    }
    assert(zpt_render_tile(&s, &translated, 1, 1, 0, 0, 1, 1, 16, 23, rgb, &n));
    assert(rgb[0] == 32 && rgb[1] == 32 && rgb[2] == 32);
    s.tri_count = 1;
    s.sky_color[0] = 1;
    assert(zpt_render_tile(&s, &translated, 1, 1, 0, 0, 1, 1, 16, 23, rgb, &n));
    assert(rgb[0] == 40 && rgb[1] == 32 && rgb[2] == 32);
}

static void progressive(void)
{
    const struct zpt_material mat[] = {
        {.albedo = {.7f,.4f,.2f}, .roughness = .6f, .metallic = .5f},
        {.emission = {4,3,2}}
    };
    const struct zpt_sphere ball = {{0,0,-3}, 1, 0};
    const struct zpt_tri light = {{-3,1,-3}, {3,1,-3}, {0,1,2}, 1};
    const struct zpt_scene s = {&light, 1, &ball, 1, mat, 2, {.2f,.4f,.6f}, 4};
    float a[192] = {0}, b[192] = {0};
    uint32_t na[64] = {0}, nb[64] = {0};
    assert(zpt_render_tile(&s, &camera, 8, 8, 0, 0, 8, 8, 8, 195, a, na));
    for (int pass = 0; pass < 2; ++pass)
        for (int i = 3; i >= 0; --i)
            assert(zpt_render_tile(&s, &camera, 8, 8, 4 * (i % 2), 4 * (i / 2),
                                   4, 4, 4, 195, b, nb));
    assert(memcmp(a, b, sizeof a) == 0 && memcmp(na, nb, sizeof na) == 0);
    for (int i = 0; i < 64; ++i)
        assert(na[i] == 8);
    uint8_t rgba[256];
    assert(zpt_resolve_rgba8(a, na, 8, 8, 1, rgba, sizeof rgba));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof rgba; ++i)
        hash = (hash ^ rgba[i]) * UINT64_C(1099511628211);
    assert(hash == UINT64_C(0x9a4cf28969896180));
    printf("zpathtrace FNV-1a-64=%016" PRIx64 "\n", hash);
}

static void images(void)
{
    float rgb[] = {0,2,6, 0,0,0};
    uint32_t counts[] = {2,0};
    uint8_t out[8], ref[] = {0,188,225,255, 0,0,0,255};
    assert(zpt_resolve_rgba8(rgb, counts, 2, 1, 1, out, sizeof out));
    assert(memcmp(out, ref, sizeof out) == 0);
    double mse, psnr;
    uint8_t peak;
    assert(zpt_compare_images(ref, out, 2, 1, &mse, &psnr, &peak));
    assert(mse == 0 && psnr == 200 && peak == 0);
    out[0] = 3;
    out[7] -= 4;
    assert(zpt_compare_images(ref, out, 2, 1, &mse, &psnr, &peak));
    assert(mse == 25.0 / 8 && peak == 4);
    assert(fabs(psnr - 10 * log10(65025 / mse)) < 1e-12);
    assert(!zpt_compare_images(NULL, out, 2, 1, &mse, &psnr, &peak));
    assert(mse == 0 && psnr == 0 && peak == 0);
    assert(!zpt_resolve_rgba8(rgb, counts, 2, 1, 1, out, 7));
    assert(out[6] == 0 && out[7] == 251);
    assert(!zpt_resolve_rgba8(rgb, counts, UINT32_MAX, UINT32_MAX, 1, out, 8));
    assert(memcmp(out, (uint8_t[8]){0}, 8) == 0);
    memset(out, 255, sizeof out);
    rgb[5] = NAN;
    assert(!zpt_resolve_rgba8(rgb, counts, 2, 1, 1, out, 8));
    assert(memcmp(out, (uint8_t[8]){0}, 8) == 0);
    assert(!zpt_resolve_rgba8(rgb, counts, 2, 1, NAN, out, 8));
}

static void bad_scene(void)
{
    struct zpt_material m = {0};
    struct zpt_sphere p = {{0}, 1, 0};
    struct zpt_scene s = {.spheres = &p, .sphere_count = 1, .max_bounces = 1};
    assert(!zpt_scene_validate(&s));
    s.materials = &m;
    s.material_count = 1;
    assert(zpt_scene_validate(&s));
    m.albedo[1] = -1;
    assert(!zpt_scene_validate(&s));
    m = (struct zpt_material){.emission = {INFINITY}};
    assert(!zpt_scene_validate(&s));
    m = (struct zpt_material){.roughness = NAN};
    assert(!zpt_scene_validate(&s));
    m = (struct zpt_material){.metallic = 1.01f};
    assert(!zpt_scene_validate(&s));
    m = (struct zpt_material){0};
    p.center.z = NAN;
    assert(!zpt_scene_validate(&s));
    p.center.z = 0;
    p.radius = 0;
    assert(!zpt_scene_validate(&s));
    p.radius = 1;
    s.max_bounces = 17;
    assert(!zpt_scene_validate(&s));
    s.max_bounces = 0;
    assert(!zpt_scene_validate(&s));
}

static void bad_render(void)
{
    struct zpt_scene s = {.max_bounces = 1, .sky_color = {1,1,1}};
    struct zpt_camera c = camera;
    float a[6] = {1,1,1,1,1,1};
    uint32_t n[2] = {1,1};
    c.up = c.look_at;
    assert(!zpt_render_tile(&s, &c, 2, 1, 1, 0, 1, 1, 1, 0, a, n));
    assert(n[0] == 1 && a[0] == 1 && n[1] == 0 && a[5] == 0);
    c = camera;
    c.fov_y_deg = NAN;
    assert(!zpt_render_tile(&s, &c, 2, 1, 0, 0, 1, 1, 1, 0, a, n));
    c = camera;
    assert(!zpt_render_tile(&s, &c, 2, 1, 1, 0, UINT32_MAX, 1, 1, 0, a, n));
    assert(!zpt_render_tile(&s, &c, 2, 1, 0, 0, 1, 1, 0, 0, a, n));
    n[1] = UINT32_MAX;
    assert(!zpt_render_tile(&s, &c, 2, 1, 0, 0, 2, 1, 1, 0, a, n));
    assert(n[0] == 0 && n[1] == 0 && a[0] == 0);
    s.sky_color[0] = FLT_MAX;
    assert(!zpt_render_tile(&s, &c, 2, 1, 0, 0, 2, 1, 2, 0, a, n));
    assert(a[0] == 0 && n[0] == 0);
}

static double field(double s, void *ctx)
{
    return s < 1 ? 0 : *(double *)ctx;
}

static void media(void)
{
    const double g[] = {-0.5, 0, 0.76};
    for (int j = 0; j < 3; ++j) {
        double sum = 0;
        for (int i = 0; i < 10000; ++i)
            sum += zpt_phase_hg((i + 0.5) / 5000 - 1, g[j]);
        assert(fabs(sum * 4 * acos(-1.0) / 10000 - 1) < 0.01);
    }
    assert(zpt_phase_hg(1, 0.95) == 0);
    assert(fabs(zpt_transmittance(1.5) - exp(-1.5)) < 1e-12);
    struct zpt_fog fog = {0.75, 0, 0.8, 0.5};
    struct zpt_volume out;
    double intensity = 3;
    assert(zpt_march(&fog, 0, 0, 2, 1, 64, field, &intensity, &out));
    assert(fabs(out.transmittance - exp(-1.5)) < 1e-12);
    double lit = 3 * 0.8 * zpt_phase_hg(1, 0.5) * (exp(-0.75) - exp(-1.5));
    assert(fabs(out.radiance - lit) < 1e-12);
    fog.falloff = 0.5;
    for (int sign = -1; sign <= 1; sign += 2) {
        assert(zpt_march(&fog, 1 - sign, sign, 2, 0, 7, NULL, NULL, &out));
        assert(fabs(out.transmittance - exp(-1.5 * (1 - exp(-1)))) < 1e-12);
    }
    fog = (struct zpt_fog){1e-300, 1, 0, 0};
    assert(zpt_march(&fog, -760, 0, 1e-30, 0, 1, NULL, NULL, &out));
    assert(fabs(out.transmittance - exp(-exp(760 - 330*log(10)))) < 1e-12);
}

static void tracking(enum zpt_tracking mode)
{
    uint64_t state = UINT64_C(0x61c8864680b583eb);
    double sigma = 0.75, sum = 0;
    for (int i = 0; i < 50000; ++i) {
        struct zpt_track_result r;
        assert(zpt_track(mode, 2, 1, field, &sigma, &state, &r));
        assert(r.distance >= 1 && r.distance <= 2);
        sum += r.transmittance;
    }
    assert(fabs(sum / 50000 - exp(-sigma)) < 0.01);
}

static double constant(double s, void *ctx)
{
    (void)s;
    return *(double *)ctx;
}

static void tracking_bounds(enum zpt_tracking mode)
{
    const double extreme[] = {1e300, 1e8, DBL_MAX, INFINITY, NAN};
    double sigma = 0;
    struct zpt_track_result r = {-1, -1};
    uint64_t state = 7;
    for (size_t i = 0; i < sizeof extreme / sizeof *extreme; ++i)
        assert(!zpt_track(mode, 1, extreme[i], constant, &sigma, &state, &r));
    assert(state == 7 && r.transmittance == -1 && r.distance == -1);
    /* Within the depth limit, but more collisions than the event budget. */
    assert(!zpt_track(mode, 1, 1e5, constant, &sigma, &state, &r));
    assert(r.transmittance == -1 && r.distance == -1);
    /* A dense medium that collides early stays within budget. */
    sigma = 1e5;
    if (mode == ZPT_DELTA) {
        assert(zpt_track(mode, 1, 1e5, constant, &sigma, &state, &r));
        assert(r.transmittance == 0 && r.distance > 0 && r.distance < 1);
    }
}

static void tracking_tiny_step(void)
{
    /* The third draw is 2^-53, too small to move s by ordinary addition. */
    uint64_t state = UINT64_C(0xe4050d3dbb638246);
    double sigma = 0;
    struct zpt_track_result r;
    assert(zpt_track(ZPT_RATIO, 1, 1000, constant, &sigma, &state, &r));
    assert(r.transmittance == 1 && r.distance == 1);
}

static void environment(void)
{
    enum { w = 16, h = 8, sun = 2 * w + 9 };
    float map[w*h*3] = {0};
    double table[h*(w+1)];
    struct zpt_env env;
    assert(!zpt_env_build_cdf(&env, map, w, h, table, h*(w+1)));
    for (int i = 0; i < w*h*3; ++i)
        map[i] = i / 3 == sun ? 1024 : 1;
    assert(!zpt_env_build_cdf(&env, map, w, h, table, h*(w+1)-1));
    assert(zpt_env_build_cdf(&env, map, w, h, table, h*(w+1)));
    double pi = acos(-1.0), integral = 0;
    int hits = 0;
    for (int i = 0; i < 65536; ++i) {
        struct zpt_env_sample s;
        assert(zpt_env_sample(&env, (i % 256 + 0.5)/256, (i / 256 + 0.5)/256, &s));
        assert(s.x < w && s.y < h && s.pdf > 0);
        double theta = acos(s.direction.y);
        double phi = atan2(s.direction.z, s.direction.x);
        if (phi < 0)
            phi += 2 * pi;
        assert((unsigned)(theta * h / pi) == s.y && (unsigned)(phi * w / (2*pi)) == s.x);
        unsigned index = s.y * w + s.x;
        hits += index == sun;
        integral += map[3*index] / s.pdf;
    }
    double area = 2*pi/w * (cos(2*pi/h) - cos(3*pi/h));
    double exact = 4*pi + 1023 * area;
    assert(hits > 0.85 * 65536 && fabs(integral / 65536 / exact - 1) < 0.02);
}

static void focus(void)
{
    struct zpt_camera cam = {{0}, {0,0,1}, {0,1,0}, 90};
    struct zpt_lens lens = {0.25f, 4};
    struct zpt_ray r;
    for (int i = 0; i <= 100; ++i) {
        double u = i / 100.0, v = (i * 31 % 101) / 100.0;
        assert(zpt_lens_ray(&cam, &lens, 1, -0.25, 0.5, u, v, u, &r));
        double dx = r.direction.x / r.direction.z;
        double dy = r.direction.y / r.direction.z;
        assert(r.t == u && fabs(r.origin.z) < 1e-6);
        assert(hypot(r.origin.x + 4*dx - 1, r.origin.y + 4*dy - 2) < 1e-5);
        double spread = hypot(r.origin.x + 2*dx - 0.5, r.origin.y + 2*dy - 1);
        double radius = lens.aperture_radius * fmax(fabs(2*u-1), fabs(2*v-1));
        assert(fabs(spread - radius / 2) < 1e-5);
    }
    assert(!zpt_lens_ray(&cam, &lens, 1, 0, 0, 0, 0, NAN, &r));
}

static void shutter(void)
{
    const struct zpt_lens lens = {0, 3};
    struct zpt_sphere ball = {{0,0,-3}, 0.5f, 0};
    const struct zpt_material emitter = {.emission = {8,8,8}};
    const struct zpt_scene scene = {NULL, 0, &ball, 1, &emitter, 1, {0}, 1};
    double sum = 0;
    for (int i = 0; i < 8; ++i) {
        struct zpt_ray ray;
        double rgb[3];
        assert(zpt_lens_ray(&camera, &lens, 1, 0, 0, 0, 0, (i+0.5)/8, &ray));
        ball.center.x = 2 * ray.t - 1;
        assert(zpt_trace_ray(&scene, &ray, 511, rgb));
        sum += rgb[0];
    }
    assert(sum / 8 == 4);
}

static void golden(void)
{
    float ref[300] = {0}, live[300] = {0};
    double work[100];
    struct zpt_golden_report a, b;
    struct zpt_golden_limits limits = {2, 1, 0, 1};
    ref[0] = live[0] = FLT_MAX;
    assert(zpt_golden_diff(ref, live, 100, work, &limits, &a));
    assert(a.passed && !a.rmse && !a.log_rmse && !a.p99 && !a.max_delta);
    live[51] = 12;
    assert(zpt_golden_diff(ref, live, 100, work, &limits, &a));
    assert(!a.passed && a.p99 == 0 && a.max_delta == 12);
    assert(fabs(a.rmse - sqrt(144.0 / 300)) < 1e-12);
    assert(fabs(a.log_rmse - log1p(12 * 0.2126) / 10) < 1e-12);
    assert(zpt_golden_diff(ref, live, 100, work, &limits, &b));
    assert(!memcmp(&a, &b, sizeof a));
    limits.max_delta = 12;
    assert(zpt_golden_diff(ref, live, 99, work, &limits, &b));
    assert(!b.passed && b.p99 == 12);
    live[299] = NAN;
    assert(!zpt_golden_diff(ref, live, 100, work, &limits, &b));
    assert(!b.passed && !b.max_delta);
}

int main(void)
{
    sky_and_furnace();
    reflection();
    progressive();
    images();
    bad_scene();
    bad_render();
    media();
    tracking(ZPT_RATIO);
    tracking(ZPT_DELTA);
    tracking_bounds(ZPT_RATIO);
    tracking_bounds(ZPT_DELTA);
    tracking_tiny_step();
    environment();
    focus();
    shutter();
    golden();
    return 0;
}

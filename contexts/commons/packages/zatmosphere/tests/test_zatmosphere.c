/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zatmosphere/zatmosphere.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zatm_vec3 up = {0, 1, 0}, down = {0, -1, 0};
static const struct zatm_vec3 east = {1, 0, 0}, zero = {0}, eye = {0, 6360002, 0};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(float value)
{
    static_assert(sizeof(float) == sizeof(uint32_t));
    uint32_t bits;
    memcpy(&bits, &value, sizeof bits);
    for (int i = 0; i < 4; ++i) {
        digest ^= bits & 255u;
        digest *= UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void check_rgb(const float rgb[3], float expected)
{
    for (int k = 0; k < 3; ++k) assert(rgb[k] == expected);
}

static void sample(struct zatm_vec3 view, struct zatm_vec3 sun, float rgb[3])
{
    struct zatm_planet_cfg c;
    zatm_earth_default(&c);
    float t[3];
    assert(zatm_eval_sky(&c, eye, view, sun, 64, 32, rgb, t));
    for (int k = 0; k < 3; ++k) {
        assert(isfinite(rgb[k]) && rgb[k] >= 0);
        assert(t[k] >= 0 && t[k] <= 1);
        record(rgb[k]);
        record(t[k]);
    }
}

static void test_sky(void)
{
    float noon[3], dusk[3], horizon[3], disk[3], night[3];
    struct zatm_vec3 high = {1, 3, 0};
    sample(up, high, noon);
    assert(noon[2] > noon[1] && noon[1] > noon[0]);
    sample(east, high, horizon);
    sample(east, (struct zatm_vec3){1, 0.01f, 0}, dusk);
    assert(dusk[2] > 0 && dusk[0]/dusk[2] > 3*horizon[0]/horizon[2]);
    sample(up, up, disk);
    assert(disk[0] > 10*noon[0]);
    sample(up, down, night);
    check_rgb(night, 0);
    sample(down, down, night);
    check_rgb(night, 0);
    for (int i = -10; i <= 10; ++i)
        sample((struct zatm_vec3){1, i*0.0001f, 0}, high, horizon);
}

static void test_vacuum(void)
{
    struct zatm_planet_cfg c;
    zatm_earth_default(&c);
    assert(c.planet_radius_m == 6360000 && c.atmosphere_radius_m == 6420000);
    struct zatm_vec3 space = {0, 6500000, 0};
    float rgb[3], t[3];
    assert(zatm_eval_sky(&c, space, up, east, 1, 1, rgb, t));
    check_rgb(rgb, 0);
    check_rgb(t, 1);
    c.mie_coeff = 0;
    for (int k = 0; k < 3; ++k) c.rayleigh_coeff[k] = 0;
    assert(zatm_eval_sky(&c, eye, up, up, 1, 64, rgb, t));
    check_rgb(rgb, c.sun_intensity);
    check_rgb(t, 1);
    assert(zatm_eval_sky(&c, eye, down, down, 64, 1, rgb, t));
    check_rgb(rgb, 0);
}

static void reject(const struct zatm_planet_cfg *c, struct zatm_vec3 view,
                   struct zatm_vec3 sun, uint32_t n, uint32_t m)
{
    float rgb[3] = {1, 2, 3}, t[3] = {4, 5, 6};
    assert(!zatm_eval_sky(c, eye, view, sun, n, m, rgb, t));
    check_rgb(rgb, 0);
    check_rgb(t, 0);
}

static void test_invalid(void)
{
    struct zatm_planet_cfg c;
    zatm_earth_default(&c);
    reject(NULL, up, up, 1, 1);
    reject(&c, up, zero, 1, 1);
    reject(&c, zero, up, 1, 1);
    reject(&c, up, (struct zatm_vec3){NAN, 0, 0}, 1, 1);
    reject(&c, up, up, 0, 1);
    reject(&c, up, up, 65, 1);
    reject(&c, up, up, 1, 0);
    reject(&c, up, up, 1, 65);
    c.mie_g = 1;
    reject(&c, up, up, 1, 1);
    c.mie_g = -1;
    reject(&c, up, up, 1, 1);
    c.mie_g = 0;
    c.atmosphere_radius_m = c.planet_radius_m;
    reject(&c, up, up, 1, 1);
    zatm_earth_default(&c);
    c.rayleigh_coeff[2] = NAN;
    reject(&c, up, up, 1, 1);
    float t[3] = {1, 2, 3};
    assert(!zatm_eval_sky(&c, eye, up, up, 1, 1, NULL, t));
    check_rgb(t, 0);
}

static void test_fog(void)
{
    struct zatm_fog_cfg f = {0.01f, 0.02f, 10, {0, 0.5f, 1}, 1};
    struct zatm_vec3 a = {0, 30, 0}, b = {60, 30, 80};
    float scene[3] = {1, 0.25f, 0}, out[3];
    assert(zatm_apply_height_fog(&f, a, a, scene, out));
    assert(memcmp(scene, out, sizeof out) == 0);
    assert(zatm_apply_height_fog(&f, a, b, scene, out));
    double t = exp(-f.density*exp(-20.0*f.height_falloff)*100);
    for (int k = 0; k < 3; ++k) {
        assert(fabs(out[k] - (scene[k]*t + f.inscatter_color[k]*(1-t))) < 1e-7);
        record(out[k]);
    }
    b = (struct zatm_vec3){0, 130, 0};
    assert(zatm_apply_height_fog(&f, a, b, scene, out));
    double integral = (exp(-20.0*f.height_falloff) - exp(-120.0*f.height_falloff))
                    / f.height_falloff;
    assert(fabs(out[0] - exp(-f.density*integral)) < 1e-7);
    f.height_falloff = 0;
    assert(zatm_apply_height_fog(&f, b, a, scene, out));
    assert(fabs(out[0] - exp(-100.0*f.density)) < 1e-7);
    f.max_opacity = 0.25f;
    assert(zatm_apply_height_fog(&f, a, b, scene, scene));
    assert(scene[0] == 0.75f);
    f.density = NAN;
    assert(!zatm_apply_height_fog(&f, a, b, scene, out));
    check_rgb(out, 0);
}

static void test_cloud(void)
{
    struct zatm_cloud_cfg c = {1000, 2000, 1, 0.002f, 0, 0, 42};
    float t, s, again, light;
    assert(zatm_sample_cloud_layer(&c, zero, down, &t, &s));
    assert(t == 1 && s == 0);
    assert(zatm_sample_cloud_layer(&c, zero, up, &t, &s));
    assert(t > 0 && t < 1 && s > 0 && s <= 1);
    record(t);
    record(s);
    assert(zatm_sample_cloud_layer(&c, zero, up, &again, &light));
    assert(t == again && s == light);
    c.wind_offset_x = 300;
    assert(zatm_sample_cloud_layer(&c, zero, up, &again, &light));
    assert(again != t);
    c.coverage = 0;
    assert(zatm_sample_cloud_layer(&c, zero, up, &t, &s));
    assert(t == 1 && s == 0);
    assert(!zatm_sample_cloud_layer(&c, zero, zero, &t, &s));
    assert(t == 0 && s == 0);
    c.top_alt_m = NAN;
    t = s = 1;
    assert(!zatm_sample_cloud_layer(&c, zero, up, &t, &s));
    assert(t == 0 && s == 0);
}

static void test_horizontal_cloud(void)
{
    struct zatm_cloud_cfg c = {0, 2, 0.1f, 1, 0, 0, 0};
    struct zatm_vec3 forward = {0, 0, 1};
    float t, s;
    assert(zatm_sample_cloud_layer(&c, up, forward, &t, &s));
    assert(t == 1 && s == 0);
    c.coverage = 1;
    assert(zatm_sample_cloud_layer(&c, up, forward, &t, &s));
    assert(t == 0 && s == 0);
}

int main(void)
{
    test_sky();
    test_vacuum();
    test_invalid();
    test_fog();
    test_cloud();
    test_horizontal_cloud();
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}

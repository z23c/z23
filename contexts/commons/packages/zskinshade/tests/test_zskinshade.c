/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinshade/zskinshade.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>

#define PI 3.14159265358979323846

static uint64_t digest = UINT64_C(14695981039346656037);

static void hash_scalar(double x)
{
    uint64_t quantized = (uint64_t)llround(x * 100000.0);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (quantized & UINT64_C(255))) * UINT64_C(1099511628211);
        quantized >>= 8;
    }
}

static void hash_rgb(zrc_vec3 rgb)
{
    hash_scalar(rgb.x);
    hash_scalar(rgb.y);
    hash_scalar(rgb.z);
}

static bool near(double a, double b, double tolerance)
{
    return fabs(a - b) <= tolerance;
}

static bool rgb_near(zrc_vec3 a, zrc_vec3 b, double tolerance)
{
    return near(a.x, b.x, tolerance) && near(a.y, b.y, tolerance) &&
           near(a.z, b.z, tolerance);
}

static bool bounded(zrc_vec3 a, double upper)
{
    return a.x >= 0 && a.x <= upper && a.y >= 0 && a.y <= upper &&
           a.z >= 0 && a.z <= upper;
}

static zrc_vec3 add(zrc_vec3 a, zrc_vec3 b)
{
    return (zrc_vec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static zrc_vec3 mul(zrc_vec3 a, double s)
{
    return (zrc_vec3){a.x * s, a.y * s, a.z * s};
}

static zrc_vec3 normal(void)
{
    return (zrc_vec3){0, 0, 1};
}

static void test_profile(const zss_profile *profile)
{
    const zrc_vec3 white = {1, 1, 1};
    zrc_vec3 mass = {0}, enclosed = {0};
    double dr = 12 * profile->mfp_m.x / 8192;
    for (int i = 0; i < 8192; ++i) {
        double r = (i + 0.5) * dr;
        zrc_vec3 density;
        assert(zss_profile_density(profile, r, &density) == ZCONTRACT_OK);
        mass = add(mass, mul(density, 2 * PI * r * dr));
    }
    assert(rgb_near(mass, white, 1e-5));
    assert(zss_profile_enclosed(profile, DBL_MAX, &enclosed) == ZCONTRACT_OK);
    assert(rgb_near(enclosed, white, 1e-15));
    assert(zss_profile_enclosed(profile, 0, &enclosed) == ZCONTRACT_OK);
    assert(rgb_near(enclosed, (zrc_vec3){0}, 0));
}

static void test_kernel(const zss_profile *profile, int count, double radius)
{
    zss_tap taps[11];
    zrc_vec3 sum = {0};
    assert(zss_kernel(profile, radius, count, taps, 11) == ZCONTRACT_OK);
    for (int i = 0; i < count; ++i) {
        assert(bounded(taps[i].weight, 1));
        assert(rgb_near(taps[i].weight, taps[count - 1 - i].weight, 0));
        assert(taps[i].offset_m == -taps[count - 1 - i].offset_m);
        sum = add(sum, taps[i].weight);
        if (i > 0)
            assert(taps[i - 1].offset_m <= taps[i].offset_m);
        hash_rgb(taps[i].weight);
    }
    assert(rgb_near(sum, (zrc_vec3){1, 1, 1}, 1e-5));
}

static void test_lut(const zss_profile *profile)
{
    enum { width = 64, height = 32, count = width * height };
    static zrc_vec3 texels[count];
    zss_lut_desc desc = {width, height, 400, 0};
    zrc_vec3 rim, flat, intermediate;
    assert(zss_lut_bake(profile, &desc, texels, count) == ZCONTRACT_OK);
    assert(zss_lut_eval(&desc, texels, count, 0, 350, &rim) == ZCONTRACT_OK);
    assert(rim.x > rim.y && rim.y > rim.z && rim.z > 0);
    assert(zss_lut_eval(&desc, texels, count, -0.5, 0, &flat) == ZCONTRACT_OK);
    assert(rgb_near(flat, (zrc_vec3){0}, 0));
    assert(zss_lut_eval(&desc, texels, count, 0, desc.max_curvature * 1.5 / 31,
                        &intermediate) == ZCONTRACT_OK);
    zrc_vec3 expected = mul(add(add(texels[width + 31], texels[width + 32]),
                                add(texels[2 * width + 31], texels[2 * width + 32])), 0.25);
    assert(rgb_near(intermediate, expected, 1e-15));
    hash_rgb(rim);
    hash_rgb(intermediate);
    desc.penumbra = 0.2;
    assert(zss_lut_bake(profile, &desc, texels, count) == ZCONTRACT_OK);
    assert(zss_lut_eval(&desc, texels, count, -0.1, 0, &flat) == ZCONTRACT_OK);
    assert(flat.x > 0 && flat.x == flat.y && flat.y == flat.z);
    hash_rgb(flat);
    desc.width = desc.height = 1;
    assert(zss_lut_bake(profile, &desc, texels, 1) == ZCONTRACT_OK);
    assert(zss_lut_eval(&desc, texels, 1, -1, desc.max_curvature, &flat) == ZCONTRACT_OK);
    assert(rgb_near(flat, (zrc_vec3){0.25, 0.25, 0.25}, 0));
}

static void test_transmission(const zss_skin *skin)
{
    zss_geometry g = {.normal = normal(), .view = normal(), .light = {0, 0, -1}};
    const double thickness[] = {0.002, 0.008, 0.030};
    zrc_vec3 previous = {1, 1, 1};
    for (int i = 0; i < 3; ++i) {
        g.thickness_m = thickness[i];
        zss_direct r;
        assert(zss_eval_direct(skin, &g, &r) == ZCONTRACT_OK);
        assert(r.transmitted.x > r.transmitted.y && r.transmitted.y > r.transmitted.z);
        assert(previous.x > r.transmitted.x && previous.y > r.transmitted.y &&
               previous.z > r.transmitted.z && r.transmitted.z > 0);
        assert(r.specular == 0 && rgb_near(r.diffuse, (zrc_vec3){0}, 0));
        previous = r.transmitted;
        hash_rgb(previous);
    }
    zrc_vec3 beer;
    assert(zss_transmittance(&skin->profile, 0.002, &beer) == ZCONTRACT_OK);
    assert(near(beer.x, exp(-0.002 / skin->profile.mfp_m.x), 1e-15));
    assert(zss_transmittance(&skin->profile, DBL_MAX, &beer) == ZCONTRACT_OK);
    assert(rgb_near(beer, (zrc_vec3){0}, 0));
}

static void test_shadow_onset(zss_skin skin)
{
    skin.profile.mfp_m = (zrc_vec3){0.0036, 0.0016, 0.0008};
    zss_geometry g = {.normal = normal(), .view = normal(), .curvature = 1,
                      .light = {0.9998253668357764, 0, -0.018687852517209266}};
    zss_direct r;
    assert(zss_eval_direct(&skin, &g, &r) == ZCONTRACT_OK);
    assert(bounded(r.diffuse, 1));
    g.curvature = 350;
    g.light = (zrc_vec3){1, 0, 0};
    assert(zss_eval_direct(&skin, &g, &r) == ZCONTRACT_OK);
    assert(r.diffuse.x > r.diffuse.y && r.diffuse.y > r.diffuse.z && r.diffuse.z > 0);
}

static void test_pigment(void)
{
    const zss_geometry g = {.normal = normal(), .view = normal(), .light = normal()};
    double previous = 1, spec = 0;
    for (int i = 0; i < 18; ++i) {
        zss_skin skin;
        zss_direct r;
        assert(zss_skin_init(0.05 + 0.05 * i, 0.35, 0.5, &skin) == ZCONTRACT_OK);
        assert(zss_eval_direct(&skin, &g, &r) == ZCONTRACT_OK);
        double lum = 0.2126 * r.diffuse.x + 0.7152 * r.diffuse.y + 0.0722 * r.diffuse.z;
        assert(lum < previous);
        if (i == 0)
            spec = r.specular;
        assert(r.specular == spec);
        previous = lum;
        hash_rgb(r.diffuse);
    }
    double f0, grazing, edge;
    assert(zss_fresnel(1, &f0) == ZCONTRACT_OK && near(f0, 1.0 / 36.0, 1e-8));
    assert(zss_fresnel(0.01, &grazing) == ZCONTRACT_OK && grazing > 0.9);
    assert(zss_fresnel(0, &edge) == ZCONTRACT_OK && edge == 1);
}

static double ggx_density(double mu, double alpha)
{
    double d = mu * mu * alpha * alpha + (1 - mu) * (1 + mu);
    return alpha * alpha / (PI * d * d);
}

static double direct_specular_sample(const zss_skin *skin, zss_geometry g,
                                     zrc_vec3 h, double a, double b)
{
    double vh = g.view.x * h.x + g.view.z * h.z;
    g.light = (zrc_vec3){2 * vh * h.x - g.view.x, 2 * vh * h.y,
                         2 * vh * h.z - g.view.z};
    if (vh <= 0 || g.light.z <= 0)
        return 0;
    zss_direct r;
    assert(zss_eval_direct(skin, &g, &r) == ZCONTRACT_OK);
    assert(isfinite(r.specular) && r.specular >= 0);
    assert(bounded(r.diffuse, 1) && rgb_near(r.transmitted, (zrc_vec3){0}, 0));
    double w = 0.35 + 0.50 * skin->oiliness;
    double density = w * ggx_density(h.z, a) + (1 - w) * ggx_density(h.z, b);
    return r.specular * 4 * vh / (h.z * density);
}

static zrc_vec3 integrate_direct(const zss_skin *skin, double nv)
{
    enum { radial = 128, angular = 128 };
    zss_geometry g = {.normal = normal(), .view = {sqrt(1 - nv * nv), 0, nv}};
    double roughness[] = {skin->oil_roughness, skin->pore_roughness};
    double a = roughness[0] * roughness[0], b = roughness[1] * roughness[1];
    double w[] = {0.35 + 0.50 * skin->oiliness, 0};
    w[1] = 1 - w[0];
    double spec = 0;
    zrc_vec3 body = {0};
    for (int j = 0; j < radial; ++j) {
        double t = (j + 0.5) / radial;
        g.light = (zrc_vec3){sqrt(1 - t), 0, sqrt(t)};
        zss_direct r;
        assert(zss_eval_direct(skin, &g, &r) == ZCONTRACT_OK);
        body = add(body, mul(r.diffuse, PI / g.light.z));
        for (int lobe = 0; lobe < 2; ++lobe) {
            double slope = roughness[lobe] * roughness[lobe] * sqrt(t / (1 - t));
            double hz = 1 / hypot(1, slope);
            for (int i = 0; i < angular; ++i) {
                double phi = 2 * PI * (i + 0.5) / angular;
                zrc_vec3 h = {hz * slope * cos(phi), hz * slope * sin(phi), hz};
                spec += w[lobe] * direct_specular_sample(skin, g, h, a, b);
            }
        }
    }
    spec /= radial * angular;
    return add(mul(body, 1.0 / radial), (zrc_vec3){spec, spec, spec});
}

static void test_direct_furnace(zss_preset preset)
{
    zss_skin skin;
    assert(zss_skin_preset(preset, &skin) == ZCONTRACT_OK);
    const double roughness[] = {0.2, 0.35, 0.5, 0.65, 0.8};
    const double views[] = {0.07, 0.40, 0.75, 1};
    for (size_t i = 0; i < sizeof(roughness) / sizeof(*roughness); ++i) {
        skin.oil_roughness = roughness[i];
        for (size_t j = 0; j < sizeof(views) / sizeof(*views); ++j) {
            zss_energy audit;
            zrc_vec3 measured = integrate_direct(&skin, views[j]);
            assert(bounded(measured, 1));
            assert(zss_audit_energy(&skin, views[j], 0, 128, &audit) == ZCONTRACT_OK);
            if (!rgb_near(measured, audit.reflected, 0.018))
                fprintf(stderr, "roughness %.2f view %.2f direct %.6f audit %.6f\n",
                        roughness[i], views[j], measured.x, audit.reflected.x);
            assert(rgb_near(measured, audit.reflected, 0.018));
        }
    }
}

static void test_audit(void)
{
    const double roughness[] = {0.01, 0.2, 0.35, 0.5, 0.65, 0.8, 1};
    const double views[] = {1e-5, 0.015, 0.08, 0.35, 0.7, 1};
    for (int preset = 0; preset < ZSS_PRESET_COUNT; ++preset) {
        zss_skin skin;
        assert(zss_skin_preset((zss_preset)preset, &skin) == ZCONTRACT_OK);
        for (size_t i = 0; i < sizeof(roughness) / sizeof(*roughness); ++i) {
            skin.oil_roughness = roughness[i];
            skin.pore_roughness = roughness[sizeof(roughness) / sizeof(*roughness) - 1 - i];
            for (size_t j = 0; j < sizeof(views) / sizeof(*views); ++j) {
                zss_energy a;
                assert(zss_audit_energy(&skin, views[j], 0, 64, &a) == ZCONTRACT_OK);
                assert(bounded(a.reflected, 1) && bounded(a.transmitted, 1));
                assert(bounded(a.total, 1) && bounded(a.total, a.bound + 1e-12));
                hash_rgb(a.total);
            }
        }
    }
    test_direct_furnace(ZSS_FAIR);
    test_direct_furnace(ZSS_DEEP);
}

static void test_bad_storage(const zss_skin *skin)
{
    const zrc_vec3 sentinel = {-1, -2, -3};
    zrc_vec3 texels[] = {sentinel, sentinel, sentinel, sentinel};
    zrc_vec3 out = sentinel;
    zss_tap taps[] = {{42, sentinel}, {42, sentinel}};
    zss_lut_desc valid = {2, 2, 400, 0};
    const zss_lut_desc invalid[] = {{0, 2, 400, 0}, {2, -1, 400, 0}, {2, 2, -1, 0},
                                    {2, 2, INFINITY, 0}, {2, 2, 400, NAN}};
    assert(zss_lut_bake(NULL, &valid, texels, 4) == ZCONTRACT_INVALID_ARG);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
        assert(zss_lut_bake(&skin->profile, &invalid[i], texels, 4) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_lut_bake(&skin->profile, &valid, texels, 3) == ZCONTRACT_CAPACITY);
    zss_lut_desc huge = {INT_MAX, INT_MAX, 1, 0};
    assert(zss_lut_bake(&skin->profile, &huge, texels, SIZE_MAX) == ZCONTRACT_CAPACITY);
    assert(zss_lut_eval(&valid, texels, 4, NAN, 200, &out) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_lut_eval(&valid, texels, 4, 1, -1, &out) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_lut_eval(&valid, texels, 4, 1, 401, &out) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_lut_eval(&valid, texels, 4, 1, 1, &out) == ZCONTRACT_CORRUPT);
    assert(zss_kernel(&skin->profile, 0.01, 0, taps, 2) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_kernel(&skin->profile, INFINITY, 2, taps, 2) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_kernel(&skin->profile, 0.01, 3, taps, 2) == ZCONTRACT_CAPACITY);
    for (int i = 0; i < 4; ++i)
        assert(rgb_near(texels[i], sentinel, 0));
    for (int i = 0; i < 2; ++i)
        assert(taps[i].offset_m == 42 && rgb_near(taps[i].weight, sentinel, 0));
    assert(rgb_near(out, sentinel, 0));
}

static void test_bad_shading(const zss_skin *skin)
{
    const zss_geometry initial = {.normal = normal(), .view = normal(), .light = normal()};
    const zss_direct sentinel = {.diffuse = {-1, -2, -3}, .transmitted = {-4, -5, -6}, .specular = -7};
    zss_direct out = sentinel;
    const zss_geometry bad[] = {
        {.view = normal(), .light = normal()},
        {.normal = normal(), .view = normal(), .light = {0, 0, 2}},
        {.normal = normal(), .view = {NAN, 0, 1}, .light = normal()},
        {.normal = normal(), .view = normal(), .light = normal(), .thickness_m = -0.1},
        {.normal = normal(), .view = normal(), .light = normal(), .curvature = -1},
        {.normal = normal(), .view = normal(), .light = normal(), .curvature = ZSS_MAX_CURVATURE + 1},
        {.normal = normal(), .view = normal(), .light = normal(), .penumbra = INFINITY}
    };
    assert(zss_eval_direct(skin, NULL, &out) == ZCONTRACT_INVALID_ARG);
    assert(zss_eval_direct(NULL, &initial, &out) == ZCONTRACT_INVALID_ARG);
    assert(zss_eval_direct(skin, &initial, NULL) == ZCONTRACT_INVALID_ARG);
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
        assert(zss_eval_direct(skin, &bad[i], &out) == ZCONTRACT_OUT_OF_RANGE);
    zss_skin copy = *skin;
    assert(zss_skin_init(NAN, 0, 0, &copy) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_skin_init(0, 1.01, 0, &copy) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_skin_preset(ZSS_PRESET_COUNT, &copy) == ZCONTRACT_OUT_OF_RANGE);
    assert(copy.melanin == skin->melanin && copy.hemoglobin == skin->hemoglobin);
    copy.oil_roughness = 1.01;
    assert(zss_eval_direct(&copy, &initial, &out) == ZCONTRACT_OUT_OF_RANGE);
    copy = *skin;
    copy.profile.mfp_m.x = -0.001;
    zrc_vec3 beer = {-1, -2, -3};
    assert(zss_transmittance(&copy.profile, 0, &beer) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_transmittance(&skin->profile, -0.1, &beer) == ZCONTRACT_OUT_OF_RANGE);
    assert(zss_transmittance(&skin->profile, INFINITY, &beer) == ZCONTRACT_OUT_OF_RANGE);
    assert(rgb_near(beer, sentinel.diffuse, 0));
    assert(zss_eval_direct(&copy, &initial, &out) == ZCONTRACT_OUT_OF_RANGE);
    assert(rgb_near(out.diffuse, sentinel.diffuse, 0) &&
           rgb_near(out.transmitted, sentinel.transmitted, 0) && out.specular == sentinel.specular);
}

int main(void)
{
    zss_skin skin;
    assert(zss_skin_preset(ZSS_FAIR, &skin) == ZCONTRACT_OK);
    test_profile(&skin.profile);
    test_kernel(&skin.profile, 11, 0.012);
    test_kernel(&skin.profile, 10, 0.012);
    test_kernel(&skin.profile, 1, 0.012);
    test_kernel(&skin.profile, 2, DBL_MAX);
    test_lut(&skin.profile);
    test_transmission(&skin);
    test_shadow_onset(skin);
    test_pigment();
    test_audit();
    test_bad_storage(&skin);
    test_bad_shading(&skin);
    printf("%016" PRIx64 "\n", digest);
    return digest != UINT64_C(0xa0435e0f1907410c);
}

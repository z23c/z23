/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmaterial/zmaterial.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool near_value(float actual, float expected)
{
    float tolerance = 0.0002f * (fabsf(expected) + 1.0f);
    return fabsf(actual - expected) <= tolerance;
}

static bool rgb_is(const float rgb[3], float red, float green, float blue)
{
    return rgb[0] == red && rgb[1] == green && rgb[2] == blue;
}

static void test_presets(void)
{
    for (int i = 0; i < ZMAT_PRESET_COUNT; ++i) {
        zmat_pbr material;
        assert(zmat_pbr_preset((zmat_preset)i, &material));
        assert(zmat_pbr_validate(&material));
    }
    zmat_pbr steel;
    zmat_pbr gold;
    zmat_pbr water;
    assert(zmat_pbr_preset(ZMAT_PRESET_STEEL, &steel));
    assert(zmat_pbr_preset(ZMAT_PRESET_GOLD, &gold));
    assert(zmat_pbr_preset(ZMAT_PRESET_WATER, &water));
    assert(steel.metallic == 1.0f);
    assert(gold.base_color[0] > gold.base_color[1]);
    assert(gold.base_color[1] > gold.base_color[2]);
    assert(water.metallic == 0.0f);
    assert(near_value(0.16f * water.reflectance * water.reflectance, 0.02f));
    assert(steel.roughness > gold.roughness);
}

static void test_preset_rejection(void)
{
    zmat_pbr material;
    memset(&material, 0x5a, sizeof material);
    assert(!zmat_pbr_preset((zmat_preset)-1, &material));
    assert(rgb_is(material.base_color, 0.0f, 0.0f, 0.0f));
    assert(material.base_color[3] == 0.0f);
    assert(!zmat_pbr_preset(ZMAT_PRESET_COUNT, &material));
    assert(!zmat_pbr_preset(ZMAT_PRESET_STEEL, NULL));
    assert(!zmat_pbr_validate(NULL));
}

static void test_validation(void)
{
    zmat_pbr base;
    zmat_pbr bad;
    assert(zmat_pbr_preset(ZMAT_PRESET_CONCRETE, &base));
    bad = base;
    bad.base_color[2] = NAN;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.base_color[3] = 1.01f;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.metallic = -0.01f;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.roughness = INFINITY;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.reflectance = -0.1f;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.emissive[1] = 2.0f;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.normal_scale = -1.0f;
    assert(!zmat_pbr_validate(&bad));
    bad = base;
    bad.ao_strength = NAN;
    assert(!zmat_pbr_validate(&bad));
}

static void test_brdf_reference(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_WOOD, &material));
    material.base_color[0] = 0.8f;
    material.base_color[1] = 0.4f;
    material.base_color[2] = 0.2f;
    material.roughness = 0.5f;
    const float direction[3] = {0.0f, 0.0f, 1.0f};
    const float white[3] = {1.0f, 1.0f, 1.0f};
    float rgb[3];
    assert(zmat_eval_pbr_direct(&material, direction, direction, direction,
                                white, 1.0f, rgb));
    const float pi = 3.14159265358979323846f;
    float specular = 4.0f / pi * 0.04f;
    for (size_t i = 0; i < 3; ++i) {
        float diffuse = 0.96f * material.base_color[i] / pi;
        assert(near_value(rgb[i], diffuse + specular));
    }
    material.metallic = 1.0f;
    assert(zmat_eval_pbr_direct(&material, direction, direction, direction,
                                white, 1.0f, rgb));
    for (size_t i = 0; i < 3; ++i)
        assert(near_value(rgb[i], 4.0f / pi * material.base_color[i]));
}

static void test_brdf_angles_and_clamp(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_STEEL, &material));
    const float normal[3] = {0.0f, 0.0f, 1.0f};
    const float view[3] = {0.0f, 0.0f, 1.0f};
    const float light[3] = {0.70710678118f, 0.0f, 0.70710678118f};
    const float white[3] = {1.0f, 1.0f, 1.0f};
    float angled[3];
    float mirror[3];
    float clamped[3];
    assert(zmat_eval_pbr_direct(&material, normal, light, view, white, 2.0f, angled));
    assert(angled[0] > 0.0f);
    material.roughness = 0.0f;
    assert(zmat_eval_pbr_direct(&material, normal, view, view, white, 1.0f, mirror));
    material.roughness = 0.01f;
    assert(zmat_eval_pbr_direct(&material, normal, view, view, white, 1.0f, clamped));
    for (size_t i = 0; i < 3; ++i)
        assert(near_value(mirror[i], clamped[i]));
}

static void test_rotated_zero_roughness_peak(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_STEEL, &material));
    material.roughness = 0.0f;
    const float axis[3] = {0.0f, 0.0f, 1.0f};
    const float white[3] = {1.0f, 1.0f, 1.0f};
    float axis_rgb[3];
    assert(zmat_eval_pbr_direct(&material, axis, axis, axis, white, 1.0f,
                                axis_rgb));
    /* normalize(1,2,3) and the float32 cancellation case normalize(3,6,7). */
    const float raw[2][3] = {{1.0f, 2.0f, 3.0f}, {3.0f, 6.0f, 7.0f}};
    for (size_t sample = 0; sample < 2; ++sample) {
        float rotated[3];
        float length = sqrtf(raw[sample][0] * raw[sample][0] +
                             raw[sample][1] * raw[sample][1] +
                             raw[sample][2] * raw[sample][2]);
        for (size_t i = 0; i < 3; ++i)
            rotated[i] = raw[sample][i] / length;
        float rotated_rgb[3];
        assert(zmat_eval_pbr_direct(&material, rotated, rotated, rotated, white,
                                    1.0f, rotated_rgb));
        for (size_t i = 0; i < 3; ++i) {
            float scale = fabsf(axis_rgb[i]);
            if (scale < 1.0f)
                scale = 1.0f;
            assert(fabsf(rotated_rgb[i] - axis_rgb[i]) <= 0.01f * scale);
        }
    }
}

static void test_brdf_emissive_and_backface(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_RUBBER, &material));
    material.emissive[0] = 0.1f;
    material.emissive[1] = 0.2f;
    material.emissive[2] = 0.3f;
    const float normal[3] = {0.0f, 0.0f, 1.0f};
    const float back[3] = {0.0f, 0.0f, -1.0f};
    const float white[3] = {1.0f, 1.0f, 1.0f};
    float rgb[3];
    assert(zmat_eval_pbr_direct(&material, normal, back, normal, white, 1.0f, rgb));
    assert(rgb_is(rgb, 0.1f, 0.2f, 0.3f));
    assert(zmat_eval_pbr_direct(&material, normal, normal, normal, white, 0.0f, rgb));
    assert(rgb_is(rgb, 0.1f, 0.2f, 0.3f));
}

static void test_grazing_half_vector(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_RUBBER, &material));
    material.emissive[0] = 0.1f;
    material.emissive[1] = 0.2f;
    material.emissive[2] = 0.3f;
    const float normal[3] = {0.0f, 0.0f, 1.0f};
    const float lights[][3] = {
        {1.0f, 0.0f, 1.0e-11f},
        {1.0f, 0.0f, 1.0e-21f},
    };
    const float views[][3] = {
        {-1.0f, 0.0f, 1.0e-11f},
        {-1.0f, 0.0f, 1.0e-21f},
    };
    const float white[3] = {1.0f, 1.0f, 1.0f};
    float rgb[3];
    for (size_t case_i = 0; case_i < 2; ++case_i) {
        assert(zmat_eval_pbr_direct(&material, normal, lights[case_i], views[case_i],
                                    white, 1.0f, rgb));
        for (size_t i = 0; i < 3; ++i) {
            assert(isfinite(rgb[i]));
            assert(rgb[i] > material.emissive[i] + 1e-3f);
        }
    }
}

/* D*V overflows float at the roughness floor before * n·l; the product must
   stay in double until the output store. */
static void test_symmetric_grazing_roughness_floor(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_RUBBER, &material));
    material.roughness = 0.01f;
    const float normal[3] = {0.0f, 0.0f, 1.0f};
    const float light[3] = {1.0f, 0.0f, 1.0e-30f};
    const float view[3] = {-1.0f, 0.0f, 1.0e-30f};
    const float white[3] = {1.0f, 1.0f, 1.0f};
    float rgb[3] = {INFINITY, INFINITY, INFINITY};
    assert(zmat_eval_pbr_direct(&material, normal, light, view, white, 1.0f, rgb));
    for (size_t i = 0; i < 3; ++i) {
        assert(isfinite(rgb[i]));
        assert(rgb[i] > 0.0f);
    }
}

static void test_brdf_rejection(void)
{
    zmat_pbr material;
    assert(zmat_pbr_preset(ZMAT_PRESET_STEEL, &material));
    const float normal[3] = {0.0f, 0.0f, 1.0f};
    const float bad_normal[3] = {0.0f, 0.0f, 2.0f};
    const float white[3] = {1.0f, 1.0f, 1.0f};
    const float negative[3] = {-1.0f, 1.0f, 1.0f};
    float rgb[3] = {9.0f, 9.0f, 9.0f};
    assert(!zmat_eval_pbr_direct(NULL, normal, normal, normal, white, 1.0f, rgb));
    assert(rgb_is(rgb, 0.0f, 0.0f, 0.0f));
    assert(!zmat_eval_pbr_direct(&material, bad_normal, normal, normal,
                                 white, 1.0f, rgb));
    assert(!zmat_eval_pbr_direct(&material, normal, normal, normal,
                                 negative, 1.0f, rgb));
    assert(!zmat_eval_pbr_direct(&material, normal, normal, normal,
                                 white, NAN, rgb));
    assert(!zmat_eval_pbr_direct(&material, normal, normal, normal,
                                 white, -1.0f, rgb));
    assert(!zmat_eval_pbr_direct(&material, normal, normal, normal,
                                 white, 1.0f, NULL));
}

#include "textures.inc"
#include "render.inc"
/* Balance uniform light directions with GGX half-vector samples. Either
 * grid alone can miss most of the other lobe at roughness 0.04. */
static double furnace_sample(const zmat_surface *s, const double v[3],
                             const double l[3], double alpha)
{
    if (l[2] <= 0)
        return 0;
    double rgb[3];
    assert(zmat_bsdf_eval(s,v,l,rgb));
    assert(rgb[0] >= 0 && rgb[0] == rgb[1] && rgb[1] == rgb[2]);
    double len = hypot(hypot(v[0]+l[0],l[1]),v[2]+l[2]);
    double hz = (v[2]+l[2])/len;
    double q = 1+(alpha*alpha-1)*hz*hz;
    /* Density D(H)*H.z/(4 V.H) plus 1/(2 pi), scaled by 2 pi. */
    return rgb[0]*l[2]/(1+alpha*alpha*hz/(q*q*len));
}

static double grid_energy(const zmat_surface *s, double mu)
{
    const double tau = 6.283185307179586;
    const int polar = 256, azimuth = 128;
    double v[] = {sqrt(1-mu*mu),0,mu};
    double alpha = (double)s->base.roughness*s->base.roughness;
    double sum = 0;
    for (int i = 0; i < polar; ++i) {
        double z = (i+0.5)/polar, r = sqrt(1-z*z);
        double slope = alpha*sqrt(z/(1-z));
        double hz = 1/hypot(1,slope);
        for (int j = 0; j < azimuth; ++j) {
            double phi = tau*(j+0.5)/azimuth;
            double x = cos(phi), y = sin(phi);
            double l[] = {r*x,r*y,z};
            sum += furnace_sample(s,v,l,alpha);
            double scale = 2*hz*hz*(v[0]*slope*x+mu);
            double reflected[] = {scale*slope*x-v[0],scale*slope*y,scale-mu};
            sum += furnace_sample(s,v,reflected,alpha);
        }
    }
    return sum*tau/(polar*azimuth);
}

static void test_white_furnace_grid(void)
{
    const float roughness[] = {0.04f,0.25f,0.5f,0.75f,1};
    const double mu[] = {0.05,0.1,0.3,0.6,1};
    zmat_surface s = {.base = {.base_color={1,1,1,1}, .reflectance=0.5f}};
    for (int metal = 0; metal <= 1; ++metal) {
        s.base.metallic = metal;
        double low = 1, high = 0;
        for (size_t i = 0; i < sizeof roughness / sizeof *roughness; ++i) {
            s.base.roughness = roughness[i];
            for (size_t j = 0; j < sizeof mu / sizeof *mu; ++j) {
                double energy = grid_energy(&s,mu[j]);
                assert(energy >= 0.96 && energy <= 1.02);
                low = fmin(low,energy);
                high = fmax(high,energy);
            }
        }
        printf("white furnace metallic=%d [%.6f, %.6f]\n",metal,low,high);
    }
}


int main(void)
{
    test_presets();
    test_preset_rejection();
    test_validation();
    test_brdf_reference();
    test_brdf_angles_and_clamp();
    test_rotated_zero_roughness_peak();
    test_brdf_emissive_and_backface();
    test_grazing_half_vector();
    test_symmetric_grazing_roughness_floor();
    test_brdf_rejection();
    test_checker();
    test_value_noise();
    test_brick();
    test_wood_grain();
    test_texture_bounds();
    test_flat_normals();
    test_slope_normals();
    test_normal_rejection();
    test_render();
    test_white_furnace_grid();
    puts("zmaterial tests passed");
    return 0;
}

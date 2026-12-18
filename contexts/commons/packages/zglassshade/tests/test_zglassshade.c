/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglassshade/zglassshade.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const double pi = 3.14159265358979323846;
static const zrc_vec3 normal = {0, 0, 1};
static uint64_t digest = UINT64_C(14695981039346656037);

static void near(double value, double expected, double tolerance)
{
    assert(isfinite(value));
    assert(fabs(value - expected) <= tolerance);
}

static void record(double value)
{
    assert(isfinite(value));
    uint64_t quantized = (uint64_t)llround(value * 1e6);
    digest = (digest ^ quantized) * UINT64_C(1099511628211);
}

static zrc_vec3 angle(double radians, double side)
{
    return (zrc_vec3){sin(radians), 0, side * cos(radians)};
}

static double channel(zrc_vec3 rgb, size_t index)
{
    const double values[] = {rgb.x, rgb.y, rgb.z};
    return values[index];
}

static zglassshade_material preset(zglassshade_preset_id id)
{
    zglassshade_material material;
    assert(zglassshade_preset(id, &material) == ZCONTRACT_OK);
    return material;
}

static zglassshade_material glass(void)
{
    return (zglassshade_material){
        .mode = ZGLASSSHADE_THICK_VOLUME,
        .ior = 1.5,
        .transmission = 1,
        .tint = {1, 1, 1},
        .attenuation_color = {0.25, 0.5, 0.8},
        .attenuation_distance_m = 0.05,
    };
}

static void thin_slab(void)
{
    zglassshade_material material = preset(ZGLASSSHADE_ARCHITECTURAL_CLEAR);
    assert(material.mode == ZGLASSSHADE_THIN_WALLED);
    double f0 = (material.ior - 1) / (material.ior + 1);
    f0 *= f0;
    double expected_normal = 2 * f0 / (1 + f0);
    for (int degrees = 0; degrees < 90; ++degrees) {
        zrc_vec3 view = angle(degrees * pi / 180, 1);
        zglassshade_ray ray;
        assert(zglassshade_trace(&material, normal, view, 0, &ray) == ZCONTRACT_OK);
        near(ray.transmitted[ZGLASSSHADE_GREEN].x, -view.x, 1e-12);
        near(ray.transmitted[ZGLASSSHADE_GREEN].z, -view.z, 1e-12);
        for (size_t i = 0; i < ZGLASSSHADE_RGB; ++i) {
            double reflected = channel(ray.energy.reflection, i);
            double transmitted = channel(ray.energy.transmission, i);
            assert(!ray.tir[i]);
            assert(reflected >= 0 && transmitted >= 0);
            near(reflected + transmitted, 1, 1e-6);
            if (degrees == 0) near(reflected, expected_normal, 1e-12);
            if (degrees == 89) assert(reflected > 0.9);
            record(reflected);
        }
    }

    double reflected, transmitted;
    assert(zglassshade_thin_slab(1, &reflected, &transmitted) == ZCONTRACT_OK);
    assert(reflected == 1 && transmitted == 0);
}

static void interface_fresnel(void)
{
    zglassshade_fresnel_result result;
    assert(zglassshade_fresnel(1, 1, 1.5, &result) == ZCONTRACT_OK);
    near(result.exact, 0.04, 1e-14);
    near(result.schlick, 0.04, 1e-14);
    assert(!result.tir && result.cos_transmitted == 1);

    double cos_brewster = 1 / sqrt(1 + 1.5 * 1.5);
    double brewster_s = (1 - 1.5 * 1.5) / (1 + 1.5 * 1.5);
    assert(zglassshade_fresnel(cos_brewster, 1, 1.5, &result) == ZCONTRACT_OK);
    near(result.exact, 0.5 * brewster_s * brewster_s, 1e-14);
    near(result.schlick, 0.04 + 0.96 * pow(1 - cos_brewster, 5), 1e-14);
    record(result.exact);
    record(result.schlick);

    assert(zglassshade_fresnel(0.5, 1.5, 1, &result) == ZCONTRACT_OK);
    assert(result.tir && result.exact == 1 && result.schlick == 1);
    assert(result.cos_transmitted == 0);

    const double nearly_matched = 0x1.0000000000001p0;
    assert(zglassshade_fresnel(2e-8, nearly_matched, 1, &result) == ZCONTRACT_OK);
    assert(result.tir && result.exact == 1 && result.cos_transmitted == 0);
    assert(zglassshade_fresnel(2.2e-8, nearly_matched, 1, &result) == ZCONTRACT_OK);
    assert(!result.tir && result.exact < 1 && result.cos_transmitted > 0);
}

static void thick_refraction(void)
{
    zglassshade_material material = glass();
    zglassshade_ray ray;
    zrc_vec3 view = angle(pi / 4, 1);
    assert(zglassshade_trace(&material, normal, view, 0, &ray) == ZCONTRACT_OK);
    double sin_refracted = view.x / 1.5;
    near(ray.transmitted[ZGLASSSHADE_GREEN].x, -sin_refracted, 1e-12);
    near(ray.transmitted[ZGLASSSHADE_GREEN].z,
         -sqrt(1 - sin_refracted * sin_refracted), 1e-12);
    near(ray.reflected.x, -view.x, 1e-12);
    near(ray.reflected.z, view.z, 1e-12);
    record(ray.transmitted[ZGLASSSHADE_GREEN].x);
    record(ray.energy.reflection.y);

    double critical = asin(1 / 1.5);
    view = angle(critical - 1e-5, -1);
    assert(zglassshade_trace(&material, normal, view, 0, &ray) == ZCONTRACT_OK);
    assert(!ray.tir[ZGLASSSHADE_GREEN] && ray.energy.transmission.y > 0);
    near(ray.transmitted[ZGLASSSHADE_GREEN].x, -1.5 * view.x, 1e-12);
    assert(ray.transmitted[ZGLASSSHADE_GREEN].z > 0);
    record(ray.energy.reflection.y);

    view = angle(critical + 1e-5, -1);
    assert(zglassshade_trace(&material, normal, view, 0, &ray) == ZCONTRACT_OK);
    for (size_t i = 0; i < ZGLASSSHADE_RGB; ++i) {
        assert(ray.tir[i]);
        assert(channel(ray.energy.reflection, i) == 1);
        assert(channel(ray.energy.transmission, i) == 0);
        assert(ray.transmitted[i].x == 0 && ray.transmitted[i].y == 0 &&
               ray.transmitted[i].z == 0);
    }
}

static void absorption(void)
{
    const double paths[] = {0.005, 0.05, 0.5};
    zglassshade_material material = glass();
    zrc_vec3 previous = {1, 1, 1};
    for (size_t p = 0; p < sizeof paths / sizeof *paths; ++p) {
        zglassshade_ray ray;
        double path = paths[p];
        assert(zglassshade_trace(&material, normal, normal, path, &ray) == ZCONTRACT_OK);
        for (size_t i = 0; i < ZGLASSSHADE_RGB; ++i) {
            double transmitted = channel(ray.energy.transmission, i);
            double attenuation = channel(material.attenuation_color, i);
            near(channel(ray.energy.reflection, i), 0.04, 1e-12);
            near(transmitted, 0.96 * pow(attenuation, path / 0.05), 1e-12);
            assert(transmitted > 0 && transmitted < channel(previous, i));
            record(transmitted);
        }
        previous = ray.energy.transmission;
    }
}

static void dispersion(void)
{
    zglassshade_material material = preset(ZGLASSSHADE_FLINT_DISPERSION);
    zrc_vec3 indices;
    assert(zglassshade_indices(material.ior, material.abbe, &indices) == ZCONTRACT_OK);
    assert(indices.x < indices.y && indices.y < indices.z);
    near(indices.y, material.ior, 1e-12);

    zglassshade_ray ray;
    zrc_vec3 view = angle(pi / 4, 1);
    assert(zglassshade_trace(&material, normal, view, 0, &ray) == ZCONTRACT_OK);
    double preceding_sine = 1;
    for (size_t i = ZGLASSSHADE_RED; i < ZGLASSSHADE_RGB; ++i) {
        double sine = -ray.transmitted[i].x;
        assert(!ray.tir[i] && sine > 0 && sine < preceding_sine);
        near(sine, view.x / channel(indices, i), 1e-12);
        preceding_sine = sine;
        record(sine);
    }
}

static void check_budget(zglassshade_energy energy)
{
    for (size_t i = 0; i < ZGLASSSHADE_RGB; ++i) {
        double reflected = channel(energy.reflection, i);
        double transmitted = channel(energy.transmission, i);
        assert(reflected > 0 && transmitted > 0);
        assert(reflected + transmitted <= 1);
    }
}

static void integrate_normal(const zglassshade_material *material, double side, double path,
                             zglassshade_energy audited)
{
    enum { SAMPLES = 8192 };
    zrc_vec3 view = {0, 0, side};
    double reflection = 0;
    double transmission = 0;
    /* Isotropy at normal incidence makes the azimuth integral exactly 2*pi. */
    for (int j = 0; j < SAMPLES; ++j) {
        double mu = (j + 0.5) / SAMPLES;
        double tangent = sqrt(1 - mu * mu);
        double weight = 2 * pi * mu / SAMPLES;
        zglassshade_energy front, back;
        assert(zglassshade_bsdf_eval(material, normal, view,
                                     (zrc_vec3){tangent, 0, side * mu}, path, &front)
               == ZCONTRACT_OK);
        assert(zglassshade_bsdf_eval(material, normal, view,
                                     (zrc_vec3){tangent, 0, -side * mu}, path, &back)
               == ZCONTRACT_OK);
        assert(front.reflection.y >= 0 && front.transmission.y == 0);
        assert(back.transmission.y >= 0 && back.reflection.y == 0);
        reflection += weight * front.reflection.y;
        transmission += weight * back.transmission.y;
    }
    assert(reflection + transmission <= 1);
    near(reflection, audited.reflection.y, 5e-3);
    near(transmission, audited.transmission.y, 5e-3);
}

static void rough_glass(void)
{
    const double degrees[] = {0, 30, 55, 75};
    const double path = 0.005;
    zglassshade_material material = preset(ZGLASSSHADE_FROSTED_BATHROOM);
    assert(material.roughness > 0);
    for (size_t i = 0; i < sizeof degrees / sizeof *degrees; ++i) {
        zglassshade_energy energy;
        zrc_vec3 view = angle(degrees[i] * pi / 180, 1);
        assert(zglassshade_audit(&material, normal, view, path, &energy) == ZCONTRACT_OK);
        check_budget(energy);
        if (i == 0) integrate_normal(&material, 1, path, energy);
        record(energy.reflection.y);
        record(energy.transmission.y);
    }
}

static void rough_volume(void)
{
    zglassshade_material material = glass();
    material.roughness = 0.62;
    const double path = 0.05;
    for (int side = -1; side <= 1; side += 2) {
        zglassshade_energy energy;
        zrc_vec3 view = {0, 0, side};
        assert(zglassshade_audit(&material, normal, view, path, &energy) == ZCONTRACT_OK);
        check_budget(energy);
        integrate_normal(&material, side, path, energy);
        record(energy.reflection.y);
        record(energy.transmission.y);
    }
}

static void trace_guards(void)
{
    zglassshade_material material = glass();
    zglassshade_ray ray;
    unsigned char saved[sizeof ray];
    memset(&ray, 0xA5, sizeof ray);
    memcpy(saved, &ray, sizeof saved);
    const zrc_vec3 bad[] = {{0, 0, 0}, {NAN, 0, 1}, {0, INFINITY, 1}};
    const double bad_paths[] = {-0.005, NAN, INFINITY};
    assert(zglassshade_trace(NULL, normal, normal, 0, &ray) != ZCONTRACT_OK);
    assert(zglassshade_trace(&material, normal, normal, 0, NULL) != ZCONTRACT_OK);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(zglassshade_trace(&material, bad[i], normal, 0, &ray) != ZCONTRACT_OK);
        assert(zglassshade_trace(&material, normal, bad[i], 0, &ray) != ZCONTRACT_OK);
        assert(zglassshade_trace(&material, normal, normal, bad_paths[i], &ray) != ZCONTRACT_OK);
        assert(memcmp(&ray, saved, sizeof saved) == 0);
    }
    material.ior = 0.99;
    assert(zglassshade_trace(&material, normal, normal, 0, &ray) != ZCONTRACT_OK);
    material.ior = 1.5;
    material.attenuation_distance_m = -1;
    assert(zglassshade_trace(&material, normal, normal, 0, &ray) != ZCONTRACT_OK);
    assert(memcmp(&ray, saved, sizeof saved) == 0);
}

static void scalar_guards(void)
{
    zrc_vec3 rgb = {1, 2, 3};
    assert(zglassshade_indices(INFINITY, 0, &rgb) != ZCONTRACT_OK);
    assert(zglassshade_indices(1.5, NAN, &rgb) != ZCONTRACT_OK);
    assert(zglassshade_beer(normal, -1, 0, &rgb) != ZCONTRACT_OK);
    assert(zglassshade_beer(normal, 1, -1, &rgb) != ZCONTRACT_OK);
    assert(zglassshade_beer(normal, 1, INFINITY, &rgb) != ZCONTRACT_OK);
    assert(rgb.x == 1 && rgb.y == 2 && rgb.z == 3);

    zglassshade_fresnel_result f = {2, 3, 4, true};
    assert(zglassshade_fresnel(NAN, 1, 1.5, &f) != ZCONTRACT_OK);
    assert(zglassshade_fresnel(1, 1, 0, &f) != ZCONTRACT_OK);
    assert(zglassshade_fresnel(1, 1, 1.5, NULL) != ZCONTRACT_OK);
    assert(f.exact == 2 && f.schlick == 3 && f.cos_transmitted == 4 && f.tir);

    double reflected = 2, transmitted = 3;
    assert(zglassshade_thin_slab(NAN, &reflected, &transmitted) != ZCONTRACT_OK);
    assert(zglassshade_thin_slab(0.04, &reflected, NULL) != ZCONTRACT_OK);
    assert(reflected == 2 && transmitted == 3);
}

static void evaluator_guards(void)
{
    zglassshade_material material = preset(ZGLASSSHADE_FROSTED_BATHROOM);
    zglassshade_energy energy;
    unsigned char saved[sizeof energy];
    memset(&energy, 0xA5, sizeof energy);
    memcpy(saved, &energy, sizeof saved);
    assert(zglassshade_bsdf_eval(&material, normal, normal, (zrc_vec3){0}, 0, &energy)
           != ZCONTRACT_OK);
    assert(zglassshade_bsdf_eval(&material, normal, normal, normal, INFINITY, &energy)
           != ZCONTRACT_OK);
    assert(zglassshade_bsdf_eval(NULL, normal, normal, normal, 0, &energy) != ZCONTRACT_OK);
    assert(zglassshade_audit(&material, normal, normal, NAN, &energy) != ZCONTRACT_OK);
    assert(zglassshade_audit(&material, normal, (zrc_vec3){0}, 0, &energy) != ZCONTRACT_OK);
    assert(zglassshade_audit(&material, normal, normal, 0, NULL) != ZCONTRACT_OK);
    assert(memcmp(&energy, saved, sizeof saved) == 0);
}

int main(void)
{
    thin_slab();
    interface_fresnel();
    thick_refraction();
    absorption();
    dispersion();
    rough_glass();
    rough_volume();
    trace_guards();
    scalar_guards();
    evaluator_guards();
    assert(digest == UINT64_C(0xd771edc2d7fb5648));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

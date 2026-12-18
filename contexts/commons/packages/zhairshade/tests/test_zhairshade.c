/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairshade/zhairshade.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

#define PI 3.14159265358979323846
#define RAD (PI / 180.0)

static const zrc_vec3 tangent = {0, 1, 0};
static const zrc_vec3 front = {1, 0, 0};
static const zrc_vec3 back = {-1, 0, 0};

static zhs_material preset(zhs_preset id)
{
    zhs_material result;
    assert(zhs_material_preset(id, &result) == ZCONTRACT_OK);
    return result;
}

static zrc_vec3 direction(double theta, double phi)
{
    return (zrc_vec3){cos(theta) * cos(phi), sin(theta), cos(theta) * sin(phi)};
}

static double luminance(zrc_vec3 rgb)
{
    return 0.2126 * rgb.x + 0.7152 * rgb.y + 0.0722 * rgb.z;
}

static void check_rgb(zrc_vec3 value)
{
    assert(isfinite(value.x) && value.x >= 0.0);
    assert(isfinite(value.y) && value.y >= 0.0);
    assert(isfinite(value.z) && value.z >= 0.0);
}

static void close_rgb(zrc_vec3 a, zrc_vec3 b, double tolerance)
{
    assert(fabs(a.x - b.x) <= tolerance);
    assert(fabs(a.y - b.y) <= tolerance);
    assert(fabs(a.z - b.z) <= tolerance);
}

static zhs_scattering evaluate(zhs_material m, zrc_vec3 light, zrc_vec3 view)
{
    zhs_scattering s;
    assert(zhs_eval(&m, &tangent, &light, &view, &s) == ZCONTRACT_OK);
    check_rgb(s.r);
    check_rgb(s.tt);
    check_rgb(s.trt);
    check_rgb(s.total);
    close_rgb(s.total, (zrc_vec3){s.r.x + s.tt.x + s.trt.x,
                                  s.r.y + s.tt.y + s.trt.y,
                                  s.r.z + s.tt.z + s.trt.z}, 1e-13);
    return s;
}

static void highlights(void)
{
    zhs_material m = preset(ZHS_CHESTNUT);
    m.cuticle_tilt_rad = 3.0 * RAD;
    int r_peak = 0, trt_peak = 0;
    double r = 0.0, trt = 0.0;
    for (int i = -280; i <= 280; ++i) {
        zhs_scattering s = evaluate(m, front, direction(i * 0.25 * RAD, 0.0));
        assert(s.r.x == s.r.y && s.r.y == s.r.z);
        if (s.r.x > r) {
            r = s.r.x;
            r_peak = i;
        }
        if (luminance(s.trt) > trt) {
            trt = luminance(s.trt);
            trt_peak = i;
            assert(s.trt.x > s.trt.z);
        }
    }
    assert(r_peak >= -25 && r_peak <= -23);
    assert(trt_peak >= 46 && trt_peak <= 50);
}

static void halo(void)
{
    zhs_material m = preset(ZHS_CHESTNUT);
    zhs_scattering f = evaluate(m, front, front);
    zhs_scattering b = evaluate(m, front, back);
    assert(luminance(b.tt) > 100.0 * luminance(f.tt));
    assert(luminance(b.tt) > 10.0 * luminance(b.r) && b.tt.x > b.tt.z);

    double previous = INFINITY;
    for (unsigned i = 0; i <= 18; ++i) {
        m.melanin = 0.05 + 0.05 * i;
        zhs_scattering b_sample = evaluate(m, front, back);
        zhs_scattering f_sample = evaluate(m, front, front);
        double scattering = luminance(b_sample.tt) + luminance(f_sample.trt);
        assert(scattering < previous);
        close_rgb(f_sample.r, f.r, 0.0);
        close_rgb(b_sample.r, b.r, 0.0);
        previous = scattering;
    }
}

static void absorption(void)
{
    zrc_vec3 neutral = {1, 1, 1}, clear, dark, red, dyed;
    assert(zhs_melanin_to_sigma_a(0, 0, neutral, &clear) == ZCONTRACT_OK);
    close_rgb(clear, (zrc_vec3){0, 0, 0}, 0.0);
    assert(zhs_melanin_to_sigma_a(0.5, 0, neutral, &dark) == ZCONTRACT_OK);
    assert(zhs_melanin_to_sigma_a(0.5, 1, neutral, &red) == ZCONTRACT_OK);
    assert(red.x < dark.x && red.z > red.x && red.z / red.x > dark.z / dark.x);
    assert(zhs_melanin_to_sigma_a(0.5, 0, (zrc_vec3){1, 0.5, 0}, &dyed) == ZCONTRACT_OK);
    assert(dyed.x == dark.x && dyed.y > dark.y && dyed.z > dark.z);
    check_rgb(dyed);
}

static zrc_vec3 integrate_sphere(zhs_material m, zrc_vec3 light)
{
    enum { ELEVATIONS = 144, AZIMUTHS = 128 };
    double step = PI / ELEVATIONS, dphi = 2.0 * PI / AZIMUTHS;
    zrc_vec3 sum = {0};
    for (unsigned j = 0; j < ELEVATIONS; ++j) {
        double start = -0.5 * PI + j * step;
        double solid_angle = (sin(start + step) - sin(start)) * dphi;
        for (unsigned k = 0; k < AZIMUTHS; ++k) {
            zrc_vec3 view = direction(start + 0.5 * step, k * dphi);
            zhs_scattering s = evaluate(m, light, view);
            sum.x += s.total.x * solid_angle;
            sum.y += s.total.y * solid_angle;
            sum.z += s.total.z * solid_angle;
        }
    }
    return sum;
}

static void check_energy(zrc_vec3 albedo)
{
    check_rgb(albedo);
    assert(albedo.x <= 1.0 && albedo.y <= 1.0 && albedo.z <= 1.0);
}

static zrc_vec3 audit(zhs_material m, zrc_vec3 light)
{
    zrc_vec3 albedo;
    assert(zhs_furnace(&m, &tangent, &light, &albedo) == ZCONTRACT_OK);
    check_energy(albedo);
    return albedo;
}

static void energy(void)
{
    const double roughness[] = {0.15, 0.70};
    const double angles[] = {-90, -72, -25, 0, 32, 76, 90};
    for (unsigned i = 0; i < ZHS_PRESET_COUNT; ++i) {
        zhs_material m = preset((zhs_preset)i);
        for (unsigned j = 0; j < sizeof roughness / sizeof *roughness; ++j) {
            m.roughness = roughness[j];
            for (unsigned k = 0; k < sizeof angles / sizeof *angles; ++k) {
                zrc_vec3 light = direction(angles[k] * RAD, 0.37);
                zrc_vec3 expected = audit(m, light);
                zrc_vec3 measured = integrate_sphere(m, light);
                check_energy(measured);
                close_rgb(measured, expected, 0.001);
            }
        }
    }

    zhs_material clear = preset(ZHS_SILVER_GRAY);
    clear.dye_tint = (zrc_vec3){1, 1, 1};
    clear.roughness = 0.0;
    clear.cuticle_tilt_rad = 0.0;
    clear.ior = ZHS_MIN_IOR;
    assert(audit(clear, front).x > 0.97);
    clear.cuticle_tilt_rad = ZHS_MAX_CUTICLE_TILT_RAD;
    clear.ior = ZHS_MAX_IOR;
    audit(clear, tangent);
}

static void reciprocity(void)
{
    zhs_material m = preset(ZHS_GOLDEN_BLONDE);
    const zrc_vec3 directions[] = {
        {1, 0, 0}, {-1, 0, 0}, {0, 1, 0}, {0, -1, 0},
        {0.5, 0.36, 0.91}, {0.7, -0.81, 0.12}, {-0.2, -0.3, -0.7},
    };
    for (unsigned i = 0; i < sizeof directions / sizeof *directions; ++i) {
        for (unsigned j = 0; j < sizeof directions / sizeof *directions; ++j) {
            zhs_scattering a = evaluate(m, directions[i], directions[j]);
            zhs_scattering b = evaluate(m, directions[j], directions[i]);
            close_rgb(a.r, b.r, 1e-12);
            close_rgb(a.tt, b.tt, 1e-12);
            close_rgb(a.trt, b.trt, 1e-12);
            close_rgb(a.total, b.total, 1e-12);
        }
    }
    zrc_vec3 axis = {0, 0, DBL_MAX}, light = {DBL_TRUE_MIN, 0, 0}, view = {-1, 0, 0};
    zhs_scattering rotated;
    assert(zhs_eval(&m, &axis, &light, &view, &rotated) == ZCONTRACT_OK);
    close_rgb(rotated.total, evaluate(m, front, back).total, 1e-12);
}

static void reject_eval(const zhs_material *m, const zrc_vec3 *axis, const zrc_vec3 *light,
                        const zrc_vec3 *view, enum zcontract_err expected)
{
    zhs_scattering out = {{7, 8, 9}, {1, 2, 3}, {4, 5, 6}, {10, 11, 12}};
    assert(zhs_eval(m, axis, light, view, &out) == expected);
    close_rgb(out.r, (zrc_vec3){7, 8, 9}, 0);
    close_rgb(out.tt, (zrc_vec3){1, 2, 3}, 0);
    close_rgb(out.trt, (zrc_vec3){4, 5, 6}, 0);
    close_rgb(out.total, (zrc_vec3){10, 11, 12}, 0);
}

static void invalid_directions(void)
{
    zhs_material m = preset(ZHS_JET_BLACK);
    const zrc_vec3 bad[] = {{0, 0, 0}, {0, NAN, 0}, {INFINITY, 0, 0}};
    reject_eval(nullptr, &tangent, &front, &front, ZCONTRACT_INVALID_ARG);
    reject_eval(&m, nullptr, &front, &front, ZCONTRACT_INVALID_ARG);
    reject_eval(&m, &tangent, nullptr, &front, ZCONTRACT_INVALID_ARG);
    reject_eval(&m, &tangent, &front, nullptr, ZCONTRACT_INVALID_ARG);
    assert(zhs_eval(&m, &tangent, &front, &front, nullptr) == ZCONTRACT_INVALID_ARG);
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) {
        reject_eval(&m, &bad[i], &front, &front, ZCONTRACT_INVALID_ARG);
        reject_eval(&m, &tangent, &bad[i], &front, ZCONTRACT_INVALID_ARG);
        reject_eval(&m, &tangent, &front, &bad[i], ZCONTRACT_INVALID_ARG);
    }
}

static void invalid_material(void)
{
    zhs_material m = preset(ZHS_CHESTNUT);
    double *fields[] = {&m.melanin, &m.redness, &m.roughness, &m.cuticle_tilt_rad,
                        &m.ior, &m.dye_tint.x, &m.dye_tint.y, &m.dye_tint.z};
    const double bad[] = {NAN, INFINITY, -0.01, 3.0};
    for (unsigned i = 0; i < sizeof fields / sizeof *fields; ++i) {
        double saved = *fields[i];
        for (unsigned j = 0; j < sizeof bad / sizeof *bad; ++j) {
            *fields[i] = bad[j];
            reject_eval(&m, &tangent, &front, &front,
                        j < 2 ? ZCONTRACT_INVALID_ARG : ZCONTRACT_OUT_OF_RANGE);
        }
        *fields[i] = saved;
    }
    assert(zhs_material_preset(ZHS_PRESET_COUNT, &m) == ZCONTRACT_OUT_OF_RANGE);
    assert(m.melanin == preset(ZHS_CHESTNUT).melanin);
    assert(zhs_material_preset(ZHS_CHESTNUT, nullptr) == ZCONTRACT_INVALID_ARG);
}

static void invalid_audit_and_absorption(void)
{
    zhs_material m = preset(ZHS_CHESTNUT);
    zrc_vec3 output = {4, 5, 6};
    assert(zhs_furnace(&m, &tangent, &(zrc_vec3){0}, &output) == ZCONTRACT_INVALID_ARG);
    assert(zhs_furnace(&m, &tangent, &front, nullptr) == ZCONTRACT_INVALID_ARG);
    m.ior = 1.0;
    assert(zhs_furnace(&m, &tangent, &front, &output) == ZCONTRACT_OUT_OF_RANGE);
    assert(zhs_melanin_to_sigma_a(0, 0, front, nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zhs_melanin_to_sigma_a(NAN, 0, front, &output) == ZCONTRACT_INVALID_ARG);
    assert(zhs_melanin_to_sigma_a(0, 1.1, front, &output) == ZCONTRACT_OUT_OF_RANGE);
    close_rgb(output, (zrc_vec3){4, 5, 6}, 0.0);
}

static void digest_rgb(struct zcontract_digest *digest, zrc_vec3 rgb)
{
    double values[3] = {rgb.x, rgb.y, rgb.z};
    for (unsigned c = 0; c < 3; ++c) {
        uint32_t quantized = (uint32_t)llround(values[c] * 1000000.0);
        uint8_t bytes[4];
        for (unsigned i = 0; i < sizeof bytes; ++i)
            bytes[i] = (uint8_t)(quantized >> (8 * i));
        assert(zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK);
    }
}

static uint64_t golden_digest(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (unsigned i = 0; i < ZHS_PRESET_COUNT; ++i) {
        zhs_material m = preset((zhs_preset)i);
        zrc_vec3 sigma_a;
        assert(zhs_melanin_to_sigma_a(m.melanin, m.redness, m.dye_tint, &sigma_a) == ZCONTRACT_OK);
        digest_rgb(&digest, sigma_a);
        digest_rgb(&digest, audit(m, front));
        for (int j = -4; j <= 4; ++j) {
            zrc_vec3 view = direction(j * 4.0 * RAD, fabs(j * 0.75));
            zhs_scattering s = evaluate(m, front, view);
            digest_rgb(&digest, s.r);
            digest_rgb(&digest, s.tt);
            digest_rgb(&digest, s.trt);
            digest_rgb(&digest, s.total);
        }
    }
    return zcontract_digest_finish(&digest);
}

int main(void)
{
    highlights();
    halo();
    absorption();
    energy();
    reciprocity();
    invalid_directions();
    invalid_material();
    invalid_audit_and_absorption();
    uint64_t digest = golden_digest();
    printf("%016" PRIx64 "\n", digest);
    if (digest != UINT64_C(0x47eac7c0de59f791))
        return 1;
    return 0;
}

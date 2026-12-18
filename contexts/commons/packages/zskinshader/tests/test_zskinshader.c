/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinshader/zskinshader.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef bool (*eval_fn)(const struct zshd_surface *, zshd_rgb *);

static const eval_fn k_models[4] = {
    zshd_eval_skin, zshd_eval_eye, zshd_eval_hair, zshd_eval_cloth,
};

static const char *k_model_names[4] = {"skin", "eye", "hair", "cloth"};

static float test_sqrt(float x)
{
    if (x == 0.0f) return 0.0f;
    float g = 0.5f * (x + 1.0f);
    for (unsigned i = 0; i < 32u; ++i) g = 0.5f * (g + x / g);
    return g;
}

/* Rational half-circle parametrisation: t in [-1, 1] maps to a unit vector
 * with z from -1 to 1 and x >= 0, avoiding trigonometry. */
static zshd_vec3 half_circle(float t)
{
    float d = 1.0f + t * t;
    return (zshd_vec3){(1.0f - t * t) / d, 0.0f, 2.0f * t / d};
}

static struct zshd_surface base_surface(void)
{
    struct zshd_surface s = {0};
    s.n = (zshd_vec3){0.0f, 0.0f, 1.0f};
    s.v = (zshd_vec3){0.0f, 0.0f, 1.0f};
    s.l = (zshd_vec3){0.0f, 0.0f, 1.0f};
    s.t = (zshd_vec3){1.0f, 0.0f, 0.0f};
    s.albedo = (zshd_rgb){1.0f, 1.0f, 1.0f};
    s.light = (zshd_rgb){1.0f, 1.0f, 1.0f};
    s.roughness = 0.3f;
    s.f0 = 0.0f;
    s.sss = 1.0f;
    s.curvature = 0.5f;
    return s;
}

static float zabs_f(float x)
{
    return x < 0.0f ? -x : x;
}

static bool rgb_in_unit(zshd_rgb c)
{
    return c.r >= 0.0f && c.r <= 1.0f && c.g >= 0.0f && c.g <= 1.0f &&
           c.b >= 0.0f && c.b <= 1.0f;
}

static int fail(const char *what)
{
    fprintf(stderr, "zskinshader test failed: %s\n", what);
    return 1;
}

/* Energy: with albedo 1, light 1 and no bounce, every model's output stays
 * finite and inside [0, 1] over a grazing-to-frontal sweep of light and view. */
static int test_energy_sweep(void)
{
    for (unsigned m = 0; m < 4u; ++m) {
        for (int vi = -2; vi <= 2; ++vi) {
            for (int li = -100; li <= 100; ++li) {
                struct zshd_surface s = base_surface();
                s.l = half_circle((float)li / 100.0f);
                s.v = half_circle((float)vi * 0.5f);
                s.f0 = 0.04f;
                zshd_rgb full, half;
                if (!k_models[m](&s, &full)) return fail(k_model_names[m]);
                if (!rgb_in_unit(full)) return fail(k_model_names[m]);
                /* The output is clamped, so an overshoot shows up as a broken
                 * linearity: the light-0.5 result doubled must equal the
                 * light-1 result, which fails whenever the sum exceeded 1. */
                s.light = (zshd_rgb){0.5f, 0.5f, 0.5f};
                if (!k_models[m](&s, &half)) return fail(k_model_names[m]);
                if (zabs_f(2.0f * half.r - full.r) > 1e-5f ||
                    zabs_f(2.0f * half.g - full.g) > 1e-5f ||
                    zabs_f(2.0f * half.b - full.b) > 1e-5f)
                    return fail("energy budget exceeded (pre-clamp sum above light)");
            }
        }
    }
    return 0;
}

/* At N.L == 0 the subsurface term must be warm: red gains more than blue,
 * because red has the wider scatter width and the stronger blood tint. */
static int test_warm_terminator_scatter(void)
{
    struct zshd_surface s = base_surface();
    s.l = (zshd_vec3){1.0f, 0.0f, 0.0f};
    s.v = (zshd_vec3){0.0f, 0.0f, 1.0f};
    s.f0 = 0.0f;
    s.sss = 0.0f;
    zshd_rgb off, on;
    if (!zshd_eval_skin(&s, &off)) return fail("warm scatter baseline");
    s.sss = 1.0f;
    if (!zshd_eval_skin(&s, &on)) return fail("warm scatter enabled");
    float dr = on.r - off.r;
    float db = on.b - off.b;
    if (!(dr > 0.0f)) return fail("red scatter is not positive");
    if (!(dr > db)) return fail("red scatter does not exceed blue at N.L == 0");
    return 0;
}

/* The LUT is monotone non-decreasing along N.L in every row and channel.
 * The steepest slope along N.L is (1 + blood) / (1 + w) at the narrowest
 * scatter width, w = 0.6 * 0.5 = 0.3 for red at curvature 0: 2 / 1.3 per
 * unit. One 2/63 step is then at most 12.5 levels of 255, so the bound is 13. */
static int test_lut_monotone_and_bounded(void)
{
    static uint8_t lut[ZSHD_LUT_BYTES];
    if (!zshd_bake_skin_lut(lut, sizeof lut)) return fail("lut bake");
    for (unsigned y = 0; y < ZSHD_LUT_HEIGHT; ++y) {
        for (unsigned x = 0; x < ZSHD_LUT_WIDTH; ++x) {
            const uint8_t *px = lut + 4u * (y * ZSHD_LUT_WIDTH + x);
            if (px[3] != 255u) return fail("lut alpha");
            if (x == 0u) continue;
            const uint8_t *prev = px - 4;
            for (unsigned c = 0; c < 3u; ++c) {
                if (px[c] < prev[c]) return fail("lut not monotone");
                if ((int)px[c] - (int)prev[c] > 13) return fail("lut step too large");
            }
        }
    }
    return 0;
}

/* The LUT must match the skin evaluator at the same N.L and curvature, to
 * within one 8-bit level. */
static int test_lut_matches_skin_eval(void)
{
    static uint8_t lut[ZSHD_LUT_BYTES];
    if (!zshd_bake_skin_lut(lut, sizeof lut)) return fail("lut bake for eval");
    for (unsigned y = 0; y < ZSHD_LUT_HEIGHT; ++y) {
        for (unsigned x = 0; x < ZSHD_LUT_WIDTH; ++x) {
            float nl = -1.0f + 2.0f * (float)x / (float)(ZSHD_LUT_WIDTH - 1u);
            struct zshd_surface s = base_surface();
            float sz = nl;
            float rem = 1.0f - sz * sz;
            float sx = test_sqrt(rem > 0.0f ? rem : 0.0f);
            s.l = (zshd_vec3){sx, 0.0f, sz};
            s.v = s.l; /* V == L gives Fresnel F0 exactly */
            s.f0 = 0.0f;
            s.sss = 1.0f;
            s.curvature = (float)y / (float)(ZSHD_LUT_HEIGHT - 1u);
            zshd_rgb out;
            if (!zshd_eval_skin(&s, &out)) return fail("lut eval call");
            const uint8_t *px = lut + 4u * (y * ZSHD_LUT_WIDTH + x);
            float lut_c[3] = {px[0] / 255.0f, px[1] / 255.0f, px[2] / 255.0f};
            float got[3] = {out.r, out.g, out.b};
            for (unsigned c = 0; c < 3u; ++c) {
                float d = lut_c[c] - got[c];
                if (d < 0.0f) d = -d;
                if (d > 1.0f / 255.0f + 1e-4f)
                    return fail("lut disagrees with skin eval");
            }
        }
    }
    return 0;
}

/* Fail-closed: zero or NaN vectors, NaN scalars and a NULL output must zero
 * the result and return false, for every model. */
/* True when the evaluator refused the input and left the result zeroed. */
static bool refused(eval_fn fn, const struct zshd_surface *s)
{
    zshd_rgb out = {0.5f, 0.5f, 0.5f};
    bool ok = fn(s, &out);
    return !ok && out.r == 0.0f && out.g == 0.0f && out.b == 0.0f;
}

static int test_fail_closed_vectors(void)
{
    for (unsigned m = 0; m < 4u; ++m) {
        struct zshd_surface s = base_surface();
        if (!refused(k_models[m], NULL)) return fail("null surface");
        s.b.y = INFINITY;
        if (!refused(k_models[m], &s)) return fail("infinite bounce direction");
        s.b.y = NAN;
        if (!refused(k_models[m], &s)) return fail("NaN bounce direction");
        s.b.y = FLT_MAX;
        if (!refused(k_models[m], &s)) return fail("oversized bounce direction");

        s = base_surface();
        s.n = (zshd_vec3){0.0f, 0.0f, 0.0f};
        if (!refused(k_models[m], &s)) return fail(k_model_names[m]);

        s = base_surface();
        s.v.x = NAN;
        if (!refused(k_models[m], &s)) return fail(k_model_names[m]);

        s = base_surface();
        s.l = (zshd_vec3){0.0f, 0.0f, 0.0f};
        if (!refused(k_models[m], &s)) return fail(k_model_names[m]);

        s = base_surface();
        s.n.x = 1e9f; /* beyond the bounded domain: refuse, do not normalize wrongly */
        if (!refused(k_models[m], &s)) return fail(k_model_names[m]);

        s = base_surface();
        if (k_models[m](&s, NULL)) return fail(k_model_names[m]);
    }

    /* Hair alone needs a valid tangent: zero and NaN tangents must refuse. */
    struct zshd_surface h = base_surface();
    h.t = (zshd_vec3){0.0f, 0.0f, 0.0f};
    if (!refused(zshd_eval_hair, &h)) return fail("hair zero tangent accepted");
    h = base_surface();
    h.t.y = NAN;
    if (!refused(zshd_eval_hair, &h)) return fail("hair NaN tangent accepted");
    return 0;
}

static int test_fail_closed_scalars(void)
{
    for (unsigned m = 0; m < 4u; ++m) {
        struct zshd_surface s = base_surface();
        s.albedo.g = FLT_MAX;
        if (!refused(k_models[m], &s)) return fail("oversized albedo");
        s.albedo.g = NAN;
        if (!refused(k_models[m], &s)) return fail(k_model_names[m]);

        s = base_surface();
        s.roughness = -0.1f;
        if (!refused(k_models[m], &s)) return fail("negative roughness");
        s = base_surface();
        s.f0 = 1.1f;
        if (!refused(k_models[m], &s)) return fail("oversized reflectance");
        s = base_surface();
        s.sss = INFINITY;
        if (!refused(k_models[m], &s)) return fail("infinite scatter");
        s = base_surface();
        s.curvature = -1.0f;
        if (!refused(k_models[m], &s)) return fail("negative curvature");
        s = base_surface();
        s.bounce.r = -1.0f;
        if (!refused(k_models[m], &s)) return fail("negative bounce");
        s = base_surface();
        s.light.r = -1.0f;
        if (!refused(k_models[m], &s)) return fail("negative light");
        s.light.r = NAN;
        if (!refused(k_models[m], &s)) return fail(k_model_names[m]);
    }
    return 0;
}

static int test_extremes(void)
{
    for (unsigned m = 0; m < 4u; ++m) {
        struct zshd_surface s = base_surface();
        s.n.z = 1e8f;
        s.l.z = 2e-6f;
        s.b = s.n;
        s.light = s.bounce = (zshd_rgb){FLT_MAX, FLT_MAX, FLT_MAX};
        zshd_rgb out;
        if (!k_models[m](&s, &out)) return fail("large radiance");
        if (out.r != 1 || out.g != 1 || out.b != 1) return fail("saturation");
        s = base_surface();
        if (!k_models[m](&s, &out) || !k_models[m](&s, &s.light)) return fail("alias");
        if (out.r != s.light.r || out.g != s.light.g || out.b != s.light.b)
            return fail("aliased output changed result");
    }
    return 0;
}

/* LUT capacity: a short buffer is refused, and the written prefix is zeroed. */
static int test_lut_capacity(void)
{
    static_assert(ZSHD_LUT_WIDTH == 64 && ZSHD_LUT_HEIGHT == 16 && ZSHD_LUT_BYTES == 4096);
    uint8_t buf[ZSHD_LUT_BYTES + 1u];
    if (zshd_bake_skin_lut(NULL, ZSHD_LUT_BYTES)) return fail("null lut");
    const size_t sizes[] = {0u, 1u, 100u, ZSHD_LUT_BYTES - 1u};
    for (size_t j = 0; j < sizeof sizes / sizeof *sizes; ++j) {
        size_t n = sizes[j];
        for (size_t i = 0; i < sizeof buf; ++i) buf[i] = 0xAAu;
        if (zshd_bake_skin_lut(buf, n)) return fail("short lut accepted");
        for (size_t i = 0; i < sizeof buf; ++i) {
            if (buf[i] != (i < n ? 0u : 0xAAu)) return fail("short lut write bounds");
        }
    }
    if (!zshd_bake_skin_lut(buf, sizeof buf)) return fail("extra capacity");
    if (buf[ZSHD_LUT_BYTES] != 0xAAu) return fail("lut overrun");
    return 0;
}

static uint64_t fnv1a_bytes(const uint8_t *p, size_t n, uint64_t h)
{
    for (size_t i = 0; i < n; ++i) h = (h ^ p[i]) * UINT64_C(1099511628211);
    return h;
}

/* Quantize each evaluator's output to 8 bits over a fixed sample grid, so the
 * digest is stable across compilers while still covering every model. */
static uint64_t digest_models(uint64_t h)
{
    for (unsigned m = 0; m < 4u; ++m) {
        for (int li = -8; li <= 8; ++li) {
            struct zshd_surface s = base_surface();
            s.l = half_circle((float)li / 8.0f);
            s.f0 = 0.04f;
            s.roughness = 0.35f;
            zshd_rgb out = {0};
            if (!k_models[m](&s, &out)) return 0;
            uint8_t q[3] = {
                (uint8_t)(out.r * 255.0f + 0.5f),
                (uint8_t)(out.g * 255.0f + 0.5f),
                (uint8_t)(out.b * 255.0f + 0.5f),
            };
            h = fnv1a_bytes(q, sizeof q, h);
        }
    }
    return h;
}

int main(void)
{
    int rc = 0;
    rc |= test_extremes();
    rc |= test_energy_sweep();
    rc |= test_warm_terminator_scatter();
    rc |= test_lut_monotone_and_bounded();
    rc |= test_lut_matches_skin_eval();
    rc |= test_fail_closed_vectors();
    rc |= test_fail_closed_scalars();
    rc |= test_lut_capacity();
    if (rc) return 1;

    static uint8_t lut[ZSHD_LUT_BYTES];
    if (!zshd_bake_skin_lut(lut, sizeof lut)) return 1;
    uint64_t digest = fnv1a_bytes(lut, sizeof lut, UINT64_C(14695981039346656037));
    digest = digest_models(digest);
    if (digest == 0u) return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

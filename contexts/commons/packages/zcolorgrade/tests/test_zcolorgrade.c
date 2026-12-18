/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <zcolorgrade/zcolorgrade.h>

#include <inttypes.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static const uint64_t ZCG_GOLDEN = UINT64_C(0xc9d6ee4ef5e0f821);

static const float k_src[] = {
    0.00f, 0.00f, 0.00f, 0.18f, 0.18f, 0.18f, 1.00f, 0.90f, 0.70f,
    0.80f, 0.15f, 0.10f, 0.10f, 0.35f, 0.85f, 0.45f, 0.55f, 0.40f,
    -0.0f, 0.25f, 0.50f, 1.20f, -0.10f, 0.30f
};

static int close3(const float *a, float r, float g, float b, float eps)
{
    return fabsf(a[0] - r) <= eps && fabsf(a[1] - g) <= eps && fabsf(a[2] - b) <= eps;
}

static void lattice(const float *rgb, uint32_t dim, uint32_t r, uint32_t g,
                    uint32_t b, float out[3])
{
    const float *s = rgb + (((size_t)b * dim + g) * dim + r) * 3u;
    out[0] = s[0];
    out[1] = s[1];
    out[2] = s[2];
}

static void require_bake(const struct zcg_params *p, uint32_t dim, float *rgb)
{
    struct zcg_lut3d lut = {dim, rgb};
    assert(zcg_lut_bake(p, &lut) == ZCG_OK);
}

static void test_neutral_values(void)
{
    struct zcg_params p;
    zcg_params_neutral(NULL);
    zcg_params_neutral(&p);
    assert(p.exposure_ev == 0.0f && p.temperature_k == 6500.0f && p.tint == 0.0f);
    assert(p.contrast == 1.0f && p.contrast_pivot == 0.18f && p.saturation == 1.0f);
    assert(p.lift[0] == 0.0f && p.lift[1] == 0.0f && p.lift[2] == 0.0f);
    assert(p.gamma[0] == 1.0f && p.gamma[1] == 1.0f && p.gamma[2] == 1.0f);
    assert(p.gain[0] == 1.0f && p.gain[1] == 1.0f && p.gain[2] == 1.0f);
    assert(p.split_balance == 0.0f && p.split_strength == 0.0f);
    assert(p.shadow_tint[0] == 0.0f && p.highlight_tint[2] == 0.0f);
}

static void test_identity(uint32_t dim, float *rgb)
{
    struct zcg_params p;
    float denom = (float)(dim - 1u);
    zcg_params_neutral(&p);
    require_bake(&p, dim, rgb);
    for (uint32_t b = 0; b < dim; ++b)
        for (uint32_t g = 0; g < dim; ++g)
            for (uint32_t r = 0; r < dim; ++r) {
                float s[3];
                lattice(rgb, dim, r, g, b, s);
                assert(close3(s, (float)r / denom, (float)g / denom, (float)b / denom, 1e-5f));
            }
}

static void fill_linear(uint32_t dim, float *rgb)
{
    float denom = (float)(dim - 1u);
    for (uint32_t b = 0; b < dim; ++b)
        for (uint32_t g = 0; g < dim; ++g)
            for (uint32_t r = 0; r < dim; ++r) {
                float *s = rgb + (((size_t)b * dim + g) * dim + r) * 3u;
                s[0] = (float)r / denom;
                s[1] = (float)g / denom;
                s[2] = (float)b / denom;
            }
}

static void test_linear_eval(void)
{
    enum { dim = 9 };
    static float rgb[9 * 9 * 9 * 3];
    struct zcg_lut3d lut = {dim, rgb};
    float tet[3], tri[3];
    fill_linear(dim, rgb);
    for (int b = 0; b < 8; ++b)
        for (int g = 0; g < 8; ++g)
            for (int r = 0; r < 8; ++r) {
                float u = r / 7.0f, v = g / 7.0f, w = b / 7.0f;
                assert(zcg_eval_tetrahedral(&lut, u, v, w, tet) == ZCG_OK);
                assert(zcg_eval_trilinear(&lut, u, v, w, tri) == ZCG_OK);
                assert(close3(tet, u, v, w, 1e-5f));
                assert(close3(tri, u, v, w, 1e-5f));
            }
    assert(zcg_eval_tetrahedral(&lut, 0.13f, 0.47f, 0.81f, tet) == ZCG_OK);
    assert(zcg_eval_trilinear(&lut, 0.13f, 0.47f, 0.81f, tri) == ZCG_OK);
    assert(close3(tet, 0.13f, 0.47f, 0.81f, 1e-5f));
    assert(close3(tri, 0.13f, 0.47f, 0.81f, 1e-5f));
}

static void test_known_grade(void)
{
    struct zcg_params p;
    float rgb[5 * 5 * 5 * 3], sample[3];
    zcg_params_neutral(&p);
    p.exposure_ev = 1.0f;
    require_bake(&p, 5, rgb);
    lattice(rgb, 5, 1, 0, 0, sample);
    assert(close3(sample, 0.5f, 0.0f, 0.0f, 1e-5f));
    zcg_params_neutral(&p);
    p.contrast = 2.0f;
    p.contrast_pivot = 0.5f;
    require_bake(&p, 5, rgb);
    lattice(rgb, 5, 1, 1, 1, sample);
    assert(close3(sample, 0.125f, 0.125f, 0.125f, 1e-5f));
    zcg_params_neutral(&p);
    p.lift[0] = p.lift[1] = p.lift[2] = 0.1f;
    require_bake(&p, 2, rgb);
    lattice(rgb, 2, 0, 0, 0, sample);
    assert(close3(sample, 0.1f, 0.1f, 0.1f, 1e-5f));
    zcg_params_neutral(&p);
    p.split_strength = 1.0f;
    p.shadow_tint[0] = 0.2f;
    p.shadow_tint[1] = 0.3f;
    p.shadow_tint[2] = 0.7f;
    p.highlight_tint[0] = 0.9f;
    p.highlight_tint[1] = 0.6f;
    p.highlight_tint[2] = 0.1f;
    require_bake(&p, 2, rgb);
    lattice(rgb, 2, 0, 0, 0, sample);
    assert(close3(sample, 0.2f, 0.3f, 0.7f, 1e-5f));
    lattice(rgb, 2, 1, 1, 1, sample);
    assert(close3(sample, 0.9f, 0.6f, 0.1f, 1e-5f));
}

static void mid_gray(float temp, float tint, float out[3])
{
    struct zcg_params p;
    float rgb[5 * 5 * 5 * 3];
    zcg_params_neutral(&p);
    p.temperature_k = temp;
    p.tint = tint;
    require_bake(&p, 5, rgb);
    lattice(rgb, 5, 2, 2, 2, out);
}

static void test_white_balance(void)
{
    float warm[3], cool[3], plus[3], minus[3];
    mid_gray(2500.0f, 0.0f, warm);
    mid_gray(12000.0f, 0.0f, cool);
    mid_gray(6500.0f, 0.8f, plus);
    mid_gray(6500.0f, -0.8f, minus);
    assert(warm[0] > warm[2]);
    assert(cool[2] > cool[0]);
    assert(plus[1] - plus[0] > minus[1] - minus[0]);
}

static void test_corners_and_ramp(void)
{
    struct zcg_params p;
    static float rgb[9 * 9 * 9 * 3];
    struct zcg_lut3d lut;
    double prev = -1.0;
    zcg_params_neutral(&p);
    p.exposure_ev = 0.3f;
    p.contrast = 1.25f;
    p.saturation = 1.2f;
    p.temperature_k = 5400.0f;
    p.tint = 0.05f;
    p.gain[0] = p.gain[1] = p.gain[2] = 1.05f;
    require_bake(&p, 9, rgb);
    lut = (struct zcg_lut3d){9, rgb};
    for (uint32_t b = 0; b < 9; ++b)
        for (uint32_t g = 0; g < 9; ++g)
            for (uint32_t r = 0; r < 9; ++r) {
                float expect[3], tet[3], tri[3];
                float u = r / 8.0f, v = g / 8.0f, w = b / 8.0f;
                lattice(rgb, 9, r, g, b, expect);
                assert(zcg_eval_tetrahedral(&lut, u, v, w, tet) == ZCG_OK);
                assert(zcg_eval_trilinear(&lut, u, v, w, tri) == ZCG_OK);
                assert(close3(tet, expect[0], expect[1], expect[2], 1e-6f));
                assert(close3(tri, expect[0], expect[1], expect[2], 1e-6f));
            }
    for (int i = 0; i <= 64; ++i) {
        float t = i / 64.0f, o[3];
        double y;
        assert(zcg_eval_tetrahedral(&lut, t, t, t, o) == ZCG_OK);
        y = 0.2126 * o[0] + 0.7152 * o[1] + 0.0722 * o[2];
        assert(y + 1e-6 >= prev);
        prev = y;
    }
    assert(prev > 0.2);
}

static void poke_bake(size_t off, float v)
{
    struct zcg_params p;
    float rgb[24], saved[24];
    struct zcg_lut3d lut = {2, rgb};
    zcg_params_neutral(&p);
    memcpy((unsigned char *)&p + off, &v, sizeof v);
    memset(rgb, 0xA5, sizeof rgb);
    memcpy(saved, rgb, sizeof rgb);
    assert(zcg_lut_bake(&p, &lut) == ZCG_INVALID_ARG);
    assert(memcmp(rgb, saved, sizeof rgb) == 0);
}

static void test_reject_params(void)
{
    static const size_t off[] = {
        offsetof(struct zcg_params, exposure_ev), offsetof(struct zcg_params, exposure_ev),
        offsetof(struct zcg_params, temperature_k), offsetof(struct zcg_params, temperature_k),
        offsetof(struct zcg_params, tint), offsetof(struct zcg_params, contrast),
        offsetof(struct zcg_params, contrast_pivot), offsetof(struct zcg_params, saturation),
        offsetof(struct zcg_params, lift) + sizeof(float),
        offsetof(struct zcg_params, gamma) + 2 * sizeof(float),
        offsetof(struct zcg_params, gain), offsetof(struct zcg_params, shadow_tint),
        offsetof(struct zcg_params, highlight_tint) + sizeof(float),
        offsetof(struct zcg_params, split_balance), offsetof(struct zcg_params, split_strength)
    };
    static const float val[] = {
        10.01f, -10.01f, 1999.0f, 15000.1f, 1.01f, 0.09f, 0.0f, 3.01f, -0.51f,
        0.19f, 4.01f, -0.01f, 1.01f, -1.01f, 1.01f
    };
    for (size_t i = 0; i < sizeof val / sizeof val[0]; ++i)
        poke_bake(off[i], val[i]);
    poke_bake(offsetof(struct zcg_params, tint), NAN);
    poke_bake(offsetof(struct zcg_params, gain) + 2 * sizeof(float), INFINITY);
}

static void test_reject_calls(void)
{
    struct zcg_params p;
    float rgb[24], saved[24], out[3], out_saved[3], src[6], dst[6], dst_saved[6];
    struct zcg_lut3d lut = {2, rgb};
    union { struct zcg_params params; float rgb[32]; } alias;
    unsigned char alias_saved[sizeof alias];
    uint64_t digest = 0x1234, digest_saved = 0x1234;
    float clamped[3];
    zcg_params_neutral(&p);
    memset(rgb, 0xA5, sizeof rgb);
    memcpy(saved, rgb, sizeof rgb);
    assert(zcg_lut_bake(NULL, &lut) == ZCG_INVALID_ARG);
    assert(zcg_lut_bake(&p, NULL) == ZCG_INVALID_ARG);
    lut.rgb = NULL;
    assert(zcg_lut_bake(&p, &lut) == ZCG_INVALID_ARG);
    lut.rgb = rgb;
    lut.dim = 1;
    assert(zcg_lut_bake(&p, &lut) == ZCG_INVALID_ARG);
    lut.dim = 34;
    assert(zcg_lut_bake(&p, &lut) == ZCG_INVALID_ARG);
    assert(memcmp(rgb, saved, sizeof rgb) == 0);
    zcg_params_neutral(&alias.params);
    memcpy(alias_saved, &alias, sizeof alias);
    lut.dim = 2;
    lut.rgb = alias.rgb;
    assert(zcg_lut_bake(&alias.params, &lut) == ZCG_INVALID_ARG);
    assert(memcmp(&alias, alias_saved, sizeof alias) == 0);
    fill_linear(2, rgb);
    lut.rgb = rgb;
    lut.dim = 2;
    memset(out, 0xA5, sizeof out);
    memcpy(out_saved, out, sizeof out);
    assert(zcg_eval_tetrahedral(NULL, 0.2f, 0.2f, 0.2f, out) == ZCG_INVALID_ARG);
    assert(zcg_eval_trilinear(&lut, NAN, 0.0f, 0.0f, out) == ZCG_INVALID_ARG);
    assert(zcg_eval_tetrahedral(&lut, 0.0f, INFINITY, 0.0f, out) == ZCG_INVALID_ARG);
    assert(zcg_eval_trilinear(&lut, 0.2f, 0.2f, 0.2f, NULL) == ZCG_INVALID_ARG);
    lut.dim = 0;
    assert(zcg_eval_tetrahedral(&lut, 0.2f, 0.2f, 0.2f, out) == ZCG_INVALID_ARG);
    assert(memcmp(out, out_saved, sizeof out) == 0);
    lut.dim = 2;
    assert(zcg_eval_tetrahedral(&lut, -0.25f, 0.4f, 1.5f, out) == ZCG_OK);
    assert(zcg_eval_trilinear(&lut, 0.0f, 0.4f, 1.0f, clamped) == ZCG_OK);
    assert(close3(out, clamped[0], clamped[1], clamped[2], 1e-5f));
    memset(dst, 0xA5, sizeof dst);
    memcpy(dst_saved, dst, sizeof dst);
    src[0] = 0.2f;
    src[1] = 0.3f;
    src[2] = 0.4f;
    assert(zcg_apply_image(&lut, NULL, dst, 1, 1.0f) == ZCG_INVALID_ARG);
    assert(zcg_apply_image(&lut, src, dst, 0, 1.0f) == ZCG_INVALID_ARG);
    assert(zcg_apply_image(&lut, src, dst, 1, 1.1f) == ZCG_INVALID_ARG);
    assert(zcg_apply_image(&lut, src, dst, 1, NAN) == ZCG_INVALID_ARG);
    assert(zcg_apply_image(&lut, src, src, 1, 1.0f) == ZCG_INVALID_ARG);
    assert(zcg_apply_image(&lut, src, dst, 1, 1.0f) == ZCG_OK);
    assert(memcmp(dst, dst_saved, sizeof dst) != 0);
    memcpy(src + 3, src, sizeof(float) * 3u);
    memcpy(dst, dst_saved, sizeof dst);
    assert(zcg_apply_image(&lut, src, src + 3, 2, 1.0f) == ZCG_INVALID_ARG);
    assert(memcmp(dst, dst_saved, sizeof dst) == 0);
    assert(zcg_image_digest(NULL, 1, &digest) == ZCG_INVALID_ARG);
    assert(zcg_image_digest(src, 0, &digest) == ZCG_INVALID_ARG);
    src[0] = NAN;
    assert(zcg_image_digest(src, 1, &digest) == ZCG_INVALID_ARG);
    assert(digest == digest_saved);
}

static void test_blend_and_zero(void)
{
    struct zcg_params p;
    float rgb[24], src[3] = {0.2f, 0.4f, 0.6f}, dst[3], graded[3];
    struct zcg_lut3d lut;
    float neg[3] = {-0.0f, 0.25f, 0.5f}, pos[3] = {0.0f, 0.25f, 0.5f};
    uint64_t a = 1, b = 2;
    zcg_params_neutral(&p);
    p.lift[0] = p.lift[1] = p.lift[2] = 0.15f;
    require_bake(&p, 2, rgb);
    lut = (struct zcg_lut3d){2, rgb};
    assert(zcg_apply_image(&lut, src, dst, 1, 0.0f) == ZCG_OK);
    assert(memcmp(dst, src, sizeof src) == 0);
    assert(zcg_apply_image(&lut, src, graded, 1, 1.0f) == ZCG_OK);
    assert(memcmp(graded, src, sizeof src) != 0);
    assert(zcg_image_digest(neg, 1, &a) == ZCG_OK);
    assert(zcg_image_digest(pos, 1, &b) == ZCG_OK);
    assert(a == b);
}

static void demo_params(struct zcg_params *p)
{
    zcg_params_neutral(p);
    p->exposure_ev = 0.35f;
    p->temperature_k = 4800.0f;
    p->tint = 0.12f;
    p->contrast = 1.2f;
    p->saturation = 1.15f;
    p->lift[2] = 0.02f;
    p->gamma[0] = 0.92f;
    p->gain[0] = 1.08f;
    p->shadow_tint[2] = 0.55f;
    p->highlight_tint[0] = 0.95f;
    p->highlight_tint[1] = 0.80f;
    p->split_balance = -0.2f;
    p->split_strength = 0.4f;
}

static uint64_t test_golden(void)
{
    struct zcg_params p;
    static float rgb[17 * 17 * 17 * 3];
    float dst[sizeof k_src / sizeof k_src[0]];
    struct zcg_lut3d lut = {17, rgb};
    uint64_t digest = 0;
    demo_params(&p);
    assert(zcg_lut_bake(&p, &lut) == ZCG_OK);
    assert(zcg_apply_image(&lut, k_src, dst, 8, 0.85f) == ZCG_OK);
    assert(zcg_image_digest(dst, 8, &digest) == ZCG_OK);
    return digest;
}

int main(void)
{
    static float big[33 * 33 * 33 * 3];
    static float mid[17 * 17 * 17 * 3];
    float small[2 * 2 * 2 * 3];
    uint64_t digest;
    test_neutral_values();
    test_identity(2, small);
    test_identity(17, mid);
    test_identity(33, big);
    test_linear_eval();
    test_known_grade();
    test_white_balance();
    test_corners_and_ramp();
    test_reject_params();
    test_reject_calls();
    test_blend_and_zero();
    digest = test_golden();
    if (digest != ZCG_GOLDEN)
        fprintf(stderr, "digest %016" PRIx64 "\n", digest);
    assert(digest == ZCG_GOLDEN);
    printf("zcolorgrade FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}

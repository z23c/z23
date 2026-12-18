/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <zcolor/zcolor.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const struct zcol_rgb black = {0}, white = {1, 1, 1};
static const struct zcol_rgb red = {1, 0, 0}, blue = {0, 0, 1};
static unsigned errors;
static uint64_t digest = UINT64_C(14695981039346656037);

static void check(bool ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "Failed %s\n", what);
        ++errors;
    }
}

/* Hash quantized numbers in little-endian order, independent of struct layout. */
static void sample(float x)
{
    uint32_t word = (uint32_t)lround((double)x * 1000000);
    for (int i = 0; i < 4; ++i) {
        digest ^= word & 255u;
        digest *= UINT64_C(1099511628211);
        word >>= 8;
    }
}

static void record(struct zcol_rgb c)
{
    sample(c.r);
    sample(c.g);
    sample(c.b);
}

static bool equal(struct zcol_rgb a, struct zcol_rgb b)
{
    return a.r == b.r && a.g == b.g && a.b == b.b;
}

static bool near(struct zcol_rgb a, struct zcol_rgb b, double eps)
{
    return fabs((double)a.r - b.r) < eps && fabs((double)a.g - b.g) < eps &&
           fabs((double)a.b - b.b) < eps;
}

static void roundtrip(struct zcol_rgb c)
{
    struct zcol_rgb lin, back;
    struct zcol_oklab lab;
    check(zcol_srgb_to_linear(c, &lin), "decode");
    record(lin);
    check(zcol_linear_to_srgb(lin, &back), "encode");
    check(near(c, back, 1e-6), "sRGB roundtrip");
    check(zcol_linear_to_oklab(c, &lab), "forward");
    sample(lab.l);
    sample(lab.a);
    sample(lab.b);
    check(zcol_oklab_to_linear(lab, &back), "inverse");
    check(near(c, back, 1e-5), "OKLab roundtrip");
    record(back);
}

static void conversions(void)
{
    for (int i = 0; i < 256; ++i) {
        float x = i / 255.0f;
        roundtrip((struct zcol_rgb){x, x, x});
    }
    for (int i = 0; i < 8; ++i)
        roundtrip((struct zcol_rgb){i & 1, (i >> 1) & 1, i >> 2});
    struct zcol_rgb c = {0.04f, 0.041f, 0.5f};
    check(zcol_srgb_to_linear(c, &c), "in-place decode");
    check(near(c, (struct zcol_rgb){0.003095975f, 0.003174279f, 0.21404114f}, 1e-7),
          "IEC branches");
    check(zcol_linear_to_srgb(c, &c), "in-place encode");
    check(near(c, (struct zcol_rgb){0.04f, 0.041f, 0.5f}, 1e-7), "IEC inverse");
    struct zcol_oklab lab;
    check(zcol_linear_to_oklab(red, &lab), "red");
    check(fabs(lab.l - 0.62795536) < 1e-7 && fabs(lab.a - 0.22486306) < 1e-7 &&
          fabs(lab.b - 0.12584630) < 1e-7, "red coordinates");
}

static void blending(void)
{
    struct zcol_rgb c, a = {0.13f, 0.47f, 0.99f};
    check(zcol_mix_oklab(a, blue, 0, &c) && equal(a, c), "start");
    check(zcol_mix_oklab(red, a, 1, &c) && equal(a, c), "end");
    check(zcol_mix_oklab(red, blue, 0.5f, &c), "mix");
    check(near(c, (struct zcol_rgb){0.550441f, 0.325621f, 0.636501f}, 1e-6), "midpoint");
    record(c);
    check(zcol_mix_oklab((struct zcol_rgb){0, 1, 0}, blue, 0.5f, &c), "gamut clipping");
    check(c.r == 0 && c.g > 0 && c.b > 0, "clipped red");
}

static void mapping(enum zcol_tonemap mode, float expected)
{
    struct zcol_rgb out;
    float last = 0;
    for (int i = 0; i <= 1000; ++i) {
        float x = i / 10.0f;
        check(zcol_tonemap_hdr((struct zcol_rgb){x, 0, 1}, 1, mode, &out), "map");
        check(out.r >= last && out.r <= 1, "monotone bounded");
        check(out.g == 0 && fabs(out.b - expected) < 1e-7, "curve anchors");
        last = out.r;
        record(out);
    }
    check(zcol_tonemap_hdr((struct zcol_rgb){FLT_MAX, 0, 0}, FLT_MAX, mode, &out) &&
          equal(out, red), "extreme exposure");
}

static void contrast(void)
{
    float x, y;
    check(zcol_wcag_contrast(black, white, &x) && x == 21, "black white");
    check(zcol_wcag_contrast(blue, blue, &x) && x == 1, "equal colors");
    check(zcol_wcag_contrast(red, blue, &x), "red blue");
    check(zcol_wcag_contrast(blue, red, &y) && x == y, "symmetry");
    check(fabs(x - 0.2626 / 0.1222) < 1e-6, "luminance weights");
    sample(x);
}

static void bad_rgb(struct zcol_rgb c)
{
    struct zcol_rgb out = white;
    struct zcol_oklab lab = {1, 1, 1};
    float ratio = 1;
    check(!zcol_srgb_to_linear(c, &out) && equal(out, black), "bad sRGB");
    out = white;
    check(!zcol_linear_to_srgb(c, &out) && equal(out, black), "bad linear");
    check(!zcol_linear_to_oklab(c, &lab), "bad forward");
    check(lab.l == 0 && lab.a == 0 && lab.b == 0, "zero lab");
    out = white;
    check(!zcol_mix_oklab(white, c, 0, &out) && equal(out, black), "bad endpoint");
    check(!zcol_wcag_contrast(c, white, &ratio) && ratio == 0, "bad contrast");
}

static void rejection(void)
{
    bad_rgb((struct zcol_rgb){NAN, 0, 0});
    bad_rgb((struct zcol_rgb){0, -0.1f, 0});
    bad_rgb((struct zcol_rgb){0, 0, 1.01f});
    bad_rgb((struct zcol_rgb){INFINITY, 0, 0});
    const float bad[] = {-1, 1.1f, NAN, INFINITY};
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        struct zcol_rgb out = white;
        check(!zcol_mix_oklab(black, white, bad[i], &out) && equal(out, black), "bad t");
        out = white;
        struct zcol_oklab lab = {bad[i], 0, 0};
        check(!zcol_oklab_to_linear(lab, &out) && equal(out, black), "bad lightness");
    }
    struct zcol_rgb out = white;
    check(!zcol_oklab_to_linear((struct zcol_oklab){0.5f, NAN, 0}, &out) &&
          equal(out, black), "bad chroma");
    out = white;
    check(!zcol_oklab_to_linear((struct zcol_oklab){0.5f, 1, 1}, &out) &&
          equal(out, black), "outside gamut");
}

static void bad_hdr(struct zcol_rgb hdr, float exposure, enum zcol_tonemap mode)
{
    struct zcol_rgb out = white;
    check(!zcol_tonemap_hdr(hdr, exposure, mode, &out) && equal(out, black), "bad HDR");
}

static void null_outputs(void)
{
    check(!zcol_srgb_to_linear(black, NULL), "null decode");
    check(!zcol_linear_to_srgb(black, NULL), "null encode");
    check(!zcol_linear_to_oklab(black, NULL), "null forward");
    check(!zcol_oklab_to_linear((struct zcol_oklab){0}, NULL), "null inverse");
    check(!zcol_mix_oklab(red, blue, 0, NULL), "null mix");
    check(!zcol_tonemap_hdr(white, 1, ZCOL_TM_CLAMP, NULL), "null map");
    check(!zcol_wcag_contrast(black, white, NULL), "null ratio");
}

int main(void)
{
    conversions();
    blending();
    mapping(ZCOL_TM_REINHARD, 0.5f);
    mapping(ZCOL_TM_ACES_FILMIC, 0.80379747f);
    mapping(ZCOL_TM_CLAMP, 1);
    struct zcol_rgb c;
    check(zcol_tonemap_hdr(white, 0.5f, ZCOL_TM_CLAMP, &c) && c.r == 0.5f, "exposure");
    contrast();
    rejection();
    bad_hdr((struct zcol_rgb){-1, 0, 0}, 1, ZCOL_TM_CLAMP);
    bad_hdr((struct zcol_rgb){0, NAN, 0}, 1, ZCOL_TM_REINHARD);
    bad_hdr((struct zcol_rgb){0, 0, INFINITY}, 1, ZCOL_TM_ACES_FILMIC);
    bad_hdr(white, 0, ZCOL_TM_CLAMP);
    bad_hdr(white, -1, ZCOL_TM_CLAMP);
    bad_hdr(white, NAN, ZCOL_TM_CLAMP);
    bad_hdr(white, INFINITY, ZCOL_TM_CLAMP);
    bad_hdr(white, 1, (enum zcol_tonemap)3);
    null_outputs();
    printf("zcolor FNV-1a-64 %016" PRIx64 "\n", digest);
    return errors != 0;
}

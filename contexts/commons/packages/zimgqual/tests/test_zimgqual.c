/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zimgqual/zimgqual.h"

#undef NDEBUG
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
static int g_fail;
static void expect_true(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "fail %s\n", msg);
        g_fail++;
    }
}

static int near(double a, double b, double tol)
{
    return fabs(a - b) <= tol;
}
static void fill_u8(uint8_t *p, uint32_t n, uint8_t v)
{
    uint32_t i;

    for (i = 0; i < n; i++)
        p[i] = v;
}

static void checker_u8(uint8_t *p, uint32_t w, uint32_t h)
{
    uint32_t y, x;

    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            uint8_t v = ((x + y) & 1u) ? 132 : 124;
            size_t i = ((size_t)y * w + x) * 4u;
            p[i] = v;
            p[i + 1] = v;
            p[i + 2] = v;
            p[i + 3] = 255;
        }
    }
}

static void flatten_u8(uint8_t *p, uint32_t w, uint32_t rw, uint32_t rh, uint8_t v)
{
    uint32_t y, x;

    for (y = 0; y < rh; y++) {
        for (x = 0; x < rw; x++) {
            size_t i = ((size_t)y * w + x) * 4u;
            p[i] = v;
            p[i + 1] = v;
            p[i + 2] = v;
            p[i + 3] = 255;
        }
    }
}

static void columns_u8(uint8_t *p, uint32_t w, uint32_t h, uint32_t shift)
{
    uint32_t y, x;

    for (y = 0; y < h; y++) {
        for (x = 0; x < w; x++) {
            uint8_t v = (((x + shift) & 1u) != 0u) ? 200 : 40;
            size_t i = ((size_t)y * w + x) * 4u;
            p[i] = v;
            p[i + 1] = v;
            p[i + 2] = v;
            p[i + 3] = 255;
        }
    }
}

static void test_identical(void)
{
    static uint8_t a[16 * 16 * 4], b[16 * 16 * 4];
    ziq_image ta = { a, 16, 16, ZIQ_RGBA8 };
    ziq_image tb = { b, 16, 16, ZIQ_RGBA8 };
    ziq_error e;
    ziq_ssim s;

    checker_u8(a, 16, 16);
    memcpy(b, a, sizeof a);
    expect_true(ziq_error_measure(&ta, &tb, NULL, &e) == ZIQ_OK, "id err");
    expect_true(e.rmse == 0.0 && e.mae == 0.0 && e.peak == 0.0, "id zero");
    expect_true(e.hdr_rel == 0.0, "id rel");
    expect_true(isinf(e.psnr_db) && e.psnr_db > 0.0, "id psnr");
    expect_true(ziq_ssim_measure(&ta, &tb, NULL, NULL, &s) == ZIQ_OK, "id ssim");
    expect_true(near(s.ssim, 1.0, 1e-6), "id mean");
    expect_true(s.min_window_ssim == 1.0, "id min");
    expect_true(s.luminance == 1.0 && s.contrast == 1.0 && s.structure == 1.0,
                "id terms");
}

static void test_shift10(void)
{
    static uint8_t a[16 * 16 * 4], b[16 * 16 * 4];
    ziq_image ta = { a, 16, 16, ZIQ_RGBA8 };
    ziq_image tb = { b, 16, 16, ZIQ_RGBA8 };
    ziq_error e;
    ziq_ssim s;
    double want = 20.0 * log10(255.0 / 10.0);

    fill_u8(a, 16 * 16 * 4, 40);
    fill_u8(b, 16 * 16 * 4, 50);
    expect_true(ziq_error_measure(&ta, &tb, NULL, &e) == ZIQ_OK, "s10 err");
    expect_true(near(e.rmse, 10.0, 1e-12), "s10 rmse");
    expect_true(near(e.mae, 10.0, 1e-12), "s10 mae");
    expect_true(near(e.peak, 10.0, 1e-12), "s10 peak");
    expect_true(near(e.psnr_db, want, 1e-12), "s10 formula");
    expect_true(near(e.psnr_db, 28.1308, 1e-4), "s10 db");
    expect_true(ziq_ssim_measure(&ta, &tb, NULL, NULL, &s) == ZIQ_OK, "s10 ssim");
    expect_true(s.ssim < 1.0 && s.min_window_ssim < 1.0, "s10 below");
    expect_true(s.ssim > 0.9, "s10 still high");
}

static void test_local(void)
{
    enum { N = 64 };
    static uint8_t a[N * N * 4], b[N * N * 4];
    ziq_image ta = { a, N, N, ZIQ_RGBA8 };
    ziq_image tb = { b, N, N, ZIQ_RGBA8 };
    ziq_roi roi = { 0, 0, 8, 8 };
    ziq_error eg, er;
    ziq_ssim s;
    double c2 = (0.03 * 255.0) * (0.03 * 255.0);

    checker_u8(a, N, N);
    checker_u8(b, N, N);
    flatten_u8(a, N, 8, 8, 128);
    expect_true(ziq_error_measure(&ta, &tb, NULL, &eg) == ZIQ_OK, "loc g");
    expect_true(ziq_error_measure(&ta, &tb, &roi, &er) == ZIQ_OK, "loc r");
    expect_true(eg.psnr_db > 50.0, "loc psnr high");
    expect_true(er.rmse > 3.0 && er.rmse > eg.rmse * 5.0, "loc roi");
    expect_true(er.psnr_db < eg.psnr_db, "loc roi psnr");
    expect_true(ziq_ssim_measure(&ta, &tb, NULL, NULL, &s) == ZIQ_OK, "loc ssim");
    expect_true(s.ssim > 0.95, "loc mean hides");
    expect_true(s.min_window_ssim < 0.9, "loc min catches");
    expect_true(near(s.min_window_ssim, c2 / (16.0 + c2), 1e-9), "loc analytic");
}

static void test_shift_columns(void)
{
    static uint8_t a[32 * 32 * 4], b[32 * 32 * 4];
    ziq_image ta = { a, 32, 32, ZIQ_RGBA8 };
    ziq_image tb = { b, 32, 32, ZIQ_RGBA8 };
    ziq_ssim s;

    columns_u8(a, 32, 32, 1);
    columns_u8(b, 32, 32, 0);
    expect_true(ziq_ssim_measure(&ta, &tb, NULL, NULL, &s) == ZIQ_OK, "col");
    expect_true(s.ssim < 0.2 && s.min_window_ssim < 0.2, "col low");
}

static void test_hdr(void)
{
    float a[3] = { 2.f, 2.f, 2.f };
    float b[3] = { 1.f, 1.f, 1.f };
    float c[12], d[12];
    ziq_image ta = { a, 1, 1, ZIQ_RGB32F };
    ziq_image tb = { b, 1, 1, ZIQ_RGB32F };
    ziq_image tc = { c, 2, 2, ZIQ_RGB32F };
    ziq_image td = { d, 2, 2, ZIQ_RGB32F };
    ziq_ssim_config cfg = { 2, 1.0 };
    ziq_error e;
    ziq_ssim s;
    int i;

    expect_true(ziq_error_measure(&ta, &tb, NULL, &e) == ZIQ_OK, "hdr err");
    expect_true(near(e.rmse, 1.0, 1e-12), "hdr rmse");
    expect_true(near(e.mae, 1.0, 1e-12), "hdr mae");
    expect_true(near(e.hdr_rel, 1.0 / 3.0, 1e-12), "hdr rel");
    expect_true(near(e.psnr_db, 0.0, 1e-12), "hdr psnr");
    for (i = 0; i < 12; i++) {
        c[i] = 1000.f;
        d[i] = 1000.5f;
    }
    expect_true(ziq_error_measure(&tc, &td, NULL, &e) == ZIQ_OK, "hi err");
    expect_true(near(e.rmse, 0.5, 1e-6), "hi rmse");
    expect_true(e.hdr_rel < 0.001, "hi rel");
    expect_true(ziq_ssim_measure(&tc, &td, NULL, &cfg, &s) == ZIQ_OK, "hi ssim");
    expect_true(s.ssim < 1.0, "hi below");
    for (i = 0; i < 12; i++)
        d[i] = 1000.f;
    expect_true(ziq_ssim_measure(&tc, &td, NULL, &cfg, &s) == ZIQ_OK, "hf ssim");
    expect_true(s.ssim == 1.0 && s.min_window_ssim == 1.0, "hf one");
}

static void test_reject(void)
{
    static uint8_t a[8 * 8 * 4], b[8 * 8 * 4], big[64];
    float f[12], g[12];
    ziq_image ta = { a, 8, 8, ZIQ_RGBA8 };
    ziq_image tb = { b, 8, 8, ZIQ_RGBA8 };
    ziq_image tz = { a, 0, 8, ZIQ_RGBA8 };
    ziq_image tf = { f, 2, 2, ZIQ_RGB32F };
    ziq_image tg = { g, 2, 2, ZIQ_RGB32F };
    ziq_image part = { big + 8, 2, 2, ZIQ_RGBA8 };
    ziq_image base = { big, 2, 2, ZIQ_RGBA8 };
    ziq_roi oob = { 1, 0, 8, 8 };
    ziq_roi zero = { 0, 0, 0, 4 };
    ziq_error e;

    fill_u8(a, sizeof a, 10);
    fill_u8(b, sizeof b, 10);
    memset(f, 0, sizeof f);
    memset(g, 0, sizeof g);
    expect_true(ziq_error_measure(&tz, &tb, NULL, &e) == ZIQ_ERR_DIM, "zero");
    expect_true(ziq_error_measure(&ta, &tb, &oob, &e) == ZIQ_ERR_ROI, "oob");
    expect_true(ziq_error_measure(&ta, &tb, &zero, &e) == ZIQ_ERR_DIM, "roi0");
    expect_true(ziq_error_measure(&ta, &ta, NULL, &e) == ZIQ_ERR_ALIAS, "alias");
    expect_true(ziq_error_measure(&base, &part, NULL, &e) == ZIQ_ERR_ALIAS, "over");
    expect_true(ziq_error_measure(&ta, &tb, NULL, NULL) == ZIQ_ERR_NULL, "null");
    f[1] = NAN;
    expect_true(ziq_error_measure(&tf, &tg, NULL, &e) == ZIQ_ERR_NAN, "nan");
    f[1] = INFINITY;
    expect_true(ziq_error_measure(&tf, &tg, NULL, &e) == ZIQ_ERR_NAN, "inf");
    ta.format = 9;
    expect_true(ziq_error_measure(&ta, &tb, NULL, &e) == ZIQ_ERR_FORMAT, "fmt");
}

static int digest_eq(const uint8_t *d, const uint8_t *e)
{
    int i;

    for (i = 0; i < ZIQ_DIGEST_LEN; i++) {
        if (d[i] != e[i])
            return 0;
    }
    return 1;
}

static void test_digest(void)
{
    static const uint8_t empty[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66, 0x51, 0xc1, 0x47, 0x56,
        0xa0, 0x61, 0xd6, 0x62, 0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    static const uint8_t abc[32] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d,
        0x6b, 0xd3, 0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b,
        0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32
    };
    uint8_t out[32];
    static uint8_t a[8 * 8 * 4], b[8 * 8 * 4];
    ziq_image ta = { a, 8, 8, ZIQ_RGBA8 };
    ziq_image tb = { b, 8, 8, ZIQ_RGBA8 };
    ziq_gate gate = { 0.99, 40.0, 0.1, 1.0 };
    ziq_report r1, r2;

    ziq_digest("", 0, out);
    expect_true(digest_eq(out, empty), "sha3 empty");
    ziq_digest("abc", 3, out);
    expect_true(digest_eq(out, abc), "sha3 abc");
    fill_u8(a, sizeof a, 20);
    fill_u8(b, sizeof b, 20);
    expect_true(ziq_qualify(&ta, &tb, NULL, NULL, &gate, 1.0, NULL, 0, &r1) == ZIQ_OK,
                "q ok");
    expect_true(r1.pass == 1, "q pass");
    expect_true(ziq_qualify(&ta, &tb, NULL, NULL, &gate, 1.0, NULL, 0, &r2) == ZIQ_OK,
                "q2");
    expect_true(digest_eq(r1.digest, r2.digest), "digest stable");
    b[0] = 21;
    expect_true(ziq_qualify(&ta, &tb, NULL, NULL, &gate, 1.0, NULL, 0, &r2) == ZIQ_OK,
                "q3");
    expect_true(!digest_eq(r1.digest, r2.digest), "digest changes");
}

static void test_gate_and_heat(void)
{
    static uint8_t a[4 * 4 * 4], b[4 * 4 * 4], heat[4 * 4 * 3];
    ziq_image ta = { a, 4, 4, ZIQ_RGBA8 };
    ziq_image tb = { b, 4, 4, ZIQ_RGBA8 };
    ziq_gate loose = { 0.9, 28.0, 10.0, 10.0 };
    ziq_gate tight = { 0.99, 40.0, 1.0, 1.0 };
    ziq_gate bad = { NAN, 1.0, 1.0, 1.0 };
    ziq_report rep;
    ziq_ssim_config cfg = { 4, 255.0 };

    fill_u8(a, sizeof a, 40);
    fill_u8(b, sizeof b, 50);
    expect_true(ziq_qualify(&ta, &tb, NULL, &cfg, &loose, 40.0, heat, sizeof heat,
                            &rep) == ZIQ_OK, "gate call");
    expect_true(rep.pass == 1, "gate pass");
    expect_true(heat[0] == 0 && heat[2] > 0 && heat[2] < 200, "heat blue");
    expect_true(ziq_qualify(&ta, &tb, NULL, &cfg, &tight, 10.0, NULL, 0, &rep) == ZIQ_OK,
                "gate tight");
    expect_true(rep.pass == 0, "gate fail");
    expect_true(ziq_qualify(&ta, &tb, NULL, &cfg, &bad, 10.0, NULL, 0, &rep) == ZIQ_ERR_NAN,
                "gate nan");
    fill_u8(a, sizeof a, 0);
    fill_u8(b, sizeof b, 0);
    a[0] = 30;
    expect_true(ziq_heatmap(&ta, &tb, NULL, 10.0, heat, sizeof heat) == ZIQ_OK, "clip");
    expect_true(heat[0] == 255 && heat[1] == 0 && heat[2] == 0, "heat red");
    expect_true(heat[3] == 0 && heat[4] == 0 && heat[5] == 0, "heat black");
    expect_true(ziq_heatmap(&ta, &tb, NULL, 10.0, a, sizeof a) == ZIQ_ERR_ALIAS, "heat alias");
    expect_true(ziq_heatmap(&ta, &tb, NULL, 0.0, heat, sizeof heat) == ZIQ_ERR_RANGE, "amp");
}

#include "test_temporal.h"

int main(void)
{
    test_identical();
    test_shift10();
    test_local();
    test_shift_columns();
    test_hdr();
    test_reject();
    test_digest();
    test_gate_and_heat();
    test_temporal_ramp();
    test_temporal_ssim();
    test_temporal_rgba();
    test_temporal_errors();
    test_continuity_doorway();
    test_continuity_errors();
    test_continuity_overlap();
    if (g_fail != 0) {
        fprintf(stderr, "%d failed\n", g_fail);
        return 1;
    }
    printf("zimgqual tests ok\n");
    return 0;
}


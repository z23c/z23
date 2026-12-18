/* Qualification suite for zimage codecs and pixel checks. */
#include "zimage/zimage.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

enum { SW = 96, SH = 64, SN = SW * SH, BW = 63, BH = 47, BN = BW * BH };

static uint8_t g_px[SN * 4];
static uint8_t g_enc[SN * 5 + 64];
static uint8_t g_dec[SN * 4];
static uint8_t g_bpx[BN * 4];
static uint8_t g_benc[BN * 5 + 64];
static uint8_t g_bdec[BN * 4];
static int g_fail;

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "fail: %s\n", msg);
        g_fail++;
    }
}

static void paint(uint8_t *p, uint32_t x, uint32_t y)
{
    if (y < 48u) {
        uint8_t band = (uint8_t)((y / 8u) * 40u);
        p[0] = band;
        p[1] = (uint8_t)(220u - band);
        p[2] = 30u;
        p[3] = 255u;
        return;
    }
    if (y < 52u) {
        p[0] = (uint8_t)x;
        p[1] = 40u;
        p[2] = 40u;
        p[3] = 255u;
        return;
    }
    if (y < 56u) {
        p[0] = 20u;
        p[1] = (uint8_t)(x * 3u);
        p[2] = 20u;
        p[3] = 255u;
        return;
    }
    if (y < 60u) {
        uint8_t c = ((x ^ y) & 1u) ? 240u : 15u;
        p[0] = c;
        p[1] = c;
        p[2] = (uint8_t)(255u - c);
        p[3] = 255u;
        return;
    }
    p[0] = 20u;
    p[1] = 180u;
    p[2] = 90u;
    p[3] = (uint8_t)((x * 255u) / (SW - 1u));
}

static void fill_scene(void)
{
    uint32_t y, x;
    for (y = 0; y < SH; y++) {
        for (x = 0; x < SW; x++)
            paint(g_px + ((size_t)y * SW + x) * 4u, x, y);
    }
}

static void fill_small(int vary_a)
{
    uint32_t y, x;
    for (y = 0; y < BH; y++) {
        for (x = 0; x < BW; x++) {
            uint8_t *d = g_bpx + ((size_t)y * BW + x) * 4u;
            d[0] = (uint8_t)(x * 3u);
            d[1] = (uint8_t)(y * 5u);
            d[2] = (uint8_t)(x + y);
            d[3] = vary_a ? (uint8_t)(64u + (x & 127u)) : 255u;
        }
    }
}

static int qoi_huge(void)
{
    uint8_t b[22];
    uint8_t dummy[4];
    struct zimg_info info;
    memset(b, 0, sizeof b);
    b[0] = 'q';
    b[1] = 'o';
    b[2] = 'i';
    b[3] = 'f';
    memset(b + 4, 0xff, 8);
    b[12] = 4u;
    b[21] = 1u;
    return zimg_qoi_decode(b, sizeof b, dummy, sizeof dummy, &info);
}

static void qoi_prefixes(size_t n)
{
    size_t i;
    struct zimg_info info;
    for (i = 0; i < n; i++) {
        if (zimg_qoi_decode(g_enc, i, g_dec, sizeof g_dec, &info) == ZIMG_OK)
            expect(0, "qoi prefix");
    }
}

static void test_qoi(void)
{
    size_t n = 0;
    struct zimg_info info;
    uint8_t one[4] = {0, 0, 0, 255};
    uint8_t enc[32], dec[4];
    size_t elen = 0;
    int rc = zimg_qoi_encode(g_px, SW, SH, 4u, 0u, g_enc, sizeof g_enc, &n);
    fill_scene();
    rc = zimg_qoi_encode(g_px, SW, SH, 4u, 0u, g_enc, sizeof g_enc, &n);
    expect(rc == ZIMG_OK, "qoi enc");
    expect(n > 22u && n * 2u <= (size_t)SN * 4u, "qoi ratio");
    rc = zimg_qoi_decode(g_enc, n, g_dec, sizeof g_dec, &info);
    expect(rc == ZIMG_OK, "qoi dec");
    expect(info.width == SW && info.height == SH && info.channels == 4u, "qoi dim");
    expect(memcmp(g_px, g_dec, sizeof g_px) == 0, "qoi pixels");
    qoi_prefixes(n);
    g_enc[0] ^= 1u;
    expect(zimg_qoi_decode(g_enc, n, g_dec, sizeof g_dec, &info) != ZIMG_OK, "qoi magic");
    g_enc[0] ^= 1u;
    g_enc[n - 1u] ^= 1u;
    expect(zimg_qoi_decode(g_enc, n, g_dec, sizeof g_dec, &info) != ZIMG_OK, "qoi end");
    expect(qoi_huge() == ZIMG_ERR_OVERFLOW, "qoi overflow");
    expect(zimg_qoi_encode(one, 0u, 1u, 4u, 0u, enc, sizeof enc, &elen) == ZIMG_ERR_RANGE,
           "qoi zero");
    rc = zimg_qoi_encode(one, 1u, 1u, 4u, 1u, enc, sizeof enc, &elen);
    expect(rc == ZIMG_OK, "qoi one enc");
    rc = zimg_qoi_decode(enc, elen, dec, sizeof dec, &info);
    expect(rc == ZIMG_OK && memcmp(one, dec, 4) == 0 && info.colorspace == 1u, "qoi one");
}

static void rt_tga(int depth, int rle, int orient, const char *name)
{
    size_t n = 0;
    struct zimg_info info;
    int rc = zimg_tga_encode(g_bpx, BW, BH, depth, rle, orient,
                             g_benc, sizeof g_benc, &n);
    expect(rc == ZIMG_OK, name);
    rc = zimg_tga_decode(g_benc, n, g_bdec, sizeof g_bdec, &info);
    expect(rc == ZIMG_OK, name);
    expect(info.width == BW && info.height == BH, name);
    expect(memcmp(g_bpx, g_bdec, sizeof g_bpx) == 0, name);
}

static void rt_bmp(int depth, size_t want, const char *name)
{
    size_t n = 0;
    struct zimg_info info;
    int rc = zimg_bmp_encode(g_bpx, BW, BH, depth, g_benc, sizeof g_benc, &n);
    expect(rc == ZIMG_OK && n == want, name);
    rc = zimg_bmp_decode(g_benc, n, g_bdec, sizeof g_bdec, &info);
    expect(rc == ZIMG_OK, name);
    expect(memcmp(g_bpx, g_bdec, sizeof g_bpx) == 0, name);
}

static void test_reject_headers(size_t tga_n, size_t bmp_n)
{
    struct zimg_info info;
    expect(zimg_tga_decode(g_benc, 10u, g_bdec, sizeof g_bdec, &info) != ZIMG_OK,
           "tga short");
    expect(zimg_bmp_decode(g_benc, 10u, g_bdec, sizeof g_bdec, &info) != ZIMG_OK,
           "bmp short");
    if (tga_n > 18u) {
        uint8_t typ = g_benc[2];
        g_benc[2] = 9u;
        expect(zimg_tga_decode(g_benc, tga_n, g_bdec, sizeof g_bdec, &info) != ZIMG_OK,
               "tga type");
        g_benc[2] = typ;
    }
    if (bmp_n > 54u) {
        g_benc[0] ^= 1u;
        expect(zimg_bmp_decode(g_benc, bmp_n, g_bdec, sizeof g_bdec, &info) != ZIMG_OK,
               "bmp magic");
    }
}

static void test_tga_bmp(void)
{
    size_t n = 0;
    fill_small(0);
    rt_tga(24, 0, ZIMG_BOTTOM_UP, "tga24 raw down");
    rt_tga(24, 1, ZIMG_TOP_DOWN, "tga24 rle up");
    rt_bmp(24, 9078u, "bmp24 pad");
    fill_small(1);
    rt_tga(32, 0, ZIMG_TOP_DOWN, "tga32 raw up");
    rt_tga(32, 1, ZIMG_BOTTOM_UP, "tga32 rle down");
    rt_bmp(32, 11898u, "bmp32");
    zimg_tga_encode(g_bpx, BW, BH, 32, 1, ZIMG_TOP_DOWN, g_benc, sizeof g_benc, &n);
    test_reject_headers(n, 0u);
    zimg_bmp_encode(g_bpx, BW, BH, 32, g_benc, sizeof g_benc, &n);
    test_reject_headers(0u, n);
}

static int near_f(double a, double b)
{
    double d = a - b;
    if (d < 0.0) d = -d;
    return d < 1e-9;
}

static void test_psnr(void)
{
    struct zimg_diff d;
    uint8_t img[16 * 16 * 4];
    uint8_t pert[16 * 16 * 4];
    double mse = 1.0 / (double)(16u * 16u * 4u);
    double db = 10.0 * log10((255.0 * 255.0) / mse);
    memset(img, 40, sizeof img);
    expect(zimg_compare(img, img, 256u, 4, &d) == ZIMG_OK, "psnr call");
    expect(d.mse <= 0.0 && d.mse >= 0.0, "mse zero");
    expect(isinf(d.psnr) && d.psnr > 0.0, "psnr inf");
    memcpy(pert, img, sizeof img);
    pert[10] = (uint8_t)(pert[10] + 1u);
    expect(zimg_compare(img, pert, 256u, 4, &d) == ZIMG_OK, "psnr pert");
    expect(isfinite(d.psnr) && near_f(d.psnr, db) && near_f(d.mse, mse), "psnr db");
}

static void test_pixels(void)
{
    uint8_t src[8] = {255, 0, 0, 128, 10, 20, 30, 0};
    uint8_t dst[8], back[8];
    float lin[4], mid[4];
    uint8_t u[4] = {0, 255, 128, 255};
    uint8_t round[4];
    const char *word = "foobar";
    expect(zimg_premultiply(src, dst, 2) == ZIMG_OK, "pre");
    expect(dst[0] == 128 && dst[1] == 0 && dst[3] == 128, "pre half");
    expect(dst[4] == 0 && dst[5] == 0 && dst[6] == 0 && dst[7] == 0, "pre zero");
    expect(zimg_unpremultiply(dst, back, 1) == ZIMG_OK, "unpre");
    expect(back[0] == 255 && back[3] == 128, "unpre half");
    expect(zimg_rgba8_to_linear(u, lin, 1) == ZIMG_OK, "to lin");
    expect(lin[0] <= 0.f && lin[1] > 0.99f && lin[3] > 0.99f, "lin ends");
    expect(zimg_linear_to_rgba8(lin, round, 1) == ZIMG_OK, "from lin");
    expect(round[0] == 0 && round[1] == 255 && round[3] == 255, "lin round");
    mid[0] = 0.5f;
    mid[1] = 0.5f;
    mid[2] = 0.5f;
    mid[3] = 1.f;
    expect(zimg_linear_to_rgba8(mid, round, 1) == ZIMG_OK, "mid");
    mid[0] = NAN;
    mid[1] = 0.5f;
    mid[2] = -INFINITY;
    mid[3] = NAN;
    expect(zimg_linear_to_rgba8(mid, round, 1) == ZIMG_OK, "nan clamp");
    expect(round[0] == 0 && round[2] == 0 && round[3] == 0, "nan zero");
    expect(zimg_digest(0, 0) == 14695981039346656037ull, "fnv empty");
    expect(zimg_digest((const uint8_t *)"a", 1) == 0xaf63dc4c8601ec8cull, "fnv a");
    expect(zimg_digest((const uint8_t *)word, 6) == 0x85944171f73967e8ull, "fnv word");
}

int main(void)
{
    fill_scene();
    test_qoi();
    test_tga_bmp();
    test_psnr();
    test_pixels();
    if (g_fail) {
        fprintf(stderr, "%d failed\n", g_fail);
        return 1;
    }
    printf("zimage tests ok\n");
    return 0;
}

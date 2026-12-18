/* SPDX-License-Identifier: Apache-2.0
 *
 * Bit-exact vectors, gradient round trip, and fail-closed surface checks.
 */
#include "zbcdec/zbcdec.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails;

static void check(int cond, const char *name)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s\n", name);
        fails++;
    }
}

static void test_bc1(void)
{
    static const uint8_t opaque[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t punch[8] = {
        0x1f, 0x00, 0x00, 0xf8, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t same[8] = {
        0x20, 0x08, 0x20, 0x08, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t want_opaque[64] = {
        8, 4, 0, 255, 0, 0, 0, 255, 5, 2, 0, 255, 2, 1, 0, 255,
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255,
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255,
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255
    };
    static const uint8_t want_punch[64] = {
        0, 0, 255, 255, 255, 0, 0, 255, 127, 0, 127, 255, 0, 0, 0, 0,
        0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255,
        0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255,
        0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255
    };
    static const uint8_t want_same[64] = {
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 0, 0, 0, 0,
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255,
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255,
        8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255, 8, 4, 0, 255
    };
    uint8_t got[64];
    check(zbcdec_decode_bc1_block(opaque, got) == ZBCDEC_OK, "bc1 four st");
    check(memcmp(got, want_opaque, 64) == 0, "bc1 four");
    check(zbcdec_decode_bc1_block(punch, got) == ZBCDEC_OK, "bc1 three st");
    check(memcmp(got, want_punch, 64) == 0, "bc1 three");
    check(zbcdec_decode_bc1_block(same, got) == ZBCDEC_OK, "bc1 equal st");
    check(memcmp(got, want_same, 64) == 0, "bc1 equal");
}

static void test_bc4(void)
{
    static const uint8_t eight[8] = {
        200, 50, 0x88, 0xc6, 0xfa, 0x00, 0x00, 0x00
    };
    static const uint8_t six[8] = {
        10, 200, 0x88, 0xc6, 0xfa, 0x00, 0x00, 0x00
    };
    static const uint8_t want8[16] = {
        200, 50, 178, 157, 135, 114, 92, 71,
        200, 200, 200, 200, 200, 200, 200, 200
    };
    static const uint8_t want6[16] = {
        10, 200, 48, 86, 124, 162, 0, 255,
        10, 10, 10, 10, 10, 10, 10, 10
    };
    uint8_t got[16];
    check(zbcdec_decode_bc4_block(eight, got) == ZBCDEC_OK, "bc4 eight st");
    check(memcmp(got, want8, 16) == 0, "bc4 eight");
    check(zbcdec_decode_bc4_block(six, got) == ZBCDEC_OK, "bc4 six st");
    check(memcmp(got, want6, 16) == 0, "bc4 six");
}

static void test_bc3(void)
{
    static const uint8_t blk[16] = {
        255, 0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x1f, 0x00, 0x00, 0xf8, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t want[64] = {
        0, 0, 255, 0, 255, 0, 0, 255, 85, 0, 170, 255, 170, 0, 85, 255,
        0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255,
        0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255,
        0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255, 0, 0, 255, 255
    };
    uint8_t got[64];
    check(zbcdec_decode_bc3_block(blk, got) == ZBCDEC_OK, "bc3 st");
    check(memcmp(got, want, 64) == 0, "bc3 pixels");
}

static void test_bc5(void)
{
    static const uint8_t blk[16] = {
        200, 0, 0, 0, 0, 0, 0, 0,
        100, 0, 0, 0, 0, 0, 0, 0
    };
    float xyz[48];
    unsigned i;
    check(zbcdec_decode_bc5_block(blk, xyz) == ZBCDEC_OK, "bc5 st");
    check(fabs((double)xyz[0] - (145.0 / 255.0)) < 1e-5, "bc5 x");
    check(fabs((double)xyz[1] - (-55.0 / 255.0)) < 1e-5, "bc5 y");
    for (i = 0; i < 16u; i++) {
        double x = xyz[i * 3u];
        double y = xyz[i * 3u + 1u];
        double z = xyz[i * 3u + 2u];
        double len = sqrt(x * x + y * y + z * z);
        if (!(fabs(len - 1.0) < 1e-5))
            fprintf(stderr, "bc5 len %.9f\n", len);
        check(fabs(len - 1.0) < 1e-5, "bc5 len");
        check(z > 0.0, "bc5 z");
    }
}

static void fill_grad(uint8_t *rgba, unsigned n, unsigned w)
{
    unsigned i;
    for (i = 0; i < n; i++) {
        unsigned x = i % w;
        uint8_t *p = rgba + (size_t)i * 4u;
        p[0] = (uint8_t)((x * 255u) / (w - 1u));
        p[1] = (uint8_t)((x * 180u) / (w - 1u));
        p[2] = (uint8_t)(32u + (x * 160u) / (w - 1u));
        p[3] = 255;
    }
}

static void encode_bc1(const uint8_t *rgba, unsigned w, unsigned h, uint8_t *comp)
{
    unsigned tiles_x = w / 4u;
    unsigned tiles_y = h / 4u;
    unsigned ty;
    unsigned tx;
    for (ty = 0; ty < tiles_y; ty++) {
        for (tx = 0; tx < tiles_x; tx++) {
            uint8_t block_px[64];
            unsigned py;
            unsigned px;
            for (py = 0; py < 4u; py++) {
                for (px = 0; px < 4u; px++) {
                    unsigned x = tx * 4u + px;
                    unsigned y = ty * 4u + py;
                    const uint8_t *s = rgba + ((size_t)y * w + x) * 4u;
                    memcpy(block_px + ((size_t)py * 4u + px) * 4u, s, 4u);
                }
            }
            (void)zbcdec_encode_bc1_block(
                block_px, comp + ((size_t)ty * tiles_x + tx) * 8u);
        }
    }
}

static double mse_rgb(const uint8_t *a, const uint8_t *b, size_t n)
{
    double acc = 0.0;
    size_t i;
    for (i = 0; i < n; i++) {
        double dr = (double)a[i * 4u] - (double)b[i * 4u];
        double dg = (double)a[i * 4u + 1u] - (double)b[i * 4u + 1u];
        double db = (double)a[i * 4u + 2u] - (double)b[i * 4u + 2u];
        acc += dr * dr + dg * dg + db * db;
    }
    return acc / (double)(n * 3u);
}

static void test_psnr(void)
{
    enum { W = 32, H = 32, N = W * H };
    uint8_t src[N * 4];
    uint8_t dec[N * 4];
    uint8_t comp[(W / 4) * (H / 4) * 8];
    double mse;
    double psnr;
    int st;
    fill_grad(src, N, W);
    encode_bc1(src, W, H, comp);
    st = zbcdec_decode(ZBCDEC_BC1, comp, sizeof comp, W, H, dec, sizeof dec);
    check(st == ZBCDEC_OK, "psnr decode");
    mse = mse_rgb(src, dec, N);
    if (mse > 0.0)
        psnr = 10.0 * log10((255.0 * 255.0) / mse);
    else
        psnr = 99.0;
    if (psnr < 34.0)
        fprintf(stderr, "psnr %.3f\n", psnr);
    check(psnr >= 34.0, "psnr");
}

static void test_surface(void)
{
    static const uint8_t tile[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    static const uint8_t px0[4] = {8, 4, 0, 255};
    static const uint8_t px3[4] = {2, 1, 0, 255};
    uint8_t src[64];
    uint8_t dst[13 * 7 * 4];
    uint8_t one_src[8];
    uint8_t one_dst[4];
    uint8_t tiny_src[1] = {0};
    uint8_t tiny_dst[1];
    uint8_t short_src[63];
    uint8_t alias[64];
    uint8_t small[63];
    uint8_t nsrc[16];
    float nrm[3];
    unsigned i;
    int st;
    for (i = 0; i < 8u; i++)
        memcpy(src + (size_t)i * 8u, tile, 8u);
    st = zbcdec_decode(ZBCDEC_BC1, src, sizeof src, 13, 7, dst, sizeof dst);
    check(st == ZBCDEC_OK, "13x7");
    check(memcmp(dst, px0, 4) == 0, "13x7 origin");
    check(memcmp(dst + 12, px3, 4) == 0, "13x7 p3");
    check(memcmp(dst + 360, px0, 4) == 0, "13x7 edge");
    memcpy(one_src, tile, 8);
    st = zbcdec_decode(ZBCDEC_BC1, one_src, 8, 1, 1, one_dst, sizeof one_dst);
    check(st == ZBCDEC_OK, "1x1");
    check(memcmp(one_dst, px0, 4) == 0, "1x1 px");
    memset(nsrc, 0, sizeof nsrc);
    nsrc[0] = 200;
    nsrc[8] = 100;
    st = zbcdec_decode(ZBCDEC_BC5, nsrc, sizeof nsrc, 1, 1, nrm, sizeof nrm);
    check(st == ZBCDEC_OK, "bc5 1x1");
    memset(short_src, 0x11, sizeof short_src);
    memset(dst, 0xA5, sizeof dst);
    st = zbcdec_decode(ZBCDEC_BC1, short_src, sizeof short_src, 13, 7, dst,
                       sizeof dst);
    check(st == ZBCDEC_ERR_TRUNC, "trunc");
    check(dst[0] == 0xA5, "trunc head");
    check(dst[363] == 0xA5, "trunc tail");
    tiny_dst[0] = 0xA5;
    st = zbcdec_decode(ZBCDEC_BC1, tiny_src, 1, 0, 8, tiny_dst, 1);
    check(st == ZBCDEC_ERR_RANGE, "zero dim");
    check(tiny_dst[0] == 0xA5, "zero untouched");
    st = zbcdec_decode(ZBCDEC_BC3, tiny_src, 1, UINT32_MAX, UINT32_MAX, tiny_dst, 1);
    check(st == ZBCDEC_ERR_RANGE, "overflow");
    check(tiny_dst[0] == 0xA5, "overflow untouched");
    memset(alias, 0xA5, sizeof alias);
    memcpy(alias, tile, 8);
    st = zbcdec_decode(ZBCDEC_BC1, alias, 8, 4, 4, alias, 64);
    check(st == ZBCDEC_ERR_ALIAS, "alias");
    check(alias[8] == 0xA5, "alias untouched");
    memset(small, 0xA5, sizeof small);
    st = zbcdec_decode(ZBCDEC_BC1, src, 8, 4, 4, small, sizeof small);
    check(st == ZBCDEC_ERR_SMALL, "small");
    check(small[0] == 0xA5, "small untouched");
    st = zbcdec_decode(ZBCDEC_BC1, NULL, 8, 4, 4, dst, sizeof dst);
    check(st == ZBCDEC_ERR_NULL, "null src");
    st = zbcdec_decode(ZBCDEC_BC1, src, 8, 4, 4, NULL, 64);
    check(st == ZBCDEC_ERR_NULL, "null dst");
    st = zbcdec_decode(9, src, 8, 4, 4, dst, sizeof dst);
    check(st == ZBCDEC_ERR_FORMAT, "format");
    check(zbcdec_compressed_bytes(ZBCDEC_BC1, 13, 7) == 64, "comp 13x7");
    check(zbcdec_decoded_bytes(ZBCDEC_BC1, 13, 7) == 364, "out 13x7");
    check(zbcdec_compressed_bytes(ZBCDEC_BC1, 0, 4) == 0, "comp zero");
    check(zbcdec_compressed_bytes(ZBCDEC_BC3, UINT32_MAX, UINT32_MAX) == 0, "comp ovf");
    check(zbcdec_decoded_bytes(ZBCDEC_BC1, UINT32_MAX, UINT32_MAX) == 0, "out ovf");
}

static void test_digest(void)
{
    static const uint8_t one[1] = {0};
    uint8_t buf[4] = {1, 2, 3, 4};
    uint64_t a = zbcd_digest(buf, 4);
    check(zbcd_digest(NULL, 0) == UINT64_C(0xcbf29ce484222325), "dig empty");
    check(zbcd_digest(one, 1) == UINT64_C(0xaf63bd4c8601b7df), "dig zero");
    check(zbcd_digest(buf, 4) == a, "dig stable");
    buf[0] = (uint8_t)(buf[0] ^ 1u);
    check(zbcd_digest(buf, 4) != a, "dig changes");
}

int main(void)
{
    test_bc1();
    test_bc4();
    test_bc3();
    test_bc5();
    test_psnr();
    test_surface();
    test_digest();
    if (fails) {
        fprintf(stderr, "zbcdec: %d failed\n", fails);
        return 1;
    }
    puts("zbcdec: ok");
    return 0;
}

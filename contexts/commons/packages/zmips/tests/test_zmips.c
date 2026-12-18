/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zmips/zmips.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(unsigned v)
{
    digest ^= v;
    digest *= UINT64_C(1099511628211);
}

static struct zmips_params parm(int filter, int wrap, int space, float cutoff)
{
    struct zmips_params p;
    p.filter = filter;
    p.wrap = wrap;
    p.space = space;
    p.alpha_cutoff = cutoff;
    p.kaiser_beta = 0.f;
    p.coverage_target = -1.f;
    return p;
}

static void down(const struct zmips_image *src, struct zmips_image *dst,
                 const struct zmips_params *p)
{
    float scratch[8192];
    size_t need = 0;
    assert(zmips_scratch_bytes(src->width, src->height, dst->width, dst->height,
                               &need) == ZMIPS_OK);
    assert(need <= sizeof scratch);
    assert(zmips_downsample(src, dst, p, scratch, need) == ZMIPS_OK);
}

static float len3(float x, float y, float z)
{
    return sqrtf(x * x + y * y + z * z);
}

static void test_transfer(void)
{
    int i;
    assert(zmips_srgb_to_linear(0.f) == 0.f);
    assert(zmips_srgb_to_linear(1.f) == 1.f);
    assert(zmips_linear_to_srgb(0.f) == 0.f);
    assert(zmips_linear_to_srgb(1.f) == 1.f);
    assert(zmips_linear_to_srgb8(0.5f) == 188);
    assert(zmips_linear_to_srgb8(0.f) == 0);
    assert(zmips_linear_to_srgb8(1.f) == 255);
    for (i = 0; i < 256; i++) {
        float lin = zmips_srgb8_to_linear((uint8_t)i);
        assert(zmips_linear_to_srgb8(lin) == (uint8_t)i);
    }
    mix(188);
}

static void test_checker(void)
{
    uint8_t src[16] = {
        0, 0, 0, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 0, 0, 0, 255
    };
    uint8_t srgb[4], linear[4];
    struct zmips_image in, out;
    struct zmips_params ps, pl;
    in.width = 2;
    in.height = 2;
    in.format = ZMIPS_RGBA8;
    in.texels = src;
    out = in;
    out.width = 1;
    out.height = 1;
    out.texels = srgb;
    ps = parm(ZMIPS_FILTER_BOX, ZMIPS_WRAP_CLAMP, ZMIPS_SPACE_SRGB, 0.f);
    pl = parm(ZMIPS_FILTER_BOX, ZMIPS_WRAP_CLAMP, ZMIPS_SPACE_LINEAR, 0.f);
    down(&in, &out, &ps);
    assert(srgb[0] == 188 && srgb[1] == 188 && srgb[2] == 188);
    assert(srgb[3] == 255);
    out.texels = linear;
    down(&in, &out, &pl);
    assert(linear[0] == 128 && linear[1] == 128 && linear[2] == 128);
    assert(srgb[0] != linear[0]);
    mix(srgb[0]);
    mix(linear[0]);
}

static void put_n(uint8_t *p, float x, float y, float z, uint8_t rough)
{
    float L = len3(x, y, z);
    p[0] = zmips_snorm_to_u8(x / L);
    p[1] = zmips_snorm_to_u8(y / L);
    p[2] = zmips_snorm_to_u8(z / L);
    p[3] = rough;
}

static void test_normal(void)
{
    uint8_t src[16], dst[4];
    float nx, ny, nz, rough, base;
    struct zmips_image in, out;
    struct zmips_params p;
    put_n(src + 0, 0.8f, 0.f, 1.f, 64);
    put_n(src + 4, -0.8f, 0.f, 1.f, 64);
    put_n(src + 8, -0.8f, 0.f, 1.f, 64);
    put_n(src + 12, 0.8f, 0.f, 1.f, 64);
    in.width = 2;
    in.height = 2;
    in.format = ZMIPS_RGBA8;
    in.texels = src;
    out = in;
    out.width = 1;
    out.height = 1;
    out.texels = dst;
    p = parm(ZMIPS_FILTER_BOX, ZMIPS_WRAP_CLAMP, ZMIPS_SPACE_NORMAL, 0.f);
    down(&in, &out, &p);
    nx = zmips_u8_to_snorm(dst[0]);
    ny = zmips_u8_to_snorm(dst[1]);
    nz = zmips_u8_to_snorm(dst[2]);
    assert(fabsf(len3(nx, ny, nz) - 1.f) < 1e-3f);
    base = zmips_u8_to_unit(64);
    rough = zmips_u8_to_unit(dst[3]);
    assert(rough > base);
    mix(dst[3]);
}

static float cov_u8(const uint8_t *px, uint32_t n, float cutoff)
{
    uint32_t i, hit = 0;
    for (i = 0; i < n; i++) {
        if (zmips_u8_to_unit(px[i * 4u + 3u]) >= cutoff) hit++;
    }
    return (float)hit / (float)n;
}
static void test_cutout(void)
{
    enum { N = 48 };
    static uint8_t src[N * N * 4];
    static uint8_t chain[16384];
    static uint8_t plain[16384];
    static float scratch[12288];
    struct zmips_image in;
    struct zmips_params p;
    struct zmips_layout lay;
    size_t need = 0;
    float base, c1, c2;
    uint32_t x, y;
    for (y = 0; y < N; y++) {
        for (x = 0; x < N; x++) {
            uint8_t *px = src + ((size_t)y * N + x) * 4u;
            int on = (((x >> 2) ^ (y >> 2)) & 1) != 0;
            px[0] = on ? 220 : 20;
            px[1] = 40;
            px[2] = 40;
            px[3] = on ? 255 : 0;
        }
    }
    in.width = N;
    in.height = N;
    in.format = ZMIPS_RGBA8;
    in.texels = src;
    p = parm(ZMIPS_FILTER_BOX, ZMIPS_WRAP_CLAMP, ZMIPS_SPACE_CUTOUT, 0.5f);
    assert(zmips_layout(N, N, ZMIPS_RGBA8, &lay) == ZMIPS_OK);
    assert(lay.count >= 3);
    assert(zmips_scratch_bytes(N, N, N / 2u, N / 2u, &need) == ZMIPS_OK);
    assert(need <= sizeof scratch);
    assert(lay.total <= sizeof chain);
    assert(zmips_chain(&in, &p, chain, sizeof chain, scratch, need, &lay) ==
           ZMIPS_OK);
    base = cov_u8(chain + lay.level[0].offset, lay.level[0].width * lay.level[0].height, 0.5f);
    c1 = cov_u8(chain + lay.level[1].offset, lay.level[1].width * lay.level[1].height, 0.5f);
    c2 = cov_u8(chain + lay.level[2].offset, lay.level[2].width * lay.level[2].height, 0.5f);
    assert(fabsf(c1 - base) < 0.01f);
    assert(fabsf(c2 - base) < 0.01f);
    for (y = 0; y < 8; y++) {
        for (x = 0; x < 8; x++) {
            uint8_t *px = src + ((size_t)y * 8u + x) * 4u;
            px[3] = ((x + y) & 1u) ? 255 : 0;
        }
    }
    in.width = 8;
    in.height = 8;
    p.alpha_cutoff = 0.f;
    assert(zmips_chain(&in, &p, plain, sizeof plain, scratch, need, &lay) ==
           ZMIPS_OK);
    assert(cov_u8(plain + lay.level[1].offset,
                  lay.level[1].width * lay.level[1].height, 0.6f) == 0.f);
    p.alpha_cutoff = 0.6f;
    p.coverage_target = -1.f;
    assert(zmips_chain(&in, &p, chain, sizeof chain, scratch, need, &lay) ==
           ZMIPS_OK);
    assert(cov_u8(chain + lay.level[1].offset,
                  lay.level[1].width * lay.level[1].height, 0.6f) > 0.9f);
    assert(cov_u8(chain + lay.level[2].offset,
                  lay.level[2].width * lay.level[2].height, 0.6f) > 0.9f);
    mix(1);
}
static void test_npot(void)
{
    uint8_t src[7 * 5 * 4];
    uint8_t a[256], b[256];
    struct zmips_image in;
    struct zmips_params p;
    struct zmips_layout lay, lb;
    float scratch[4096];
    size_t need = 0;
    int i;
    for (i = 0; i < 7 * 5; i++) {
        src[i * 4] = (uint8_t)(i * 3);
        src[i * 4 + 1] = 10;
        src[i * 4 + 2] = 200;
        src[i * 4 + 3] = 255;
    }
    assert(zmips_next_dim(7) == 3);
    assert(zmips_next_dim(5) == 2);
    assert(zmips_next_dim(1) == 1);
    assert(zmips_next_dim(0) == 0);
    assert(zmips_layout(7, 5, ZMIPS_RGBA8, &lay) == ZMIPS_OK);
    assert(lay.count == 3);
    assert(lay.level[0].width == 7 && lay.level[0].height == 5);
    assert(lay.level[1].width == 3 && lay.level[1].height == 2);
    assert(lay.level[2].width == 1 && lay.level[2].height == 1);
    assert(lay.level[1].offset == lay.level[0].nbytes);
    assert(lay.total == lay.level[0].nbytes + lay.level[1].nbytes +
                            lay.level[2].nbytes);
    in.width = 7;
    in.height = 5;
    in.format = ZMIPS_RGBA8;
    in.texels = src;
    p = parm(ZMIPS_FILTER_BOX, ZMIPS_WRAP_REPEAT, ZMIPS_SPACE_SRGB, 0.f);
    assert(zmips_scratch_bytes(7, 5, 3, 2, &need) == ZMIPS_OK);
    assert(zmips_chain(&in, &p, a, sizeof a, scratch, need, &lay) == ZMIPS_OK);
    assert(zmips_chain(&in, &p, b, sizeof b, scratch, need, &lb) == ZMIPS_OK);
    assert(zmips_digest(a, (size_t)lay.total) == zmips_digest(b, (size_t)lb.total));
    assert(lay.total == lb.total);
    mix((unsigned)zmips_digest(a, (size_t)lay.total));
    mix((unsigned)(zmips_digest(a, (size_t)lay.total) >> 32));
}
static void test_kernels(void)
{
    uint8_t src[64], ca[16], cb[16], edge[16], clamp[8], rep[8];
    struct zmips_image in, out;
    struct zmips_params p;
    int i, f, w;
    for (i = 0; i < 16; i++) {
        src[i * 4] = 180;
        src[i * 4 + 1] = 180;
        src[i * 4 + 2] = 180;
        src[i * 4 + 3] = 200;
    }
    in.width = 4;
    in.height = 4;
    in.format = ZMIPS_RGBA8;
    in.texels = src;
    out = in;
    out.width = 2;
    out.height = 2;
    for (f = ZMIPS_FILTER_BOX; f <= ZMIPS_FILTER_LANCZOS3; f++) {
        for (w = ZMIPS_WRAP_CLAMP; w <= ZMIPS_WRAP_REPEAT; w++) {
            out.texels = (w == ZMIPS_WRAP_CLAMP) ? ca : cb;
            p = parm(f, w, ZMIPS_SPACE_SRGB, 0.f);
            down(&in, &out, &p);
            for (i = 0; i < 4; i++) {
                assert(out.texels == ca || out.texels == cb);
                assert(((uint8_t *)out.texels)[i * 4] == 180);
                assert(((uint8_t *)out.texels)[i * 4 + 3] == 200);
            }
        }
    }
    edge[0] = 0; edge[1] = 0; edge[2] = 0; edge[3] = 255;
    edge[4] = 0; edge[5] = 0; edge[6] = 0; edge[7] = 255;
    edge[8] = 0; edge[9] = 0; edge[10] = 0; edge[11] = 255;
    edge[12] = 255; edge[13] = 255; edge[14] = 255; edge[15] = 255;
    in.width = 4;
    in.height = 1;
    in.texels = edge;
    out.width = 2;
    out.height = 1;
    out.texels = clamp;
    p = parm(ZMIPS_FILTER_LANCZOS3, ZMIPS_WRAP_CLAMP, ZMIPS_SPACE_LINEAR, 0.f);
    down(&in, &out, &p);
    out.texels = rep;
    p.wrap = ZMIPS_WRAP_REPEAT;
    down(&in, &out, &p);
    assert(clamp[0] != rep[0]);
    mix(clamp[0]);
    mix(rep[0]);
}
static void test_linear_alpha_step(void)
{
    float src[16 * 4] = {0}, dst[8 * 4];
    struct zmips_image in = {16, 1, ZMIPS_RGBA32F, src};
    struct zmips_image out = {8, 1, ZMIPS_RGBA32F, dst};
    struct zmips_params p = parm(ZMIPS_FILTER_LANCZOS3, ZMIPS_WRAP_CLAMP,
                                 ZMIPS_SPACE_LINEAR, 0.f);
    for (unsigned i = in.width / 2; i < in.width; i++)
        src[i * 4 + 3] = 1.f;
    down(&in, &out, &p);
    for (unsigned i = 0; i < out.width * out.height; i++) {
        float alpha = dst[i * 4 + 3];
        assert(alpha >= 0.f && alpha <= 1.f);
    }
}
static void test_guards(void)
{
    struct zmips_image src, dst;
    struct zmips_params p = parm(ZMIPS_FILTER_BOX, ZMIPS_WRAP_CLAMP,
                                 ZMIPS_SPACE_LINEAR, 0.f);
    struct zmips_layout lay;
    uint8_t tex[32];
    float scratch[64];
    uint64_t n = 1;
    size_t need = 1;
    uint64_t empty = zmips_digest(NULL, 0);
    src.width = 2;
    src.height = 2;
    src.format = ZMIPS_RGBA8;
    src.texels = tex;
    dst = src;
    dst.width = 1;
    dst.height = 1;
    dst.texels = tex + 16;
    assert(zmips_downsample(NULL, &dst, &p, scratch, sizeof scratch) ==
           ZMIPS_ERR_NULL);
    assert(zmips_downsample(&src, NULL, &p, scratch, sizeof scratch) ==
           ZMIPS_ERR_NULL);
    assert(zmips_downsample(&src, &dst, NULL, scratch, sizeof scratch) ==
           ZMIPS_ERR_NULL);
    assert(zmips_downsample(&src, &dst, &p, NULL, sizeof scratch) ==
           ZMIPS_ERR_NULL);
    assert(zmips_layout(0, 4, ZMIPS_RGBA8, &lay) == ZMIPS_ERR_RANGE);
    assert(zmips_layout(4, 0, ZMIPS_RGBA8, NULL) == ZMIPS_ERR_NULL);
    assert(zmips_image_bytes(4000000000u, 4000000000u, ZMIPS_RGBA8, &n) ==
           ZMIPS_ERR_OVERFLOW);
    assert(zmips_image_bytes(0, 1, ZMIPS_RGBA8, &n) == ZMIPS_ERR_RANGE);
    dst.texels = tex;
    assert(zmips_downsample(&src, &dst, &p, scratch, sizeof scratch) ==
           ZMIPS_ERR_ALIAS);
    dst.texels = tex + 16;
    assert(zmips_downsample(&src, &dst, &p, tex, sizeof scratch) ==
           ZMIPS_ERR_ALIAS);
    assert(zmips_downsample(&src, &dst, &p, scratch, 4) == ZMIPS_ERR_SMALL);
    p.filter = 9;
    assert(zmips_downsample(&src, &dst, &p, scratch, sizeof scratch) ==
           ZMIPS_ERR_RANGE);
    p.filter = ZMIPS_FILTER_BOX;
    src.format = 7;
    assert(zmips_downsample(&src, &dst, &p, scratch, sizeof scratch) ==
           ZMIPS_ERR_FORMAT);
    assert(zmips_digest(NULL, 0) == empty);
    assert(zmips_digest(NULL, 4) == 0);
    assert(zmips_digest(tex, 4) == zmips_digest(tex, 4));
    assert(zmips_chain(NULL, &p, tex, sizeof tex, scratch, sizeof scratch,
                       &lay) == ZMIPS_ERR_NULL);
    assert(zmips_scratch_bytes(0, 2, 1, 1, &need) == ZMIPS_ERR_RANGE);
    mix(9);
}
int main(void)
{
    test_transfer();
    test_checker();
    test_normal();
    test_cutout();
    test_npot();
    test_kernels();
    test_linear_alpha_step();
    test_guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ziq_internal.h"

#include <math.h>
#include <string.h>

struct ziq_wstat {
    double sx, sy, sx2, sy2, sxy;
};

struct ziq_sacc {
    double sum_s, sum_l, sum_c, sum_t, min_s;
    uint32_t n;
};

typedef double (*ziq_luma_fn)(const void *base, uint32_t width,
                              uint32_t x, uint32_t y);

static double luma_u8(const void *base, uint32_t width, uint32_t x, uint32_t y)
{
    const uint8_t *p = (const uint8_t *)base;
    p += ((size_t)y * width + x) * 4u;
    return 0.2126 * (double)p[0] + 0.7152 * (double)p[1] + 0.0722 * (double)p[2];
}

static double luma_f32(const void *base, uint32_t width, uint32_t x, uint32_t y)
{
    const float *p = (const float *)base;
    p += ((size_t)y * width + x) * 3u;
    return 0.2126 * (double)p[0] + 0.7152 * (double)p[1] + 0.0722 * (double)p[2];
}

static void wstat_add(struct ziq_wstat *w, double a, double b)
{
    w->sx += a;
    w->sy += b;
    w->sx2 += a * a;
    w->sy2 += b * b;
    w->sxy += a * b;
}

static void wstat_fill(struct ziq_wstat *w, const void *t, const void *r,
                       uint32_t width, uint32_t x0, uint32_t y0, uint32_t k,
                       ziq_luma_fn luma)
{
    uint32_t y, x;

    memset(w, 0, sizeof *w);
    for (y = 0; y < k; y++) {
        for (x = 0; x < k; x++)
            wstat_add(w, luma(t, width, x0 + x, y0 + y),
                      luma(r, width, x0 + x, y0 + y));
    }
}

static void wstat_terms(const struct ziq_wstat *w, double n, double c1, double c2,
                        double *lum, double *con, double *str, double *score)
{
    double mx = w->sx / n;
    double my = w->sy / n;
    double vx = w->sx2 / n - mx * mx;
    double vy = w->sy2 / n - my * my;
    double cv = w->sxy / n - mx * my;
    double sx, sy, c3;

    if (vx < 0.0)
        vx = 0.0;
    if (vy < 0.0)
        vy = 0.0;
    /* Equal moments mean the window pair is the same signal. */
    if (mx == my && vx == vy && cv == vx) {
        *lum = 1.0;
        *con = 1.0;
        *str = 1.0;
        *score = 1.0;
        return;
    }
    sx = sqrt(vx);
    sy = sqrt(vy);
    c3 = 0.5 * c2;
    *lum = (2.0 * mx * my + c1) / (mx * mx + my * my + c1);
    *con = (2.0 * sx * sy + c2) / (vx + vy + c2);
    *str = (cv + c3) / (sx * sy + c3);
    *score = (*lum) * (*con) * (*str);
}

static void sacc_add(struct ziq_sacc *a, double lum, double con, double str,
                     double score)
{
    if (a->n == 0 || score < a->min_s)
        a->min_s = score;
    a->sum_s += score;
    a->sum_l += lum;
    a->sum_c += con;
    a->sum_t += str;
    a->n++;
}

static void scan_windows(struct ziq_sacc *acc, const void *t, const void *r,
                         uint32_t width, const struct ziq_rect *roi, uint32_t k,
                         double c1, double c2, ziq_luma_fn luma)
{
    double n = (double)k * (double)k;
    uint32_t nx = roi->w - k + 1u;
    uint32_t ny = roi->h - k + 1u;
    uint32_t j, i;

    for (j = 0; j < ny; j++) {
        for (i = 0; i < nx; i++) {
            struct ziq_wstat w;
            double lum, con, str, score;
            wstat_fill(&w, t, r, width, roi->x + i, roi->y + j, k, luma);
            wstat_terms(&w, n, c1, c2, &lum, &con, &str, &score);
            sacc_add(acc, lum, con, str, score);
        }
    }
}

static ziq_status ssim_params(const ziq_image *im, const ziq_ssim_config *cfg,
                              const struct ziq_rect *roi, uint32_t *k, double *range)
{
    uint32_t window = 8;
    double level = im->format == ZIQ_RGBA8 ? 255.0 : 1.0;

    if (cfg != NULL) {
        if (cfg->window == 0)
            return ZIQ_ERR_RANGE;
        if (!isfinite(cfg->dynamic_range))
            return ZIQ_ERR_NAN;
        if (!(cfg->dynamic_range > 0.0))
            return ZIQ_ERR_RANGE;
        window = cfg->window;
        level = cfg->dynamic_range;
    }
    if (window > roi->w || window > roi->h)
        return ZIQ_ERR_RANGE;
    *k = window;
    *range = level;
    return ZIQ_OK;
}

static void sacc_store(const struct ziq_sacc *a, ziq_ssim *out)
{
    double n = (double)a->n;

    out->ssim = a->sum_s / n;
    out->min_window_ssim = a->min_s;
    out->luminance = a->sum_l / n;
    out->contrast = a->sum_c / n;
    out->structure = a->sum_t / n;
    out->windows = a->n;
}

void ziq_ssim_prepared(const ziq_image *test, const ziq_image *reference,
                       const struct ziq_rect *rect, uint32_t window,
                       double range, ziq_ssim *out)
{
    struct ziq_sacc acc;
    double c1 = (0.01 * range) * (0.01 * range);
    double c2 = (0.03 * range) * (0.03 * range);

    memset(&acc, 0, sizeof acc);
    if (test->format == ZIQ_RGBA8)
        scan_windows(&acc, test->data, reference->data, test->width, rect,
                     window, c1, c2, luma_u8);
    else
        scan_windows(&acc, test->data, reference->data, test->width, rect,
                     window, c1, c2, luma_f32);
    sacc_store(&acc, out);
}

ziq_status ziq_ssim_measure(const ziq_image *test, const ziq_image *reference,
                            const ziq_roi *roi, const ziq_ssim_config *config,
                            ziq_ssim *out)
{
    struct ziq_rect rect;
    size_t nbytes = 0;
    uint32_t k = 0;
    double level = 0.0;
    ziq_status st = ziq_prepare(test, reference, roi, &rect, &nbytes);

    if (st != ZIQ_OK)
        return st;
    (void)nbytes;
    if (out == NULL)
        return ZIQ_ERR_NULL;
    st = ssim_params(test, config, &rect, &k, &level);
    if (st != ZIQ_OK)
        return st;
    ziq_ssim_prepared(test, reference, &rect, k, level, out);
    return ZIQ_OK;
}

static const uint64_t k_rc[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const int k_rotc[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};

static const int k_piln[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

enum { ZIQ_RATE = 136 };

static uint64_t ziq_rotl(uint64_t x, int n)
{
    return (x << n) | (x >> (64 - n));
}

static void ziq_keccak_f(uint64_t st[25])
{
    int round;

    for (round = 0; round < 24; round++) {
        uint64_t bc[5], t;
        int i, j;

        for (i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ziq_rotl(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5)
                st[j + i] ^= t;
        }
        t = st[1];
        for (i = 0; i < 24; i++) {
            j = k_piln[i];
            bc[0] = st[j];
            st[j] = ziq_rotl(t, k_rotc[i]);
            t = bc[0];
        }
        for (j = 0; j < 25; j += 5) {
            uint64_t a0 = st[j], a1 = st[j + 1], a2 = st[j + 2];
            uint64_t a3 = st[j + 3], a4 = st[j + 4];
            st[j] = a0 ^ ((~a1) & a2);
            st[j + 1] = a1 ^ ((~a2) & a3);
            st[j + 2] = a2 ^ ((~a3) & a4);
            st[j + 3] = a3 ^ ((~a4) & a0);
            st[j + 4] = a4 ^ ((~a0) & a1);
        }
        st[0] ^= k_rc[round];
    }
}

static uint64_t load_le64(const uint8_t *p)
{
    uint64_t u = 0;
    int i;

    for (i = 0; i < 8; i++)
        u |= (uint64_t)p[i] << (8 * i);
    return u;
}

static void store_le64(uint8_t *p, uint64_t u)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(u >> (8 * i));
}

static void xor_rate(uint64_t st[25], const uint8_t *block)
{
    int i;

    for (i = 0; i < ZIQ_RATE / 8; i++)
        st[i] ^= load_le64(block + i * 8);
}

void ziq_sha3_256(const void *bytes, size_t len, uint8_t out[ZIQ_DIGEST_LEN])
{
    const uint8_t *msg = bytes;
    uint64_t st[25];
    uint8_t last[ZIQ_RATE];
    int i;

    memset(st, 0, sizeof st);
    while (len >= ZIQ_RATE) {
        xor_rate(st, msg);
        ziq_keccak_f(st);
        msg += ZIQ_RATE;
        len -= ZIQ_RATE;
    }
    memset(last, 0, sizeof last);
    if (len != 0)
        memcpy(last, msg, len);
    last[len] ^= 0x06;
    last[ZIQ_RATE - 1] ^= 0x80;
    xor_rate(st, last);
    ziq_keccak_f(st);
    for (i = 0; i < 4; i++)
        store_le64(out + i * 8, st[i]);
}

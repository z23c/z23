/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ziq_internal.h"

#include <math.h>
#include <stdint.h>
#include <string.h>

void ziq_digest(const void *bytes, size_t length, uint8_t out[ZIQ_DIGEST_LEN])
{
    if (out == NULL)
        return;
    if (bytes == NULL)
        length = 0;
    ziq_sha3_256(bytes, length, out);
}

static uint8_t sat8(double v)
{
    if (v <= 0.0)
        return 0;
    if (v >= 255.0)
        return 255;
    return (uint8_t)(v + 0.5);
}

static void heat_color(double err, double amp, uint8_t *px)
{
    double third = 1.0 / 3.0;
    double u, s;

    if (!(err > 0.0)) {
        px[0] = 0;
        px[1] = 0;
        px[2] = 0;
        return;
    }
    if (err >= amp) {
        px[0] = 255;
        px[1] = 0;
        px[2] = 0;
        return;
    }
    u = err / amp;
    if (u < third) {
        px[0] = 0;
        px[1] = 0;
        px[2] = sat8(255.0 * (u / third));
        return;
    }
    if (u < 2.0 * third) {
        s = (u - third) / third;
        px[0] = sat8(255.0 * s);
        px[1] = sat8(255.0 * s);
        px[2] = sat8(255.0 * (1.0 - s));
        return;
    }
    s = (u - 2.0 * third) / third;
    px[0] = 255;
    px[1] = sat8(255.0 * (1.0 - s));
    px[2] = 0;
}

static double err_u8(const void *t, const void *r, size_t i)
{
    const uint8_t *a = (const uint8_t *)t + i * 4u;
    const uint8_t *b = (const uint8_t *)r + i * 4u;
    double m = 0.0;
    int c;

    for (c = 0; c < 4; c++) {
        double d = fabs((double)a[c] - (double)b[c]);
        if (d > m)
            m = d;
    }
    return m;
}

static double err_f32(const void *t, const void *r, size_t i)
{
    const float *a = (const float *)t + i * 3u;
    const float *b = (const float *)r + i * 3u;
    double m = 0.0;
    int c;

    for (c = 0; c < 3; c++) {
        double d = fabs((double)a[c] - (double)b[c]);
        if (d > m)
            m = d;
    }
    return m;
}

typedef double (*ziq_pix_fn)(const void *t, const void *r, size_t i);

static void paint(uint8_t *rgb, const void *t, const void *r, uint32_t width,
                  const struct ziq_rect *roi, double amp, ziq_pix_fn fn)
{
    uint32_t y, x;

    for (y = 0; y < roi->h; y++) {
        for (x = 0; x < roi->w; x++) {
            size_t i = ((size_t)roi->y + y) * width + roi->x + x;
            heat_color(fn(t, r, i), amp, rgb + i * 3u);
        }
    }
}

static ziq_status heat_args(double amplification, uint8_t *rgb, size_t rgb_bytes,
                            size_t need)
{
    if (!isfinite(amplification))
        return ZIQ_ERR_NAN;
    if (!(amplification > 0.0))
        return ZIQ_ERR_RANGE;
    if (rgb == NULL)
        return ZIQ_ERR_NULL;
    if (rgb_bytes < need)
        return ZIQ_ERR_SIZE;
    return ZIQ_OK;
}

ziq_status ziq_heatmap(const ziq_image *test, const ziq_image *reference,
                       const ziq_roi *roi, double amplification,
                       uint8_t *rgb, size_t rgb_bytes)
{
    struct ziq_rect rect;
    size_t nbytes = 0, px, need;
    ziq_status st = ziq_prepare(test, reference, roi, &rect, &nbytes);

    if (st != ZIQ_OK)
        return st;
    px = (size_t)test->width * test->height;
    if (px > SIZE_MAX / 3u)
        return ZIQ_ERR_SIZE;
    need = px * 3u;
    st = heat_args(amplification, rgb, rgb_bytes, need);
    if (st != ZIQ_OK)
        return st;
    if (ziq_ranges_overlap(rgb, need, test->data, nbytes) ||
        ziq_ranges_overlap(rgb, need, reference->data, nbytes))
        return ZIQ_ERR_ALIAS;
    memset(rgb, 0, need);
    if (test->format == ZIQ_RGBA8)
        paint(rgb, test->data, reference->data, test->width, &rect,
              amplification, err_u8);
    else
        paint(rgb, test->data, reference->data, test->width, &rect,
              amplification, err_f32);
    return ZIQ_OK;
}

static ziq_status gate_check(const ziq_gate *g)
{
    if (g == NULL)
        return ZIQ_ERR_NULL;
    if (!isfinite(g->min_ssim) || !isfinite(g->min_psnr_db))
        return ZIQ_ERR_NAN;
    if (!isfinite(g->max_rmse) || !isfinite(g->max_peak_err))
        return ZIQ_ERR_NAN;
    return ZIQ_OK;
}

static int gate_pass(const ziq_error *e, const ziq_ssim *s, const ziq_gate *g)
{
    if (!(s->ssim >= g->min_ssim))
        return 0;
    if (!(e->psnr_db >= g->min_psnr_db))
        return 0;
    if (!(e->rmse <= g->max_rmse))
        return 0;
    if (!(e->peak <= g->max_peak_err))
        return 0;
    return 1;
}

static void put_u32(uint8_t *b, size_t *n, uint32_t v)
{
    b[*n] = (uint8_t)v;
    b[*n + 1] = (uint8_t)(v >> 8);
    b[*n + 2] = (uint8_t)(v >> 16);
    b[*n + 3] = (uint8_t)(v >> 24);
    *n += 4;
}

static void put_u64(uint8_t *b, size_t *n, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        b[*n + (size_t)i] = (uint8_t)(v >> (8 * i));
    *n += 8;
}

static void put_f64(uint8_t *b, size_t *n, double v)
{
    uint64_t u = 0;

    memcpy(&u, &v, sizeof u);
    put_u64(b, n, u);
}

static void put_roi(uint8_t *b, size_t *n, const ziq_roi *roi)
{
    if (roi == NULL) {
        put_u32(b, n, 0);
        put_u32(b, n, 0);
        put_u32(b, n, 0);
        put_u32(b, n, 0);
        put_u32(b, n, 0);
        return;
    }
    put_u32(b, n, 1);
    put_u32(b, n, roi->x);
    put_u32(b, n, roi->y);
    put_u32(b, n, roi->w);
    put_u32(b, n, roi->h);
}

static void seal(const ziq_image *test, const ziq_roi *roi, ziq_report *out)
{
    uint8_t raw[160];
    size_t n = 0;

    memset(raw, 0, sizeof raw);
    raw[n++] = 'Z';
    raw[n++] = 'I';
    raw[n++] = 'Q';
    raw[n++] = '1';
    put_u32(raw, &n, (uint32_t)test->format);
    put_u32(raw, &n, test->width);
    put_u32(raw, &n, test->height);
    put_roi(raw, &n, roi);
    put_u64(raw, &n, out->error.samples);
    put_f64(raw, &n, out->error.rmse);
    put_f64(raw, &n, out->error.psnr_db);
    put_f64(raw, &n, out->error.mae);
    put_f64(raw, &n, out->error.hdr_rel);
    put_f64(raw, &n, out->error.peak);
    put_f64(raw, &n, out->ssim.ssim);
    put_f64(raw, &n, out->ssim.min_window_ssim);
    put_f64(raw, &n, out->ssim.luminance);
    put_f64(raw, &n, out->ssim.contrast);
    put_f64(raw, &n, out->ssim.structure);
    put_u32(raw, &n, out->ssim.windows);
    put_u32(raw, &n, (uint32_t)out->pass);
    ziq_digest(raw, n, out->digest);
}

ziq_status ziq_qualify(const ziq_image *test, const ziq_image *reference,
                       const ziq_roi *roi, const ziq_ssim_config *config,
                       const ziq_gate *gate, double amplification,
                       uint8_t *heatmap, size_t heatmap_bytes, ziq_report *out)
{
    ziq_status st;

    if (out == NULL)
        return ZIQ_ERR_NULL;
    memset(out, 0, sizeof *out);
    st = gate_check(gate);
    if (st == ZIQ_OK)
        st = ziq_error_measure(test, reference, roi, &out->error);
    if (st == ZIQ_OK)
        st = ziq_ssim_measure(test, reference, roi, config, &out->ssim);
    if (st == ZIQ_OK && (heatmap != NULL || heatmap_bytes != 0))
        st = ziq_heatmap(test, reference, roi, amplification, heatmap,
                         heatmap_bytes);
    if (st != ZIQ_OK) {
        memset(out, 0, sizeof *out);
        return st;
    }
    out->pass = gate_pass(&out->error, &out->ssim, gate);
    seal(test, roi, out);
    return ZIQ_OK;
}

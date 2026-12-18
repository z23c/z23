/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ziq_internal.h"

#include <math.h>
#include <stdint.h>
#include <string.h>

ziq_status ziq_check_image(const ziq_image *im, size_t *nbytes)
{
    size_t elem, px;

    if (im == NULL || im->data == NULL)
        return ZIQ_ERR_NULL;
    if (im->format != ZIQ_RGBA8 && im->format != ZIQ_RGB32F)
        return ZIQ_ERR_FORMAT;
    if (im->width == 0 || im->height == 0)
        return ZIQ_ERR_DIM;
    elem = im->format == ZIQ_RGBA8 ? 4u : 12u;
    if ((size_t)im->height > SIZE_MAX / im->width)
        return ZIQ_ERR_SIZE;
    px = (size_t)im->width * im->height;
    if (px > SIZE_MAX / elem)
        return ZIQ_ERR_SIZE;
    *nbytes = px * elem;
    return ZIQ_OK;
}

ziq_status ziq_check_roi(const ziq_image *im, const ziq_roi *roi,
                            struct ziq_rect *rect)
{
    if (roi == NULL) {
        rect->x = 0;
        rect->y = 0;
        rect->w = im->width;
        rect->h = im->height;
        return ZIQ_OK;
    }
    if (roi->w == 0 || roi->h == 0)
        return ZIQ_ERR_DIM;
    if (roi->x > im->width || roi->w > im->width - roi->x)
        return ZIQ_ERR_ROI;
    if (roi->y > im->height || roi->h > im->height - roi->y)
        return ZIQ_ERR_ROI;
    rect->x = roi->x;
    rect->y = roi->y;
    rect->w = roi->w;
    rect->h = roi->h;
    return ZIQ_OK;
}

static ziq_status check_finite(const ziq_image *im)
{
    const float *p;
    size_t n, i;

    if (im->format != ZIQ_RGB32F)
        return ZIQ_OK;
    n = (size_t)im->width * im->height * 3u;
    p = im->data;
    for (i = 0; i < n; i++) {
        if (!isfinite(p[i]))
            return ZIQ_ERR_NAN;
    }
    return ZIQ_OK;
}

ziq_status ziq_match_images(const ziq_image *t, const ziq_image *r)
{
    if (t->format != r->format)
        return ZIQ_ERR_FORMAT;
    if (t->width != r->width || t->height != r->height)
        return ZIQ_ERR_DIM;
    return ZIQ_OK;
}

int ziq_ranges_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t pa, pb, end;

    if (a == NULL || b == NULL || an == 0 || bn == 0)
        return 0;
    pa = (uintptr_t)a;
    pb = (uintptr_t)b;
    if (pa > pb) {
        uintptr_t tp = pa;
        size_t tn = an;
        pa = pb;
        an = bn;
        pb = tp;
        bn = tn;
    }
    if (an > UINTPTR_MAX - pa)
        return 1;
    end = pa + an;
    return pb < end;
}

ziq_status ziq_prepare(const ziq_image *test, const ziq_image *reference,
                       const ziq_roi *roi, struct ziq_rect *rect, size_t *nbytes)
{
    size_t nb_t = 0, nb_r = 0;
    ziq_status st;

    if (test == NULL || reference == NULL || rect == NULL || nbytes == NULL)
        return ZIQ_ERR_NULL;
    st = ziq_check_image(test, &nb_t);
    if (st != ZIQ_OK)
        return st;
    st = ziq_check_image(reference, &nb_r);
    if (st != ZIQ_OK)
        return st;
    st = ziq_match_images(test, reference);
    if (st != ZIQ_OK)
        return st;
    if (ziq_ranges_overlap(test->data, nb_t, reference->data, nb_r))
        return ZIQ_ERR_ALIAS;
    st = ziq_check_roi(test, roi, rect);
    if (st != ZIQ_OK)
        return st;
    st = check_finite(test);
    if (st != ZIQ_OK)
        return st;
    st = check_finite(reference);
    if (st != ZIQ_OK)
        return st;
    *nbytes = nb_t;
    return ZIQ_OK;
}

struct ziq_acc {
    double sum_sq, sum_abs, sum_rel, peak, ref_peak;
    uint64_t count;
};

static void acc_sample(struct ziq_acc *a, double t, double r)
{
    double d = t - r;
    double ad = fabs(d);
    double den = fabs(t) + fabs(r);

    a->sum_sq += d * d;
    a->sum_abs += ad;
    if (den != 0.0)
        a->sum_rel += ad / den;
    if (ad > a->peak)
        a->peak = ad;
    if (fabs(r) > a->ref_peak)
        a->ref_peak = fabs(r);
    a->count++;
}

static void acc_u8(struct ziq_acc *a, const uint8_t *t, const uint8_t *r,
                   uint32_t width, const struct ziq_rect *roi)
{
    uint32_t y, x;

    for (y = 0; y < roi->h; y++) {
        size_t off = (((size_t)roi->y + y) * width + roi->x) * 4u;
        for (x = 0; x < roi->w; x++) {
            const uint8_t *tp = t + off + (size_t)x * 4u;
            const uint8_t *rp = r + off + (size_t)x * 4u;
            int c;
            for (c = 0; c < 4; c++)
                acc_sample(a, tp[c], rp[c]);
        }
    }
}

static void acc_f32(struct ziq_acc *a, const float *t, const float *r,
                    uint32_t width, const struct ziq_rect *roi)
{
    uint32_t y, x;

    for (y = 0; y < roi->h; y++) {
        size_t off = (((size_t)roi->y + y) * width + roi->x) * 3u;
        for (x = 0; x < roi->w; x++) {
            const float *tp = t + off + (size_t)x * 3u;
            const float *rp = r + off + (size_t)x * 3u;
            int c;
            for (c = 0; c < 3; c++)
                acc_sample(a, tp[c], rp[c]);
        }
    }
}

static double psnr_of(double rmse, double peak)
{
    if (rmse == 0.0)
        return INFINITY;
    if (!(rmse > 0.0) || !(peak > 0.0))
        return NAN;
    return 20.0 * log10(peak / rmse);
}

static void finish_error(const struct ziq_acc *a, int format, ziq_error *out)
{
    double n = (double)a->count;
    double peak = 255.0;

    out->rmse = sqrt(a->sum_sq / n);
    out->mae = a->sum_abs / n;
    out->hdr_rel = a->sum_rel / n;
    out->peak = a->peak;
    out->samples = a->count;
    if (format == ZIQ_RGB32F)
        peak = a->ref_peak > 1.0 ? a->ref_peak : 1.0;
    out->psnr_db = psnr_of(out->rmse, peak);
}

ziq_status ziq_error_measure(const ziq_image *test, const ziq_image *reference,
                             const ziq_roi *roi, ziq_error *out)
{
    struct ziq_rect rect;
    struct ziq_acc acc;
    size_t nbytes = 0;
    ziq_status st = ziq_prepare(test, reference, roi, &rect, &nbytes);

    if (st != ZIQ_OK)
        return st;
    (void)nbytes;
    if (out == NULL)
        return ZIQ_ERR_NULL;
    memset(&acc, 0, sizeof acc);
    if (test->format == ZIQ_RGBA8)
        acc_u8(&acc, test->data, reference->data, test->width, &rect);
    else
        acc_f32(&acc, test->data, reference->data, test->width, &rect);
    finish_error(&acc, test->format, out);
    return ZIQ_OK;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvisualregress/zvisualregress.h"

#include <math.h>

enum { CHANNELS = 4, BLOCK = 8 };

struct region { const void *data; size_t size; };

static bool overlaps(struct region a, struct region b)
{
    if (!a.size || !b.size)
        return false;
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return x <= y ? y - x < a.size : x - y < b.size;
}

static enum zcontract_err frame_bytes(const zvr_frame *frame, size_t *bytes)
{
    if (!frame || !frame->data)
        return ZCONTRACT_INVALID_ARG;
    if (!frame->width || !frame->height)
        return ZCONTRACT_OUT_OF_RANGE;
    if (frame->width > SIZE_MAX / CHANNELS / frame->height)
        return ZCONTRACT_OVERFLOW;
    *bytes = frame->width * frame->height * CHANNELS;
    if (*bytes > UINT64_MAX / (255u * 255u))
        return ZCONTRACT_OVERFLOW;
    return frame->size < *bytes ? ZCONTRACT_CAPACITY : ZCONTRACT_OK;
}

static bool same_dimensions(const zvr_frame *a, const zvr_frame *b)
{
    return a->width == b->width && a->height == b->height;
}

static bool in_range(double x, double low, double high)
{
    return isfinite(x) && x >= low && x <= high;
}

static bool valid_spatial_thresholds(const zvr_thresholds *t)
{
    return isfinite(t->min_psnr_db) && t->min_psnr_db >= 0.0 &&
           in_range(t->min_ssim, -1.0, 1.0) &&
           in_range(t->max_failed_fraction, 0.0, 1.0) &&
           t->max_abs_diff <= 255 && t->per_pixel_tol <= 255;
}

static bool outputs_disjoint(struct region heat, struct region report,
                             const struct region *inputs, size_t count)
{
    if (overlaps(heat, report))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (overlaps(heat, inputs[i]) || overlaps(report, inputs[i]))
            return false;
    return true;
}

static enum zcontract_err optional_buffer(struct region buffer, size_t needed)
{
    if (!buffer.data)
        return buffer.size ? ZCONTRACT_INVALID_ARG : ZCONTRACT_OK;
    return buffer.size < needed ? ZCONTRACT_CAPACITY : ZCONTRACT_OK;
}

static enum zcontract_err validate_spatial(
    const zvr_frame *a, const zvr_frame *b, const zvr_thresholds *t,
    struct region mask, struct region heat, struct region report, size_t *bytes)
{
    if (!t || !report.data)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = frame_bytes(a, bytes);
    if (err != ZCONTRACT_OK)
        return err;
    err = frame_bytes(b, bytes);
    if (err != ZCONTRACT_OK)
        return err;
    if (!same_dimensions(a, b) || !valid_spatial_thresholds(t))
        return ZCONTRACT_OUT_OF_RANGE;

    size_t pixels = *bytes / CHANNELS;
    err = optional_buffer(mask, pixels);
    if (err != ZCONTRACT_OK)
        return err;
    err = optional_buffer(heat, *bytes);
    if (err != ZCONTRACT_OK)
        return err;
    const struct region inputs[] = {
        {a, sizeof *a}, {b, sizeof *b}, {t, sizeof *t},
        {a->data, a->size}, {b->data, b->size}, mask
    };
    return outputs_disjoint(heat, report, inputs, sizeof inputs / sizeof inputs[0])
        ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

static enum zcontract_err validate_mask(const uint8_t *mask, size_t pixels)
{
    if (mask)
        for (size_t i = 0; i < pixels; ++i)
            if (mask[i] > 1)
                return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

static unsigned magnitude(int diff)
{
    return (unsigned)(diff < 0 ? -diff : diff);
}

static double linear_component(uint8_t value)
{
    double v = value / 255.0;
    return v <= 0.04045 ? v / 12.92 : pow((v + 0.055) / 1.055, 2.4);
}

static double lab_curve(double v)
{
    return v > 216.0 / 24389.0 ? cbrt(v) : (24389.0 / 27.0 * v + 16.0) / 116.0;
}

struct lab { double l, a, b; };

static struct lab to_lab(const uint8_t *pixel)
{
    double r = linear_component(pixel[0]);
    double g = linear_component(pixel[1]);
    double b = linear_component(pixel[2]);
    double x = lab_curve((0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047);
    double y = lab_curve(0.2126729 * r + 0.7151522 * g + 0.0721750 * b);
    double z = lab_curve((0.0193339 * r + 0.1191920 * g + 0.9503041 * b) / 1.08883);
    return (struct lab){116.0 * y - 16.0, 500.0 * (x - y), 200.0 * (y - z)};
}

static double delta_e(const uint8_t *a, const uint8_t *b)
{
    if (a[0] == b[0] && a[1] == b[1] && a[2] == b[2])
        return 0.0;
    struct lab x = to_lab(a), y = to_lab(b);
    double l = x.l - y.l, u = x.a - y.a, v = x.b - y.b;
    return sqrt(l * l + u * u + v * v);
}

struct spatial {
    uint64_t square_error;
    size_t pixels;
    double weighted_ssim, delta_e_sum;
    zvr_frame_report report;
};

static unsigned measure_pixel(const uint8_t *a, const uint8_t *b,
                              unsigned tol, struct spatial *acc)
{
    unsigned max = 0;
    for (size_t c = 0; c < CHANNELS; ++c) {
        unsigned d = magnitude((int)a[c] - b[c]);
        acc->square_error += (uint64_t)d * d;
        if (d > max)
            max = d;
    }
    if (max > acc->report.max_channel_diff)
        acc->report.max_channel_diff = max;
    acc->report.failed_pixel_count += max > tol;
    double perceptual = delta_e(a, b);
    acc->delta_e_sum += perceptual;
    if (perceptual > acc->report.max_delta_e)
        acc->report.max_delta_e = perceptual;
    return max;
}

static void paint(uint8_t *heat, unsigned diff)
{
    if (!heat)
        return;
    heat[0] = (uint8_t)diff;
    heat[1] = 0;
    heat[2] = (uint8_t)(diff ? 255 - diff : 0);
    heat[3] = (uint8_t)(diff ? 255 : 0);
}

struct moments {
    int64_t n, x, y, xx, yy, xy;
};

static int64_t luma(const uint8_t *pixel)
{
    return 299L * pixel[0] + 587L * pixel[1] + 114L * pixel[2];
}

static void sample_luma(struct moments *m, const uint8_t *a, const uint8_t *b)
{
    int64_t x = luma(a), y = luma(b);
    ++m->n;
    m->x += x;
    m->y += y;
    m->xx += x * x;
    m->yy += y * y;
    m->xy += x * y;
}

static double block_ssim(const struct moments *m)
{
    double c1 = 2550.0 * 2550.0 * (double)(m->n * m->n);
    double c2 = 7650.0 * 7650.0 * (double)(m->n * m->n);
    double lum = (2.0 * (double)(m->x * m->y) + c1) /
                 ((double)(m->x * m->x + m->y * m->y) + c1);
    int64_t var_x = m->n * m->xx - m->x * m->x;
    int64_t var_y = m->n * m->yy - m->y * m->y;
    int64_t cov = m->n * m->xy - m->x * m->y;
    return lum * ((2.0 * (double)cov + c2) / ((double)(var_x + var_y) + c2));
}

struct comparison {
    const zvr_frame *a, *b;
    const uint8_t *mask;
    uint8_t *heat;
    unsigned tol;
};

static void measure_block(const struct comparison *cmp, size_t x, size_t y,
                          struct spatial *acc)
{
    size_t width = cmp->a->width, height = cmp->a->height;
    struct moments m = {0};
    for (size_t row = y; row < y + BLOCK && row < height; ++row) {
        for (size_t col = x; col < x + BLOCK && col < width; ++col) {
            size_t i = row * width + col, j = i * CHANNELS;
            uint8_t *heat = cmp->heat ? cmp->heat + j : NULL;
            if (cmp->mask && cmp->mask[i]) {
                paint(heat, 0);
                continue;
            }
            const uint8_t *a = cmp->a->data + j, *b = cmp->b->data + j;
            paint(heat, measure_pixel(a, b, cmp->tol, acc));
            sample_luma(&m, a, b);
        }
    }
    if (m.n) {
        acc->weighted_ssim += block_ssim(&m) * (double)m.n;
        acc->pixels += (size_t)m.n;
    }
}

static zvr_frame_report finish_spatial(const struct spatial *acc, const zvr_thresholds *t)
{
    zvr_frame_report r = acc->report;
    r.psnr_db = INFINITY;
    r.ssim = 1.0;
    if (acc->pixels) {
        double n = (double)acc->pixels;
        r.mse = (double)acc->square_error / (n * (double)CHANNELS);
        if (acc->square_error)
            r.ssim = fmin(1.0, fmax(-1.0, acc->weighted_ssim / n));
        r.mean_delta_e = acc->delta_e_sum / n;
        r.failed_pixel_fraction = (double)r.failed_pixel_count / n;
    }
    if (acc->square_error)
        r.psnr_db = 10.0 * log10((255.0 * 255.0) / r.mse);
    r.passed = r.psnr_db >= t->min_psnr_db && r.ssim >= t->min_ssim &&
               r.failed_pixel_fraction <= t->max_failed_fraction &&
               r.max_channel_diff <= t->max_abs_diff;
    return r;
}

enum zcontract_err zvr_compare_frame(
    const zvr_frame *baseline, const zvr_frame *candidate,
    const uint8_t *mask, size_t mask_size, const zvr_thresholds *thresholds,
    uint8_t *heatmap, size_t heatmap_size, zvr_frame_report *out)
{
    size_t bytes;
    enum zcontract_err err = validate_spatial(baseline, candidate, thresholds,
        (struct region){mask, mask_size}, (struct region){heatmap, heatmap_size},
        (struct region){out, sizeof *out}, &bytes);
    if (err != ZCONTRACT_OK)
        return err;
    err = validate_mask(mask, bytes / CHANNELS);
    if (err != ZCONTRACT_OK)
        return err;

    struct spatial acc = {0};
    const struct comparison cmp = {baseline, candidate, mask, heatmap, thresholds->per_pixel_tol};
    for (size_t y = 0; y < baseline->height; y += BLOCK)
        for (size_t x = 0; x < baseline->width; x += BLOCK)
            measure_block(&cmp, x, y, &acc);
    *out = finish_spatial(&acc, thresholds);
    return ZCONTRACT_OK;
}

static enum zcontract_err validate_sequence(const zvr_frame *frames, size_t count,
    const zvr_temporal_thresholds *t, struct region report, size_t *bytes)
{
    if (!frames || !t || !report.data)
        return ZCONTRACT_INVALID_ARG;
    if (count < 3 || !in_range(t->max_temporal_jump, 0.0, 255.0) ||
        !in_range(t->max_flicker, 0.0, 510.0))
        return ZCONTRACT_OUT_OF_RANGE;
    if (count > SIZE_MAX / sizeof *frames)
        return ZCONTRACT_OVERFLOW;
    if (overlaps(report, (struct region){frames, count * sizeof *frames}) ||
        overlaps(report, (struct region){t, sizeof *t}))
        return ZCONTRACT_INVALID_ARG;

    for (size_t i = 0; i < count; ++i) {
        enum zcontract_err err = frame_bytes(&frames[i], bytes);
        if (err != ZCONTRACT_OK)
            return err;
        if (!same_dimensions(&frames[0], &frames[i]))
            return ZCONTRACT_OUT_OF_RANGE;
        if (overlaps(report, (struct region){frames[i].data, frames[i].size}))
            return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

struct motion { double delta, flicker; };

static struct motion measure_motion(const uint8_t *a, const uint8_t *b,
                                    const uint8_t *c, size_t bytes)
{
    uint64_t delta = 0, flicker = 0;
    for (size_t i = 0; i < bytes; ++i) {
        int d = (int)c[i] - b[i];
        delta += magnitude(d);
        if (a)
            flicker += magnitude(d - ((int)b[i] - a[i]));
    }
    return (struct motion){(double)delta / (double)bytes, (double)flicker / (double)bytes};
}

enum zcontract_err zvr_analyze_sequence(
    const zvr_frame *frames, size_t count, const zvr_temporal_thresholds *thresholds,
    zvr_sequence_report *out)
{
    size_t bytes;
    enum zcontract_err err = validate_sequence(frames, count, thresholds,
        (struct region){out, sizeof *out}, &bytes);
    if (err != ZCONTRACT_OK)
        return err;

    zvr_sequence_report r = {.worst_frame_index = 1};
    double sum = 0.0;
    for (size_t i = 1; i < count; ++i) {
        struct motion m = measure_motion(i > 1 ? frames[i - 2].data : NULL,
                                         frames[i - 1].data, frames[i].data, bytes);
        sum += m.delta;
        if (m.delta > r.max_temporal_jump)
            r.max_temporal_jump = m.delta;
        if (m.flicker > r.peak_flicker_index) {
            r.peak_flicker_index = m.flicker;
            r.worst_frame_index = i - 1;
        }
    }
    r.mean_temporal_delta = sum / (double)(count - 1);
    r.temporally_stable = r.max_temporal_jump <= thresholds->max_temporal_jump &&
                          r.peak_flicker_index <= thresholds->max_flicker;
    *out = r;
    return ZCONTRACT_OK;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "ziq_internal.h"

#include <math.h>

static const uint64_t fnv_offset = UINT64_C(14695981039346656037);

static uint64_t hash_word(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= word & UINT64_C(255);
        hash *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

static uint64_t hash_metric(uint64_t hash, double value)
{
    int exponent;
    (void)frexp(fmax(1.0, fabs(value)), &exponent);
    --exponent;
    int64_t units = (int64_t)round(ldexp(value, 30 - exponent));

    /* Canonicalize rounding across a power-of-two boundary. */
    if (units == INT64_C(2147483648) || units == -INT64_C(2147483648)) {
        units /= 2;
        ++exponent;
    }
    hash = hash_word(hash, (uint64_t)exponent);
    return hash_word(hash, (uint64_t)units);
}

static ziq_status check_nonnegative_hdr(const ziq_image *im, size_t nbytes)
{
    if (im->format == ZIQ_RGB32F) {
        const float *samples = im->data;
        for (size_t i = 0; i < nbytes / sizeof *samples; ++i) {
            if (!isfinite(samples[i]))
                return ZIQ_ERR_NAN;
            if (samples[i] < 0.0f)
                return ZIQ_ERR_RANGE;
        }
    }
    return ZIQ_OK;
}

static ziq_status check_frame(const ziq_image *im, const ziq_image *first,
                              const void *out, size_t out_size)
{
    size_t nbytes = 0;
    ziq_status st = ziq_check_image(im, &nbytes);
    if (st != ZIQ_OK)
        return st;
    st = ziq_match_images(im, first);
    if (st != ZIQ_OK)
        return st;
    if (ziq_ranges_overlap(out, out_size, im, sizeof *im) ||
        ziq_ranges_overlap(out, out_size, im->data, nbytes))
        return ZIQ_ERR_ALIAS;
    return check_nonnegative_hdr(im, nbytes);
}

static double linear_srgb(uint8_t sample)
{
    double s = sample / 255.0;
    if (s <= 0.04045)
        return s / 12.92;
    return pow((s + 0.055) / 1.055, 2.4);
}

struct rgb {
    double r, g, b;
};

static struct rgb read_rgb(const ziq_image *im, size_t pixel)
{
    if (im->format == ZIQ_RGBA8) {
        const uint8_t *p = (const uint8_t *)im->data + 4u * pixel;
        return (struct rgb){ linear_srgb(p[0]), linear_srgb(p[1]),
                             linear_srgb(p[2]) };
    }
    const float *p = (const float *)im->data + 3u * pixel;
    return (struct rgb){ p[0], p[1], p[2] };
}

static double log_luminance(struct rgb rgb)
{
    return log1p(0.2126 * rgb.r + 0.7152 * rgb.g + 0.0722 * rgb.b);
}

static size_t pixel_row(const ziq_image *im, const struct ziq_rect *rect,
                        uint32_t y)
{
    return ((size_t)rect->y + y) * im->width + rect->x;
}

static double mean_luma(const ziq_image *im, const struct ziq_rect *rect)
{
    double sum = 0.0;
    for (uint32_t y = 0; y < rect->h; ++y) {
        size_t row = pixel_row(im, rect, y);
        for (uint32_t x = 0; x < rect->w; ++x)
            sum += log_luminance(read_rgb(im, row + x));
    }
    return sum / ((double)rect->w * rect->h);
}

static double second_difference(struct rgb a, struct rgb b, struct rgb c)
{
    return fabs((c.r - b.r) - (b.r - a.r)) +
           fabs((c.g - b.g) - (b.g - a.g)) +
           fabs((c.b - b.b) - (b.b - a.b));
}

static double flicker(const ziq_image *triple, const struct ziq_rect *rect)
{
    double sum = 0.0;
    for (uint32_t y = 0; y < rect->h; ++y) {
        size_t row = pixel_row(triple, rect, y);
        for (uint32_t x = 0; x < rect->w; ++x) {
            size_t pixel = row + x;
            sum += second_difference(read_rgb(triple, pixel),
                                     read_rgb(triple + 1, pixel),
                                     read_rgb(triple + 2, pixel));
        }
    }
    return sum / (3.0 * rect->w * rect->h);
}

static ziq_status check_gate(const ziq_temporal_gate *gate)
{
    if (!isfinite(gate->max_exposure_step) || !isfinite(gate->max_flicker) ||
        !isfinite(gate->min_adjacent_ssim))
        return ZIQ_ERR_NAN;
    if (gate->max_exposure_step < 0.0 || gate->max_flicker < 0.0 ||
        gate->min_adjacent_ssim < -1.0 || gate->min_adjacent_ssim > 1.0)
        return ZIQ_ERR_RANGE;
    return ZIQ_OK;
}

static ziq_status prepare_sequence(const ziq_image *frames, size_t count,
                                   const ziq_roi *roi, const ziq_temporal_gate *gate,
                                   const ziq_temporal_report *out,
                                   struct ziq_rect *rect)
{
    if (frames == NULL || gate == NULL || out == NULL)
        return ZIQ_ERR_NULL;
    if (count < 3)
        return ZIQ_ERR_DIM;
    if (count > SIZE_MAX / sizeof *frames)
        return ZIQ_ERR_SIZE;
    if (ziq_ranges_overlap(out, sizeof *out, frames, count * sizeof *frames) ||
        ziq_ranges_overlap(out, sizeof *out, roi, sizeof *roi) ||
        ziq_ranges_overlap(out, sizeof *out, gate, sizeof *gate))
        return ZIQ_ERR_ALIAS;
    ziq_status st = check_gate(gate);
    if (st != ZIQ_OK)
        return st;
    for (size_t i = 0; i < count; ++i) {
        st = check_frame(frames + i, frames, out, sizeof *out);
        if (st != ZIQ_OK)
            return st;
    }
    return ziq_check_roi(frames, roi, rect);
}

static void finish_sequence(ziq_temporal_report *report,
                            const ziq_temporal_gate *gate, uint64_t hash)
{
    if (report->max_exposure_step > gate->max_exposure_step)
        report->fail_mask |= ZIQ_TEMPORAL_FAIL_EXPOSURE;
    if (report->peak_flicker > gate->max_flicker)
        report->fail_mask |= ZIQ_TEMPORAL_FAIL_FLICKER;
    if (report->min_adjacent_ssim < gate->min_adjacent_ssim)
        report->fail_mask |= ZIQ_TEMPORAL_FAIL_SSIM;
    report->passed = report->fail_mask == 0;
    hash = hash_metric(hash, report->mean_luma);
    hash = hash_metric(hash, report->max_exposure_step);
    hash = hash_metric(hash, report->peak_flicker);
    hash = hash_metric(hash, report->min_adjacent_ssim);
    hash = hash_word(hash, report->worst_flicker_frame);
    report->digest = hash_word(hash, report->fail_mask);
}

static void update_temporal(ziq_temporal_report *report, const ziq_image *frames,
                            size_t t, const struct ziq_rect *rect,
                            uint32_t window, double step)
{
    ziq_ssim adjacent;
    double range = frames->format == ZIQ_RGBA8 ? 255.0 : 1.0;

    ziq_ssim_prepared(frames + t, frames + t - 1, rect, window, range, &adjacent);
    report->min_adjacent_ssim = t == 1 ? adjacent.ssim :
                               fmin(report->min_adjacent_ssim, adjacent.ssim);
    report->max_exposure_step = fmax(report->max_exposure_step, step);
    if (t >= 2) {
        double score = flicker(frames + t - 2, rect);
        if (score > report->peak_flicker) {
            report->peak_flicker = score;
            report->worst_flicker_frame = t - 1;
        }
    }
}

ziq_status ziq_temporal_eval(const ziq_image *frames, size_t frame_count,
                            const ziq_roi *roi, const ziq_temporal_gate *gate,
                            ziq_temporal_report *out)
{
    struct ziq_rect rect;
    ziq_status st = prepare_sequence(frames, frame_count, roi, gate, out, &rect);
    if (st != ZIQ_OK)
        return st;

    uint32_t window = rect.w < rect.h ? rect.w : rect.h;
    if (window > 8)
        window = 8;
    if ((uint64_t)(rect.w - window + 1) * (rect.h - window + 1) > UINT32_MAX)
        return ZIQ_ERR_SIZE;

    ziq_temporal_report report = { .worst_flicker_frame = 1 };
    uint64_t hash = hash_word(hash_word(fnv_offset, 'T'), frame_count);
    double previous = 0.0;
    for (size_t t = 0; t < frame_count; ++t) {
        double current = mean_luma(frames + t, &rect);
        hash = hash_metric(hash, current);
        report.mean_luma += current;
        if (t != 0)
            update_temporal(&report, frames, t, &rect, window, fabs(current - previous));
        previous = current;
    }
    report.mean_luma /= (double)frame_count;
    finish_sequence(&report, gate, hash);
    *out = report;
    return ZIQ_OK;
}

static void measure_seam(const ziq_image *a, const ziq_image *b,
                         const struct ziq_rect *rect, double *seam, double *mae)
{
    double sum_a = 0.0, sum_b = 0.0, sum_abs = 0.0;
    for (uint32_t y = 0; y < rect->h; ++y) {
        size_t row = pixel_row(a, rect, y);
        for (uint32_t x = 0; x < rect->w; ++x) {
            struct rgb va = read_rgb(a, row + x);
            struct rgb vb = read_rgb(b, row + x);
            sum_a += log_luminance(va);
            sum_b += log_luminance(vb);
            sum_abs += fabs(va.r - vb.r) + fabs(va.g - vb.g) + fabs(va.b - vb.b);
        }
    }
    double pixels = (double)rect->w * rect->h;
    *seam = fabs(sum_b / pixels - sum_a / pixels);
    *mae = sum_abs / (3.0 * pixels);
}

static ziq_status prepare_seams(const ziq_image *const frames[4], const ziq_roi *roi,
                                double limit, const ziq_continuity_report *out,
                                struct ziq_rect *rect)
{
    if (out == NULL || frames[0] == NULL)
        return ZIQ_ERR_NULL;
    if (!isfinite(limit))
        return ZIQ_ERR_NAN;
    if (limit < 0.0)
        return ZIQ_ERR_RANGE;
    if (ziq_ranges_overlap(out, sizeof *out, roi, sizeof *roi))
        return ZIQ_ERR_ALIAS;
    for (size_t i = 0; i < 4; ++i) {
        ziq_status st = check_frame(frames[i], frames[0], out, sizeof *out);
        if (st != ZIQ_OK)
            return st;
    }
    return ziq_check_roi(frames[0], roi, rect);
}

ziq_status ziq_lighting_continuity(const ziq_image *forward_a,
                                  const ziq_image *forward_b,
                                  const ziq_image *reverse_a,
                                  const ziq_image *reverse_b,
                                  const ziq_roi *roi, double max_seam_delta,
                                  ziq_continuity_report *out)
{
    const ziq_image *frames[] = { forward_a, forward_b, reverse_a, reverse_b };
    struct ziq_rect rect;
    ziq_status st = prepare_seams(frames, roi, max_seam_delta, out, &rect);
    if (st != ZIQ_OK)
        return st;

    ziq_continuity_report report = {0};
    measure_seam(forward_a, forward_b, &rect, &report.forward_seam, &report.forward_mae);
    measure_seam(reverse_a, reverse_b, &rect, &report.reverse_seam, &report.reverse_mae);
    report.hysteresis = fabs(report.forward_seam - report.reverse_seam);
    report.passed = fmax(report.forward_seam, report.reverse_seam) <= max_seam_delta;
    uint64_t hash = hash_word(fnv_offset, 'C');
    hash = hash_metric(hash, report.forward_seam);
    hash = hash_metric(hash, report.reverse_seam);
    hash = hash_metric(hash, report.forward_mae);
    hash = hash_metric(hash, report.reverse_mae);
    hash = hash_metric(hash, report.hysteresis);
    report.digest = hash_word(hash, report.passed);
    *out = report;
    return ZIQ_OK;
}

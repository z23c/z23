/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zvisualregress/zvisualregress.h"

enum { SIDE = 32, PIXELS = SIDE * SIDE, BYTES = 4 * PIXELS, FRAMES = 8 };

static zvr_frame frame(const uint8_t *data)
{
    return (zvr_frame){data, SIDE, SIDE, BYTES};
}

static void gradient(uint8_t *data, unsigned time)
{
    for (unsigned y = 0; y < SIDE; ++y) {
        for (unsigned x = 0; x < SIDE; ++x) {
            unsigned i = 4 * (y * SIDE + x);
            /* Interpolate a translated linear gradient in half-pixel steps. */
            unsigned x2 = 2 * x + time;
            data[i] = (uint8_t)(30 + 3 * x2 / 2 + y);
            data[i + 1] = (uint8_t)(50 + x2 + y);
            data[i + 2] = (uint8_t)(70 + x2 / 2 + 2 * y);
            data[i + 3] = 255;
        }
    }
}

static bool in_patch(size_t i, size_t top)
{
    size_t x = i % SIDE, y = i / SIDE;
    return x >= 8 && x < 12 && y >= top && y < top + 4;
}

static void light_patch(uint8_t *b, uint8_t *mask, size_t top, size_t mask_right)
{
    for (size_t i = 0; i < PIXELS; ++i) {
        if (!in_patch(i, top))
            continue;
        b[4 * i] = 255;
        b[4 * i + 1] = 0;
        b[4 * i + 2] = 0;
        mask[i] = i % SIDE < mask_right;
    }
}

static void check_heatmap(const uint8_t *a, const uint8_t *heat)
{
    for (size_t i = 0; i < PIXELS; ++i) {
        const uint8_t *p = heat + 4 * i;
        if (in_patch(i, 12)) {
            /* In this patch, the red increase exceeds either color decrease. */
            assert(p[0] == 255 - a[4 * i]);
            assert(p[1] == 0);
            assert(p[2] == a[4 * i]);
            assert(p[3] == 255);
        } else {
            assert(memcmp(p, (uint8_t[4]){0}, 4) == 0);
        }
    }
}

static void check_identical(zvr_frame_report r)
{
    assert(r.mse == 0.0);
    assert(isinf(r.psnr_db) && r.psnr_db > 0.0);
    assert(r.ssim == 1.0);
    assert(r.mean_delta_e == 0.0 && r.max_delta_e == 0.0);
    assert(r.failed_pixel_count == 0 && r.failed_pixel_fraction == 0.0);
    assert(r.max_channel_diff == 0);
    assert(r.passed);
}

static void spatial(struct zcontract_digest *digest)
{
    uint8_t a[BYTES], b[BYTES], heat[BYTES], mask[PIXELS] = {0};
    uint8_t clear[BYTES] = {0};
    const zvr_frame base = frame(a), candidate = frame(b);
    const zvr_thresholds t = {40.0, 0.999, 0.0, 4, 2};
    zvr_frame_report r;
    gradient(a, 0);
    memcpy(b, a, sizeof b);

    assert(zvr_compare_frame(&base, &candidate, NULL, 0, &t, heat, BYTES, &r) == ZCONTRACT_OK);
    check_identical(r);
    assert(memcmp(heat, clear, BYTES) == 0);

    b[1] += 2;
    assert(zvr_compare_frame(&base, &candidate, NULL, 0, &t, heat, BYTES, &r) == ZCONTRACT_OK);
    assert(r.passed && r.failed_pixel_count == 0 && r.max_channel_diff == 2);
    assert(r.mse == 4.0 / (double)BYTES);
    assert(fabs(r.psnr_db - 10.0 * log10(65025.0 * (double)BYTES / 4.0)) < 1e-12);
    assert(r.ssim > t.min_ssim && r.ssim < 1.0);
    assert(r.mean_delta_e > 0.0 && r.mean_delta_e == r.max_delta_e / (double)PIXELS);
    assert(zcontract_digest_update(digest, heat, BYTES) == ZCONTRACT_OK);

    b[1] = a[1];
    light_patch(b, mask, 12, 12);
    assert(zvr_compare_frame(&base, &candidate, NULL, 0, &t, heat, BYTES, &r) == ZCONTRACT_OK);
    assert(r.failed_pixel_count == 16 && !r.passed);
    assert(r.failed_pixel_fraction == 16.0 / (double)PIXELS);
    assert(fabs(r.ssim - 0.9960757221454654) < 1e-12);
    assert(r.ssim < t.min_ssim);
    assert(r.max_delta_e > 100.0);
    check_heatmap(a, heat);
    assert(zcontract_digest_update(digest, heat, BYTES) == ZCONTRACT_OK);

    assert(zvr_compare_frame(&base, &candidate, mask, PIXELS, &t, heat, BYTES, &r) == ZCONTRACT_OK);
    check_identical(r);
    assert(memcmp(heat, clear, BYTES) == 0);
    assert(zcontract_digest_update(digest, heat, BYTES) == ZCONTRACT_OK);
}

static void partial_mask(struct zcontract_digest *digest)
{
    uint8_t a[BYTES], b[BYTES], heat[BYTES], mask[PIXELS] = {0};
    const zvr_frame base = frame(a), candidate = frame(b);
    const zvr_thresholds t = {40.0, 0.999, 0.0, 4, 2};
    zvr_frame_report r;
    gradient(a, 0);
    memcpy(b, a, sizeof b);
    light_patch(b, mask, 8, 10);
    assert(zvr_compare_frame(&base, &candidate, mask, PIXELS, &t, heat, BYTES, &r) == ZCONTRACT_OK);
    assert(r.failed_pixel_count == 8);
    for (size_t y = 8; y < 12; ++y)
        for (size_t x = 8; x < 12; ++x)
            assert((heat[4 * (y * SIDE + x) + 3] > 0) == (x >= 10));
    assert(zcontract_digest_update(digest, heat, BYTES) == ZCONTRACT_OK);
}

static void metric_boundaries(void)
{
    uint8_t a[] = {0, 0, 0, 255, 255, 255, 255, 255};
    uint8_t b[] = {255, 255, 255, 255, 0, 0, 0, 254};
    zvr_frame base = {a, 2, 1, sizeof a}, candidate = {b, 2, 1, sizeof b};
    zvr_thresholds t = {0.0, -1.0, 1.0, 255, 0};
    zvr_frame_report r;
    assert(zvr_compare_frame(&base, &candidate, NULL, 0, &t, NULL, 0, &r) == ZCONTRACT_OK);
    assert(r.ssim < -0.99 && r.ssim >= -1.0 && r.passed);
    assert(r.mse == (6.0 * 65025 + 1.0) / 8.0);
    assert(fabs(r.max_delta_e - 100.0) < 0.0001);

    const uint8_t all_ignored[] = {1, 1};
    assert(zvr_compare_frame(&base, &candidate, all_ignored, sizeof all_ignored,
                             &t, NULL, 0, &r) == ZCONTRACT_OK);
    check_identical(r);

    memcpy(b, a, sizeof b);
    b[3] = 0;
    assert(zvr_compare_frame(&base, &candidate, NULL, 0, &t, NULL, 0, &r) == ZCONTRACT_OK);
    assert(r.max_channel_diff == 255 && r.failed_pixel_count == 1);
    assert(r.ssim == 1.0 && r.mean_delta_e == 0.0 && r.max_delta_e == 0.0);
}

static void shade(uint8_t *data)
{
    for (size_t i = 0; i < BYTES; i += 4) {
        data[i] /= 4;
        data[i + 1] /= 4;
        data[i + 2] /= 4;
    }
}

static void temporal(struct zcontract_digest *digest)
{
    uint8_t route[FRAMES][BYTES];
    zvr_frame frames[FRAMES];
    for (unsigned i = 0; i < FRAMES; ++i) {
        gradient(route[i], i);
        frames[i] = frame(route[i]);
    }
    zvr_temporal_thresholds t = {10.0, 3.0};
    zvr_sequence_report smooth, flicker;
    assert(zvr_analyze_sequence(frames, FRAMES, &t, &smooth) == ZCONTRACT_OK);
    assert(smooth.temporally_stable && smooth.worst_frame_index == 1);
    assert(smooth.peak_flicker_index == 0.5);
    assert(smooth.max_temporal_jump == 1.0);
    assert(smooth.mean_temporal_delta == 5.0 / 7.0);

    shade(route[4]);
    assert(zvr_analyze_sequence(frames, FRAMES, &t, &flicker) == ZCONTRACT_OK);
    assert(flicker.peak_flicker_index > 5.0 * smooth.peak_flicker_index);
    assert(flicker.peak_flicker_index == 118.9375);
    assert(!flicker.temporally_stable && flicker.worst_frame_index == 4);
    t.max_temporal_jump = 255.0;
    assert(zvr_analyze_sequence(frames, FRAMES, &t, &flicker) == ZCONTRACT_OK);
    assert(!flicker.temporally_stable);
    uint8_t result[] = {
        (uint8_t)(smooth.peak_flicker_index * 2), (uint8_t)smooth.max_temporal_jump,
        (uint8_t)smooth.temporally_stable, (uint8_t)flicker.peak_flicker_index,
        (uint8_t)flicker.worst_frame_index, (uint8_t)flicker.temporally_stable
    };
    assert(zcontract_digest_update(digest, result, sizeof result) == ZCONTRACT_OK);
    t = (zvr_temporal_thresholds){10.0, 510.0};
    assert(zvr_analyze_sequence(frames, FRAMES, &t, &flicker) == ZCONTRACT_OK);
    assert(!flicker.temporally_stable);
}

static void invalid_spatial(void)
{
    zvr_frame_report report;
    uint8_t heat[BYTES], heat_before[BYTES];
    uint8_t a[BYTES] = {0}, b[BYTES] = {0}, invalid_mask[PIXELS] = {[PIXELS - 1] = 2};
    uint8_t before[sizeof report], original_mask[PIXELS], zero[BYTES] = {0};
    const zvr_frame valid = frame(a), other = frame(b);
    const zvr_frame empty = {a, 0, SIDE, BYTES}, shape = {a, SIDE / 2, SIDE * 2, BYTES};
    const zvr_frame no_data = {NULL, SIDE, SIDE, BYTES}, short_frame = {a, SIDE, SIDE, BYTES - 1};
    const zvr_frame huge = {a, SIZE_MAX, 2, BYTES};
    const zvr_thresholds t = {0.0, -1.0, 1.0, 255, 0};
    const struct {
        const zvr_frame *base, *candidate;
        const zvr_thresholds *thresholds;
        const uint8_t *mask;
        size_t mask_size;
        uint8_t *heat;
        size_t heat_size;
        bool null_report;
        enum zcontract_err expected;
    } cases[] = {
        {NULL, &other, &t, NULL, 0, b, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, NULL, &t, NULL, 0, heat, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, &other, &t, NULL, 0, heat, BYTES, true, ZCONTRACT_INVALID_ARG},
        {&no_data, &other, &t, NULL, 0, heat, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&empty, &other, &t, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &shape, &t, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &short_frame, &t, NULL, 0, heat, BYTES, false, ZCONTRACT_CAPACITY},
        {&huge, &other, &t, NULL, 0, heat, BYTES, false, ZCONTRACT_OVERFLOW},
        {&valid, &other, NULL, NULL, 0, heat, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, &other, &(zvr_thresholds){NAN, 0, 1, 255, 0}, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &other, &(zvr_thresholds){INFINITY, 0, 1, 255, 0}, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &other, &(zvr_thresholds){0, 1.01, 1, 255, 0}, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &other, &(zvr_thresholds){0, 0, -0.1, 255, 0}, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &other, &(zvr_thresholds){0, 0, 1.1, 255, 0}, NULL, 0, heat, BYTES, false, ZCONTRACT_OUT_OF_RANGE},
        {&valid, &other, &t, NULL, 1, heat, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, &other, &t, invalid_mask, PIXELS - 1, heat, BYTES, false, ZCONTRACT_CAPACITY},
        {&valid, &other, &t, NULL, 0, NULL, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, &other, &t, NULL, 0, heat, BYTES - 1, false, ZCONTRACT_CAPACITY},
        {&valid, &other, &t, NULL, 0, a, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, &other, &t, NULL, 0, b, BYTES, false, ZCONTRACT_INVALID_ARG},
        {&valid, &other, &t, invalid_mask, PIXELS, NULL, 0, false, ZCONTRACT_OUT_OF_RANGE}
    };
    memset(&report, 0xa5, sizeof report);
    memcpy(before, &report, sizeof report);
    memset(heat, 0x5a, sizeof heat);
    memcpy(heat_before, heat, sizeof heat);
    memcpy(original_mask, invalid_mask, sizeof invalid_mask);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        zvr_frame_report *out = cases[i].null_report ? NULL : &report;
        assert(zvr_compare_frame(cases[i].base, cases[i].candidate,
            cases[i].mask, cases[i].mask_size, cases[i].thresholds,
            cases[i].heat, cases[i].heat_size, out) == cases[i].expected);
        assert(memcmp(&report, before, sizeof report) == 0);
        assert(memcmp(heat, heat_before, sizeof heat) == 0);
        assert(memcmp(a, zero, BYTES) == 0);
        assert(memcmp(b, zero, BYTES) == 0);
        assert(memcmp(invalid_mask, original_mask, PIXELS) == 0);
    }
}

static void invalid_mask_and_overlap(void)
{
    union { zvr_frame_report report; uint8_t data[BYTES + 1]; } input;
    memset(&input, 0, sizeof input);
    uint8_t mask[PIXELS] = {[PIXELS - 1] = 2};
    uint8_t heat[BYTES], before[BYTES], original[sizeof input];
    zvr_frame_report report;
    uint8_t report_before[sizeof report];
    memset(&report, 0x5a, sizeof report);
    memcpy(report_before, &report, sizeof report);
    memset(heat, 0xa5, sizeof heat);
    memcpy(before, heat, sizeof heat);
    memcpy(original, &input, sizeof input);
    zvr_frame a = frame(input.data);
    zvr_thresholds t = {0.0, -1.0, 1.0, 255, 255};
    assert(zvr_compare_frame(&a, &a, mask, PIXELS, &t, heat, BYTES, &report)
           == ZCONTRACT_OUT_OF_RANGE);
    assert(zvr_compare_frame(&a, &a, NULL, 0, &t, input.data + 1, BYTES, &report)
           == ZCONTRACT_INVALID_ARG);
    assert(zvr_compare_frame(&a, &a, NULL, 0, &t, heat, BYTES, &input.report)
           == ZCONTRACT_INVALID_ARG);
    zvr_frame disjoint = frame(heat);
    assert(zvr_compare_frame(&disjoint, &disjoint, NULL, 0, &t, input.data, BYTES, &input.report)
           == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&report, report_before, sizeof report) == 0);
    assert(memcmp(heat, before, sizeof heat) == 0);
    assert(memcmp(&input, original, sizeof input) == 0);
}

static void invalid_temporal(void)
{
    union { zvr_sequence_report report; uint8_t data[BYTES]; } shared;
    zvr_sequence_report out;
    uint8_t snapshot[sizeof out], original[sizeof shared];
    memset(&out, 0xa5, sizeof out);
    memset(&shared, 0x5a, sizeof shared);
    memcpy(snapshot, &out, sizeof out);
    memcpy(original, &shared, sizeof shared);
    zvr_frame a = frame(shared.data), bad = a;
    bad.height = 1;
    zvr_frame frames[] = {a, a, a}, mismatched[] = {a, a, bad};
    zvr_temporal_thresholds t = {10.0, 5.0};
    const struct {
        const zvr_frame *frames;
        size_t count;
        const zvr_temporal_thresholds *thresholds;
        zvr_sequence_report *out;
        enum zcontract_err expected;
    } cases[] = {
        {NULL, 3, &t, &out, ZCONTRACT_INVALID_ARG},
        {frames, 2, &t, &out, ZCONTRACT_OUT_OF_RANGE},
        {frames, SIZE_MAX, &t, &out, ZCONTRACT_OVERFLOW},
        {frames, 3, NULL, &out, ZCONTRACT_INVALID_ARG},
        {frames, 3, &t, NULL, ZCONTRACT_INVALID_ARG},
        {frames, 3, &(zvr_temporal_thresholds){10.0, NAN}, &out, ZCONTRACT_OUT_OF_RANGE},
        {frames, 3, &(zvr_temporal_thresholds){INFINITY, 0.0}, &out, ZCONTRACT_OUT_OF_RANGE},
        {frames, 3, &(zvr_temporal_thresholds){10.0, 511.0}, &out, ZCONTRACT_OUT_OF_RANGE},
        {mismatched, 3, &t, &out, ZCONTRACT_OUT_OF_RANGE},
        {frames, 3, &t, &shared.report, ZCONTRACT_INVALID_ARG}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        assert(zvr_analyze_sequence(cases[i].frames, cases[i].count,
                                    cases[i].thresholds, cases[i].out) == cases[i].expected);
        assert(memcmp(&out, snapshot, sizeof out) == 0);
        assert(memcmp(&shared, original, sizeof shared) == 0);
    }
}

static void overlapping_capacity(void)
{
    struct {
        uint8_t pixels[BYTES];
        union { zvr_frame_report spatial; zvr_sequence_report temporal; } report;
    } storage;
    memset(&storage, 0, sizeof storage);
    uint8_t before[sizeof storage], separate[BYTES] = {0};
    memcpy(before, &storage, sizeof storage);
    uint8_t *region = (uint8_t *)&storage;
    const zvr_frame image = {region, SIDE, SIDE, sizeof storage};
    const zvr_frame other = frame(separate), route[] = {image, image, image};
    const zvr_thresholds t = {0.0, -1.0, 1.0, 255, 255};
    const zvr_temporal_thresholds motion = {255.0, 510.0};
    assert(zvr_compare_frame(&image, &other, NULL, 0, &t, NULL, 0, &storage.report.spatial)
           == ZCONTRACT_INVALID_ARG);
    assert(zvr_compare_frame(&other, &other, region, sizeof storage, &t, NULL, 0,
                             &storage.report.spatial) == ZCONTRACT_INVALID_ARG);
    assert(zvr_compare_frame(&other, &other, NULL, 0, &t, region, sizeof storage,
                             &storage.report.spatial) == ZCONTRACT_INVALID_ARG);
    assert(zvr_analyze_sequence(route, 3, &motion, &storage.report.temporal)
           == ZCONTRACT_INVALID_ARG);
    assert(memcmp(before, &storage, sizeof storage) == 0);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    spatial(&digest);
    partial_mask(&digest);
    metric_boundaries();
    temporal(&digest);
    invalid_spatial();
    invalid_mask_and_overlap();
    invalid_temporal();
    overlapping_capacity();
    uint64_t golden = zcontract_digest_finish(&digest);
    assert(golden == UINT64_C(0x52051fea8c7065c2));
    printf("zvisualregress qualification %016" PRIx64 "\n", golden);
    return 0;
}

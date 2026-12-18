/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZIQ_TEST_TEMPORAL_H
#define ZIQ_TEST_TEMPORAL_H

static void test_temporal_ramp(void)
{
    float pixels[6][3];
    ziq_image frames[6];
    const ziq_temporal_gate gate = { 0.5, 0.1, 0.9 };
    ziq_temporal_report ramp, pop, repeat;

    for (size_t i = 0; i < 6; i++) {
        const float value = (float)(8 + i);
        pixels[i][0] = value;
        pixels[i][1] = value;
        pixels[i][2] = value;
        frames[i] = (ziq_image){ pixels[i], 1, 1, ZIQ_RGB32F };
    }
    assert(ziq_temporal_eval(frames, 6, NULL, &gate, &ramp) == ZIQ_OK);
    assert(ramp.passed && ramp.fail_mask == 0);
    assert(near(ramp.mean_luma, log(9.0 * 10 * 11 * 12 * 13 * 14) / 6, 1e-12));
    assert(near(ramp.max_exposure_step, log(10.0 / 9), 1e-12));
    assert(ramp.peak_flicker == 0.0 && ramp.worst_flicker_frame == 1);
    assert(ramp.min_adjacent_ssim > 0.99);

    pixels[3][0] = 72.0f;
    assert(ziq_temporal_eval(frames, 6, NULL, &gate, &pop) == ZIQ_OK);
    assert(!pop.passed);
    assert(pop.fail_mask ==
           (ZIQ_TEMPORAL_FAIL_EXPOSURE | ZIQ_TEMPORAL_FAIL_FLICKER | ZIQ_TEMPORAL_FAIL_SSIM));
    assert(near(pop.peak_flicker, 122.0 / 3.0, 1e-12));
    assert(pop.peak_flicker > 5.0 * ramp.peak_flicker);
    assert(pop.worst_flicker_frame == 3);
    assert(pop.digest != ramp.digest);
    assert(ziq_temporal_eval(frames, 6, NULL, &gate, &repeat) == ZIQ_OK);
    assert(repeat.digest == pop.digest);
    assert(ramp.digest == UINT64_C(13060572383227634002));
    assert(pop.digest == UINT64_C(1531186655001271558));
}

static void test_temporal_ssim(void)
{
    float a[8 * 8 * 3], b[8 * 8 * 3], c[8 * 8 * 3];
    const ziq_image frames[3] = {
        { a, 8, 8, ZIQ_RGB32F }, { b, 8, 8, ZIQ_RGB32F },
        { c, 8, 8, ZIQ_RGB32F }
    };
    const ziq_temporal_gate gate = { 1.0, 10.0, -1.0 };
    ziq_temporal_report report;
    ziq_ssim first, second;

    for (size_t i = 0; i < sizeof a / sizeof *a; i++) {
        const float texture = (float)((i / 3) % 5);
        a[i] = 128.0f + texture;
        b[i] = 128.25f + texture;
        c[i] = 133.0f - texture;
    }
    assert(ziq_ssim_measure(frames, frames + 1, NULL, NULL, &first) == ZIQ_OK);
    assert(ziq_ssim_measure(frames + 1, frames + 2, NULL, NULL, &second) == ZIQ_OK);
    assert(first.ssim > second.ssim);
    assert(ziq_temporal_eval(frames, 3, NULL, &gate, &report) == ZIQ_OK);
    assert(near(report.min_adjacent_ssim, second.ssim, 1e-12));
}

static void test_temporal_rgba(void)
{
    uint8_t a[8] = { 255, 0, 0, 41, 128, 128, 128, 255 };
    uint8_t b[8] = { 0, 255, 0, 89, 128, 128, 128, 0 };
    const ziq_image frames[4] = {
        { a, 2, 1, ZIQ_RGBA8 }, { b, 2, 1, ZIQ_RGBA8 },
        { a, 2, 1, ZIQ_RGBA8 }, { b, 2, 1, ZIQ_RGBA8 }
    };
    const ziq_roi roi = { 1, 0, 1, 1 };
    const ziq_temporal_gate gate = { 0.0, 0.0, 1.0 };
    const double gray = pow((128.0 / 255.0 + 0.055) / 1.055, 2.4);
    ziq_temporal_report report;

    assert(ziq_temporal_eval(frames, 4, &roi, &gate, &report) == ZIQ_OK);
    assert(report.passed);
    assert(near(report.mean_luma, log1p(gray), 1e-12));
    assert(report.max_exposure_step == 0.0 && report.peak_flicker == 0.0);
    assert(report.min_adjacent_ssim == 1.0);
    assert(report.worst_flicker_frame == 1);
    assert(ziq_temporal_eval(frames, 4, NULL, &gate, &report) == ZIQ_OK);
    assert(!report.passed);
    assert(near(report.mean_luma,
                (log1p(0.2126) + log1p(0.7152) + 2 * log1p(gray)) / 4, 1e-12));
    assert(near(report.max_exposure_step, log(1.7152 / 1.2126) / 2, 1e-12));
    assert(near(report.peak_flicker, 2.0 / 3.0, 1e-12));
}

static void test_temporal_errors(void)
{
    float pixel[] = { 4.0f, 4.0f, 4.0f };
    ziq_image frames[3] = {
        { pixel, 1, 1, ZIQ_RGB32F }, { pixel, 1, 1, ZIQ_RGB32F },
        { pixel, 1, 1, ZIQ_RGB32F }
    };
    const ziq_temporal_gate gate = { 1.0, 1.0, 0.0 };
    ziq_temporal_gate invalid_gate = gate;
    ziq_temporal_report report;
    unsigned char before[sizeof report];

    memset(&report, 0xa5, sizeof report);
    memcpy(before, &report, sizeof report);
    assert(ziq_temporal_eval(frames, 2, NULL, &gate, &report) == ZIQ_ERR_DIM);
    assert(memcmp(before, &report, sizeof report) == 0);
    assert(ziq_temporal_eval(NULL, 3, NULL, &gate, &report) == ZIQ_ERR_NULL);
    assert(memcmp(before, &report, sizeof report) == 0);
    frames[2].width = 2;
    assert(ziq_temporal_eval(frames, 3, NULL, &gate, &report) == ZIQ_ERR_DIM);
    assert(memcmp(before, &report, sizeof report) == 0);
    frames[2].width = 1;
    frames[2].format = ZIQ_RGBA8;
    assert(ziq_temporal_eval(frames, 3, NULL, &gate, &report) == ZIQ_ERR_FORMAT);
    assert(memcmp(before, &report, sizeof report) == 0);
    frames[2].format = ZIQ_RGB32F;
    pixel[1] = NAN;
    assert(ziq_temporal_eval(frames, 3, NULL, &gate, &report) == ZIQ_ERR_NAN);
    assert(memcmp(before, &report, sizeof report) == 0);
    pixel[1] = -1.0f;
    assert(ziq_temporal_eval(frames, 3, NULL, &gate, &report) == ZIQ_ERR_RANGE);
    assert(memcmp(before, &report, sizeof report) == 0);
    pixel[1] = 4.0f;
    invalid_gate.max_flicker = INFINITY;
    assert(ziq_temporal_eval(frames, 3, NULL, &invalid_gate, &report) == ZIQ_ERR_NAN);
    assert(memcmp(before, &report, sizeof report) == 0);
    invalid_gate.max_flicker = -1.0;
    assert(ziq_temporal_eval(frames, 3, NULL, &invalid_gate, &report) == ZIQ_ERR_RANGE);
    assert(memcmp(before, &report, sizeof report) == 0);
    frames[2].data = &report;
    assert(ziq_temporal_eval(frames, 3, NULL, &gate, &report) == ZIQ_ERR_ALIAS);
    assert(memcmp(before, &report, sizeof report) == 0);
}

static void test_continuity_doorway(void)
{
    float lit[] = { 12.0f, 12.0f, 12.0f, 1.0f, 1.0f, 1.0f };
    float doorway[] = { 12.25f, 12.25f, 12.25f, 1.0f, 1.0f, 1.0f };
    float reverse[] = { 12.25f, 12.25f, 12.25f, 1.0f, 1.0f, 1.0f };
    const ziq_image a = { lit, 2, 1, ZIQ_RGB32F };
    const ziq_image b = { doorway, 2, 1, ZIQ_RGB32F };
    const ziq_image c = { reverse, 2, 1, ZIQ_RGB32F };
    const ziq_roi roi = { 0, 0, 1, 1 };
    ziq_continuity_report smooth, pop, repeat;

    assert(ziq_lighting_continuity(&a, &b, &b, &a, &roi, 0.05, &smooth) == ZIQ_OK);
    assert(smooth.passed);
    assert(near(smooth.forward_seam, log(13.25 / 13.0), 1e-12));
    assert(smooth.forward_seam == smooth.reverse_seam);
    assert(smooth.forward_mae == 0.25 && smooth.reverse_mae == 0.25);
    assert(smooth.hysteresis == 0.0);

    reverse[0] = 40.0f;
    reverse[1] = 40.0f;
    reverse[2] = 40.0f;
    assert(ziq_lighting_continuity(&a, &b, &c, &a, &roi, 0.05, &pop) == ZIQ_OK);
    assert(!pop.passed);
    assert(pop.forward_seam == smooth.forward_seam);
    assert(near(pop.reverse_seam, log(41.0 / 13.0), 1e-12));
    assert(pop.reverse_seam > 5.0 * pop.forward_seam);
    assert(pop.reverse_mae == 28.0);
    assert(near(pop.hysteresis, pop.reverse_seam - pop.forward_seam, 1e-12));
    assert(pop.digest != smooth.digest);
    assert(ziq_lighting_continuity(&a, &b, &c, &a, &roi, 0.05, &repeat) == ZIQ_OK);
    assert(repeat.digest == pop.digest);
    assert(smooth.digest == UINT64_C(729948032260700695));
    assert(pop.digest == UINT64_C(4576088059534111590));
}

static void test_continuity_errors(void)
{
    ziq_continuity_report report;
    unsigned char before[sizeof report];
    float pixel[] = { 0.0f, 0.0f, 0.0f };
    const ziq_image a = { pixel, 1, 1, ZIQ_RGB32F };
    const ziq_image overlap = { &report, 1, 1, ZIQ_RGB32F };
    const ziq_image larger = { pixel, 2, 1, ZIQ_RGB32F };
    const ziq_image rgba = { pixel, 1, 1, ZIQ_RGBA8 };
    const ziq_roi outside = { 1, 0, 1, 1 };

    memset(&report, 0x5a, sizeof report);
    memcpy(before, &report, sizeof report);
    assert(ziq_lighting_continuity(&a, &a, &a, &overlap, NULL, 0.0, &report) == ZIQ_ERR_ALIAS);
    assert(memcmp(before, &report, sizeof report) == 0);
    assert(ziq_lighting_continuity(&a, &a, &a, &a, &outside, 0.0, &report) == ZIQ_ERR_ROI);
    assert(memcmp(before, &report, sizeof report) == 0);
    assert(ziq_lighting_continuity(&a, &a, &a, &a, NULL, -1.0, &report) == ZIQ_ERR_RANGE);
    assert(memcmp(before, &report, sizeof report) == 0);
    assert(ziq_lighting_continuity(&a, &a, NULL, &a, NULL, 0.0, &report) == ZIQ_ERR_NULL);
    assert(memcmp(before, &report, sizeof report) == 0);
    assert(ziq_lighting_continuity(&a, &a, &a, &larger, NULL, 0.0, &report) == ZIQ_ERR_DIM);
    assert(memcmp(before, &report, sizeof report) == 0);
    assert(ziq_lighting_continuity(&a, &a, &a, &rgba, NULL, 0.0, &report) == ZIQ_ERR_FORMAT);
    assert(memcmp(before, &report, sizeof report) == 0);
    pixel[2] = INFINITY;
    assert(ziq_lighting_continuity(&a, &a, &a, &a, NULL, 0.0, &report) == ZIQ_ERR_NAN);
    assert(memcmp(before, &report, sizeof report) == 0);
}

static void test_continuity_overlap(void)
{
    const float pixels[] = { 1.0f, 2.0f, 3.0f, 4.0f };
    const ziq_image a = { pixels, 1, 1, ZIQ_RGB32F };
    const ziq_image b = { pixels + 1, 1, 1, ZIQ_RGB32F };
    ziq_continuity_report report;

    assert(ziq_lighting_continuity(&a, &b, &b, &a, NULL, 1.0, &report) == ZIQ_OK);
    assert(report.passed);
    assert(report.forward_mae == 1.0 && report.reverse_mae == 1.0);
    assert(report.forward_seam == report.reverse_seam && report.hysteresis == 0.0);
}

#endif

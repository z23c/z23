/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcapture/zcapture.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_failures;
static uint64_t g_digest;

static void expect(bool condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        g_failures++;
    }
}

static bool near_double(double a, double b)
{
    return fabs(a - b) <= 1e-12;
}

static bool stats_zero(const struct zcap_object_stats *stats)
{
    return stats->object_id == 0u && stats->pixel_count == 0u &&
           stats->min_x == 0u && stats->min_y == 0u && stats->max_x == 0u &&
           stats->max_y == 0u && stats->min_depth == 0.f &&
           stats->max_depth == 0.f && stats->coverage_frac == 0.f;
}

static bool report_zero(const struct zcap_diff_report *report)
{
    return report->changed_pixels == 0u && report->max_channel_delta == 0u &&
           report->mse == 0.0 && report->psnr_db == 0.0 && !report->identical;
}

static uint64_t fnv1a64(const uint8_t *bytes, size_t len)
{
    uint64_t hash = 14695981039346656037ull;
    size_t i;
    for (i = 0u; i < len; i++) {
        hash ^= (uint64_t)bytes[i];
        hash *= 1099511628211ull;
    }
    return hash;
}

static void build_scene(struct zcap_frame *frame)
{
    static const uint8_t background[3] = { 10u, 20u, 30u };
    static const uint8_t far_color[3] = { 200u, 40u, 30u };
    static const uint8_t near_color[3] = { 20u, 220u, 50u };
    static const uint8_t clipped_color[3] = { 30u, 60u, 240u };
    expect(zcap_clear(frame, background, 100.f, 0u), "scene clear");
    expect(zcap_draw_rect(frame, 0u, 0u, 4u, 3u, far_color, 10.f, 7u), "scene far");
    expect(zcap_draw_rect(frame, 1u, 1u, 2u, 1u, near_color, 4.f, 9u), "scene near");
    expect(zcap_draw_rect(frame, 3u, 2u, 3u, 2u, clipped_color, 2.f, 13u),
           "scene clipped");
}

static void test_clear_and_dimension_guards(void)
{
    uint8_t rgb[12] = { 0 };
    uint8_t saved_rgb[12];
    float depth[4];
    float saved_depth[4];
    uint32_t ids[4];
    uint32_t saved_ids[4];
    struct zcap_frame frame = { 2u, 2u, rgb, depth, ids };
    struct zcap_frame bad;
    static const uint8_t color[3] = { 1u, 2u, 3u };
    size_t i;
    expect(zcap_clear(&frame, color, 8.f, 4u), "clear succeeds");
    for (i = 0u; i < 4u; i++) {
        expect(rgb[i * 3u] == 1u && rgb[i * 3u + 1u] == 2u &&
                   rgb[i * 3u + 2u] == 3u,
               "clear rgb");
        expect(depth[i] == 8.f && ids[i] == 4u, "clear semantic planes");
    }
    memcpy(saved_rgb, rgb, sizeof rgb);
    memcpy(saved_depth, depth, sizeof depth);
    memcpy(saved_ids, ids, sizeof ids);
    expect(!zcap_clear(&frame, color, NAN, 0u), "clear rejects NaN depth");
    expect(!zcap_clear(&frame, color, INFINITY, 0u), "clear rejects infinite depth");
    expect(memcmp(saved_rgb, rgb, sizeof rgb) == 0 &&
               memcmp(saved_depth, depth, sizeof depth) == 0 &&
               memcmp(saved_ids, ids, sizeof ids) == 0,
           "failed clear is non-mutating");
    expect(!zcap_clear(NULL, color, 1.f, 0u), "clear rejects null frame");
    expect(!zcap_clear(&frame, NULL, 1.f, 0u), "clear rejects null color");
    bad = frame;
    bad.rgb = NULL;
    expect(!zcap_clear(&bad, color, 1.f, 0u), "clear rejects null rgb");
    bad = frame;
    bad.width = 0u;
    expect(!zcap_clear(&bad, color, 1.f, 0u), "clear rejects zero width");
    bad = frame;
    bad.height = 0u;
    expect(!zcap_clear(&bad, color, 1.f, 0u), "clear rejects zero height");
    bad = frame;
    bad.width = 2049u;
    bad.height = 2049u;
    expect(!zcap_clear(&bad, color, 1.f, 0u), "clear rejects oversized frame");
    bad = frame;
    bad.width = UINT32_MAX;
    bad.height = UINT32_MAX;
    expect(!zcap_clear(&bad, color, 1.f, 0u), "clear rejects overflowing dimensions");
    frame.depth = NULL;
    frame.object_ids = NULL;
    expect(zcap_clear(&frame, color, 0.f, 0u), "clear allows optional planes");
}

static bool stats_equal(const struct zcap_object_stats *a,
                        const struct zcap_object_stats *b)
{
    return a->object_id == b->object_id && a->pixel_count == b->pixel_count &&
           a->min_x == b->min_x && a->min_y == b->min_y && a->max_x == b->max_x &&
           a->max_y == b->max_y && a->min_depth == b->min_depth &&
           a->max_depth == b->max_depth && a->coverage_frac == b->coverage_frac;
}

static void test_depth_occlusion_and_queries(void)
{
    uint8_t rgb[8u * 6u * 3u];
    uint8_t saved_rgb[8u * 6u * 3u];
    float depth[8u * 6u];
    float saved_depth[8u * 6u];
    uint32_t ids[8u * 6u];
    uint32_t saved_ids[8u * 6u];
    struct zcap_frame frame = { 8u, 6u, rgb, depth, ids };
    struct zcap_object_stats stats, expected;
    static const uint8_t background[3] = { 0u, 0u, 0u };
    static const uint8_t red[3] = { 200u, 10u, 20u };
    static const uint8_t green[3] = { 10u, 220u, 30u };
    static const uint8_t blue[3] = { 20u, 30u, 240u };
    static const uint8_t white[3] = { 255u, 255u, 255u };
    expect(zcap_clear(&frame, background, 100.f, 0u), "occlusion clear");
    expect(zcap_draw_rect(&frame, 1u, 1u, 6u, 4u, red, 10.f, 7u), "far rectangle");
    expect(zcap_draw_rect(&frame, 3u, 2u, 2u, 2u, green, 5.f, 9u), "near rectangle");
    expect(zcap_query_object(&frame, 7u, &stats), "query far object");
    expected = (struct zcap_object_stats){
        .object_id = 7u, .pixel_count = 20u, .min_x = 1u, .min_y = 1u,
        .max_x = 6u, .max_y = 4u, .min_depth = 10.f, .max_depth = 10.f,
        .coverage_frac = (float)(20.0 / 48.0)
    };
    expect(stats_equal(&stats, &expected), "far complete stats");
    expect(zcap_query_object(&frame, 9u, &stats), "query near object");
    expected = (struct zcap_object_stats){
        .object_id = 9u, .pixel_count = 4u, .min_x = 3u, .min_y = 2u,
        .max_x = 4u, .max_y = 3u, .min_depth = 5.f, .max_depth = 5.f,
        .coverage_frac = (float)(4.0 / 48.0)
    };
    expect(stats_equal(&stats, &expected), "near complete stats");
    memcpy(saved_rgb, rgb, sizeof rgb);
    memcpy(saved_depth, depth, sizeof depth);
    memcpy(saved_ids, ids, sizeof ids);
    expect(zcap_draw_rect(&frame, 3u, 2u, 2u, 2u, blue, 20.f, 11u),
           "fully occluded draw is valid");
    expect(memcmp(saved_rgb, rgb, sizeof rgb) == 0 &&
               memcmp(saved_depth, depth, sizeof depth) == 0 &&
               memcmp(saved_ids, ids, sizeof ids) == 0,
           "occluded draw is atomic and non-mutating");
    expect(zcap_query_object(&frame, 11u, &stats), "absent object query succeeds");
    expected = (struct zcap_object_stats){ .object_id = 11u };
    expect(stats_equal(&stats, &expected), "fully occluded object has empty stats");
    expect(!zcap_draw_rect(&frame, 0u, 0u, 1u, 1u, white, NAN, 12u),
           "draw rejects NaN depth");
    expect(!zcap_draw_rect(&frame, 0u, 0u, 1u, 1u, white, INFINITY, 12u),
           "draw rejects infinite depth");
    expect(memcmp(saved_rgb, rgb, sizeof rgb) == 0, "failed draw is non-mutating");
}

static void test_clipping_ties_and_optional_depth(void)
{
    uint8_t rgb[8u * 6u * 3u];
    uint8_t saved_rgb[8u * 6u * 3u];
    float depth[8u * 6u];
    uint32_t ids[8u * 6u];
    struct zcap_frame frame = { 8u, 6u, rgb, depth, ids };
    struct zcap_object_stats stats;
    static const uint8_t black[3] = { 0u, 0u, 0u };
    static const uint8_t color[3] = { 9u, 8u, 7u };
    expect(zcap_clear(&frame, black, 10.f, 0u), "clip clear");
    expect(zcap_draw_rect(&frame, 6u, 4u, 10u, 10u, color, 2.f, 13u), "clipped draw");
    expect(zcap_query_object(&frame, 13u, &stats) && stats.pixel_count == 4u &&
               stats.min_x == 6u && stats.min_y == 4u && stats.max_x == 7u &&
               stats.max_y == 5u,
           "clipped object stats");
    memcpy(saved_rgb, rgb, sizeof rgb);
    expect(zcap_draw_rect(&frame, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
                          color, 1.f, 14u),
           "offscreen overflow rectangle is a no-op");
    expect(zcap_draw_rect(&frame, 0u, 0u, 0u, 4u, color, 1.f, 14u),
           "empty rectangle is a no-op");
    expect(memcmp(saved_rgb, rgb, sizeof rgb) == 0, "no-op rectangles preserve pixels");
    expect(zcap_draw_rect(&frame, 7u, 5u, UINT32_MAX, UINT32_MAX, color, 0.f, 15u),
           "overflowing extent clips safely");
    expect(zcap_query_object(&frame, 15u, &stats) && stats.pixel_count == 1u &&
               stats.min_x == 7u && stats.max_x == 7u && stats.min_y == 5u &&
               stats.max_y == 5u,
           "overflow clip object stats");
    expect(zcap_draw_rect(&frame, 7u, 5u, 1u, 1u, black, 0.f, 16u),
           "equal depth overwrites");
    expect(ids[5u * 8u + 7u] == 16u && rgb[(5u * 8u + 7u) * 3u] == 0u &&
               depth[5u * 8u + 7u] == 0.f,
           "depth tie updates all planes");
}

static void test_query_guards_and_no_depth(void)
{
    uint8_t rgb[12];
    uint32_t ids[4];
    float query_depth[4] = { 0.f, 0.f, 0.f, 0.f };
    struct zcap_frame frame = { 2u, 2u, rgb, NULL, ids };
    struct zcap_object_stats stats;
    static const uint8_t color[3] = { 4u, 5u, 6u };
    expect(zcap_clear(&frame, color, 0.f, 1u), "no-depth clear");
    expect(zcap_draw_rect(&frame, 0u, 0u, 1u, 1u, color, 100.f, 2u),
           "no-depth first draw");
    expect(zcap_draw_rect(&frame, 0u, 0u, 1u, 1u, color, 1.f, 3u),
           "no-depth always overwrites");
    expect(ids[0] == 3u, "no-depth object id");
    expect(zcap_query_object(&frame, 3u, &stats), "no-depth query");
    expect(stats.pixel_count == 1u && stats.min_depth == 0.f && stats.max_depth == 0.f,
           "no-depth depth stats are zero");
    frame.object_ids = NULL;
    memset(&stats, 0xa5, sizeof stats);
    expect(!zcap_query_object(&frame, 3u, &stats), "query requires object ids");
    expect(stats_zero(&stats), "failed query zeroes output");
    expect(!zcap_query_object(&frame, 3u, NULL), "query rejects null output");
    frame.object_ids = ids;
    frame.depth = query_depth;
    query_depth[0] = NAN;
    ids[0] = 3u;
    memset(&stats, 0xa5, sizeof stats);
    expect(!zcap_query_object(&frame, 3u, &stats), "query rejects non-finite object depth");
    expect(stats_zero(&stats), "non-finite query failure zeroes output");
}

static void test_compare_rgb(void)
{
    uint8_t a_rgb[12] = { 0u, 0u, 0u, 0u, 10u, 0u, 0u, 0u, 200u, 1u, 0u, 0u };
    uint8_t b_rgb[12] = { 3u, 0u, 0u, 0u, 5u, 0u, 0u, 0u, 200u, 3u, 0u, 0u };
    struct zcap_frame a = { 2u, 2u, a_rgb, NULL, NULL };
    struct zcap_frame b = { 2u, 2u, b_rgb, NULL, NULL };
    struct zcap_diff_report report;
    double expected_mse = 38.0 / 12.0;
    double expected_psnr = 10.0 * log10(65025.0 / expected_mse);
    expect(zcap_compare_rgb(&a, &a, 0u, &report), "identical compare succeeds");
    expect(report.identical && report.changed_pixels == 0u &&
               report.max_channel_delta == 0u && report.mse == 0.0 &&
               report.psnr_db == 999.0,
           "identical compare report");
    expect(zcap_compare_rgb(&a, &b, 2u, &report), "perturbed compare succeeds");
    expect(!report.identical && report.changed_pixels == 2u &&
               report.max_channel_delta == 5u,
           "tolerance and maximum delta");
    expect(report.mse == expected_mse && near_double(report.psnr_db, expected_psnr),
           "exact controlled mse and psnr");
    expect(zcap_compare_rgb(&a, &b, 0u, &report) && report.changed_pixels == 3u,
           "zero tolerance diff count");
    expect(zcap_compare_rgb(&a, &b, 5u, &report) && report.changed_pixels == 0u &&
               !report.identical && report.max_channel_delta == 5u,
           "tolerance does not change identity or metrics");
    b.width = 1u;
    memset(&report, 0xa5, sizeof report);
    expect(!zcap_compare_rgb(&a, &b, 0u, &report), "compare rejects dimension mismatch");
    expect(report_zero(&report), "failed compare zeroes report");
    expect(!zcap_compare_rgb(NULL, &a, 0u, &report), "compare rejects null frame");
    expect(!zcap_compare_rgb(&a, &a, 0u, NULL), "compare rejects null output");
}

static void test_ppm_encoding(void)
{
    uint8_t rgb[12] = { 0u, 1u, 2u, 3u, 4u, 5u, 128u, 129u, 130u, 253u, 254u, 255u };
    struct zcap_frame frame = { 2u, 2u, rgb, NULL, NULL };
    static const uint8_t expected[] = {
        'P', '6', '\n', '2', ' ', '2', '\n', '2', '5', '5', '\n',
        0u, 1u, 2u, 3u, 4u, 5u, 128u, 129u, 130u, 253u, 254u, 255u
    };
    uint8_t out[64];
    size_t len = 123u;
    memset(out, 0xa5, sizeof out);
    expect(zcap_encode_ppm(&frame, out, sizeof out, &len), "PPM encode succeeds");
    expect(len == sizeof expected && memcmp(out, expected, sizeof expected) == 0,
           "PPM header and payload are byte exact");
    len = 123u;
    out[0] = 0xa5u;
    expect(!zcap_encode_ppm(&frame, out, sizeof expected - 1u, &len),
           "PPM rejects short buffer");
    expect(len == 0u && out[0] == 0xa5u, "short PPM write is non-mutating");
    expect(!zcap_encode_ppm(&frame, NULL, sizeof out, &len), "PPM rejects null buffer");
    expect(!zcap_encode_ppm(NULL, out, sizeof out, &len), "PPM rejects null frame");
    expect(!zcap_encode_ppm(&frame, out, sizeof out, NULL), "PPM rejects null length");
    frame.width = 0u;
    len = 123u;
    expect(!zcap_encode_ppm(&frame, out, sizeof out, &len) && len == 0u,
           "PPM rejects invalid dimensions");
}

static void test_deterministic_digest(void)
{
    uint8_t rgb[4u * 3u * 3u];
    float depth[4u * 3u];
    uint32_t ids[4u * 3u];
    uint8_t ppm[64];
    struct zcap_frame frame = { 4u, 3u, rgb, depth, ids };
    struct zcap_object_stats stats;
    struct zcap_diff_report report;
    size_t ppm_len = 0u;
    build_scene(&frame);
    expect(zcap_query_object(&frame, 7u, &stats) && stats.pixel_count == 9u &&
               stats.min_x == 0u && stats.min_y == 0u && stats.max_x == 3u &&
               stats.max_y == 2u,
           "deterministic scene semantic stats");
    expect(zcap_compare_rgb(&frame, &frame, 0u, &report) && report.identical &&
               report.mse == 0.0 && report.psnr_db == 999.0,
           "deterministic scene self compare");
    expect(zcap_encode_ppm(&frame, ppm, sizeof ppm, &ppm_len), "deterministic PPM");
    g_digest = fnv1a64(ppm, ppm_len);
    expect(g_digest == 0x85bbe058f00f4c80ull, "FNV-1a-64 known digest");
}

int main(void)
{
    test_clear_and_dimension_guards();
    test_depth_occlusion_and_queries();
    test_clipping_ties_and_optional_depth();
    test_query_guards_and_no_depth();
    test_compare_rgb();
    test_ppm_encoding();
    test_deterministic_digest();
    if (g_failures != 0) {
        fprintf(stderr, "%d zcapture test(s) failed\n", g_failures);
        return 1;
    }
    printf("zcapture tests ok fnv1a64=%016llx\n", (unsigned long long)g_digest);
    return 0;
}

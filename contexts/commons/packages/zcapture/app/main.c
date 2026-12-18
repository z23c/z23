/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcapture/zcapture.h"

#include <stdio.h>
#include <string.h>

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

static bool build_scene(struct zcap_frame *frame)
{
    static const uint8_t background[3] = { 10u, 20u, 30u };
    static const uint8_t far_color[3] = { 200u, 40u, 30u };
    static const uint8_t near_color[3] = { 20u, 220u, 50u };
    static const uint8_t clipped_color[3] = { 30u, 60u, 240u };
    if (!zcap_clear(frame, background, 100.f, 0u))
        return false;
    if (!zcap_draw_rect(frame, 0u, 0u, 4u, 3u, far_color, 10.f, 7u))
        return false;
    if (!zcap_draw_rect(frame, 1u, 1u, 2u, 1u, near_color, 4.f, 9u))
        return false;
    return zcap_draw_rect(frame, 3u, 2u, 3u, 2u, clipped_color, 2.f, 13u);
}

static int selftest(void)
{
    uint8_t rgb[4u * 3u * 3u];
    float depth[4u * 3u];
    uint32_t ids[4u * 3u];
    uint8_t ppm[64];
    struct zcap_frame frame = { 4u, 3u, rgb, depth, ids };
    struct zcap_object_stats stats;
    struct zcap_diff_report report;
    size_t ppm_len = 0u;
    uint64_t digest;
    if (!build_scene(&frame))
        return 1;
    if (!zcap_query_object(&frame, 7u, &stats) || stats.pixel_count != 9u ||
        stats.max_x != 3u || stats.max_y != 2u)
        return 1;
    if (!zcap_compare_rgb(&frame, &frame, 0u, &report) || !report.identical ||
        report.mse != 0.0 || report.psnr_db != 999.0)
        return 1;
    if (!zcap_encode_ppm(&frame, ppm, sizeof ppm, &ppm_len))
        return 1;
    digest = fnv1a64(ppm, ppm_len);
    if (digest != 0x85bbe058f00f4c80ull)
        return 1;
    printf("zcapture selftest ok fnv1a64=%016llx\n", (unsigned long long)digest);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zcapture selftest\n");
    return 2;
}

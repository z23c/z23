/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: canvas compatibility checks for native presentation clients. */
#include "presentation/canvas.h"
#include "presentation/canvas_chart.h"
#include "presentation/zclassic_brand.h"

#include <stdio.h>
#include <string.h>

static bool presentation_canvas_chart_compat(void)
{
    uint8_t pixels[5u * 5u * 3u];
    uint8_t expected[sizeof(pixels)];
    struct zcl_present_canvas canvas;
    struct zcl_present_canvas other;
    if (!zcl_present_canvas_init(&canvas, pixels, sizeof(pixels), 5, 5)) return false;
    if (!zcl_present_canvas_init(&other, expected, sizeof(expected), 5, 5)) return false;
    const struct zcl_present_color bg = {17, 21, 29}, fg = {197, 231, 255};
    zcl_present_canvas_clear(&canvas, bg);
    zcl_present_canvas_clear(&other, bg);
    zcl_present_canvas_draw_line(&canvas, -2, 0, 6, 4, fg);
    zcl_present_canvas_line(&other, -2, 0, 6, 4, fg);
    return memcmp(pixels, expected, sizeof(pixels)) == 0;
}

static bool presentation_brand_compat(void)
{
    uint8_t rgba[ZCL_PRESENT_ZCLASSIC_ICON_RGBA_BYTES];
    if (!zcl_present_zclassic_icon_rgba(rgba, sizeof(rgba))) return false;
    return !zcl_present_zclassic_icon_rgba(rgba, sizeof(rgba) - 1u);
}

int test_presentation(void)
{
    bool canvas = presentation_canvas_chart_compat();
    bool brand = presentation_brand_compat();
    printf("presentation: canvas compatibility... %s\n", canvas ? "OK" : "FAIL");
    printf("presentation: brand compatibility... %s\n", brand ? "OK" : "FAIL");
    return (canvas ? 0 : 1) + (brand ? 0 : 1);
}

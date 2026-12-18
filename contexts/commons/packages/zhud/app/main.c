/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Demo: lay out a health bar at three resolutions, wrap one speech bubble
 * and place one distant radar contact.
 */
#include "zhud/zhud.h"

#include <stdio.h>
#include <string.h>

static int show_layout(double width, double height)
{
    const zhud_widget bar = {
        .parent = ZHUD_ROOT, .anchor_x = 0.5, .anchor_y = 1,
        .offset_y = -24, .width = 320, .height = 32
    };
    zhud_viewport vp;
    zhud_rect r;
    if (zhud_viewport_init(&vp, width, height) != ZHUD_OK ||
        zhud_layout_solve(&vp, &bar, 1, &r) != ZHUD_OK)
        return 1;
    printf("%.0fx%.0f bar at %.1f,%.1f size %.1fx%.1f\n", width, height,
           r.x, r.y, r.w, r.h);
    return 0;
}

static int show_bubble(void)
{
    const char *say = "Keep the lanterns lit until the ferry returns.";
    zhud_line lines[8];
    uint32_t n = 0;
    if (zhud_wrap(say, (uint32_t)strlen(say), 16, lines, 8, &n) != ZHUD_OK)
        return 1;
    for (uint32_t i = 0; i < n; ++i)
        printf("| %.*s\n", (int)lines[i].length, say + lines[i].offset);
    return 0;
}

static int show_radar(void)
{
    const zhud_radar radar = { .center_x = 96, .center_y = 96,
                               .radius = 80, .range = 100 };
    const zhud_point me = { 0, 0 }, far = { 300, 400 };
    zhud_blip blip;
    if (zhud_radar_project(&radar, me, 0, &far, 1, &blip) != ZHUD_OK)
        return 1;
    printf("contact %.0f away at %.1f,%.1f%s\n", blip.distance, blip.x,
           blip.y, blip.clamped ? " (rim)" : "");
    return 0;
}

int main(void)
{
    if (show_layout(1280, 720) || show_layout(1920, 1080) ||
        show_layout(3840, 2160))
        return 1;
    return show_bubble() || show_radar();
}

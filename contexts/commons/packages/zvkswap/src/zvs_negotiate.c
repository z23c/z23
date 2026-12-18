/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvkswap/zvkswap.h"

static unsigned format_rank(zvs_format format, bool hdr)
{
    if (hdr && format.format == ZVS_FORMAT_A2B10G10R10 && format.color_space == ZVS_COLOR_HDR10)
        return 4;
    if (format.color_space != ZVS_COLOR_SRGB) return 0;
    if (format.format == ZVS_FORMAT_BGRA8_SRGB) return 3;
    if (format.format == ZVS_FORMAT_RGBA8_SRGB) return 2;
    return 1;
}

zvs_format zvs_choose_surface_format(const zvs_format *formats, size_t count, bool hdr)
{
    if (!formats || !count) return (zvs_format){0};
    zvs_format best = formats[0];
    if (count == 1 && best.format == ZVS_FORMAT_UNDEFINED) {
        best.format = hdr && best.color_space == ZVS_COLOR_HDR10 ?
            ZVS_FORMAT_A2B10G10R10 : ZVS_FORMAT_BGRA8_SRGB;
    }
    for (size_t i = 1; i < count; ++i)
        if (format_rank(formats[i], hdr) > format_rank(best, hdr)) best = formats[i];
    return best;
}

int32_t zvs_choose_present_mode(const int32_t *modes, size_t count, zvs_preferences preferences)
{
    int32_t best = ZVS_PRESENT_FIFO;
    for (size_t i = 0; modes && i < count; ++i) {
        if (preferences.mailbox && modes[i] == ZVS_PRESENT_MAILBOX) return ZVS_PRESENT_MAILBOX;
        if (preferences.immediate && modes[i] == ZVS_PRESENT_IMMEDIATE) best = ZVS_PRESENT_IMMEDIATE;
    }
    return best;
}

static uint32_t clamp(uint32_t size, uint32_t min, uint32_t max)
{
    if (size < min) return min;
    return size > max ? max : size;
}

zvs_extent zvs_choose_extent(zvs_caps caps, zvs_extent requested)
{
    if (!requested.width || !requested.height) return (zvs_extent){0};
    if (caps.current.width != UINT32_MAX) return caps.current;
    return (zvs_extent){
        clamp(requested.width, caps.min_extent.width, caps.max_extent.width),
        clamp(requested.height, caps.min_extent.height, caps.max_extent.height),
    };
}

uint32_t zvs_choose_image_count(zvs_caps caps)
{
    uint32_t count = caps.min_images;
    if (count < UINT32_MAX) ++count;
    return caps.max_images && caps.max_images < count ? caps.max_images : count;
}

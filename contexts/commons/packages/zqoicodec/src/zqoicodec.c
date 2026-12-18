/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zqoicodec_internal.h"

#include <stdint.h>

static_assert(ZQOI_HEADER_BYTES + ZQOI_END_BYTES == ZQOI_OVERHEAD, "overhead");
static_assert(ZQOI_OP_RGB == 0xfe, "rgb tag");
static_assert(ZQOI_OP_RGBA == 0xff, "rgba tag");
static_assert(ZQOI_RUN_MAX == 62, "run cap");

size_t zqoicodec_pixel_count(uint32_t width, uint32_t height)
{
    uint64_t px;
    if (width == 0u)
        return 0;
    if (height == 0u)
        return 0;
    if ((uint64_t)width > UINT64_MAX / (uint64_t)height)
        return 0;
    px = (uint64_t)width * (uint64_t)height;
    if (px > (uint64_t)SIZE_MAX)
        return 0;
    return (size_t)px;
}

size_t zqoicodec_raw_size(uint32_t width, uint32_t height, uint8_t channels)
{
    size_t px;
    if (channels != 3u)
        if (channels != 4u)
            return 0;
    px = zqoicodec_pixel_count(width, height);
    if (px == 0u)
        return 0;
    if (px > SIZE_MAX / (size_t)channels)
        return 0;
    return px * (size_t)channels;
}

size_t zqoicodec_max_encoded(uint32_t width, uint32_t height, uint8_t channels)
{
    size_t px, per, room;
    if (channels != 3u)
        if (channels != 4u)
            return 0;
    px = zqoicodec_pixel_count(width, height);
    if (px == 0u)
        return 0;
    per = (size_t)channels + 1u;
    room = SIZE_MAX - (size_t)ZQOI_OVERHEAD;
    if (px > room / per)
        return 0;
    return (size_t)ZQOI_OVERHEAD + px * per;
}

unsigned zqoicodec_hash(uint8_t r, uint8_t g, uint8_t b, uint8_t a)
{
    unsigned h = (unsigned)r * 3u + (unsigned)g * 5u + (unsigned)b * 7u +
                 (unsigned)a * 11u;
    return h % 64u;
}

int zqoicodec_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t as, ae, bs, be;
    if (an == 0u)
        return 0;
    if (bn == 0u)
        return 0;
    as = (uintptr_t)a;
    bs = (uintptr_t)b;
    if (an > UINTPTR_MAX - as)
        return 1;
    if (bn > UINTPTR_MAX - bs)
        return 1;
    ae = as + an;
    be = bs + bn;
    if (as < be)
        if (bs < ae)
            return 1;
    return 0;
}

const char *zqoicodec_status_name(int status)
{
    switch (status) {
    case ZQOI_OK:
        return "ok";
    case ZQOI_ERR_ARG:
        return "arg";
    case ZQOI_ERR_RANGE:
        return "range";
    case ZQOI_ERR_OVERFLOW:
        return "overflow";
    case ZQOI_ERR_SMALL:
        return "small";
    case ZQOI_ERR_MAGIC:
        return "magic";
    case ZQOI_ERR_TRUNC:
        return "trunc";
    case ZQOI_ERR_FORMAT:
        return "format";
    case ZQOI_ERR_TRAIL:
        return "trail";
    case ZQOI_ERR_COUNT:
        return "count";
    default:
        return "unknown";
    }
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdof/zdof.h"

#include "zcontract/zcontract.h"

#include <math.h>
#include <stdint.h>

static int64_t zdof_quant_nonfinite(float x)
{
    if (isnan(x))
        return INT64_C(0x7ffffffffffffff0);
    if (x > 0.0f)
        return INT64_MAX;
    return INT64_MIN;
}

static int64_t zdof_quant(float x)
{
    double v = (double)x;
    if (!isfinite(v))
        return zdof_quant_nonfinite(x);
    double scaled = v * 4096.0;
    if (scaled == 0.0)
        return 0;
    double rounded = scaled > 0.0 ? floor(scaled + 0.5) : ceil(scaled - 0.5);
    if (rounded == 0.0)
        return 0;
    if (!(rounded < 0x1p63))
        return INT64_MAX;
    if (rounded < -0x1p63)
        return INT64_MIN;
    return (int64_t)rounded;
}

static void zdof_store_le(unsigned char out[8], uint64_t value)
{
    for (int i = 0; i < 8; i++)
        out[i] = (unsigned char)((value >> (8 * i)) & 0xffu);
}

uint64_t zdof_image_digest(const float *rgb, uint32_t width, uint32_t height)
{
    if (!rgb || width == 0 || height == 0 || width > 256u || height > 256u)
        return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    uint32_t n = width * height * 3u;
    for (uint32_t i = 0; i < n; i++) {
        unsigned char bytes[8];
        zdof_store_le(bytes, (uint64_t)zdof_quant(rgb[i]));
        if (zcontract_digest_update(&digest, bytes, sizeof bytes) != ZCONTRACT_OK)
            return 0;
    }
    return zcontract_digest_finish(&digest);
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 AND MIT
 * Adapted in C23 from Broken Engine's DistanceTransform1D and
 * ComputeSquaredEuclideanDistance, BeachPass.cpp, lines 108 onward.
 * https://github.com/DougTanner/BrokenEngine/blob/5b6aef0019776f941d6a61708df36967ca56004f/DataPacker/Source/ExportJobs/Island/BeachPass.cpp#L108
 * MIT License
 *
 * Copyright (c) 2024 Broken Teapot Studios Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "zwetsurface/zwetsurface.h"

enum zcontract_err zws_channel_raster(const zrf_network *river, uint8_t *channel,
                                      size_t capacity)
{
    if (!river || !channel || !river->grid.height ||
        river->grid.width > capacity / river->grid.height || !river->grid.width)
        return ZCONTRACT_INVALID_ARG;

    const zrf_grid g = river->grid;
    for (size_t y = 0; y < g.height; ++y) {
        for (size_t x = 0; x < g.width; ++x) {
            zrf_flow flow;
            enum zcontract_err err = zrf_sample_flow(river, (double)x * g.cell_size_m,
                                                     (double)y * g.cell_size_m, &flow);
            if (err != ZCONTRACT_OK)
                return err;
            channel[y * g.width + x] = (uint8_t)flow.in_channel;
        }
    }
    return ZCONTRACT_OK;
}

typedef struct {
    int center, cost, first;
} parabola;

/* Lower envelope of cost + (x - center)^2. Retain costs so the evaluation
 * can overwrite the input. With axes <= 512 all intermediates fit int32. */
static void transform(uint32_t *line, int length, int stride)
{
    parabola hull[ZWS_BANK_AXIS];
    int count = 0;
    for (int i = 0; i < length; ++i) {
        if (line[i * stride] == UINT32_MAX)
            continue;
        int cost = (int)line[i * stride];
        int first = 0;
        while (count) {
            parabola p = hull[count - 1];
            int delta = cost + i * i - p.cost - p.center * p.center;
            int slope = 2 * (i - p.center);
            /* Ceiling of the intersection, including negative numerators. */
            first = delta / slope + (delta % slope > 0);
            if (first > p.first)
                break;
            --count;
        }
        hull[count] = (parabola){i, cost, count ? first : 0};
        ++count;
    }
    if (!count)
        return;

    int k = 0;
    for (int x = 0; x < length; ++x) {
        if (k + 1 < count && hull[k + 1].first <= x)
            ++k;
        int dx = x - hull[k].center;
        line[x * stride] = (uint32_t)(hull[k].cost + dx * dx);
    }
}

static bool valid(zws_raster r)
{
    return r.channel && r.width && r.height && r.width <= r.count / r.height;
}

static enum zcontract_err distance_field(zws_raster r, zws_tile area,
                                        uint32_t *d2, size_t capacity)
{
    if (!d2 || area.width > ZWS_BANK_AXIS || area.height > ZWS_BANK_AXIS ||
        capacity < area.width * area.height)
        return ZCONTRACT_INVALID_ARG;

    int w = (int)area.width, h = (int)area.height;
    for (int y = 0; y < h; ++y) {
        const uint8_t *row = r.channel + (area.y + (size_t)y) * r.width + area.x;
        for (int x = 0; x < w; ++x)
            d2[y * w + x] = row[x] ? 0 : UINT32_MAX;
        transform(d2 + y * w, w, 1);
    }
    for (int x = 0; x < w; ++x)
        transform(d2 + x, h, w);
    return ZCONTRACT_OK;
}

enum zcontract_err zws_bank_squared(zws_raster raster, uint32_t *d2, size_t capacity)
{
    if (!valid(raster))
        return ZCONTRACT_INVALID_ARG;
    return distance_field(raster, (zws_tile){0, 0, raster.width, raster.height}, d2, capacity);
}

static size_t halo(size_t available)
{
    return available < ZWS_BANK_RADIUS ? available : ZWS_BANK_RADIUS;
}

enum zcontract_err zws_bank_cook(zws_raster world, zws_tile tile,
                                uint32_t *scratch, size_t scratch_count,
                                uint8_t *mask, size_t mask_count)
{
    if (!valid(world) || !mask || !tile.width || !tile.height ||
        tile.x >= world.width || tile.y >= world.height ||
        tile.width > world.width - tile.x || tile.height > world.height - tile.y ||
        mask_count < tile.width * tile.height)
        return ZCONTRACT_INVALID_ARG;

    size_t left = halo(tile.x), top = halo(tile.y);
    zws_tile area = {
        tile.x - left, tile.y - top,
        left + tile.width + halo(world.width - tile.x - tile.width),
        top + tile.height + halo(world.height - tile.y - tile.height)
    };
    enum zcontract_err err = distance_field(world, area, scratch, scratch_count);
    if (err != ZCONTRACT_OK)
        return err;

    const uint32_t cap = ZWS_BANK_RADIUS * ZWS_BANK_RADIUS;
    for (size_t y = 0; y < tile.height; ++y) {
        for (size_t x = 0; x < tile.width; ++x) {
            uint32_t d = scratch[(top + y) * area.width + left + x];
            mask[y * tile.width + x] = (uint8_t)(d < cap ? d : cap);
        }
    }
    return ZCONTRACT_OK;
}

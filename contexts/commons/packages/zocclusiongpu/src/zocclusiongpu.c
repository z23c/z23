/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

bool zog_span_valid(zog_span a)
{
    return !a.size || (a.data && a.size - 1 <= UINTPTR_MAX - (uintptr_t)a.data);
}

bool zog_overlap(zog_span a, zog_span b)
{
    if (!a.size || !b.size)
        return false;
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return x <= y ? y - x < a.size : x - y < b.size;
}

bool zog_depth_valid(float depth)
{
    return depth >= 0 && depth <= 1;
}

static uint32_t half_dimension(uint32_t n)
{
    return n > 1 ? n / 2 : 1;
}

static bool dimensions(uint32_t w, uint32_t h)
{
    return w && h && w <= SIZE_MAX / sizeof(float) / h;
}

enum zcontract_err zog_hiz_storage(uint32_t w, uint32_t h, size_t *floats)
{
    if (!floats || !w || !h)
        return ZCONTRACT_INVALID_ARG;
    if (!dimensions(w, h))
        return ZCONTRACT_OVERFLOW;
    size_t total = 0;
    while (w > 1 || h > 1) {
        w = half_dimension(w);
        h = half_dimension(h);
        size_t area = (size_t)w * h;
        if (area > SIZE_MAX / sizeof(float) - total)
            return ZCONTRACT_OVERFLOW;
        total += area;
    }
    *floats = total;
    return ZCONTRACT_OK;
}

static uint32_t taps(uint32_t n)
{
    return n == 1 ? 1 : 2 + n % 2;
}

static float reduce_texel(const float *src, uint32_t stride, uint32_t nx,
                          uint32_t ny, bool reverse)
{
    float depth = src[0];
    for (uint32_t y = 0; y < ny; ++y) {
        for (uint32_t x = 0; x < nx; ++x) {
            float sample = src[(size_t)y * stride + x];
            if (reverse ? sample < depth : sample > depth)
                depth = sample;
        }
    }
    return depth;
}

static void reduce(zog_hiz *hiz, float *dst)
{
    unsigned level = hiz->levels++;
    uint32_t w = hiz->width[level - 1], h = hiz->height[level - 1];
    uint32_t nw = half_dimension(w), nh = half_dimension(h);
    const float *src = hiz->data[level - 1];
    hiz->width[level] = nw;
    hiz->height[level] = nh;
    hiz->data[level] = dst;
    /* An odd axis overlaps the next tile by one source texel. */
    for (uint32_t y = 0; y < nh; ++y)
        for (uint32_t x = 0; x < nw; ++x)
            *dst++ = reduce_texel(src + (size_t)(2 * y) * w + 2 * x, w,
                                  taps(w), taps(h), hiz->reverse);
}

static enum zcontract_err check_build(zog_hiz *out, zog_span base, zog_span work)
{
    zog_span metadata = {out, sizeof(*out)};
    if (!zog_span_valid(base) || !zog_span_valid(work))
        return ZCONTRACT_OVERFLOW;
    if (zog_overlap(base, work) || zog_overlap(metadata, base) ||
        zog_overlap(metadata, work))
        return ZCONTRACT_INVALID_ARG;
    const float *depth = base.data;
    for (size_t i = 0; i < base.size / sizeof(float); ++i)
        if (!zog_depth_valid(depth[i]))
            return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zog_build_hiz(zog_hiz *out, const float *depth, uint32_t w,
                                 uint32_t h, bool reverse, float *scratch,
                                 size_t capacity)
{
    size_t need;
    enum zcontract_err err = zog_hiz_storage(w, h, &need);
    if (err != ZCONTRACT_OK)
        return err;
    if (!out || !depth || (capacity && !scratch))
        return ZCONTRACT_INVALID_ARG;
    if (need > capacity)
        return ZCONTRACT_CAPACITY;
    if (capacity > SIZE_MAX / sizeof(float))
        return ZCONTRACT_OVERFLOW;
    err = check_build(out, (zog_span){depth, (size_t)w * h * sizeof(float)},
                     (zog_span){scratch, capacity * sizeof(float)});
    if (err != ZCONTRACT_OK)
        return err;

    zog_hiz result = {.data = {depth}, .width = {w}, .height = {h},
                      .levels = 1, .reverse = reverse};
    while (need) {
        reduce(&result, scratch);
        unsigned level = result.levels - 1;
        size_t used = (size_t)result.width[level] * result.height[level];
        scratch += used;
        need -= used;
    }
    *out = result;
    return ZCONTRACT_OK;
}

static bool valid_chain(const zog_hiz *hiz, uintptr_t scratch)
{
    uint32_t w = hiz->width[0], h = hiz->height[0];
    for (unsigned i = 1; i < hiz->levels; ++i) {
        if (w == 1 && h == 1)
            return false;
        w = half_dimension(w);
        h = half_dimension(h);
        if (hiz->width[i] != w || hiz->height[i] != h ||
            (uintptr_t)hiz->data[i] != scratch)
            return false;
        if (i + 1 < hiz->levels)
            scratch += (size_t)w * h * sizeof(float);
    }
    return w == 1 && h == 1;
}

static bool prepare_spans(const zog_view *view, zog_span spans[4])
{
    const zog_hiz *hiz = view->hiz;
    size_t need;
    if (zog_hiz_storage(hiz->width[0], hiz->height[0], &need) != ZCONTRACT_OK)
        return false;
    spans[0] = (zog_span){view, sizeof(*view)};
    spans[1] = (zog_span){hiz, sizeof(*hiz)};
    spans[2] = (zog_span){hiz->data[0], (size_t)hiz->width[0] * hiz->height[0] * sizeof(float)};
    spans[3] = (zog_span){hiz->data[1], need * sizeof(float)};
    for (unsigned i = 0; i < 4; ++i) {
        if (!zog_span_valid(spans[i]))
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (zog_overlap(spans[i], spans[j]))
                return false;
    }
    return true;
}

enum zcontract_err zog_prepare(const zog_view *view, zog_prepared *out)
{
    if (!view || !view->hiz)
        return ZCONTRACT_INVALID_ARG;
    const zog_hiz *hiz = view->hiz;
    if (!hiz->levels || hiz->levels > sizeof(hiz->width) / sizeof(hiz->width[0]) ||
        !prepare_spans(view, out->spans) || !valid_chain(hiz, (uintptr_t)hiz->data[1]))
        return ZCONTRACT_INVALID_ARG;
    return zog_prepare_projection(view, out);
}

enum zcontract_err zog_prepare_projection(const zog_view *view, zog_prepared *out)
{
    if (!view)
        return ZCONTRACT_INVALID_ARG;
    for (unsigned i = 0; i < 16; ++i)
        if (!isfinite(view->view_proj[i]))
            return ZCONTRACT_OUT_OF_RANGE;
    out->frustum_valid = zrender_frustum_from_vp(&out->frustum, view->view_proj);
    out->view = view;
    out->spans[0] = (zog_span){view, sizeof(*view)};
    return ZCONTRACT_OK;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvkm_internal.h"
#include <string.h>

static bool layout(uint32_t w, uint32_t h, struct zvkm_hiz_pyramid *hiz)
{
    size_t offset = 0;
    uint32_t level = 0;
    for (;;) {
        size_t count = zvkm_pixels(w, h);
        if (!count || count > SIZE_MAX / sizeof(float) - offset ||
            level >= sizeof(hiz->levels) / sizeof(hiz->levels[0]))
            return false;
        hiz->levels[level++] = (struct zvkm_hiz_level){offset, w, h};
        offset += count;
        if (w == 1 && h == 1)
            break;
        w = w > 1 ? w / 2 : 1;
        h = h > 1 ? h / 2 : 1;
    }
    hiz->level_count = level;
    hiz->texel_count = offset;
    return true;
}

size_t zvkm_hiz_storage_size(uint32_t width, uint32_t height)
{
    struct zvkm_hiz_pyramid hiz;
    return layout(width, height, &hiz) ? hiz.texel_count : 0;
}

static uint32_t footprint_start(uint32_t i, uint32_t src, uint32_t dst)
{
    return (uint32_t)((uint64_t)i * src / dst);
}

static uint32_t footprint_end(uint32_t i, uint32_t src, uint32_t dst)
{
    return (uint32_t)(((uint64_t)(i+1) * src + dst - 1) / dst);
}

static float reduce(const float *src, struct zvkm_hiz_level a,
                    struct zvkm_hiz_level b, uint32_t x, uint32_t y)
{
    uint32_t xmin = footprint_start(x, a.width, b.width);
    uint32_t xmax = footprint_end(x, a.width, b.width);
    uint32_t ymin = footprint_start(y, a.height, b.height);
    uint32_t ymax = footprint_end(y, a.height, b.height);
    float far = 0;
    for (uint32_t iy = ymin; iy < ymax; ++iy)
        for (uint32_t ix = xmin; ix < xmax; ++ix)
            far = fmaxf(far, src[(size_t)iy*a.width + ix]);
    return far;
}

enum zcontract_err zvkm_hiz_build(const float *depthbuf, uint32_t width,
    uint32_t height, float *storage, size_t storage_capacity,
    struct zvkm_hiz_pyramid *out)
{
    struct zvkm_hiz_pyramid hiz = {.storage = storage};
    if (!layout(width, height, &hiz))
        return ZCONTRACT_OUT_OF_RANGE;
    if (storage_capacity < hiz.texel_count)
        return ZCONTRACT_CAPACITY;
    size_t pixels = (size_t)width * height;
    const struct zvkm_span spans[] = {
        {depthbuf, pixels * sizeof(*depthbuf)},
        {storage, hiz.texel_count * sizeof(*storage)}, {out, sizeof(*out)},
    };
    if (!zvkm_disjoint(spans, 3))
        return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < pixels; ++i)
        if (!zvkm_depth_valid(depthbuf[i]))
            return ZCONTRACT_INVALID_ARG;
    memcpy(storage, depthbuf, pixels * sizeof(*depthbuf));
    for (uint32_t i = 1; i < hiz.level_count; ++i) {
        struct zvkm_hiz_level a = hiz.levels[i-1], b = hiz.levels[i];
        for (uint32_t y = 0; y < b.height; ++y)
            for (uint32_t x = 0; x < b.width; ++x)
                storage[b.offset + (size_t)y*b.width + x] = reduce(storage + a.offset, a, b, x, y);
    }
    *out = hiz;
    return ZCONTRACT_OK;
}

bool zvkm_hiz_valid(const struct zvkm_hiz_pyramid *hiz, uint32_t w, uint32_t h)
{
    struct zvkm_hiz_pyramid expected;
    if (!hiz->storage || !layout(w, h, &expected) ||
        hiz->level_count != expected.level_count || hiz->texel_count != expected.texel_count)
        return false;
    for (uint32_t i = 0; i < expected.level_count; ++i) {
        struct zvkm_hiz_level a = hiz->levels[i], b = expected.levels[i];
        if (a.offset != b.offset || a.width != b.width || a.height != b.height)
            return false;
    }
    return true;
}

struct interval { double lo, hi; };

static double row_scale(const float row[4], struct zvkm_vec center, double radius)
{
    return fabs(row[0])*(fabs(center.x)+radius) + fabs(row[1])*(fabs(center.y)+radius) +
           fabs(row[2])*(fabs(center.z)+radius) + fabs(row[3]);
}

/* Tangent planes n - t*w touch the sphere at each extremal quotient t. */
static struct interval ratio_bounds(const float row[4], const float wrow[4],
                                     double numerator, double w,
                                     struct zvkm_vec center, double radius)
{
    struct zvkm_vec b = zvkm_vec(wrow);
    double wspan = radius * zvkm_len(b);
    double k = numerator / w;
    struct zvkm_vec slope = zvkm_sub(zvkm_vec(row), zvkm_scale(b, k));
    double denominator = (w-wspan)*(w+wspan);
    double offset = -radius*radius*zvkm_dot(slope, b) / denominator;
    double spread = sqrt(offset*offset + radius*radius*zvkm_dot(slope, slope)/denominator);
    double magnitude = fabs(k) + fabs(offset) + spread;
    double error = 128*DBL_EPSILON*(1 + magnitude +
        (row_scale(row, center, radius) + magnitude*row_scale(wrow, center, radius))/(w-wspan));
    return (struct interval){k + offset - spread - error, k + offset + spread + error};
}

static struct interval screen_range(struct interval ndc)
{
    return (struct interval){fmax(0.0, ndc.lo*0.5 + 0.5), fmin(1.0, ndc.hi*0.5 + 0.5)};
}

static uint32_t mip_level(const struct zvkm_hiz_pyramid *hiz,
                          struct interval x, struct interval y)
{
    double extent = fmax((x.hi-x.lo)*hiz->levels[0].width, (y.hi-y.lo)*hiz->levels[0].height);
    uint64_t size = 1;
    uint32_t level = 0;
    while ((double)size < extent && level + 1 < hiz->level_count) {
        size *= 2;
        ++level;
    }
    return level;
}

static uint32_t texel(double coordinate, uint32_t size)
{
    return (uint32_t)fmin(floor(coordinate * size), size-1);
}

static bool occluded(const struct zvkm_hiz_pyramid *hiz, struct interval x,
                     struct interval y, double near)
{
    if (!(x.lo <= x.hi && y.lo <= y.hi && near > 0 && near <= 1))
        return false;
    struct zvkm_hiz_level level = hiz->levels[mip_level(hiz, x, y)];
    uint32_t xend = texel(x.hi, level.width), yend = texel(y.hi, level.height);
    for (uint32_t iy = texel(y.lo, level.height); iy <= yend; ++iy)
        for (uint32_t ix = texel(x.lo, level.width); ix <= xend; ++ix) {
            float depth = hiz->storage[level.offset + (size_t)iy*level.width + ix];
            if (!zvkm_depth_valid(depth) || (float)near <= depth)
                return false;
        }
    return true;
}

bool zvkm_hiz_occluded(const struct zvkm_hiz_pyramid *hiz,
                       const float matrix[16], const struct zvkm_meshlet *meshlet)
{
    struct zvkm_vec center = zvkm_vec(meshlet->center);
    struct zvkm_clip clip = zvkm_transform(matrix, center);
    double radius = meshlet->radius, w = clip.coord[3], z = clip.coord[2];
    const float *wrow = matrix+12, *zrow = matrix+8;
    if (w <= radius*zvkm_len(zvkm_vec(wrow)) + 128*DBL_EPSILON*row_scale(wrow, center, radius) ||
        z <= radius*zvkm_len(zvkm_vec(zrow)) + 128*DBL_EPSILON*row_scale(zrow, center, radius))
        return false;
    struct interval x = ratio_bounds(matrix, wrow, clip.coord[0], w, center, radius);
    struct interval y = ratio_bounds(matrix+4, wrow, clip.coord[1], w, center, radius);
    struct interval depth = ratio_bounds(zrow, wrow, z, w, center, radius);
    return occluded(hiz, screen_range(x), screen_range(y), depth.lo);
}

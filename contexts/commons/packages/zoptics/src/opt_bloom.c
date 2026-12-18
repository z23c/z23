// SPDX-License-Identifier: Apache-2.0
#include "zopt_internal.h"

typedef struct {
    uint32_t w, h;
    zopt_rgb *data;
} level;

typedef struct {
    double rgb[3], weight;
} accumulator;

static uint32_t half_size(uint32_t x)
{
    return x / 2 + x % 2;
}

size_t zopt_workspace(uint32_t w, uint32_t h, unsigned levels)
{
    size_t limit = SIZE_MAX / sizeof(zopt_rgb), total = 0;
    if (!w || !h || w > limit / h)
        return 0;
    for (unsigned i = 0; i < levels; ++i) {
        if (w == 1 && h == 1)
            return 0;
        w = half_size(w);
        h = half_size(h);
        size_t count = (size_t)w * h;
        if (count > limit - total)
            return 0;
        total += count;
    }
    return total;
}

static float bounded(double value)
{
    return (float)fmin(FLT_MAX, value);
}

// Pixel centers are at integer coordinates. Clamp the footprint at the edges.
static zopt_rgb sample(const zopt_rgb *src, uint32_t w, uint32_t h, double x, double y)
{
    x = fmin(w - 1, fmax(0, x));
    y = fmin(h - 1, fmax(0, y));
    uint32_t ix = (uint32_t)x, iy = (uint32_t)y;
    size_t i = (size_t)iy * w + ix;
    size_t dx = ix < w - 1, dy = iy < h - 1 ? w : 0;
    double u = x - ix, v = y - iy;
    zopt_rgb pixel;
    for (unsigned c = 0; c < 3; ++c) {
        double a = (1-u)*src[i].v[c] + u*src[i+dx].v[c];
        double b = (1-u)*src[i+dy].v[c] + u*src[i+dy+dx].v[c];
        pixel.v[c] = bounded((1-v)*a + v*b);
    }
    return pixel;
}

static void add(accumulator *sum, zopt_rgb p, double weight)
{
    sum->weight += weight;
    for (unsigned c = 0; c < 3; ++c)
        sum->rgb[c] += weight * p.v[c];
}

static zopt_rgb average(accumulator sum)
{
    zopt_rgb result;
    for (unsigned c = 0; c < 3; ++c)
        result.v[c] = bounded(sum.rgb[c] / sum.weight);
    return result;
}

static zopt_rgb reduce_pixel(const zopt_rgb *src, uint32_t w, uint32_t h,
                             double x, double y)
{
    // Outer tent has mass 16. Four inner diagonals share the other 16.
    static const int taps[13][3] = {
        {-2,-2,1}, {0,-2,2}, {2,-2,1}, {-1,-1,4}, {1,-1,4},
        {-2, 0,2}, {0, 0,4}, {2, 0,2}, {-1, 1,4}, {1, 1,4},
        {-2, 2,1}, {0, 2,2}, {2, 2,1}
    };
    accumulator sum = {};
    for (unsigned i = 0; i < 13; ++i) {
        zopt_rgb p = sample(src, w, h, x + taps[i][0], y + taps[i][1]);
        add(&sum, p, taps[i][2] / (1 + luminance(p)));
    }
    return average(sum);
}

static void reduce(const zopt_rgb *src, uint32_t w, uint32_t h, level dst)
{
    for (uint32_t y = 0; y < dst.h; ++y)
        for (uint32_t x = 0; x < dst.w; ++x)
            dst.data[(size_t)y * dst.w + x] =
                reduce_pixel(src, w, h, (x + 0.5)*w/dst.w - 0.5,
                             (y + 0.5)*h/dst.h - 0.5);
}

static void expand(level src, level dst, bool blend)
{
    for (uint32_t y = 0; y < dst.h; ++y) {
        for (uint32_t x = 0; x < dst.w; ++x) {
            double u = (x + 0.5)*src.w/dst.w - 0.5;
            double v = (y + 0.5)*src.h/dst.h - 0.5;
            accumulator sum = {};
            for (int j = -1; j <= 1; ++j)
                for (int i = -1; i <= 1; ++i)
                    add(&sum, sample(src.data, src.w, src.h, u+i, v+j),
                        (i ? 1 : 2) * (j ? 1 : 2));
            size_t index = (size_t)y * dst.w + x;
            if (blend)
                add(&sum, dst.data[index], 16);
            dst.data[index] = average(sum);
        }
    }
}

// Clamped footprints can overrepresent border pixels. Attenuate excess only,
// never amplify a suppressed highlight. Round scaled values toward zero.
static void limit_energy(const zopt_rgb *src, zopt_rgb *out, size_t count)
{
    for (unsigned c = 0; c < 3; ++c) {
        double input = 0, output = 0;
        for (size_t i = 0; i < count; ++i) {
            input += src[i].v[c];
            output += out[i].v[c];
        }
        if (output <= input)
            continue;
        double scale = input / output;
        for (size_t i = 0; i < count; ++i) {
            double scaled = out[i].v[c] * scale;
            float v = (float)scaled;
            out[i].v[c] = v > scaled ? nextafterf(v, 0) : v;
        }
    }
}

bool zopt_bloom(const zopt_rgb *frame, uint32_t w, uint32_t h,
                unsigned levels, zopt_rgb *scratch, size_t capacity, zopt_rgb *out)
{
    size_t need = zopt_workspace(w, h, levels);
    if (!need || capacity < need || !frame || !scratch || !out
        || frame == out || scratch == out || scratch == frame)
        return false;
    size_t count = (size_t)w * h;
    for (size_t i = 0; i < count; ++i)
        if (!valid_rgb(frame[i]))
            return false;

    level pyramid[33] = {{w, h, out}};
    for (unsigned i = 1; i <= levels; ++i) {
        level prev = pyramid[i-1];
        pyramid[i] = (level){half_size(prev.w), half_size(prev.h), scratch};
        reduce(i == 1 ? frame : prev.data, prev.w, prev.h, pyramid[i]);
        scratch += (size_t)pyramid[i].w * pyramid[i].h;
    }
    for (unsigned i = levels; i > 0; --i)
        expand(pyramid[i], pyramid[i-1], i > 1);
    limit_energy(frame, out, count);
    return true;
}

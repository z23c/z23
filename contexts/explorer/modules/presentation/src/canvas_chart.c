/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: bounded pure-integer charts without allocation or library calls. */
#include "presentation/canvas_chart.h"

struct chart_box { int64_t x, y; uint32_t w, h; };
struct chart_point { int64_t x, y; };
struct chart_axis {
    int64_t start, end, minor_start, minor_delta;
    uint64_t major, minor;
    bool steep;
};

static bool chart_canvas_valid(const struct zcl_present_canvas *c)
{
    if (!c || !c->pixels || !c->width || !c->height) return false;
    return c->width <= ZCL_PRESENT_CANVAS_DIMENSION_MAX &&
        c->height <= ZCL_PRESENT_CANVAS_DIMENSION_MAX &&
        c->stride >= (size_t)c->width * 3u &&
        c->stride <= SIZE_MAX / c->height;
}

/* Add two residues without forming a potentially overflowing sum. */
static uint64_t chart_residue_add(uint64_t *r, uint64_t add, uint64_t d)
{
    if (*r >= d - add) {
        *r -= d - add;
        return 1;
    }
    *r += add;
    return 0;
}

/* Exact floor(v*n/d), no wide integer extension. At each multiplier bit,
 * q*d+r equals the processed prefix times v, with r<d. q<=UINT32_MAX. */
static uint32_t chart_ratio(uint64_t v, uint64_t d, uint32_t n)
{
    if (!d) return 0;
    if (v >= d) return n;
    uint64_t q = 0, r = 0;
    for (unsigned bit = 32; bit > 0; bit--) {
        q = q * 2u + chart_residue_add(&r, r, d);
        if ((n >> (bit - 1u)) & 1u)
            q += chart_residue_add(&r, v, d);
    }
    return (uint32_t)q;
}

static void chart_pixel(struct zcl_present_canvas *c, int64_t x, int64_t y,
                        struct zcl_present_color color)
{
    if (x < 0 || y < 0 || x >= c->width || y >= c->height) return;
    size_t at = (size_t)y * c->stride + (size_t)x * 3u;
    c->pixels[at] = color.r;
    c->pixels[at + 1u] = color.g;
    c->pixels[at + 2u] = color.b;
}

static void chart_rect(struct zcl_present_canvas *c, struct chart_box b,
                       struct zcl_present_color color)
{
    int64_t right = b.x + b.w, bottom = b.y + b.h;
    int64_t left = b.x < 0 ? 0 : b.x;
    int64_t top = b.y < 0 ? 0 : b.y;
    if (right > c->width) right = c->width;
    if (bottom > c->height) bottom = c->height;
    for (int64_t y = top; y < bottom; y++)
        for (int64_t x = left; x < right; x++)
            chart_pixel(c, x, y, color);
}

static bool chart_visible(const struct zcl_present_canvas *c, struct chart_box b)
{
    return chart_canvas_valid(c) && b.w && b.h &&
        b.x < c->width && b.y < c->height &&
        b.x + b.w > 0 && b.y + b.h > 0;
}

/* Swap axes for steep lines. k*minor+major/2 fits uint64_t: endpoint
 * differences are at most UINT32_MAX. This is the closed-form Bresenham
 * recurrence, allowing invisible prefixes to be skipped without a phase reset. */
static struct chart_axis chart_line_axis(struct chart_point a, struct chart_point b)
{
    int64_t dx = b.x - a.x, dy = b.y - a.y;
    uint64_t ax = (uint64_t)(dx < 0 ? -dx : dx);
    uint64_t ay = (uint64_t)(dy < 0 ? -dy : dy);
    bool steep = ay > ax;
    return (struct chart_axis){steep ? a.y : a.x, steep ? b.y : b.x,
        steep ? a.x : a.y, steep ? dx : dy, steep ? ay : ax,
        steep ? ax : ay, steep};
}

static void chart_line(struct zcl_present_canvas *c, struct chart_point a,
                       struct chart_point b, struct zcl_present_color color)
{
    struct chart_axis axis = chart_line_axis(a, b);
    int64_t low = axis.start < axis.end ? axis.start : axis.end;
    int64_t high = axis.start > axis.end ? axis.start : axis.end;
    int64_t limit = axis.steep ? c->height : c->width;
    if (low < 0) low = 0;
    if (high >= limit) high = limit - 1;
    for (int64_t p = low; p <= high; p++) {
        uint64_t k = (uint64_t)(p >= axis.start ? p - axis.start : axis.start - p);
        int64_t offset = axis.major
            ? (int64_t)((k * axis.minor + axis.major / 2u) / axis.major) : 0;
        int64_t other = axis.minor_start + (axis.minor_delta < 0 ? -offset : offset);
        chart_pixel(c, axis.steep ? other : p, axis.steep ? p : other, color);
    }
}

void zcl_present_canvas_draw_line(
    struct zcl_present_canvas *canvas, int32_t x0, int32_t y0,
    int32_t x1, int32_t y1, struct zcl_present_color color)
{
    if (!chart_canvas_valid(canvas)) return;
    chart_line(canvas, (struct chart_point){x0, y0},
               (struct chart_point){x1, y1}, color);
}

static void chart_border(struct zcl_present_canvas *c, struct chart_box b,
                         struct zcl_present_color color)
{
    chart_rect(c, (struct chart_box){b.x, b.y, b.w, 1}, color);
    chart_rect(c, (struct chart_box){b.x, b.y + b.h - 1u, b.w, 1}, color);
    chart_rect(c, (struct chart_box){b.x, b.y, 1, b.h}, color);
    chart_rect(c, (struct chart_box){b.x + b.w - 1u, b.y, 1, b.h}, color);
}

void zcl_present_canvas_draw_progress(
    struct zcl_present_canvas *canvas, int32_t x, int32_t y,
    uint32_t w, uint32_t h, uint64_t value, uint64_t max_value,
    struct zcl_present_color bg, struct zcl_present_color fill,
    struct zcl_present_color border)
{
    struct chart_box b = {x, y, w, h};
    if (!chart_visible(canvas, b)) return;
    chart_rect(canvas, b, bg);
    if (w > 2u && h > 2u) {
        uint32_t filled = chart_ratio(value, max_value, w - 2u);
        chart_rect(canvas, (struct chart_box){(int64_t)x + 1, (int64_t)y + 1,
                                             filled, h - 2u}, fill);
    }
    chart_border(canvas, b, border);
}

static struct chart_point chart_sample(struct chart_box b, int64_t value,
                                      int64_t min, int64_t max,
                                      size_t index, size_t count)
{
    /* Unsigned subtraction represents the entire signed range exactly. */
    uint64_t range = (uint64_t)max - (uint64_t)min;
    uint64_t above = (uint64_t)value - (uint64_t)min;
    uint32_t rise = range ? chart_ratio(above, range, b.h - 1u)
                          : b.h / 2u;
    return (struct chart_point){b.x + chart_ratio(index, count - 1u, b.w - 1u),
                                b.y + b.h - 1u - rise};
}

static void chart_under_segment(struct zcl_present_canvas *c, struct chart_box b,
                                struct chart_point a, struct chart_point z,
                                struct zcl_present_color color)
{
    int64_t left = a.x < 0 ? 0 : a.x;
    int64_t right = z.x >= c->width ? (int64_t)c->width - 1 : z.x;
    uint64_t span = (uint64_t)(z.x - a.x);
    int64_t delta = z.y - a.y;
    uint32_t distance = (uint32_t)(delta < 0 ? -delta : delta);
    for (int64_t x = left; x <= right; x++) {
        uint32_t offset = chart_ratio((uint64_t)(x - a.x), span, distance);
        int64_t top = a.y + (delta < 0 ? -(int64_t)offset : offset);
        if (!span && z.y < top) top = z.y;
        chart_rect(c, (struct chart_box){x, top, 1,
                   (uint32_t)(b.y + b.h - top)}, color);
    }
}

static void chart_spark_pass(struct zcl_present_canvas *c, struct chart_box b,
                             const int64_t *samples, size_t count,
                             int64_t min, int64_t max,
                             struct zcl_present_color color, bool fill)
{
    struct chart_point prev = chart_sample(b, samples[0], min, max, 0, count);
    if (count == 1u) {
        if (fill) chart_under_segment(c, b, prev, prev, color);
        else chart_pixel(c, prev.x, prev.y, color);
    }
    for (size_t i = 1; i < count; i++) {
        struct chart_point next = chart_sample(b, samples[i], min, max, i, count);
        if (fill) chart_under_segment(c, b, prev, next, color);
        else chart_line(c, prev, next, color);
        prev = next;
    }
}

void zcl_present_canvas_draw_sparkline(
    struct zcl_present_canvas *canvas, int32_t x, int32_t y,
    uint32_t w, uint32_t h, const int64_t *samples, size_t count,
    struct zcl_present_color bg, struct zcl_present_color line_color,
    struct zcl_present_color fill_color)
{
    struct chart_box b = {x, y, w, h};
    if (!chart_visible(canvas, b)) return;
    chart_rect(canvas, b, bg);
    if (!samples || !count) return;
    int64_t min = samples[0], max = samples[0];
    for (size_t i = 1; i < count; i++) {
        if (samples[i] < min) min = samples[i];
        if (samples[i] > max) max = samples[i];
    }
    chart_spark_pass(canvas, b, samples, count, min, max, fill_color, true);
    chart_spark_pass(canvas, b, samples, count, min, max, line_color, false);
}

void zcl_present_canvas_draw_bars(
    struct zcl_present_canvas *canvas, int32_t x, int32_t y,
    uint32_t w, uint32_t h, const uint64_t *values, size_t count,
    uint64_t max_value, struct zcl_present_color bg,
    struct zcl_present_color bar_color)
{
    struct chart_box b = {x, y, w, h};
    if (!chart_visible(canvas, b)) return;
    chart_rect(canvas, b, bg);
    if (!values || !count) return;
    if (!max_value)
        for (size_t i = 0; i < count; i++)
            if (values[i] > max_value) max_value = values[i];
    for (size_t i = 0; i < count; i++) {
        uint32_t left = chart_ratio(i, count, w);
        uint32_t right = chart_ratio(i + 1u, count, w);
        uint32_t height = chart_ratio(values[i], max_value, h);
        chart_rect(canvas, (struct chart_box){(int64_t)x + left,
                    (int64_t)y + h - height, right - left, height}, bar_color);
    }
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic allocation-free integer telemetry rasterization. */
#ifndef ZCL_PRESENTATION_CANVAS_CHART_H
#define ZCL_PRESENTATION_CANVAS_CHART_H

#include "presentation/canvas.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned RGB8 canvas storage must cover height * stride bytes. Invalid
 * canvas geometry is ignored. Coordinates and extents clip without rescaling.
 * Lines preserve the Bresenham phase of the original endpoints; work is bounded
 * by the visible major axis, including endpoints at INT32_MIN/INT32_MAX. */
void zcl_present_canvas_draw_line(
    struct zcl_present_canvas *canvas, int32_t x0, int32_t y0,
    int32_t x1, int32_t y1, struct zcl_present_color color);

/* One-pixel border, with floor(value * interior_width / max_value) filled
 * columns. Zero maximum means empty; value above maximum saturates. */
void zcl_present_canvas_draw_progress(
    struct zcl_present_canvas *canvas, int32_t x, int32_t y,
    uint32_t w, uint32_t h, uint64_t value, uint64_t max_value,
    struct zcl_present_color bg, struct zcl_present_color fill,
    struct zcl_present_color border);

/* Uniform sample positions span [x, x+w-1]. Min/max span the full height;
 * constant series sit at the vertical center (rounded toward the top).
 * Empty/NULL samples paint only bg; one sample paints the leftmost point.
 * Fill extends to the bottom baseline, before the line is drawn. Set
 * fill_color equal to bg to omit the visible fill. Colliding sample columns
 * retain every segment, in input order. All INT64 values are supported. */
void zcl_present_canvas_draw_sparkline(
    struct zcl_present_canvas *canvas, int32_t x, int32_t y,
    uint32_t w, uint32_t h, const int64_t *samples, size_t count,
    struct zcl_present_color bg, struct zcl_present_color line_color,
    struct zcl_present_color fill_color);

/* Bar i occupies [floor(i*w/count), floor((i+1)*w/count)). Empty slots
 * when count>w are omitted. Heights round down; values above max saturate.
 * Zero maximum auto-scales; an all-zero/empty/NULL series paints only bg. */
void zcl_present_canvas_draw_bars(
    struct zcl_present_canvas *canvas, int32_t x, int32_t y,
    uint32_t w, uint32_t h, const uint64_t *values, size_t count,
    uint64_t max_value, struct zcl_present_color bg,
    struct zcl_present_color bar_color);

#ifdef __cplusplus
}
#endif
#endif /* ZCL_PRESENTATION_CANVAS_CHART_H */

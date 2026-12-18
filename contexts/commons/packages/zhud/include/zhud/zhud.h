/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zhud: resolution-independent game HUD geometry. Four bounded services:
 * anchor/stack widget layout, 3D-to-screen projection with greedy word-wrap,
 * a minimap radar and a floating popup pool.
 *
 * All storage is caller-owned; nothing allocates. Screen space is pixels with
 * the origin at the top left and y growing downward. Status functions return
 * ZHUD_OK or a nonzero zhud_status, and write no output on failure.
 * Serialize access to each mutable object.
 */
#ifndef ZHUD_H
#define ZHUD_H

#include <stdbool.h>
#include <stdint.h>

enum {
    ZHUD_ROOT = -1,           /* parent index of a top-level widget */
    ZHUD_MAX_WIDGETS = 128,
    ZHUD_MAX_BLIPS = 512,
    ZHUD_MAX_POPUPS = 256,
    ZHUD_MAX_TEXT_BYTES = 65536,
    ZHUD_MAX_LINE_CHARS = 1024,
    ZHUD_POPUP_TEXT_CAP = 32  /* including the terminating NUL */
};

typedef enum zhud_status {
    ZHUD_OK = 0,
    ZHUD_ERR_ARG,      /* null pointer, bad enum, bad index or count */
    ZHUD_ERR_RANGE,    /* NaN, infinity or a value outside its bound */
    ZHUD_ERR_CYCLE,    /* widget parent chain loops */
    ZHUD_ERR_CAPACITY, /* caller storage or a text cap is too small */
    ZHUD_ERR_UTF8      /* malformed UTF-8 or embedded NUL */
} zhud_status;

typedef struct zhud_viewport {
    double width, height; /* pixels, in (0, 65536] */
    double safe_left, safe_top, safe_right, safe_bottom; /* pixels, >= 0 */
    double scale;         /* pixels per design unit, in (0, 64] */
} zhud_viewport;

/* Zero safe insets; scale = min(width / 1280, height / 720). */
zhud_status zhud_viewport_init(zhud_viewport *vp, double width, double height);

typedef enum zhud_stack {
    ZHUD_STACK_NONE = 0, /* children place themselves by anchor */
    ZHUD_STACK_H,        /* children flow left to right */
    ZHUD_STACK_V         /* children flow top to bottom */
} zhud_stack;

/* All lengths are design units. The anchor (in [0,1]) is both the point in the
 * parent's content box and the widget's own pivot: 0.5 centers exactly. A
 * stack child ignores its anchor and offset along the stack axis. Sizes are
 * clamped to [min, max] (max 0 = unbounded) and then fitted to the parent,
 * which wins over min. An overfull stack shrinks sizes and spacing together. */
typedef struct zhud_widget {
    int32_t parent;  /* ZHUD_ROOT or an index, in any order */
    uint32_t stack;  /* zhud_stack */
    double anchor_x, anchor_y;
    double offset_x, offset_y;
    double width, height;
    double min_width, min_height;
    double max_width, max_height;
    double inset_left, inset_top, inset_right, inset_bottom; /* content box */
    double spacing;  /* gap between stack children */
} zhud_widget;

typedef struct zhud_rect {
    double x, y, w, h;
} zhud_rect;

/* Solve widgets[0..count) into rects[0..count), in pixels. Every rect has
 * w, h >= 0 and lies inside its parent's content box. */
zhud_status zhud_layout_solve(const zhud_viewport *vp,
                              const zhud_widget *widgets, uint32_t count,
                              zhud_rect *rects);

typedef struct zhud_projection {
    double screen_x, screen_y; /* inside the safe box when off_screen */
    double arrow_x, arrow_y;   /* unit screen direction; 0,0 on screen */
    bool behind_camera;        /* clip w <= 1e-9 */
    bool off_screen;
} zhud_projection;

/* view_proj is row-major and multiplies a column vector:
 * clip[r] = sum(view_proj[r * 4 + c] * {x, y, z, 1}[c]).
 * Targets outside the viewport's safe box shrunk by edge_margin (design
 * units) are clamped to its edge with an arrow toward the target. */
zhud_status zhud_project(const zhud_viewport *vp, const double view_proj[16],
                         const double world[3], double edge_margin,
                         zhud_projection *out);

typedef struct zhud_line {
    uint32_t offset, length; /* byte slice of the source text */
    uint32_t columns;        /* code points in the slice */
} zhud_line;

/* Greedy wrap of len bytes to at most max_line_chars code points per line.
 * '\n' forces a break; space, tab and CR separate words. A word is split only
 * when it alone exceeds the limit. Pass lines = NULL, cap = 0 to count. */
zhud_status zhud_wrap(const char *text, uint32_t len, uint32_t max_line_chars,
                      zhud_line *lines, uint32_t cap, uint32_t *count);

typedef enum zhud_radar_shape {
    ZHUD_RADAR_CIRCLE = 0,
    ZHUD_RADAR_SQUARE
} zhud_radar_shape;

typedef enum zhud_radar_mode {
    ZHUD_RADAR_NORTH_UP = 0,
    ZHUD_RADAR_HEADING_UP
} zhud_radar_mode;

typedef struct zhud_radar {
    double center_x, center_y; /* pixels */
    double radius;             /* pixels; half extent when square */
    double range;              /* world units mapped to radius */
    uint32_t shape;            /* zhud_radar_shape */
    uint32_t mode;             /* zhud_radar_mode */
} zhud_radar;

typedef struct zhud_point {
    double east, north;
} zhud_point;

typedef struct zhud_blip {
    double x, y;     /* pixels */
    double distance; /* world units from the player */
    bool clamped;    /* pulled back to the rim */
} zhud_blip;

/* heading is radians clockwise from north, |heading| <= 1e6. */
zhud_status zhud_radar_project(const zhud_radar *radar, zhud_point player,
                               double heading, const zhud_point *points,
                               uint32_t count, zhud_blip *out);

typedef struct zhud_popup {
    double x, y, spawn_time;
    uint32_t color;
    char text[ZHUD_POPUP_TEXT_CAP];
} zhud_popup;

/* A FIFO ring with one lifetime per pool, so expiry order equals spawn order
 * and each expiry is O(1). */
typedef struct zhud_popup_pool {
    zhud_popup *slots;
    uint32_t capacity, head, count;
    double lifetime; /* seconds */
    double rise;     /* total upward drift, pixels */
    double last_time;
} zhud_popup_pool;

typedef struct zhud_popup_view {
    double x, y;
    double alpha; /* 1 at spawn, eases out to 0 */
    uint32_t color;
    const char *text; /* borrowed from the pool slot */
} zhud_popup_view;

zhud_status zhud_popup_init(zhud_popup_pool *pool, zhud_popup *slots,
                            uint32_t capacity, double lifetime, double rise);
/* now must not run backwards. A full pool replaces its oldest popup. */
zhud_status zhud_popup_spawn(zhud_popup_pool *pool, double now, double x,
                             double y, uint32_t color, const char *text);
/* Drop every popup aged >= lifetime; expired may be NULL. */
zhud_status zhud_popup_expire(zhud_popup_pool *pool, double now,
                              uint32_t *expired);
/* index 0 is the oldest live popup. */
zhud_status zhud_popup_sample(const zhud_popup_pool *pool, uint32_t index,
                              double now, zhud_popup_view *out);

/* Any array may be NULL when its count is 0. */
typedef struct zhud_frame {
    const zhud_rect *rects;
    const zhud_projection *projections;
    const zhud_line *lines;
    const zhud_blip *blips;
    const zhud_popup_view *popups;
    uint32_t rect_count, projection_count, line_count;
    uint32_t blip_count, popup_count;
} zhud_frame;

/* Replay digest: FNV-1a-64 over outputs rounded to 1/1000. Detects drift;
 * it is not a cryptographic hash and authorizes nothing. */
zhud_status zhud_digest(const zhud_frame *frame, uint64_t *out);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zhud bubbles: world-to-screen projection with edge arrows, and greedy
 * UTF-8 word-wrap for dialogue text.
 */
#include "zhud_internal.h"

#define ZHUD_W_EPSILON 1e-9

/* ---------- projection ---------- */

struct bounds {
    double left, top, right, bottom;
};

static bool project_inputs_ok(const double m[16], const double world[3],
                              double margin)
{
    for (int i = 0; i < 16; ++i)
        if (!zhud_in_range(m[i], -1e12, 1e12))
            return false;
    for (int i = 0; i < 3; ++i)
        if (!zhud_in_range(world[i], -1e9, 1e9))
            return false;
    return zhud_in_range(margin, 0.0, 1e6);
}

static double clip_row(const double m[16], int row, const double w[3])
{
    const double *r = &m[row * 4];
    return r[0] * w[0] + r[1] * w[1] + r[2] * w[2] + r[3];
}

/* Unit vector along (dx, dy); straight down when there is no direction. */
static void unit(double dx, double dy, double *ux, double *uy)
{
    double ax = dx < 0.0 ? -dx : dx;
    double ay = dy < 0.0 ? -dy : dy;
    double big = ax > ay ? ax : ay;
    *ux = 0.0;
    *uy = 1.0;
    if (!(big > 0.0))
        return;
    dx /= big;
    dy /= big;
    double len = zhud_sqrt(dx * dx + dy * dy);
    *ux = dx / len;
    *uy = dy / len;
}

/* Put the marker where the ray from the box center along the arrow exits. */
static void to_edge(const struct bounds *b, zhud_projection *p)
{
    double hw = (b->right - b->left) * 0.5;
    double hh = (b->bottom - b->top) * 0.5;
    double ax = p->arrow_x < 0.0 ? -p->arrow_x : p->arrow_x;
    double ay = p->arrow_y < 0.0 ? -p->arrow_y : p->arrow_y;
    double tx = ax > 0.0 ? hw / ax : 1e18;
    double ty = ay > 0.0 ? hh / ay : 1e18;
    double t = tx < ty ? tx : ty;
    p->screen_x = b->left + hw + p->arrow_x * t;
    p->screen_y = b->top + hh + p->arrow_y * t;
    p->off_screen = true;
}

static zhud_projection front_point(const zhud_viewport *vp,
                                   const struct bounds *b, double ndc_x,
                                   double ndc_y)
{
    zhud_projection p = {
        .screen_x = (ndc_x * 0.5 + 0.5) * vp->width,
        .screen_y = (0.5 - ndc_y * 0.5) * vp->height
    };
    if (zhud_in_range(p.screen_x, b->left, b->right) &&
        zhud_in_range(p.screen_y, b->top, b->bottom))
        return p;
    unit(p.screen_x - (b->left + b->right) * 0.5,
         p.screen_y - (b->top + b->bottom) * 0.5, &p.arrow_x, &p.arrow_y);
    to_edge(b, &p);
    return p;
}

zhud_status zhud_project(const zhud_viewport *vp, const double view_proj[16],
                         const double world[3], double edge_margin,
                         zhud_projection *out)
{
    if (vp == NULL || view_proj == NULL || world == NULL || out == NULL)
        return ZHUD_ERR_ARG;
    if (!zhud_viewport_ok(vp) ||
        !project_inputs_ok(view_proj, world, edge_margin))
        return ZHUD_ERR_RANGE;
    double pad = edge_margin * vp->scale;
    struct bounds b = {
        vp->safe_left + pad, vp->safe_top + pad,
        vp->width - vp->safe_right - pad, vp->height - vp->safe_bottom - pad
    };
    if (!(b.left <= b.right && b.top <= b.bottom))
        return ZHUD_ERR_RANGE;
    double cx = clip_row(view_proj, 0, world);
    double cy = clip_row(view_proj, 1, world);
    double cw = clip_row(view_proj, 3, world);
    if (cw > ZHUD_W_EPSILON) {
        *out = front_point(vp, &b, cx / cw, cy / cw);
        return ZHUD_OK;
    }
    /* Undivided clip x/y keep the correct side for targets behind. */
    zhud_projection p = { .behind_camera = true };
    unit(cx * vp->width, -cy * vp->height, &p.arrow_x, &p.arrow_y);
    to_edge(&b, &p);
    *out = p;
    return ZHUD_OK;
}

/* ---------- word wrap ---------- */

struct wrap {
    const char *text;
    uint32_t len, max;
    zhud_line *lines; /* NULL while counting */
    uint32_t count;
    zhud_line cur;    /* cur.columns == 0 means no open line */
};

static bool is_blank(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

static void emit(struct wrap *w)
{
    if (w->lines != NULL)
        w->lines[w->count] = w->cur;
    ++w->count;
    w->cur = (zhud_line){ 0 };
}

/* Append the word at [start, end) holding cols code points. */
static void add_word(struct wrap *w, uint32_t start, uint32_t end,
                     uint32_t cols)
{
    if (w->cur.columns != 0) {
        uint32_t gap = start - (w->cur.offset + w->cur.length);
        uint32_t room = w->max - w->cur.columns;
        if (gap <= room && cols <= room - gap) {
            w->cur.length = end - w->cur.offset;
            w->cur.columns += gap + cols;
            return;
        }
        emit(w);
    }
    while (cols > w->max) {
        uint32_t at = start;
        for (uint32_t i = 0; i < w->max; ++i)
            at += zhud_utf8_step(w->text, w->len, at);
        w->cur = (zhud_line){ start, at - start, w->max };
        emit(w);
        start = at;
        cols -= w->max;
    }
    w->cur = (zhud_line){ start, end - start, cols };
}

/* Scan one word from *pos; false on malformed text. */
static bool scan_word(const struct wrap *w, uint32_t *pos, uint32_t *cols)
{
    *cols = 0;
    while (*pos < w->len && !is_blank(w->text[*pos]) && w->text[*pos] != '\n') {
        uint32_t n = zhud_utf8_step(w->text, w->len, *pos);
        if (n == 0)
            return false;
        *pos += n;
        ++*cols;
    }
    return true;
}

static zhud_status wrap_pass(struct wrap *w)
{
    uint32_t pos = 0;
    while (pos < w->len) {
        if (w->text[pos] == '\n') {
            if (w->cur.columns == 0)
                w->cur.offset = pos;
            emit(w);
            ++pos;
        } else if (is_blank(w->text[pos])) {
            ++pos;
        } else {
            uint32_t start = pos, cols = 0;
            if (!scan_word(w, &pos, &cols))
                return ZHUD_ERR_UTF8;
            add_word(w, start, pos, cols);
        }
    }
    if (w->cur.columns != 0)
        emit(w);
    return ZHUD_OK;
}

zhud_status zhud_wrap(const char *text, uint32_t len, uint32_t max_line_chars,
                      zhud_line *lines, uint32_t cap, uint32_t *count)
{
    if (text == NULL || count == NULL || (lines == NULL && cap != 0))
        return ZHUD_ERR_ARG;
    if (len > ZHUD_MAX_TEXT_BYTES || max_line_chars == 0 ||
        max_line_chars > ZHUD_MAX_LINE_CHARS)
        return ZHUD_ERR_RANGE;
    if (lines != NULL &&
        zhud_overlaps(text, len, lines, (size_t)cap * sizeof *lines))
        return ZHUD_ERR_ARG;
    struct wrap w = { .text = text, .len = len, .max = max_line_chars };
    zhud_status s = wrap_pass(&w);
    if (s != ZHUD_OK)
        return s;
    if (lines != NULL) {
        if (w.count > cap)
            return ZHUD_ERR_CAPACITY;
        w.lines = lines;
        w.count = 0;
        w.cur = (zhud_line){ 0 };
        (void)wrap_pass(&w);
    }
    *count = w.count;
    return ZHUD_OK;
}

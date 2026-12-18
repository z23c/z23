/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zhud layout: anchored widgets and H/V stacks, solved parents first.
 */
#include "zhud_internal.h"

#define ZHUD_LENGTH_LIMIT 1e7

static bool widget_lengths_ok(const zhud_widget *w)
{
    const double v[] = {
        w->width, w->height, w->min_width, w->min_height, w->max_width,
        w->max_height, w->inset_left, w->inset_top, w->inset_right,
        w->inset_bottom, w->spacing
    };
    for (size_t i = 0; i < sizeof v / sizeof v[0]; ++i)
        if (!zhud_in_range(v[i], 0.0, ZHUD_LENGTH_LIMIT))
            return false;
    return zhud_in_range(w->offset_x, -ZHUD_LENGTH_LIMIT, ZHUD_LENGTH_LIMIT) &&
           zhud_in_range(w->offset_y, -ZHUD_LENGTH_LIMIT, ZHUD_LENGTH_LIMIT) &&
           zhud_in_range(w->anchor_x, 0.0, 1.0) &&
           zhud_in_range(w->anchor_y, 0.0, 1.0);
}

static zhud_status check_widget(const zhud_widget *w, uint32_t count)
{
    if (w->stack > ZHUD_STACK_V || w->parent < ZHUD_ROOT ||
        w->parent >= (int32_t)count)
        return ZHUD_ERR_ARG;
    if (!widget_lengths_ok(w))
        return ZHUD_ERR_RANGE;
    if ((w->max_width > 0.0 && w->min_width > w->max_width) ||
        (w->max_height > 0.0 && w->min_height > w->max_height))
        return ZHUD_ERR_RANGE;
    return ZHUD_OK;
}

/* Depth of each widget; a chain longer than count can only be a loop. */
static zhud_status find_depths(const zhud_widget *w, uint32_t count,
                               uint8_t *depth)
{
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t d = 0;
        for (int32_t p = w[i].parent; p != ZHUD_ROOT; p = w[p].parent)
            if (++d >= count)
                return ZHUD_ERR_CYCLE;
        depth[i] = (uint8_t)d;
    }
    return ZHUD_OK;
}

static double fit_size(double v, double lo, double hi, double scale,
                       double avail)
{
    if (v < lo)
        v = lo;
    if (hi > 0.0 && v > hi)
        v = hi;
    v *= scale;
    return v < avail ? v : avail;
}

static double place(double origin, double avail, double size, double anchor,
                    double offset)
{
    double p = origin + anchor * (avail - size) + offset;
    if (p > origin + avail - size)
        p = origin + avail - size;
    return p < origin ? origin : p;
}

static zhud_rect sized(const zhud_widget *w, double scale,
                       const zhud_rect *box)
{
    zhud_rect r = {
        .w = fit_size(w->width, w->min_width, w->max_width, scale, box->w),
        .h = fit_size(w->height, w->min_height, w->max_height, scale, box->h)
    };
    r.x = place(box->x, box->w, r.w, w->anchor_x, w->offset_x * scale);
    r.y = place(box->y, box->h, r.h, w->anchor_y, w->offset_y * scale);
    return r;
}

static void shrink_axis(double *pos, double *size, double origin, double box,
                        double low, double high)
{
    double lo = low < box ? low : box;
    double span = box - lo - high;
    *pos = origin + lo;
    *size = span > 0.0 ? span : 0.0;
}

static zhud_rect content_box(const zhud_widget *w, const zhud_rect *r,
                             double scale)
{
    zhud_rect c;
    shrink_axis(&c.x, &c.w, r->x, r->w, w->inset_left * scale,
                w->inset_right * scale);
    shrink_axis(&c.y, &c.h, r->y, r->h, w->inset_top * scale,
                w->inset_bottom * scale);
    return c;
}

struct flow {
    const zhud_widget *w;
    uint32_t count;
    double scale;
    zhud_rect *rects;
};

/* Size every child of parent, then lay them end to end along the axis,
 * shrinking sizes and gaps by one factor when they do not fit. */
static void flow_stack(const struct flow *f, int32_t parent,
                       const zhud_rect *box, bool horizontal)
{
    double total = 0.0;
    uint32_t children = 0;
    for (uint32_t i = 0; i < f->count; ++i) {
        if (f->w[i].parent != parent)
            continue;
        f->rects[i] = sized(&f->w[i], f->scale, box);
        total += horizontal ? f->rects[i].w : f->rects[i].h;
        ++children;
    }
    if (children == 0)
        return;
    double gap = f->w[parent].spacing * f->scale;
    double avail = horizontal ? box->w : box->h;
    total += gap * (double)(children - 1u);
    double k = total > avail ? avail / total : 1.0;
    double at = horizontal ? box->x : box->y;
    for (uint32_t i = 0; i < f->count; ++i) {
        if (f->w[i].parent != parent)
            continue;
        double *pos = horizontal ? &f->rects[i].x : &f->rects[i].y;
        double *len = horizontal ? &f->rects[i].w : &f->rects[i].h;
        *pos = at;
        *len *= k;
        at += *len + gap * k;
    }
}

static void solve_children(const struct flow *f, int32_t parent,
                           const zhud_rect *box)
{
    uint32_t stack = parent == ZHUD_ROOT ? ZHUD_STACK_NONE : f->w[parent].stack;
    if (stack != ZHUD_STACK_NONE) {
        flow_stack(f, parent, box, stack == ZHUD_STACK_H);
        return;
    }
    for (uint32_t i = 0; i < f->count; ++i)
        if (f->w[i].parent == parent)
            f->rects[i] = sized(&f->w[i], f->scale, box);
}

static zhud_rect safe_box(const zhud_viewport *vp)
{
    zhud_rect c;
    shrink_axis(&c.x, &c.w, 0.0, vp->width, vp->safe_left, vp->safe_right);
    shrink_axis(&c.y, &c.h, 0.0, vp->height, vp->safe_top, vp->safe_bottom);
    return c;
}

static zhud_status check_layout(const zhud_viewport *vp,
                                const zhud_widget *widgets, uint32_t count,
                                const zhud_rect *rects)
{
    if (vp == NULL || widgets == NULL || rects == NULL || count == 0 ||
        count > ZHUD_MAX_WIDGETS)
        return ZHUD_ERR_ARG;
    if (!zhud_viewport_ok(vp))
        return ZHUD_ERR_RANGE;
    for (uint32_t i = 0; i < count; ++i) {
        zhud_status s = check_widget(&widgets[i], count);
        if (s != ZHUD_OK)
            return s;
    }
    return ZHUD_OK;
}

zhud_status zhud_layout_solve(const zhud_viewport *vp,
                              const zhud_widget *widgets, uint32_t count,
                              zhud_rect *rects)
{
    uint8_t depth[ZHUD_MAX_WIDGETS];
    zhud_status s = check_layout(vp, widgets, count, rects);
    if (s == ZHUD_OK)
        s = find_depths(widgets, count, depth);
    if (s != ZHUD_OK)
        return s;
    struct flow f = { widgets, count, vp->scale, rects };
    zhud_rect root = safe_box(vp);
    solve_children(&f, ZHUD_ROOT, &root);
    for (uint32_t d = 0; d < count; ++d) {
        for (uint32_t i = 0; i < count; ++i) {
            if (depth[i] != d)
                continue;
            zhud_rect box = content_box(&widgets[i], &rects[i], vp->scale);
            solve_children(&f, (int32_t)i, &box);
        }
    }
    return ZHUD_OK;
}

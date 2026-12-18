/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zl_engine.h"

#include <float.h>
#include <math.h>
#include <string.h>

#define ZL_QUANT_LIMIT 8.0e12

static float axis_preferred(const struct zl_style *style, bool horizontal)
{
    return horizontal ? style->width : style->height;
}

static float axis_pad_lead(const struct zl_style *style, bool horizontal)
{
    return style->pad[horizontal ? ZL_LEFT : ZL_TOP];
}

static float axis_pad(const struct zl_style *style, bool horizontal)
{
    return horizontal ? style->pad[ZL_LEFT] + style->pad[ZL_RIGHT]
                      : style->pad[ZL_TOP] + style->pad[ZL_BOTTOM];
}

static float axis_margin_lead(const struct zl_style *style, bool horizontal)
{
    return style->margin[horizontal ? ZL_LEFT : ZL_TOP];
}

static float axis_margin(const struct zl_style *style, bool horizontal)
{
    return horizontal ? style->margin[ZL_LEFT] + style->margin[ZL_RIGHT]
                      : style->margin[ZL_TOP] + style->margin[ZL_BOTTOM];
}

static bool measure_one(const struct zl_tree *tree, struct zl_work *work, uint32_t id)
{
    const struct zl_style *style = &tree->nodes[id].style;
    bool row = style->direction == ZL_DIR_ROW;
    double main = 0.0, cross = 0.0;
    uint32_t children = 0;
    for (uint32_t i = id + 1; i < tree->count; ++i) {
        if (!zl_direct_child(work, tree, i, id))
            continue;
        const struct zl_style *child = &tree->nodes[i].style;
        main += zl_axis_size(work->rects[i], row) + axis_margin(child, row) +
                (children ? style->gap : 0.f);
        double outer = zl_axis_size(work->rects[i], !row) + axis_margin(child, !row);
        if (outer > cross)
            cross = outer;
        ++children;
    }
    double intrinsic_w = (row ? main : cross) + axis_pad(style, true);
    double intrinsic_h = (row ? cross : main) + axis_pad(style, false);
    double width = style->width > 0.f ? style->width : intrinsic_w;
    double height = style->height > 0.f ? style->height : intrinsic_h;
    width = zl_clamp_axis(style, true, width);
    height = zl_clamp_axis(style, false, height);
    if (!isfinite(width) || !isfinite(height) || width > FLT_MAX || height > FLT_MAX)
        return false;
    work->rects[id].w = (float)width;
    work->rects[id].h = (float)height;
    return true;
}

static bool measure(const struct zl_tree *tree, struct zl_work *work)
{
    for (uint32_t i = 0; i < tree->count; ++i) {
        bool hidden = (tree->nodes[i].style.flags & ZL_FLAG_HIDDEN) != 0;
        work->active[i] = !hidden && (!i || work->active[tree->nodes[i].parent]);
    }
    for (uint32_t i = tree->count; i-- > 0; ) {
        if (!work->active[i]) {
            work->rects[i] = (struct zl_rect){0};
            work->clips[i] = (struct zl_rect){0};
        } else if (!measure_one(tree, work, i)) {
            return false;
        }
    }
    return true;
}

static double used_main(const struct zl_tree *tree, const struct zl_work *work,
                        uint32_t parent)
{
    const struct zl_style *style = &tree->nodes[parent].style;
    bool row = style->direction == ZL_DIR_ROW;
    double used = 0.0;
    uint32_t children = 0;
    for (uint32_t i = parent + 1; i < tree->count; ++i) {
        if (!zl_direct_child(work, tree, i, parent))
            continue;
        used += work->main[i] + axis_margin(&tree->nodes[i].style, row) +
                (children++ ? style->gap : 0.f);
    }
    return used;
}

static void justify(enum zl_justify mode, double free, uint32_t children,
                    double *start, double *extra)
{
    *start = 0.0;
    *extra = 0.0;
    if (free <= 0.0)
        return;
    if (mode == ZL_JUSTIFY_CENTER)
        *start = free * 0.5;
    else if (mode == ZL_JUSTIFY_END)
        *start = free;
    else if (mode == ZL_JUSTIFY_SPACE_BETWEEN && children > 1)
        *extra = free / (children - 1);
    else if (mode == ZL_JUSTIFY_SPACE_AROUND) {
        *extra = free / children;
        *start = *extra * 0.5;
    }
}

static bool component_ok(double value)
{
    return isfinite(value) && fabs(value) <= ZL_QUANT_LIMIT;
}

static bool set_rect(struct zl_work *work, uint32_t id, double x, double y,
                     double w, double h, bool snap)
{
    if (snap) {
        double right = round(x + w), bottom = round(y + h);
        x = round(x);
        y = round(y);
        w = right - x;
        h = bottom - y;
    }
    if (!component_ok(x) || !component_ok(y) || !component_ok(w) ||
        !component_ok(h) || w < 0.0 || h < 0.0)
        return false;
    work->rects[id] = (struct zl_rect){(float)x, (float)y, (float)w, (float)h};
    return true;
}

static void set_clip(const struct zl_tree *tree, struct zl_work *work, uint32_t id)
{
    struct zl_rect clip = work->rects[id];
    for (uint32_t p = tree->nodes[id].parent; p != ZL_NO_PARENT;
         p = tree->nodes[p].parent) {
        if (!(tree->nodes[p].style.flags & ZL_FLAG_CLIP))
            continue;
        struct zl_rect ancestor = work->clips[p];
        double left = fmax(clip.x, ancestor.x), top = fmax(clip.y, ancestor.y);
        double right = fmin((double)clip.x + clip.w, (double)ancestor.x + ancestor.w);
        double bottom = fmin((double)clip.y + clip.h, (double)ancestor.y + ancestor.h);
        clip = (struct zl_rect){(float)left, (float)top,
                                (float)fmax(0.0, right - left),
                                (float)fmax(0.0, bottom - top)};
    }
    work->clips[id] = clip;
}

static double cross_position(enum zl_align align, double origin, double available,
                             double outer)
{
    if (align == ZL_ALIGN_CENTER)
        return origin + (available - outer) * 0.5;
    if (align == ZL_ALIGN_END)
        return origin + available - outer;
    return origin;
}

static bool place_children(const struct zl_tree *tree, struct zl_work *work,
                           uint32_t parent, double inner_cross, double start, double extra)
{
    const struct zl_style *style = &tree->nodes[parent].style;
    struct zl_rect box = work->rects[parent];
    bool row = style->direction == ZL_DIR_ROW;
    double main_origin = (row ? box.x : box.y) + axis_pad_lead(style, row) -
                         (row ? style->scroll_x : style->scroll_y);
    double cross_origin = (row ? box.y : box.x) + axis_pad_lead(style, !row) -
                          (row ? style->scroll_y : style->scroll_x);
    double cursor = main_origin + start;
    for (uint32_t i = parent + 1; i < tree->count; ++i) {
        if (!zl_direct_child(work, tree, i, parent))
            continue;
        const struct zl_style *child = &tree->nodes[i].style;
        if (style->align == ZL_ALIGN_STRETCH && axis_preferred(child, !row) <= 0.f)
            work->cross[i] = (float)zl_clamp_axis(child, !row,
                                                  inner_cross - axis_margin(child, !row));
        double outer = work->cross[i] + axis_margin(child, !row);
        double cross = cross_position(style->align, cross_origin, inner_cross, outer);
        double main = cursor + axis_margin_lead(child, row);
        cross += axis_margin_lead(child, !row);
        double x = row ? main : cross, y = row ? cross : main;
        double w = row ? work->main[i] : work->cross[i];
        double h = row ? work->cross[i] : work->main[i];
        if (!set_rect(work, i, x, y, w, h, tree->pixel_snap))
            return false;
        set_clip(tree, work, i);
        cursor += work->main[i] + axis_margin(child, row) + style->gap + extra;
    }
    return true;
}

static bool layout_children(const struct zl_tree *tree, struct zl_work *work,
                            uint32_t parent)
{
    const struct zl_style *style = &tree->nodes[parent].style;
    struct zl_rect box = work->rects[parent];
    bool row = style->direction == ZL_DIR_ROW;
    double inner_main = fmax(0.0, zl_axis_size(box, row) - axis_pad(style, row));
    double inner_cross = fmax(0.0, zl_axis_size(box, !row) - axis_pad(style, !row));
    uint32_t children = 0;
    for (uint32_t i = parent + 1; i < tree->count; ++i) {
        if (!zl_direct_child(work, tree, i, parent))
            continue;
        work->main[i] = zl_axis_size(work->rects[i], row);
        work->cross[i] = zl_axis_size(work->rects[i], !row);
        ++children;
    }
    if (!children)
        return true;
    double free = inner_main - used_main(tree, work, parent);
    if (free > 0.0)
        zl_distribute(tree, work, parent, true, free);
    else if (free < 0.0)
        zl_distribute(tree, work, parent, false, -free);
    double start, extra;
    justify(style->justify, inner_main - used_main(tree, work, parent), children,
            &start, &extra);
    return place_children(tree, work, parent, inner_cross, start, extra);
}

static bool outputs_valid(const struct zl_tree *tree, const struct zl_work *work)
{
    for (uint32_t i = 0; i < tree->count; ++i) {
        struct zl_rect r = work->rects[i], c = work->clips[i];
        const float values[] = {r.x, r.y, r.w, r.h, c.x, c.y, c.w, c.h};
        for (size_t j = 0; j < sizeof values / sizeof values[0]; ++j)
            if (!component_ok(values[j]))
                return false;
        if (r.w < 0.f || r.h < 0.f || c.w < 0.f || c.h < 0.f)
            return false;
    }
    return true;
}

bool zl_tree_solve(struct zl_tree *tree, float viewport_w, float viewport_h)
{
    if (!zl_tree_validate(tree) || !tree->count || !isfinite(viewport_w) ||
        !isfinite(viewport_h) || viewport_w < 0.f || viewport_h < 0.f)
        return false;
    struct zl_work work;
    memset(&work, 0, sizeof work);
    if (!measure(tree, &work))
        return false;
    if (work.active[0]) {
        if (!set_rect(&work, 0, 0.0, 0.0, viewport_w, viewport_h, tree->pixel_snap))
            return false;
        work.clips[0] = work.rects[0];
    }
    for (uint32_t i = 0; i < tree->count; ++i)
        if (work.active[i] && !layout_children(tree, &work, i))
            return false;
    if (!outputs_valid(tree, &work))
        return false;
    memcpy(tree->rects, work.rects, tree->count * sizeof tree->rects[0]);
    memcpy(tree->clips, work.clips, tree->count * sizeof tree->clips[0]);
    return true;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZL_ENGINE_H
#define ZL_ENGINE_H

#include "zl_internal.h"

struct zl_work {
    struct zl_rect rects[ZL_MAX_CAPACITY];
    struct zl_rect clips[ZL_MAX_CAPACITY];
    float main[ZL_MAX_CAPACITY];
    float cross[ZL_MAX_CAPACITY];
    bool active[ZL_MAX_CAPACITY];
    bool frozen[ZL_MAX_CAPACITY];
};

static inline float zl_axis_size(struct zl_rect rect, bool horizontal)
{
    return horizontal ? rect.w : rect.h;
}

static inline double zl_clamp_axis(const struct zl_style *style, bool horizontal, double value)
{
    float min = horizontal ? style->min_w : style->min_h;
    float max = horizontal ? style->max_w : style->max_h;
    double minimum = min > 0.f ? min : 0.0;
    if (value < minimum)
        value = minimum;
    if (max > 0.f && value > max)
        value = max;
    return value;
}

static inline bool zl_direct_child(const struct zl_work *work, const struct zl_tree *tree,
                            uint32_t id, uint32_t parent)
{
    return work->active[id] && tree->nodes[id].parent == parent;
}

void zl_distribute(const struct zl_tree *tree, struct zl_work *work,
                   uint32_t parent, bool grow, double amount);

#endif

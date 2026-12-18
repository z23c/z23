/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zl_engine.h"

#include <math.h>
#include <string.h>

static double flex_weight(const struct zl_tree *tree, const struct zl_work *work,
                          uint32_t id, bool grow)
{
    const struct zl_style *style = &tree->nodes[id].style;
    return grow ? style->flex_grow : style->flex_shrink * (double)work->main[id];
}

static bool eligible(const struct zl_tree *tree, const struct zl_work *work,
                     uint32_t id, uint32_t parent, bool grow)
{
    return zl_direct_child(work, tree, id, parent) && !work->frozen[id] &&
           flex_weight(tree, work, id, grow) > 0.0;
}

static double weight_sum(const struct zl_tree *tree, const struct zl_work *work,
                         uint32_t parent, bool grow)
{
    double sum = 0.0;
    for (uint32_t i = parent + 1; i < tree->count; ++i)
        if (eligible(tree, work, i, parent, grow))
            sum += flex_weight(tree, work, i, grow);
    return sum;
}

static double proposal(const struct zl_tree *tree, const struct zl_work *work,
                       uint32_t id, bool grow, double amount, double weight)
{
    double share = amount * flex_weight(tree, work, id, grow) / weight;
    return work->main[id] + (grow ? share : -share);
}

static uint32_t find_limited(const struct zl_tree *tree, const struct zl_work *work,
                             uint32_t parent, bool grow, double amount, double weight)
{
    bool row = tree->nodes[parent].style.direction == ZL_DIR_ROW;
    for (uint32_t i = parent + 1; i < tree->count; ++i) {
        if (!eligible(tree, work, i, parent, grow))
            continue;
        double raw = proposal(tree, work, i, grow, amount, weight);
        if (zl_clamp_axis(&tree->nodes[i].style, row, raw) != raw)
            return i;
    }
    return ZL_NO_NODE;
}

static void apply_shares(const struct zl_tree *tree, struct zl_work *work,
                         uint32_t parent, bool grow, double amount, double weight)
{
    uint32_t left = 0;
    double used = 0.0;
    for (uint32_t i = parent + 1; i < tree->count; ++i)
        if (eligible(tree, work, i, parent, grow))
            ++left;
    for (uint32_t i = parent + 1; i < tree->count; ++i) {
        if (!eligible(tree, work, i, parent, grow))
            continue;
        double share = --left ? amount * flex_weight(tree, work, i, grow) / weight
                              : amount - used;
        work->main[i] += (float)(grow ? share : -share);
        used += share;
    }
}

void zl_distribute(const struct zl_tree *tree, struct zl_work *work,
                   uint32_t parent, bool grow, double amount)
{
    memset(work->frozen, 0, tree->count * sizeof work->frozen[0]);
    bool row = tree->nodes[parent].style.direction == ZL_DIR_ROW;
    for (uint32_t pass = 0; pass <= tree->count; ++pass) {
        double weight = weight_sum(tree, work, parent, grow);
        if (!(weight > 0.0) || !isfinite(weight))
            return;
        uint32_t limited = find_limited(tree, work, parent, grow, amount, weight);
        if (limited == ZL_NO_NODE) {
            apply_shares(tree, work, parent, grow, amount, weight);
            return;
        }
        double old = work->main[limited];
        double raw = proposal(tree, work, limited, grow, amount, weight);
        double bounded = zl_clamp_axis(&tree->nodes[limited].style, row, raw);
        work->main[limited] = (float)bounded;
        work->frozen[limited] = true;
        amount -= grow ? bounded - old : old - bounded;
        if (amount <= 0.0)
            return;
    }
}

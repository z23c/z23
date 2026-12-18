/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zl_internal.h"
#include "zcontract/zcontract.h"

#include <math.h>

#define ZL_QUANT_LIMIT 8.0e12

static bool rect_finite(struct zl_rect rect)
{
    const float values[] = {rect.x, rect.y, rect.w, rect.h};
    for (size_t i = 0; i < 4; ++i)
        if (!isfinite(values[i]))
            return false;
    return rect.w >= 0.f && rect.h >= 0.f;
}

static bool geometry_valid(const struct zl_tree *tree)
{
    for (uint32_t i = 0; i < tree->count; ++i)
        if (!rect_finite(tree->rects[i]) || !rect_finite(tree->clips[i]))
            return false;
    return true;
}

static bool contains(struct zl_rect rect, float x, float y)
{
    return rect.w > 0.f && rect.h > 0.f && x >= rect.x && y >= rect.y &&
           (double)x < (double)rect.x + rect.w &&
           (double)y < (double)rect.y + rect.h;
}

bool zl_hit_test(const struct zl_tree *tree, float x, float y, uint32_t *out_node_id)
{
    if (!zl_tree_validate(tree) || !tree->count || !isfinite(x) || !isfinite(y) ||
        !geometry_valid(tree) || !zl_output_disjoint(tree, out_node_id))
        return false;
    uint32_t found = ZL_NO_NODE;
    for (uint32_t i = 0; i != ZL_NO_NODE; i = zl_next_preorder(tree, i)) {
        if (!(tree->nodes[i].style.flags & ZL_FLAG_HIT_TEST))
            continue;
        if (contains(tree->rects[i], x, y) && contains(tree->clips[i], x, y))
            found = i;
    }
    if (found == ZL_NO_NODE)
        return false;
    *out_node_id = found;
    return true;
}

static uint32_t focus_step(const struct zl_tree *tree, uint32_t id, bool reverse)
{
    uint32_t next = reverse ? zl_prev_preorder(tree, id) : zl_next_preorder(tree, id);
    if (next == ZL_NO_NODE)
        next = reverse ? zl_last_preorder(tree) : 0;
    return next;
}

bool zl_focus_next(const struct zl_tree *tree, uint32_t current_node_id,
                   bool reverse, uint32_t *out_node_id)
{
    if (!zl_tree_validate(tree) || !tree->count ||
        !zl_output_disjoint(tree, out_node_id))
        return false;
    if (current_node_id != ZL_NO_NODE &&
        (current_node_id >= tree->count || !zl_node_visible(tree, current_node_id)))
        return false;
    uint32_t id = current_node_id == ZL_NO_NODE
                      ? (reverse ? zl_last_preorder(tree) : 0)
                      : focus_step(tree, current_node_id, reverse);
    for (uint32_t visited = 0; visited < tree->count; ++visited) {
        if (zl_node_visible(tree, id) &&
            (tree->nodes[id].style.flags & ZL_FLAG_FOCUSABLE)) {
            *out_node_id = id;
            return true;
        }
        id = focus_step(tree, id, reverse);
    }
    return false;
}

static bool quantized(float value, int64_t *out)
{
    if (!isfinite(value) || fabs((double)value) > ZL_QUANT_LIMIT)
        return false;
    int64_t result = (int64_t)round((double)value * 1024.0);
    *out = result ? result : 0;
    return true;
}

static bool digest_rect(struct zcontract_digest *digest, struct zl_rect rect)
{
    const float values[] = {rect.x, rect.y, rect.w, rect.h};
    for (size_t i = 0; i < 4; ++i) {
        int64_t q;
        if (!quantized(values[i], &q))
            return false;
        uint64_t bits = (uint64_t)q;
        unsigned char bytes[8];
        for (size_t j = 0; j < 8; ++j)
            bytes[j] = (unsigned char)(bits >> (j * 8));
        if (zcontract_digest_update(digest, bytes, sizeof bytes) != ZCONTRACT_OK)
            return false;
    }
    return true;
}

uint64_t zl_tree_digest(const struct zl_tree *tree)
{
    if (!zl_tree_validate(tree) || !tree->count || !geometry_valid(tree))
        return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    for (uint32_t i = 0; i < tree->count; ++i)
        if (!digest_rect(&digest, tree->rects[i]) ||
            !digest_rect(&digest, tree->clips[i]))
            return 0;
    return zcontract_digest_finish(&digest);
}

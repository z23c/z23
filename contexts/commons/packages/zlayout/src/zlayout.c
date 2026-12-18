/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zl_internal.h"

#include <math.h>
#include <string.h>

#define ZL_KNOWN_FLAGS (ZL_FLAG_CLIP | ZL_FLAG_FOCUSABLE | \
                        ZL_FLAG_HIT_TEST | ZL_FLAG_HIDDEN)

struct zl_range { uintptr_t start, end; };

static bool range_make(const void *ptr, size_t bytes, struct zl_range *range)
{
    uintptr_t start = (uintptr_t)ptr;
    if (!ptr || !bytes || start > UINTPTR_MAX - bytes)
        return false;
    *range = (struct zl_range){start, start + bytes};
    return true;
}

static bool ranges_overlap(struct zl_range a, struct zl_range b)
{
    return a.start < b.end && b.start < a.end;
}

bool zl_storage_valid(const struct zl_tree *tree, const struct zl_node *nodes,
                      const struct zl_rect *rects, const struct zl_rect *clips,
                      uint32_t capacity)
{
    struct zl_range t, n, r, c;
    if (!tree || !capacity || capacity > ZL_MAX_CAPACITY)
        return false;
    if (!range_make(tree, sizeof *tree, &t) ||
        !range_make(nodes, (size_t)capacity * sizeof *nodes, &n) ||
        !range_make(rects, (size_t)capacity * sizeof *rects, &r) ||
        !range_make(clips, (size_t)capacity * sizeof *clips, &c))
        return false;
    return !ranges_overlap(t, n) && !ranges_overlap(t, r) &&
           !ranges_overlap(t, c) && !ranges_overlap(n, r) &&
           !ranges_overlap(n, c) && !ranges_overlap(r, c);
}

bool zl_output_disjoint(const struct zl_tree *tree, const uint32_t *out)
{
    struct zl_range t, n, r, c, o;
    if (!tree || !range_make(out, sizeof *out, &o) ||
        !range_make(tree, sizeof *tree, &t) ||
        !range_make(tree->nodes, (size_t)tree->capacity * sizeof *tree->nodes, &n) ||
        !range_make(tree->rects, (size_t)tree->capacity * sizeof *tree->rects, &r) ||
        !range_make(tree->clips, (size_t)tree->capacity * sizeof *tree->clips, &c))
        return false;
    return !ranges_overlap(o, t) && !ranges_overlap(o, n) &&
           !ranges_overlap(o, r) && !ranges_overlap(o, c);
}

static bool finite_nonnegative(float value)
{
    return isfinite(value) && value >= 0.f;
}

static bool style_enums_valid(const struct zl_style *style)
{
    return style && (unsigned)style->direction <= ZL_DIR_COLUMN &&
           (unsigned)style->justify <= ZL_JUSTIFY_SPACE_AROUND &&
           (unsigned)style->align <= ZL_ALIGN_STRETCH && !(style->flags & ~ZL_KNOWN_FLAGS);
}

static bool style_scalars_valid(const struct zl_style *style)
{
    const float scalars[] = {
        style->width, style->height, style->min_w, style->max_w,
        style->min_h, style->max_h, style->flex_grow, style->flex_shrink,
        style->gap, style->scroll_x, style->scroll_y
    };
    for (size_t i = 0; i < sizeof scalars / sizeof scalars[0]; ++i)
        if (!isfinite(scalars[i]))
            return false;
    return finite_nonnegative(style->flex_grow) &&
           finite_nonnegative(style->flex_shrink) && finite_nonnegative(style->gap);
}

static bool style_box_valid(const struct zl_style *style)
{
    if (style->max_w > 0.f && style->min_w > style->max_w)
        return false;
    if (style->max_h > 0.f && style->min_h > style->max_h)
        return false;
    for (size_t i = 0; i < 4; ++i)
        if (!finite_nonnegative(style->pad[i]) || !isfinite(style->margin[i]))
            return false;
    return true;
}

bool zl_style_valid(const struct zl_style *style)
{
    return style_enums_valid(style) && style_scalars_valid(style) && style_box_valid(style);
}

static uint32_t node_depth(const struct zl_tree *tree, uint32_t id)
{
    uint32_t depth = 0;
    while (tree->nodes[id].parent != ZL_NO_PARENT) {
        id = tree->nodes[id].parent;
        ++depth;
    }
    return depth;
}

bool zl_tree_validate(const struct zl_tree *tree)
{
    if (!tree || tree->count > tree->capacity ||
        !zl_storage_valid(tree, tree->nodes, tree->rects, tree->clips,
                          tree->capacity))
        return false;
    if (!tree->count)
        return true;
    if (tree->nodes[0].parent != ZL_NO_PARENT)
        return false;
    for (uint32_t i = 0; i < tree->count; ++i) {
        if (!zl_style_valid(&tree->nodes[i].style))
            return false;
        if (i && (tree->nodes[i].parent >= i || node_depth(tree, i) > ZL_MAX_DEPTH))
            return false;
    }
    return true;
}

bool zl_tree_init(struct zl_tree *tree, struct zl_node *nodes,
                  struct zl_rect *rects, struct zl_rect *clips, uint32_t capacity)
{
    if (!zl_storage_valid(tree, nodes, rects, clips, capacity))
        return false;
    memset(tree, 0, sizeof *tree);
    tree->nodes = nodes;
    tree->rects = rects;
    tree->clips = clips;
    tree->capacity = capacity;
    return true;
}

bool zl_tree_add_node(struct zl_tree *tree, uint32_t parent,
                      const struct zl_style *style, uint32_t *out_node_id)
{
    if (!style || !zl_tree_validate(tree) || tree->count == tree->capacity ||
        !zl_output_disjoint(tree, out_node_id))
        return false;
    if ((!tree->count && parent != ZL_NO_PARENT) ||
        (tree->count && parent >= tree->count))
        return false;
    if (parent != ZL_NO_PARENT && node_depth(tree, parent) >= ZL_MAX_DEPTH)
        return false;
    struct zl_style copy = *style;
    if (!zl_style_valid(&copy))
        return false;
    uint32_t id = tree->count;
    tree->nodes[id] = (struct zl_node){parent, copy};
    tree->count = id + 1;
    *out_node_id = id;
    return true;
}

bool zl_node_visible(const struct zl_tree *tree, uint32_t id)
{
    while (id != ZL_NO_NODE) {
        if (tree->nodes[id].style.flags & ZL_FLAG_HIDDEN)
            return false;
        id = tree->nodes[id].parent;
    }
    return true;
}

static bool child_matches(const struct zl_tree *tree, uint32_t id, uint32_t parent)
{
    return tree->nodes[id].parent == parent &&
           !(tree->nodes[id].style.flags & ZL_FLAG_HIDDEN);
}

static uint32_t child_at(const struct zl_tree *tree, uint32_t parent,
                         uint32_t start, uint32_t end, bool forward)
{
    if (forward) {
        for (uint32_t i = start; i < end; ++i)
            if (child_matches(tree, i, parent))
                return i;
    } else {
        for (uint32_t i = start; i-- > end; )
            if (child_matches(tree, i, parent))
                return i;
    }
    return ZL_NO_NODE;
}

uint32_t zl_next_preorder(const struct zl_tree *tree, uint32_t id)
{
    if (zl_node_visible(tree, id)) {
        uint32_t child = child_at(tree, id, id + 1, tree->count, true);
        if (child != ZL_NO_NODE)
            return child;
    }
    while (id) {
        uint32_t parent = tree->nodes[id].parent;
        uint32_t sibling = child_at(tree, parent, id + 1, tree->count, true);
        if (sibling != ZL_NO_NODE)
            return sibling;
        id = parent;
    }
    return ZL_NO_NODE;
}

uint32_t zl_last_preorder(const struct zl_tree *tree)
{
    if (!tree->count)
        return ZL_NO_NODE;
    uint32_t id = 0;
    for (;;) {
        uint32_t child = child_at(tree, id, tree->count, id + 1, false);
        if (child == ZL_NO_NODE)
            return id;
        id = child;
    }
}

uint32_t zl_prev_preorder(const struct zl_tree *tree, uint32_t id)
{
    if (!id)
        return ZL_NO_NODE;
    uint32_t parent = tree->nodes[id].parent;
    uint32_t sibling = child_at(tree, parent, id, parent + 1, false);
    if (sibling == ZL_NO_NODE)
        return parent;
    id = sibling;
    for (;;) {
        uint32_t child = child_at(tree, id, tree->count, id + 1, false);
        if (child == ZL_NO_NODE)
            return id;
        id = child;
    }
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZLAYOUT_H
#define ZLAYOUT_H

#include <stdbool.h>
#include <stdint.h>

#define ZL_MAX_DEPTH 32u
#define ZL_MAX_CAPACITY 4096u
#define ZL_NO_NODE UINT32_MAX
#define ZL_NO_PARENT ZL_NO_NODE

enum zl_direction { ZL_DIR_ROW = 0, ZL_DIR_COLUMN = 1 };
enum zl_justify {
    ZL_JUSTIFY_START = 0,
    ZL_JUSTIFY_CENTER,
    ZL_JUSTIFY_END,
    ZL_JUSTIFY_SPACE_BETWEEN,
    ZL_JUSTIFY_SPACE_AROUND
};
enum zl_align {
    ZL_ALIGN_START = 0,
    ZL_ALIGN_CENTER,
    ZL_ALIGN_END,
    ZL_ALIGN_STRETCH
};
enum zl_side { ZL_TOP = 0, ZL_RIGHT, ZL_BOTTOM, ZL_LEFT };
enum zl_flags {
    ZL_FLAG_CLIP = 1u << 0,
    ZL_FLAG_FOCUSABLE = 1u << 1,
    ZL_FLAG_HIT_TEST = 1u << 2,
    ZL_FLAG_HIDDEN = 1u << 3
};

struct zl_rect { float x, y, w, h; };

struct zl_style {
    enum zl_direction direction;
    enum zl_justify justify;
    enum zl_align align;
    float width, height;
    float min_w, max_w, min_h, max_h;
    float flex_grow, flex_shrink, gap;
    float pad[4];
    float margin[4];
    float scroll_x, scroll_y;
    uint32_t flags;
};

struct zl_node {
    uint32_t parent;
    struct zl_style style;
};

struct zl_tree {
    struct zl_node *nodes;
    struct zl_rect *rects;
    struct zl_rect *clips;
    uint32_t capacity;
    uint32_t count;
    bool pixel_snap;
};

/* All storage remains caller-owned. Initialization leaves the arrays intact. */
bool zl_tree_init(struct zl_tree *tree, struct zl_node *nodes,
                  struct zl_rect *rects, struct zl_rect *clips, uint32_t capacity);

/* The root uses ZL_NO_PARENT and must be added first. Parents precede children.
 * The root has depth zero. Failure preserves the tree and output identifier. */
bool zl_tree_add_node(struct zl_tree *tree, uint32_t parent,
                      const struct zl_style *style, uint32_t *out_node_id);

/* Nonpositive preferred sizes are automatic; nonpositive minima and maxima are
 * unconstrained. Width and height include padding. Root margins are ignored.
 * Failure preserves every caller-owned byte. */
bool zl_tree_solve(struct zl_tree *tree, float viewport_w, float viewport_h);

/* Rectangles use half-open edges. Later paint order wins among visible hits. */
bool zl_hit_test(const struct zl_tree *tree, float x, float y,
                 uint32_t *out_node_id);

/* Traverse visible focusable nodes in depth-first pre-order, with wraparound.
 * ZL_NO_NODE selects the first or last target. Failure preserves the output. */
bool zl_focus_next(const struct zl_tree *tree, uint32_t current_node_id,
                   bool reverse, uint32_t *out_node_id);

/* FNV-1a-64 over quantized solved geometry; zero denotes invalid input. */
uint64_t zl_tree_digest(const struct zl_tree *tree);

#endif

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zbehavior — deterministic grid A*, behavior trees, integer utility AI.
 *
 * No heap allocation and no floating point. The caller owns every
 * buffer. Path tie-breaks are (f, h, cell index). Utility ties keep
 * the lowest action index. Two calls with the same inputs return the
 * same path and the same action.
 */
#ifndef ZBEHAVIOR_H
#define ZBEHAVIOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- grid navigation ---------- */

enum {
    ZNAV_CARDINAL = 4,
    ZNAV_OCTILE = 8
};

struct znav_cell {
    uint32_t g;
    uint32_t h;
    uint32_t f;
    uint32_t parent;
    uint32_t heap_ix;
    uint8_t state;
    uint8_t pad[3];
};

struct znav_grid {
    uint32_t width;
    uint32_t height;
    const uint8_t *blocked; /* nonzero is blocked */
    size_t blocked_len;     /* must be >= width*height when blocked != NULL */
};

struct znav_query {
    const struct znav_grid *grid;
    uint32_t start_x;
    uint32_t start_y;
    uint32_t goal_x;
    uint32_t goal_y;
    int connectivity;   /* ZNAV_CARDINAL or ZNAV_OCTILE */
    bool no_corner_cut; /* octile only: both side cells must be open */
    struct znav_cell *cells;
    size_t cell_count; /* >= width*height */
    uint32_t *heap;
    size_t heap_count; /* >= width*height */
    uint32_t *path;    /* cell indices, start through goal */
    uint32_t path_cap;
};

struct znav_result {
    bool found;
    bool rejected; /* arguments, bounds, blocked ends, or short buffers */
    uint32_t length;
    uint32_t cost;
};

/* Bytes for a width*height search, or 0 when the product overflows. */
size_t znav_workspace_bytes(uint32_t width, uint32_t height);

/* Search. False means not found or rejected; read result->rejected. */
bool znav_grid_find_path(const struct znav_query *query, struct znav_result *out);

/* ---------- behavior tree ---------- */

enum zbt_kind {
    ZBT_SEQUENCE = 1,
    ZBT_SELECTOR = 2,
    ZBT_INVERTER = 3,
    ZBT_REPEAT_N = 4,
    ZBT_LEAF = 5
};

enum zbt_status {
    ZBT_SUCCESS = 0,
    ZBT_FAILURE = 1,
    ZBT_RUNNING = 2
};

enum zbt_verdict {
    ZBT_OK = 0,
    ZBT_BAD_ARG = 1,
    ZBT_BAD_INDEX = 2,
    ZBT_BAD_SHAPE = 3,
    ZBT_BAD_CYCLE = 4,
    ZBT_BAD_DEPTH = 5
};

struct zbt_node {
    uint8_t kind;
    uint8_t reserved;
    uint16_t child_begin; /* index into zbt_tree.child_index */
    uint16_t child_count;
    uint16_t aux; /* REPEAT_N count, or a leaf id for the callback */
};

struct zbt_tree {
    const struct zbt_node *nodes;
    uint32_t node_count;
    const uint16_t *child_index;
    uint32_t child_index_count;
};

struct zbt_slot {
    uint16_t step;
    uint8_t running;
    uint8_t reserved;
};

typedef enum zbt_status (*zbt_leaf_fn)(const struct zbt_node *node, void *ctx);

/* color and depth each need node_count slots.
 * color is 0 white, 1 gray, 2 black. depth receives memoized height.
 * A cycle or a height above 32 fails closed. */
int zbt_validate(const struct zbt_tree *tree, uint8_t *color, uint8_t *depth,
                 uint32_t slot_count);

/* mem length must be node_count. Resumes a ZBT_RUNNING child. */
enum zbt_status zbt_tick(const struct zbt_tree *tree, struct zbt_slot *mem,
                         uint32_t mem_count, zbt_leaf_fn leaf, void *ctx);

/* ---------- integer utility ---------- */

struct zutil_consideration {
    int32_t value;
    int32_t min;
    int32_t max;
    int32_t weight_bp; /* weight in basis points; 10000 weighs as 1 */
};

struct zutil_action {
    const struct zutil_consideration *items;
    uint32_t count;
};

struct zutil_choice {
    bool ok;
    uint32_t index;
    int32_t score; /* 0..10000 */
};

/* Weighted average of clamped linear axes. False on an inverted range,
 * a negative weight, or an accumulator that would overflow. Empty items
 * score 0. */
bool zutil_score(const struct zutil_action *action, int32_t *score);

/* Highest score. Equal scores keep the lowest index. */
struct zutil_choice zutil_select_best(const struct zutil_action *actions,
                                      uint32_t count);

#ifdef __cplusplus
}
#endif

#endif /* ZBEHAVIOR_H */

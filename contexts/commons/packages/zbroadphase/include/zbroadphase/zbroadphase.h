/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBROADPHASE_H
#define ZBROADPHASE_H

#include <stddef.h>
#include <stdint.h>

#define ZB_NONE UINT32_MAX

typedef struct { double lo[3], hi[3]; } zb_box;
typedef struct { double v[3]; } zb_vec;
typedef struct { uint32_t slot, generation; } zb_id;
typedef struct { zb_id a, b; } zb_pair;
typedef struct { double n[3], offset; } zb_plane;
typedef struct { zb_plane planes[6]; } zb_frustum;
typedef struct { zb_vec origin, direction; double limit; } zb_ray;

typedef struct {
    zb_box tight, fat;
    uint32_t parent, child[2], height, generation;
    struct { double cost; uint32_t index; } pending;
} zb_node;

typedef struct {
    zb_node *nodes;
    uint32_t capacity, root, spare, count;
    double margin, prediction;
    uint64_t revision;
} zb_tree;

typedef struct {
    const zb_tree *tree;
    uint64_t revision;
    uint32_t next;
    bool is_ray;
    union { zb_ray ray; zb_frustum view; };
} zb_query;

typedef struct { uint32_t height; double ratio; } zb_quality;

bool zb_init(zb_tree *tree, zb_node *nodes, size_t slots, double margin, double prediction);
zb_id zb_insert(zb_tree *tree, zb_box box, zb_vec velocity);
bool zb_remove(zb_tree *tree, zb_id id);
enum zb_motion { ZB_INVALID, ZB_CONTAINED, ZB_REINSERTED };
enum zb_motion zb_move(zb_tree *tree, zb_id id, zb_box box, zb_vec velocity);

size_t zb_pairs(const zb_tree *tree, zb_pair *out, size_t capacity);
zb_query zb_cast(const zb_tree *tree, zb_ray ray);
zb_query zb_cull(const zb_tree *tree, zb_frustum view);
zb_id zb_next(zb_query *cursor);
zb_quality zb_measure(const zb_tree *tree);
uint64_t zb_digest(const zb_tree *tree);
#endif

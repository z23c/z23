/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMG_INTERNAL_H
#define ZMG_INTERNAL_H

#include "zmissiongraph/zmissiongraph.h"

typedef struct {
    size_t order[ZMG_MAX_NODES];
    size_t from[ZMG_MAX_EDGES], to[ZMG_MAX_EDGES];
} zmg_topology;

bool zmg_map(const zmg_graph *graph, zmg_topology *topology);
size_t zmg_find_node(const zmg_graph *graph, uint32_t id);
bool zmg_known_node(const zmg_graph *graph, size_t index, uint32_t id);
bool zmg_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool zmg_valid_dt(double seconds);

#endif

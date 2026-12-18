/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMISSIONGRAPH_H
#define ZMISSIONGRAPH_H

#include <stddef.h>
#include <stdint.h>

enum { ZMG_MAX_NODES = 64, ZMG_MAX_EDGES = 256 };

typedef enum {
    ZMG_REACH_ZONE, ZMG_INTERACT, ZMG_COLLECT, ZMG_ESCORT, ZMG_DELIVER,
    ZMG_CHOICE, ZMG_OPTIONAL_BONUS
} zmg_kind;

typedef enum {
    ZMG_LOCKED, ZMG_ACTIVE, ZMG_SUCCEEDED, ZMG_FAILED, ZMG_SKIPPED, ZMG_STRANDED
} zmg_state;

typedef enum {
    ZMG_PREREQUISITE, ZMG_BRANCH_ON_SUCCESS, ZMG_BRANCH_ON_FAIL,
    ZMG_MUTUAL_EXCLUSION
} zmg_edge_kind;

typedef enum { ZMG_IN_PROGRESS, ZMG_COMPLETED, ZMG_MISSION_FAILED } zmg_status;

typedef struct {
    uint32_t node_id;
    zmg_kind kind;
    uint32_t target_count, current_count;
    double time_limit_s, elapsed_s;
    zmg_state state;
    bool require_all_prereqs;
} zmg_node;

typedef struct {
    uint32_t from_id, to_id;
    zmg_edge_kind kind;
} zmg_edge;

typedef struct {
    size_t node_count, edge_count;
    zmg_status status;
    bool started;
    zmg_node nodes[ZMG_MAX_NODES];
    zmg_edge edges[ZMG_MAX_EDGES];
} zmg_graph;

typedef struct { zmg_graph graph; } zmg_checkpoint;
typedef struct { size_t total_active, returned; } zmg_active_counts;

/* Zero initialization creates a draft. Read its fields directly and edit
 * through these functions. All rejected operations preserve their outputs. */
bool zmg_add_node(zmg_graph *graph, zmg_node node);
bool zmg_add_edge(zmg_graph *graph, zmg_edge edge);
bool zmg_validate(const zmg_graph *graph);
bool zmg_start(zmg_graph *graph);
bool zmg_progress(zmg_graph *graph, uint32_t node_id, uint32_t delta);
bool zmg_step(zmg_graph *graph, double dt_s);

/* A zero-capacity query may pass a null buffer. All ranges stay disjoint. */
bool zmg_list_active(const zmg_graph *graph, uint32_t *out_ids, size_t capacity,
                     zmg_active_counts *counts);
bool zmg_save_checkpoint(const zmg_graph *graph, zmg_checkpoint *checkpoint);
bool zmg_restore_checkpoint(zmg_graph *graph, const zmg_checkpoint *checkpoint);

/* Encode returns its byte count, or zero on failure. The blob is disjoint
 * from the graph. Decode replaces the graph only after complete validation. */
enum { ZMG_BLOB_MAX = 24 + 31 * ZMG_MAX_NODES + 9 * ZMG_MAX_EDGES };
size_t zmg_encode(const zmg_graph *graph, uint8_t *out, size_t capacity);
bool zmg_decode(zmg_graph *graph, const uint8_t *bytes, size_t size);

#endif

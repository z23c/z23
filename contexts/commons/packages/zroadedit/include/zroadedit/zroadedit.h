/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROADEDIT_H
#define ZROADEDIT_H

#include <zcontract/zcontract.h>

typedef struct zcontract_vec3d zre_vec;
typedef uint64_t zre_id;

typedef enum {
    ZRE_ENDPOINT, ZRE_CONTINUATION, ZRE_T_JUNCTION, ZRE_CROSS_4WAY, ZRE_ROUNDABOUT
} zre_junction;

typedef enum {
    ZRE_RESIDENTIAL_2L, ZRE_ARTERIAL_4L, ZRE_HIGHWAY_6L, ZRE_RAMP_1L
} zre_template;

typedef struct {
    zre_id node_id;
    zre_vec pos_xyz;
    zre_junction junction_kind;
} zre_node;

typedef struct {
    zre_id seg_id, start_node, end_node;
    zre_vec tan_start, tan_end;
    zre_template template_kind;
    unsigned lanes_fwd, lanes_rev;
    double lane_width_m, sidewalk_w_m, speed_limit_mps, max_grade;
} zre_segment;

/* Caller allocates these records. The editor owns their contents after init. */
typedef struct {
    zre_id last_node, last_segment;
    size_t node_slot, segment_slots[3], segment_count;
    zre_node node;
    zre_segment segments[3];
} zre_history_entry;

typedef struct {
    zre_node *nodes;
    zre_segment *segments;
    zre_history_entry *history;
    size_t node_capacity, segment_capacity, history_capacity;
    size_t history_first, history_count, history_cursor;
    zre_id last_node, last_segment;
} zre_network;

typedef enum {
    ZRE_SELF_LOOP, ZRE_UNKNOWN_NODE, ZRE_DUPLICATE_SEGMENT, ZRE_BAD_GEOMETRY,
    ZRE_TURN_RADIUS, ZRE_GRADE, ZRE_ACUTE_ANGLE
} zre_issue;

typedef struct {
    zre_issue issue;
    zre_id node_id, seg_id, other_seg_id;
} zre_diagnostic;

typedef struct {
    bool valid;
    size_t diagnostic_count, junction_count;
    double centerline_length_m, lane_km;
    uint64_t digest;
} zre_report;

/* Use distinct caller-owned arrays with positive capacities. Graph slots
 * with ID zero are vacant. Inspect graph records through const pointers. */
bool zre_init(zre_network *net, zre_node *nodes, size_t node_capacity,
              zre_segment *segments, size_t segment_capacity,
              zre_history_entry *history, size_t history_capacity);
const zre_node *zre_find_node(const zre_network *net, zre_id node);
const zre_segment *zre_find_segment(const zre_network *net, zre_id segment);
bool zre_add_node(zre_network *net, zre_vec position, zre_id *out_node);
bool zre_connect(zre_network *net, zre_id start, zre_id end, zre_vec tan_start,
                 zre_vec tan_end, zre_template kind, zre_id *out_segment);
bool zre_move_node(zre_network *net, zre_id node, zre_vec position);
bool zre_set_roundabout(zre_network *net, zre_id node, bool roundabout);
bool zre_set_tangents(zre_network *net, zre_id segment, zre_vec tan_start, zre_vec tan_end);
bool zre_split_segment(zre_network *net, zre_id segment, double t,
                       zre_id *out_mid_node, zre_id *out_seg_a, zre_id *out_seg_b);
bool zre_set_template(zre_network *net, zre_id segment, zre_template kind);
bool zre_delete_segment(zre_network *net, zre_id segment);
bool zre_undo(zre_network *net);
bool zre_redo(zre_network *net);
/* The tangent is the derivative with respect to the segment's local [0,1]. */
bool zre_eval(const zre_network *net, zre_id segment, double t,
              zre_vec *out_position, zre_vec *out_tangent);
/* Pass distinct output storage outside the network. The report counts all
 * diagnostics, even when only the first capacity entries can be written. */
bool zre_validate(const zre_network *net, zre_report *out,
                  zre_diagnostic *diagnostics, size_t capacity);

#endif

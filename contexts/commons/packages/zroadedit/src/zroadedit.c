/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

typedef struct {
    unsigned forward, reverse;
    double width, sidewalk, speed, grade;
} lane_profile;

static const lane_profile profiles[] = {
    [ZRE_RESIDENTIAL_2L] = {1, 1, 3.0, 1.5, 13.9, 0.12},
    [ZRE_ARTERIAL_4L] = {2, 2, 3.3, 2.0, 22.2, 0.08},
    [ZRE_HIGHWAY_6L] = {3, 3, 3.6, 0.0, 33.3, 0.06},
    [ZRE_RAMP_1L] = {1, 0, 3.6, 0.0, 16.7, 0.10},
};

bool zre_template_exists(zre_template kind)
{
    return (unsigned)kind < sizeof profiles / sizeof profiles[0];
}

static void apply_profile(zre_segment *segment, zre_template kind)
{
    lane_profile p = profiles[kind];
    segment->template_kind = kind;
    segment->lanes_fwd = p.forward;
    segment->lanes_rev = p.reverse;
    segment->lane_width_m = p.width;
    segment->sidewalk_w_m = p.sidewalk;
    segment->speed_limit_mps = p.speed;
    segment->max_grade = p.grade;
}

bool zre_ready(const zre_network *net)
{
    return net && net->nodes && net->segments && net->history &&
           net->node_capacity && net->segment_capacity && net->history_capacity;
}

bool zre_init(zre_network *net, zre_node *nodes, size_t node_capacity,
              zre_segment *segments, size_t segment_capacity,
              zre_history_entry *history, size_t history_capacity)
{
    if (!net || !nodes || !segments || !history ||
        !node_capacity || node_capacity > SIZE_MAX / sizeof *nodes ||
        !segment_capacity || segment_capacity > SIZE_MAX / sizeof *segments ||
        !history_capacity || history_capacity > SIZE_MAX / sizeof *history)
        return false;
    memset(nodes, 0, node_capacity * sizeof *nodes);
    memset(segments, 0, segment_capacity * sizeof *segments);
    memset(history, 0, history_capacity * sizeof *history);
    memset(net, 0, sizeof *net);
    net->nodes = nodes;
    net->segments = segments;
    net->history = history;
    net->node_capacity = node_capacity;
    net->segment_capacity = segment_capacity;
    net->history_capacity = history_capacity;
    return true;
}

static size_t node_slot(const zre_network *net, zre_id id)
{
    for (size_t i = 0; i < net->node_capacity; ++i)
        if (net->nodes[i].node_id == id)
            return i;
    return SIZE_MAX;
}

static size_t segment_slot(const zre_network *net, zre_id id, size_t skip)
{
    for (size_t i = 0; i < net->segment_capacity; ++i)
        if (i != skip && net->segments[i].seg_id == id)
            return i;
    return SIZE_MAX;
}

const zre_node *zre_find_node(const zre_network *net, zre_id id)
{
    if (!zre_ready(net) || !id)
        return nullptr;
    size_t slot = node_slot(net, id);
    return slot == SIZE_MAX ? nullptr : &net->nodes[slot];
}

const zre_segment *zre_find_segment(const zre_network *net, zre_id id)
{
    if (!zre_ready(net) || !id)
        return nullptr;
    size_t slot = segment_slot(net, id, SIZE_MAX);
    return slot == SIZE_MAX ? nullptr : &net->segments[slot];
}

static void refresh_junction(zre_network *net, zre_id id)
{
    if (!id)
        return;
    size_t slot = node_slot(net, id);
    if (slot == SIZE_MAX || net->nodes[slot].junction_kind == ZRE_ROUNDABOUT)
        return;
    unsigned degree = 0;
    for (size_t i = 0; i < net->segment_capacity && degree < 4; ++i) {
        const zre_segment *s = &net->segments[i];
        if (s->seg_id && (s->start_node == id || s->end_node == id))
            ++degree;
    }
    static const zre_junction kinds[] = {
        ZRE_ENDPOINT, ZRE_ENDPOINT, ZRE_CONTINUATION, ZRE_T_JUNCTION, ZRE_CROSS_4WAY
    };
    net->nodes[slot].junction_kind = kinds[degree];
}

static void swap_record(void *live, void *record, size_t bytes)
{
    unsigned char saved[sizeof(zre_segment) + sizeof(zre_node)];
    memcpy(saved, live, bytes);
    memcpy(live, record, bytes);
    memcpy(record, saved, bytes);
}

static void apply_edit(zre_network *net, zre_history_entry *edit)
{
    zre_id old_node = 0;
    if (edit->node_slot != SIZE_MAX) {
        zre_node *node = &net->nodes[edit->node_slot];
        old_node = node->node_id;
        swap_record(node, &edit->node, sizeof *node);
    }
    for (size_t i = 0; i < edit->segment_count; ++i) {
        zre_segment *segment = &net->segments[edit->segment_slots[i]];
        swap_record(segment, &edit->segments[i], sizeof *segment);
    }
    for (size_t i = 0; i < edit->segment_count; ++i) {
        const zre_segment *before = &edit->segments[i];
        const zre_segment *after = &net->segments[edit->segment_slots[i]];
        refresh_junction(net, before->start_node);
        refresh_junction(net, before->end_node);
        refresh_junction(net, after->start_node);
        refresh_junction(net, after->end_node);
    }
    if (edit->node_slot != SIZE_MAX) {
        refresh_junction(net, old_node);
        refresh_junction(net, net->nodes[edit->node_slot].node_id);
    }
    swap_record(&net->last_node, &edit->last_node, sizeof net->last_node);
    swap_record(&net->last_segment, &edit->last_segment, sizeof net->last_segment);
}

static zre_history_entry new_edit(const zre_network *net)
{
    return (zre_history_entry){.node_slot = SIZE_MAX, .last_node = net->last_node,
                               .last_segment = net->last_segment};
}

static size_t history_slot(const zre_network *net, size_t cursor)
{
    return (net->history_first + cursor) % net->history_capacity;
}

static void commit_edit(zre_network *net, const zre_history_entry *edit)
{
    if (net->history_cursor == net->history_capacity) {
        net->history_first = history_slot(net, 1);
        --net->history_cursor;
    }
    zre_history_entry *entry = &net->history[history_slot(net, net->history_cursor)];
    memcpy(entry, edit, sizeof *entry);
    apply_edit(net, entry);
    net->history_count = ++net->history_cursor;
}

bool zre_undo(zre_network *net)
{
    if (!zre_ready(net) || !net->history_cursor)
        return false;
    apply_edit(net, &net->history[history_slot(net, --net->history_cursor)]);
    return true;
}

bool zre_redo(zre_network *net)
{
    if (!zre_ready(net) || net->history_cursor == net->history_count)
        return false;
    apply_edit(net, &net->history[history_slot(net, net->history_cursor++)]);
    return true;
}

bool zre_add_node(zre_network *net, zre_vec position, zre_id *out_node)
{
    if (!zre_ready(net) || !out_node || !zre_finite(position) || net->last_node == UINT64_MAX)
        return false;
    zre_history_entry edit = new_edit(net);
    edit.node_slot = node_slot(net, 0);
    if (edit.node_slot == SIZE_MAX)
        return false;
    edit.node.node_id = ++edit.last_node;
    edit.node.pos_xyz = position;
    commit_edit(net, &edit);
    *out_node = edit.last_node;
    return true;
}

static bool connected(const zre_network *net, zre_id a, zre_id b)
{
    for (size_t i = 0; i < net->segment_capacity; ++i) {
        const zre_segment *s = &net->segments[i];
        if ((s->start_node == a && s->end_node == b) ||
            (s->start_node == b && s->end_node == a))
            return true;
    }
    return false;
}

bool zre_connect(zre_network *net, zre_id start, zre_id end, zre_vec tan_start,
                 zre_vec tan_end, zre_template kind, zre_id *out_segment)
{
    if (!out_segment || start == end || !zre_find_node(net, start) || !zre_find_node(net, end) ||
        !zre_finite(tan_start) || !zre_finite(tan_end) || !zre_template_exists(kind) ||
        net->last_segment == UINT64_MAX || connected(net, start, end))
        return false;
    zre_history_entry edit = new_edit(net);
    edit.segment_slots[0] = segment_slot(net, 0, SIZE_MAX);
    if (edit.segment_slots[0] == SIZE_MAX)
        return false;
    edit.segment_count = 1;
    edit.segments[0] = (zre_segment){.seg_id = ++edit.last_segment, .start_node = start,
                                     .end_node = end, .tan_start = tan_start, .tan_end = tan_end};
    apply_profile(&edit.segments[0], kind);
    commit_edit(net, &edit);
    *out_segment = edit.last_segment;
    return true;
}

static zre_history_entry edit_node(const zre_network *net, const zre_node *node)
{
    zre_history_entry edit = new_edit(net);
    edit.node_slot = (size_t)(node - net->nodes);
    memcpy(&edit.node, node, sizeof *node);
    return edit;
}

bool zre_move_node(zre_network *net, zre_id id, zre_vec position)
{
    const zre_node *node = zre_find_node(net, id);
    if (!node || !zre_finite(position))
        return false;
    zre_history_entry edit = edit_node(net, node);
    edit.node.pos_xyz = position;
    commit_edit(net, &edit);
    return true;
}

bool zre_set_roundabout(zre_network *net, zre_id id, bool roundabout)
{
    const zre_node *node = zre_find_node(net, id);
    if (!node)
        return false;
    zre_history_entry edit = edit_node(net, node);
    edit.node.junction_kind = roundabout ? ZRE_ROUNDABOUT : ZRE_ENDPOINT;
    commit_edit(net, &edit);
    return true;
}

static zre_history_entry edit_segment(const zre_network *net, const zre_segment *seg)
{
    zre_history_entry edit = new_edit(net);
    edit.segment_count = 1;
    edit.segment_slots[0] = (size_t)(seg - net->segments);
    memcpy(&edit.segments[0], seg, sizeof *seg);
    return edit;
}

bool zre_set_tangents(zre_network *net, zre_id id, zre_vec tan_start, zre_vec tan_end)
{
    const zre_segment *seg = zre_find_segment(net, id);
    if (!seg || !zre_finite(tan_start) || !zre_finite(tan_end))
        return false;
    zre_history_entry edit = edit_segment(net, seg);
    edit.segments[0].tan_start = tan_start;
    edit.segments[0].tan_end = tan_end;
    commit_edit(net, &edit);
    return true;
}

bool zre_set_template(zre_network *net, zre_id id, zre_template kind)
{
    const zre_segment *seg = zre_find_segment(net, id);
    if (!seg || !zre_template_exists(kind))
        return false;
    zre_history_entry edit = edit_segment(net, seg);
    apply_profile(&edit.segments[0], kind);
    commit_edit(net, &edit);
    return true;
}

bool zre_delete_segment(zre_network *net, zre_id id)
{
    const zre_segment *seg = zre_find_segment(net, id);
    if (!seg)
        return false;
    zre_history_entry edit = edit_segment(net, seg);
    memset(&edit.segments[0], 0, sizeof edit.segments[0]);
    commit_edit(net, &edit);
    return true;
}

bool zre_split_segment(zre_network *net, zre_id id, double t,
                       zre_id *out_mid, zre_id *out_a, zre_id *out_b)
{
    if (!out_mid || !out_a || !out_b || out_mid == out_a || out_mid == out_b || out_a == out_b ||
        !(t > 0 && t < 1))
        return false;
    const zre_segment *seg = zre_find_segment(net, id);
    if (!seg || net->last_node == UINT64_MAX || net->last_segment > UINT64_MAX - 2)
        return false;
    zre_history_entry edit = edit_segment(net, seg);
    edit.node_slot = node_slot(net, 0);
    edit.segment_slots[1] = segment_slot(net, 0, SIZE_MAX);
    if (edit.node_slot == SIZE_MAX || edit.segment_slots[1] == SIZE_MAX)
        return false;
    zre_vec tangent;
    if (!zre_split_sample(net, seg, t, &edit.node.pos_xyz, &tangent))
        return false;
    edit.node.node_id = ++edit.last_node;
    edit.segment_count = 2;
    memcpy(&edit.segments[1], seg, sizeof *seg);
    zre_segment *a = &edit.segments[0], *b = &edit.segments[1];
    a->seg_id = ++edit.last_segment;
    b->seg_id = ++edit.last_segment;
    a->end_node = b->start_node = edit.last_node;
    a->tan_start = zre_scale(seg->tan_start, t);
    a->tan_end = zre_scale(tangent, t);
    b->tan_start = zre_scale(tangent, 1 - t);
    b->tan_end = zre_scale(seg->tan_end, 1 - t);
    commit_edit(net, &edit);
    *out_mid = edit.node.node_id;
    *out_a = a->seg_id;
    *out_b = b->seg_id;
    return true;
}

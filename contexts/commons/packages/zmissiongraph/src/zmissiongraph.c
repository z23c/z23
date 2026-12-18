/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmg_internal.h"

#include <string.h>

typedef enum {
    GATE_WAITING, GATE_OPEN, GATE_CLOSED, GATE_STRANDED, GATE_CLOSED_OR_STRANDED
} gate_state;

static bool failed_objective(zmg_state state)
{
    return state == ZMG_FAILED || state == ZMG_STRANDED;
}

static gate_state edge_gate(zmg_state state, zmg_state expected)
{
    if (state == expected || (expected == ZMG_FAILED && state == ZMG_STRANDED))
        return GATE_OPEN;
    return state <= ZMG_ACTIVE ? GATE_WAITING : GATE_CLOSED;
}

static gate_state combine(gate_state a, gate_state b, bool all)
{
    if (all) {
        if (a == GATE_CLOSED || b == GATE_CLOSED) return GATE_CLOSED;
        return a == GATE_OPEN && b == GATE_OPEN ? GATE_OPEN : GATE_WAITING;
    }
    if (a == GATE_OPEN || b == GATE_OPEN) return GATE_OPEN;
    return a == GATE_WAITING || b == GATE_WAITING ? GATE_WAITING : GATE_CLOSED;
}

static gate_state resolve_gates(gate_state prereq, gate_state branch,
                                bool failed_prereq, bool skipped_required_prereq)
{
    if (branch == GATE_CLOSED) return GATE_CLOSED;
    if (prereq != GATE_CLOSED || !failed_prereq) return combine(prereq, branch, true);
    if (branch == GATE_WAITING) return skipped_required_prereq ? GATE_CLOSED : GATE_WAITING;
    /* A later clean skip can close another AND prerequisite after stranding. */
    return skipped_required_prereq ? GATE_CLOSED_OR_STRANDED : GATE_STRANDED;
}

static gate_state objective_gate(const zmg_graph *graph, const zmg_topology *topology,
                                 size_t index, bool *branch_open)
{
    bool all = graph->nodes[index].require_all_prereqs;
    bool has_prereq = false, has_branch = false;
    bool failed_prereq = false, skipped_prereq = false;
    gate_state prereq = all ? GATE_OPEN : GATE_CLOSED;
    gate_state branch = GATE_CLOSED;
    for (size_t i = 0; i < graph->edge_count; ++i) {
        if (topology->to[i] != index) continue;
        zmg_edge_kind kind = graph->edges[i].kind;
        zmg_state state = graph->nodes[topology->from[i]].state;
        if (kind == ZMG_PREREQUISITE) {
            has_prereq = true;
            failed_prereq |= failed_objective(state);
            skipped_prereq |= state == ZMG_SKIPPED;
            prereq = combine(prereq, edge_gate(state, ZMG_SUCCEEDED), all);
        } else if (kind != ZMG_MUTUAL_EXCLUSION) {
            has_branch = true;
            zmg_state expected = kind == ZMG_BRANCH_ON_FAIL ? ZMG_FAILED : ZMG_SUCCEEDED;
            branch = combine(branch, edge_gate(state, expected), false);
        }
    }
    *branch_open = branch == GATE_OPEN;
    return resolve_gates(has_prereq ? prereq : GATE_OPEN, has_branch ? branch : GATE_OPEN,
                         failed_prereq, all && skipped_prereq);
}

typedef enum { RECOVERY_PENDING, RECOVERY_DONE, RECOVERY_IMPOSSIBLE } recovery_state;

static recovery_state recovery(const zmg_graph *graph, const zmg_topology *topology,
                               size_t at, const recovery_state *outcome)
{
    recovery_state best = RECOVERY_IMPOSSIBLE;
    for (size_t e = 0; e < graph->edge_count; ++e) {
        if (topology->from[e] != at || graph->edges[e].kind != ZMG_BRANCH_ON_FAIL) continue;
        size_t to = topology->to[e];
        if (graph->nodes[to].state == ZMG_SKIPPED) continue;
        if (outcome[to] == RECOVERY_DONE) return RECOVERY_DONE;
        if (outcome[to] == RECOVERY_PENDING) best = RECOVERY_PENDING;
    }
    return best;
}

static zmg_status mission_status(const zmg_graph *graph, const zmg_topology *topology)
{
    recovery_state outcome[ZMG_MAX_NODES];
    zmg_status status = ZMG_COMPLETED;
    for (size_t i = graph->node_count; i > 0; --i) {
        size_t at = topology->order[i - 1];
        const zmg_node *node = &graph->nodes[at];
        recovery_state result = RECOVERY_DONE;
        if (node->state <= ZMG_ACTIVE) result = RECOVERY_PENDING;
        if (failed_objective(node->state)) result = recovery(graph, topology, at, outcome);
        outcome[at] = result;
        if (node->kind == ZMG_OPTIONAL_BONUS) continue;
        if (result == RECOVERY_IMPOSSIBLE) return ZMG_MISSION_FAILED;
        if (result == RECOVERY_PENDING) status = ZMG_IN_PROGRESS;
    }
    return status;
}

static void exclusions(const zmg_graph *graph, const zmg_topology *topology,
                       const bool *selected, bool *excluded)
{
    for (size_t i = 0; i < graph->edge_count; ++i) {
        if (graph->edges[i].kind != ZMG_MUTUAL_EXCLUSION) continue;
        size_t from = topology->from[i], to = topology->to[i];
        excluded[from] |= selected[to];
        excluded[to] |= selected[from];
    }
}

static bool state_allowed(zmg_state state, gate_state gate, bool selected, bool excluded)
{
    if (state == ZMG_SKIPPED)
        return !selected && (excluded || gate == GATE_CLOSED || gate == GATE_CLOSED_OR_STRANDED);
    if (state == ZMG_STRANDED)
        return gate == GATE_STRANDED || gate == GATE_CLOSED_OR_STRANDED;
    if (excluded && (state != ZMG_FAILED || selected)) return false;
    return gate == (state == ZMG_LOCKED ? GATE_WAITING : GATE_OPEN);
}

static bool state_matches_gates(const zmg_graph *graph, const zmg_topology *topology)
{
    gate_state gates[ZMG_MAX_NODES];
    bool selected[ZMG_MAX_NODES], excluded[ZMG_MAX_NODES] = {0};
    for (size_t i = 0; i < graph->node_count; ++i) {
        const zmg_node *node = &graph->nodes[i];
        bool branch_open;
        gates[i] = objective_gate(graph, topology, i, &branch_open);
        selected[i] = node->current_count != 0 ||
            (branch_open && node->kind != ZMG_CHOICE &&
             node->state >= ZMG_ACTIVE && node->state <= ZMG_FAILED);
    }
    exclusions(graph, topology, selected, excluded);
    for (size_t i = 0; i < graph->node_count; ++i) {
        if (!state_allowed(graph->nodes[i].state, gates[i], selected[i], excluded[i])) return false;
    }
    return graph->status == mission_status(graph, topology);
}

static bool inspect(const zmg_graph *graph, zmg_topology *topology)
{
    if (!zmg_map(graph, topology)) return false;
    return graph->started ? state_matches_gates(graph, topology) : graph->status == ZMG_IN_PROGRESS;
}

bool zmg_validate(const zmg_graph *graph)
{
    zmg_topology topology;
    return inspect(graph, &topology);
}

static bool skip_siblings(zmg_graph *graph, const zmg_topology *topology, size_t at)
{
    bool changed = false;
    for (size_t i = 0; i < graph->edge_count; ++i) {
        if (graph->edges[i].kind != ZMG_MUTUAL_EXCLUSION) continue;
        size_t sibling = topology->from[i];
        if (sibling == at) sibling = topology->to[i];
        else if (topology->to[i] != at) continue;
        if (graph->nodes[sibling].state > ZMG_ACTIVE) continue;
        graph->nodes[sibling].state = ZMG_SKIPPED;
        changed = true;
    }
    return changed;
}

static void settle(zmg_graph *graph, const zmg_topology *topology)
{
    bool skipped;
    do {
        skipped = false;
        for (size_t i = 0; i < graph->node_count; ++i) {
            size_t at = topology->order[i];
            zmg_node *node = &graph->nodes[at];
            if (node->state != ZMG_LOCKED) continue;
            bool branch_open;
            gate_state gate = objective_gate(graph, topology, at, &branch_open);
            if (gate == GATE_STRANDED) node->state = ZMG_STRANDED;
            if (gate == GATE_CLOSED || gate == GATE_CLOSED_OR_STRANDED) node->state = ZMG_SKIPPED;
            if (gate != GATE_OPEN) continue;
            node->state = ZMG_ACTIVE;
            if (branch_open && node->kind != ZMG_CHOICE)
                skipped |= skip_siblings(graph, topology, at);
        }
    } while (skipped);
    graph->status = mission_status(graph, topology);
}

bool zmg_start(zmg_graph *graph)
{
    zmg_topology topology;
    if (!inspect(graph, &topology) || graph->started || graph->node_count == 0) return false;
    graph->started = true;
    settle(graph, &topology);
    return true;
}

bool zmg_progress(zmg_graph *graph, uint32_t node_id, uint32_t delta)
{
    zmg_topology topology;
    if (!inspect(graph, &topology) || !graph->started) return false;
    size_t at = zmg_find_node(graph, node_id);
    if (!zmg_known_node(graph, at, node_id) || graph->nodes[at].state != ZMG_ACTIVE) return false;
    if (delta == 0) return true;
    zmg_node *node = &graph->nodes[at];
    uint32_t remaining = node->target_count - node->current_count;
    node->current_count += delta < remaining ? delta : remaining;
    if (node->current_count == node->target_count) node->state = ZMG_SUCCEEDED;
    skip_siblings(graph, &topology, at);
    settle(graph, &topology);
    return true;
}

static void advance_timer(zmg_node *node, double dt_s)
{
    if (node->state != ZMG_ACTIVE || node->time_limit_s == 0 || dt_s == 0) return;
    if (dt_s >= node->time_limit_s - node->elapsed_s) node->elapsed_s = node->time_limit_s;
    else node->elapsed_s += dt_s;
    if (node->elapsed_s >= node->time_limit_s) node->state = ZMG_FAILED;
}

bool zmg_step(zmg_graph *graph, double dt_s)
{
    zmg_topology topology;
    if (!zmg_valid_dt(dt_s) || !inspect(graph, &topology) || !graph->started) return false;
    for (size_t i = 0; i < graph->node_count; ++i) advance_timer(&graph->nodes[i], dt_s);
    settle(graph, &topology);
    return true;
}

bool zmg_list_active(const zmg_graph *graph, uint32_t *out_ids, size_t capacity,
                     zmg_active_counts *counts)
{
    if (!graph || !counts || (!out_ids && capacity) || capacity > SIZE_MAX / sizeof(*out_ids))
        return false;
    size_t bytes = capacity * sizeof(*out_ids);
    if (zmg_overlap(graph, sizeof(*graph), counts, sizeof(*counts)) ||
        zmg_overlap(graph, sizeof(*graph), out_ids, bytes) ||
        zmg_overlap(counts, sizeof(*counts), out_ids, bytes) || !zmg_validate(graph)) return false;
    zmg_active_counts result = {0};
    for (size_t i = 0; i < graph->node_count; ++i) {
        if (graph->nodes[i].state != ZMG_ACTIVE) continue;
        if (result.returned < capacity) out_ids[result.returned++] = graph->nodes[i].node_id;
        ++result.total_active;
    }
    *counts = result;
    return true;
}

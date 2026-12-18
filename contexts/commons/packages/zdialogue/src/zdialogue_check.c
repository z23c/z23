/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdialogue_util.h"

enum { ZDG_ISSUE_LOCAL = 256 };
/* Duplicates, missing start, dangling edges, orphans and dead ends. */
static_assert(ZDG_ISSUE_LOCAL >= (ZDG_NODES - 1) + 1 +
              ZDG_NODES * ZDG_CHOICES + 2 * ZDG_NODES);

static uint8_t node_edges(const zdg_node *node, uint16_t *dst, uint8_t cap)
{
    if (node->choice_count == 0) {
        if (cap > 0)
            dst[0] = node->next_node;
        return cap > 0;
    }
    uint8_t n = node->choice_count;
    if (n > ZDG_CHOICES)
        n = ZDG_CHOICES;
    uint8_t i = 0;
    while (i < n && i < cap) {
        dst[i] = node->choice[i].target;
        i++;
    }
    return i;
}

static int push_issue(zdg_issue *out, uint32_t cap, uint32_t *n, uint8_t code,
                      uint16_t node_id, uint16_t target)
{
    if (*n >= cap)
        return ZDG_ERR_FULL;
    out[*n].code = code;
    out[*n].pad = 0;
    out[*n].node_id = node_id;
    out[*n].target = target;
    *n += 1;
    return ZDG_OK;
}

static int take_id(uint64_t *ids, uint16_t id, zdg_issue *out, uint32_t cap,
                   uint32_t *n)
{
    uint64_t bit = zdg_bit(id);
    if (bit == 0)
        return ZDG_ERR_RANGE;
    if ((*ids & bit) != 0)
        return push_issue(out, cap, n, ZDG_ISSUE_DUP, id, 0);
    *ids |= bit;
    return ZDG_OK;
}

static int collect_ids(const zdg_graph *graph, uint64_t *ids, zdg_issue *out,
                       uint32_t cap, uint32_t *n)
{
    *ids = 0;
    uint16_t i = 0;
    while (i < graph->count) {
        int rc = take_id(ids, graph->nodes[i].id, out, cap, n);
        if (rc != ZDG_OK)
            return rc;
        i++;
    }
    return ZDG_OK;
}

static int node_dangling(const zdg_node *node, uint64_t ids, zdg_issue *out,
                         uint32_t cap, uint32_t *n)
{
    uint16_t dst[ZDG_CHOICES + 1];
    uint8_t k = node_edges(node, dst, (uint8_t)(ZDG_CHOICES + 1));
    uint8_t j = 0;
    while (j < k) {
        uint16_t target = dst[j];
        uint64_t bit = zdg_bit(target);
        if (target != 0 && (bit == 0 || (ids & bit) == 0)) {
            int rc = push_issue(out, cap, n, ZDG_ISSUE_DANGLING, node->id, target);
            if (rc != ZDG_OK)
                return rc;
        }
        j++;
    }
    return ZDG_OK;
}

static int note_dangling(const zdg_graph *graph, uint64_t ids, zdg_issue *out,
                         uint32_t cap, uint32_t *n)
{
    uint16_t i = 0;
    while (i < graph->count) {
        int rc = node_dangling(&graph->nodes[i], ids, out, cap, n);
        if (rc != ZDG_OK)
            return rc;
        i++;
    }
    return ZDG_OK;
}

static uint64_t target_bits(const zdg_node *node, uint64_t ids)
{
    uint16_t dst[ZDG_CHOICES + 1];
    uint8_t k = node_edges(node, dst, (uint8_t)(ZDG_CHOICES + 1));
    uint64_t mask = 0;
    uint8_t i = 0;
    while (i < k) {
        uint64_t bit = zdg_bit(dst[i]);
        if (bit != 0 && (ids & bit) != 0)
            mask |= bit;
        i++;
    }
    return mask;
}

static uint64_t reachable(const zdg_graph *graph, uint64_t ids, uint16_t start)
{
    uint64_t front = zdg_bit(start);
    if (front == 0 || (ids & front) == 0)
        return 0;
    uint64_t seen = 0;
    while (front != 0) {
        uint64_t add = 0;
        uint16_t i = 0;
        while (i < graph->count) {
            if ((front & zdg_bit(graph->nodes[i].id)) != 0)
                add |= target_bits(&graph->nodes[i], ids);
            i++;
        }
        seen |= front;
        front = add & ~seen;
    }
    return seen;
}

static int edge_to_end(const zdg_node *node)
{
    uint16_t dst[ZDG_CHOICES + 1];
    uint8_t k = node_edges(node, dst, (uint8_t)(ZDG_CHOICES + 1));
    uint8_t i = 0;
    while (i < k) {
        if (dst[i] == 0)
            return 1;
        i++;
    }
    return 0;
}

static uint64_t direct_ends(const zdg_graph *graph)
{
    uint64_t mask = 0;
    uint16_t i = 0;
    while (i < graph->count) {
        if (edge_to_end(&graph->nodes[i]))
            mask |= zdg_bit(graph->nodes[i].id);
        i++;
    }
    return mask;
}

static int points_at_exit(const zdg_node *node, uint64_t exits)
{
    uint16_t dst[ZDG_CHOICES + 1];
    uint8_t k = node_edges(node, dst, (uint8_t)(ZDG_CHOICES + 1));
    uint8_t i = 0;
    while (i < k) {
        uint64_t bit = zdg_bit(dst[i]);
        if (bit != 0 && (exits & bit) != 0)
            return 1;
        i++;
    }
    return 0;
}

static uint64_t grow_exits(const zdg_graph *graph, uint64_t exits)
{
    uint64_t add = 0;
    uint16_t i = 0;
    while (i < graph->count) {
        uint64_t bit = zdg_bit(graph->nodes[i].id);
        if (bit != 0 && (exits & bit) == 0 && points_at_exit(&graph->nodes[i], exits))
            add |= bit;
        i++;
    }
    return add;
}

static uint64_t exit_mask(const zdg_graph *graph)
{
    uint64_t exits = direct_ends(graph);
    uint16_t guard = 0;
    while (guard < graph->count) {
        uint64_t add = grow_exits(graph, exits);
        if (add == 0)
            break;
        exits |= add;
        guard++;
    }
    return exits;
}

static int note_mask(uint64_t mask, uint8_t code, zdg_issue *out, uint32_t cap,
                     uint32_t *n)
{
    uint16_t id = 1;
    while (id <= ZDG_ID_MAX) {
        if ((mask & zdg_bit(id)) != 0) {
            int rc = push_issue(out, cap, n, code, id, 0);
            if (rc != ZDG_OK)
                return rc;
        }
        id++;
    }
    return ZDG_OK;
}

static int note_start(const zdg_graph *graph, uint64_t ids, zdg_issue *out,
                      uint32_t cap, uint32_t *n)
{
    uint64_t bit = zdg_bit(graph->start_id);
    if (bit != 0 && (ids & bit) != 0)
        return ZDG_OK;
    return push_issue(out, cap, n, ZDG_ISSUE_DANGLING, 0, graph->start_id);
}

static int copy_issues(const zdg_issue *src, uint32_t n, zdg_issue *out,
                       uint32_t cap, uint32_t *count)
{
    if (n > cap)
        return ZDG_ERR_FULL;
    uint32_t i = 0;
    while (i < n) {
        out[i] = src[i];
        i++;
    }
    *count = n;
    return ZDG_OK;
}

static int gather(const zdg_graph *graph, zdg_issue *local, uint32_t *n)
{
    uint64_t ids = 0;
    int rc = collect_ids(graph, &ids, local, ZDG_ISSUE_LOCAL, n);
    if (rc != ZDG_OK)
        return rc;
    rc = note_start(graph, ids, local, ZDG_ISSUE_LOCAL, n);
    if (rc != ZDG_OK)
        return rc;
    rc = note_dangling(graph, ids, local, ZDG_ISSUE_LOCAL, n);
    if (rc != ZDG_OK)
        return rc;
    uint64_t reach = reachable(graph, ids, graph->start_id);
    uint64_t exits = exit_mask(graph);
    rc = note_mask(ids & ~reach, ZDG_ISSUE_ORPHAN, local, ZDG_ISSUE_LOCAL, n);
    if (rc != ZDG_OK)
        return rc;
    return note_mask(reach & ~exits, ZDG_ISSUE_DEAD, local, ZDG_ISSUE_LOCAL, n);
}

int zdg_validate(const zdg_graph *graph, zdg_issue *out, uint32_t cap,
                 uint32_t *count)
{
    if (!count)
        return ZDG_ERR_NULL;
    size_t bytes = (size_t)cap * sizeof *out;
    if (zdg_graph_alias(graph, count, sizeof *count) ||
        zdg_overlap(count, sizeof *count, out, bytes))
        return ZDG_ERR_ALIAS;
    *count = 0;
    int rc = zdg_graph_span(graph);
    if (rc != ZDG_OK)
        return rc;
    if (cap > 0 && !out)
        return ZDG_ERR_NULL;
    if (zdg_graph_alias(graph, out, bytes))
        return ZDG_ERR_ALIAS;
    if (!zdg_limits_ok(graph))
        return ZDG_ERR_RANGE;
    zdg_issue local[ZDG_ISSUE_LOCAL];
    uint32_t n = 0;
    rc = gather(graph, local, &n);
    if (rc != ZDG_OK)
        return rc;
    return copy_issues(local, n, out, cap, count);
}

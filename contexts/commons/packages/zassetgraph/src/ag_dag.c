/*
 * Bounded content-addressed asset dependency DAG in caller-owned storage:
 * fail-closed insertion (range, duplicates, self-loops, capacity, cycles)
 * and the canonical cook order.
 */
#include "zag_internal.h"

#include <string.h>

size_t zag_work_bytes(uint32_t max_nodes) {
    size_t bits = ((size_t)max_nodes + 7u) / 8u;
    return ((bits + 3u) & ~(size_t)3u) + 2u * sizeof(uint32_t) * (size_t)max_nodes;
}

uint32_t zag_cap_u32(size_t cap) {
    return (cap > (size_t)ZAG_NIL) ? (uint32_t)ZAG_NIL : (uint32_t)cap;
}

zag_status zag_live(const zag_dag *dag) {
    if (dag == NULL) return ZAG_ERR_ARG;
    return (dag->state == ZAG_LIVE) ? ZAG_OK : ZAG_ERR_STATE;
}

int zag_aligned(const void *p, size_t align) {
    return ((uintptr_t)p & (align - 1u)) == 0u;
}

static int overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes) {
    uintptr_t pa = (uintptr_t)a;
    uintptr_t pb = (uintptr_t)b;
    return a_bytes != 0 && b_bytes != 0 && pa < pb + b_bytes && pb < pa + a_bytes;
}

zag_status zag_spans_disjoint(uint32_t n, const zag_span *s) {
    for (uint32_t i = 0; i < n; i++) {
        if (s[i].bytes > UINTPTR_MAX - (uintptr_t)s[i].ptr) return ZAG_ERR_ARG;
    }
    for (uint32_t i = 0; i < n; i++) {
        for (uint32_t j = i + 1u; j < n; j++)
            if (overlap(s[i].ptr, s[i].bytes, s[j].ptr, s[j].bytes)) return ZAG_ERR_ARG;
    }
    return ZAG_OK;
}

/* The DAG's three storage spans plus up to four caller spans must not overlap. */
zag_status zag_dag_alias_ok(const zag_dag *dag, const zag_span *extra, uint32_t n_extra) {
    zag_status st = zag_live(dag);
    if (st != ZAG_OK) return st;
    if (!zag_span_fits(dag->max_nodes, sizeof *dag->nodes) ||
        !zag_span_fits(dag->max_arcs, sizeof *dag->arcs)) return ZAG_ERR_ARG;
    zag_span s[7] = {
        { dag->nodes, sizeof *dag->nodes * (size_t)dag->max_nodes },
        { dag->arcs, sizeof *dag->arcs * (size_t)dag->max_arcs },
        { dag->work, dag->work_bytes },
    };
    for (uint32_t i = 0; i < n_extra; i++) s[3u + i] = extra[i];
    return zag_spans_disjoint(3u + n_extra, s);
}

static int storage_rejected(const void *dag, const zag_node *nodes, uint32_t max_nodes,
                            const zag_arc *arcs, uint32_t max_arcs,
                            const void *work, size_t work_bytes) {
    if (!zag_span_fits(max_nodes, sizeof *nodes) || !zag_span_fits(max_arcs, sizeof *arcs)) return 1;
    zag_span s[4] = {
        { dag, sizeof(zag_dag) },
        { nodes, sizeof *nodes * (size_t)max_nodes },
        { arcs, sizeof *arcs * (size_t)max_arcs },
        { work, work_bytes },
    };
    if (!zag_aligned(nodes, _Alignof(zag_node)) || !zag_aligned(arcs, _Alignof(zag_arc)) ||
        !zag_aligned(work, _Alignof(uint32_t)))
        return 1;
    if (work_bytes < zag_work_bytes(max_nodes)) return 1;
    return zag_spans_disjoint(4, s) != ZAG_OK;
}

zag_status zag_dag_init(zag_dag *dag, zag_node *nodes, uint32_t max_nodes,
                        zag_arc *arcs, uint32_t max_arcs,
                        void *work, size_t work_bytes) {
    if (dag == NULL || nodes == NULL || arcs == NULL || work == NULL) return ZAG_ERR_ARG;
    if (max_nodes == 0u || max_arcs == 0u || max_arcs >= (uint32_t)ZAG_NIL) return ZAG_ERR_ARG;
    if (storage_rejected(dag, nodes, max_nodes, arcs, max_arcs, work, work_bytes)) return ZAG_ERR_ARG;
    memset(nodes, 0, sizeof *nodes * (size_t)max_nodes);
    memset(arcs, 0, sizeof *arcs * (size_t)max_arcs);
    for (uint32_t i = 0; i < max_nodes; i++) {
        nodes[i].first_out = ZAG_NIL;
        nodes[i].first_in = ZAG_NIL;
    }
    *dag = (zag_dag){
        .nodes = nodes, .arcs = arcs, .work = work, .work_bytes = work_bytes,
        .max_nodes = max_nodes, .max_arcs = max_arcs, .state = ZAG_LIVE,
    };
    return ZAG_OK;
}

zag_status zag_add_node(zag_dag *dag, const zag_asset *asset) {
    zag_span extra[1] = { { asset, sizeof *asset } };
    zag_status st = zag_dag_alias_ok(dag, extra, 1);
    if (st != ZAG_OK) return st;
    if (asset == NULL || asset->kind >= ZAG_KIND_COUNT) return ZAG_ERR_ARG;
    if (asset->asset_id >= dag->max_nodes) return ZAG_ERR_RANGE;
    zag_node *n = &dag->nodes[asset->asset_id];
    if (n->present) return ZAG_ERR_DUPLICATE;
    n->asset = *asset;
    n->present = 1;
    dag->node_count++;
    return ZAG_OK;
}

/* Out-lists are sorted by child, so the scan can stop early. */
static uint32_t arc_find(const zag_dag *dag, uint32_t parent, uint32_t child) {
    for (uint32_t a = dag->nodes[parent].first_out; a != ZAG_NIL; a = dag->arcs[a].next_out) {
        uint32_t c = dag->arcs[a].child;
        if (c == child) return a;
        if (c > child) break;
    }
    return ZAG_NIL;
}

/* Links a new arc keeping the parent's out-list and the child's in-list sorted,
 * which makes the stored graph independent of the insertion order. */
static void link_arc(zag_dag *dag, uint32_t parent, uint32_t child) {
    uint32_t a = dag->arc_count;
    zag_arc *arc = &dag->arcs[a];
    uint32_t *link = &dag->nodes[parent].first_out;
    while (*link != ZAG_NIL && dag->arcs[*link].child < child) link = &dag->arcs[*link].next_out;
    arc->parent = parent;
    arc->child = child;
    arc->next_out = *link;
    *link = a;
    link = &dag->nodes[child].first_in;
    while (*link != ZAG_NIL && dag->arcs[*link].parent < parent) link = &dag->arcs[*link].next_in;
    arc->next_in = *link;
    *link = a;
    dag->nodes[parent].out_degree++;
    dag->nodes[child].in_degree++;
    dag->arc_count = a + 1u;
}

/* A parent -> child arc cycles exactly when the parent is reachable from the child. */
static int would_cycle(const zag_dag *dag, uint32_t parent, uint32_t child) {
    zag_work w;
    zag_work_view(dag, &w);
    zag_reach_out(dag, &w, &child, 1);
    return zag_bit_test(w.mark, parent);
}

zag_status zag_add_edge(zag_dag *dag, uint32_t parent, uint32_t child) {
    zag_status st = zag_live(dag);
    if (st != ZAG_OK) return st;
    if (parent >= dag->max_nodes || child >= dag->max_nodes) return ZAG_ERR_RANGE;
    if (parent == child) return ZAG_ERR_SELF_LOOP;
    if (!dag->nodes[parent].present || !dag->nodes[child].present) return ZAG_ERR_NOT_FOUND;
    if (arc_find(dag, parent, child) != ZAG_NIL) return ZAG_ERR_DUPLICATE;
    if (dag->arc_count >= dag->max_arcs) return ZAG_ERR_FULL;
    if (would_cycle(dag, parent, child)) return ZAG_ERR_CYCLE;
    link_arc(dag, parent, child);
    return ZAG_OK;
}

zag_status zag_find_node(const zag_dag *dag, uint32_t asset_id, zag_asset *out) {
    zag_span extra[1] = { { out, sizeof *out } };
    zag_status st = zag_dag_alias_ok(dag, extra, 1);
    if (st != ZAG_OK) return st;
    if (out == NULL) return ZAG_ERR_ARG;
    if (asset_id >= dag->max_nodes) return ZAG_ERR_RANGE;
    if (!dag->nodes[asset_id].present) return ZAG_ERR_NOT_FOUND;
    *out = dag->nodes[asset_id].asset;
    return ZAG_OK;
}

zag_status zag_topo_sort(const zag_dag *dag, uint32_t *order_out, size_t cap, uint32_t *count_out) {
    if (order_out == NULL || cap == 0 || count_out == NULL) return ZAG_ERR_ARG;
    *count_out = 0;
    if (!zag_span_fits(cap, sizeof *order_out)) return ZAG_ERR_ARG;
    zag_span extra[2] = {
        { order_out, cap * sizeof *order_out },
        { count_out, sizeof *count_out },
    };
    zag_status st = zag_dag_alias_ok(dag, extra, 2);
    if (st != ZAG_OK) return st;
    if (cap < dag->node_count) return ZAG_ERR_FULL;
    zag_work w;
    zag_work_view(dag, &w);
    return zag_peel_order(dag, &w, 0, order_out, zag_cap_u32(cap), count_out);
}

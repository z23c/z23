/*
 * Incremental dirty propagation: a bounded breadth-first sweep over reverse
 * dependents followed by the canonical in-degree peeling order restricted to
 * the dirty set. All traversal state lives in the caller's work area.
 */
#include "zag_internal.h"

#include <string.h>

static void bit_set(uint8_t *bits, uint32_t i) {
    bits[i >> 3] |= (uint8_t)(1u << (i & 7u));
}

int zag_bit_test(const uint8_t *bits, uint32_t i) {
    return (bits[i >> 3] >> (i & 7u)) & 1u;
}

void zag_work_view(const zag_dag *dag, zag_work *w) {
    size_t bits = (((size_t)dag->max_nodes + 7u) / 8u + 3u) & ~(size_t)3u;
    w->mark = dag->work;
    w->count = (uint32_t *)(void *)(dag->work + bits);
    w->stage = w->count + dag->max_nodes;
    w->mark_bytes = (uint32_t)bits;
}

static void mark_push(zag_work *w, uint32_t *tail, uint32_t v) {
    if (zag_bit_test(w->mark, v)) return;
    bit_set(w->mark, v);
    w->stage[(*tail)++] = v;
}

/* Marks every node reachable from the starts through out-arcs (dependents),
 * starts included. Returns the number of marked nodes. */
uint32_t zag_reach_out(const zag_dag *dag, zag_work *w, const uint32_t *start, size_t n_start) {
    memset(w->mark, 0, w->mark_bytes);
    uint32_t head = 0, tail = 0;
    for (size_t i = 0; i < n_start; i++) mark_push(w, &tail, start[i]);
    while (head < tail) {
        uint32_t u = w->stage[head++];
        for (uint32_t a = dag->nodes[u].first_out; a != ZAG_NIL; a = dag->arcs[a].next_out)
            mark_push(w, &tail, dag->arcs[a].child);
    }
    return tail;
}

/* Binary min-heap on asset ids: extraction is always the smallest id, so the
 * tie-break is deterministic whatever the push order. */
static void heap_push(uint32_t *heap, uint32_t *size, uint32_t v) {
    uint32_t i = (*size)++;
    while (i > 0) {
        uint32_t parent = (i - 1u) / 2u;
        if (heap[parent] <= v) break;
        heap[i] = heap[parent];
        i = parent;
    }
    heap[i] = v;
}

static uint32_t heap_pop(uint32_t *heap, uint32_t *size) {
    uint32_t top = heap[0];
    uint32_t n = --(*size);
    uint32_t v = heap[n];
    uint32_t i = 0;
    for (;;) {
        uint32_t left = 2u * i + 1u;
        if (left >= n) break;
        uint32_t right = left + 1u;
        uint32_t best = (right < n && heap[right] < heap[left]) ? right : left;
        if (heap[best] >= v) break;
        heap[i] = heap[best];
        i = best;
    }
    if (n > 0) heap[i] = v;
    return top;
}

static int selected(const zag_dag *dag, const zag_work *w, uint32_t i, int marked_only) {
    return dag->nodes[i].present && (!marked_only || zag_bit_test(w->mark, i));
}

static uint32_t in_deg_within(const zag_dag *dag, const zag_work *w, uint32_t i, int marked_only) {
    uint32_t deg = 0;
    for (uint32_t a = dag->nodes[i].first_in; a != ZAG_NIL; a = dag->arcs[a].next_in)
        if (!marked_only || zag_bit_test(w->mark, dag->arcs[a].parent)) deg++;
    return deg;
}

static void peel_release(const zag_dag *dag, const zag_work *w, uint32_t u, int marked_only,
                         uint32_t *heap_size) {
    for (uint32_t a = dag->nodes[u].first_out; a != ZAG_NIL; a = dag->arcs[a].next_out) {
        uint32_t v = dag->arcs[a].child;
        if (selected(dag, w, v, marked_only) && --w->count[v] == 0)
            heap_push(w->stage, heap_size, v);
    }
}

/* Repeatedly peels the smallest-id node whose in-arcs (from selected nodes)
 * are all peeled. marked_only restricts the order to the marked nodes. */
zag_status zag_peel_order(const zag_dag *dag, const zag_work *w, int marked_only,
                    uint32_t *order, uint32_t cap, uint32_t *count_out) {
    uint32_t heap_size = 0, n = 0, total = 0;
    for (uint32_t i = 0; i < dag->max_nodes; i++) {
        if (!selected(dag, w, i, marked_only)) continue;
        total++;
        w->count[i] = in_deg_within(dag, w, i, marked_only);
        if (w->count[i] == 0) heap_push(w->stage, &heap_size, i);
    }
    while (heap_size > 0 && n < cap) {
        uint32_t u = heap_pop(w->stage, &heap_size);
        order[n++] = u;
        peel_release(dag, w, u, marked_only, &heap_size);
    }
    if (n == total) {
        *count_out = n;
        return ZAG_OK;
    }
    *count_out = 0;
    return (n < cap) ? ZAG_ERR_CYCLE : ZAG_ERR_FULL;
}

static zag_status changed_ok(const zag_dag *dag, const uint32_t *changed, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (changed[i] >= dag->max_nodes) return ZAG_ERR_RANGE;
        if (!dag->nodes[changed[i]].present) return ZAG_ERR_NOT_FOUND;
    }
    return ZAG_OK;
}

zag_status zag_dirty_recook(const zag_dag *dag, const uint32_t *changed, size_t changed_count,
                            uint32_t *order_out, size_t cap, uint32_t *count_out) {
    if (order_out == NULL || cap == 0 || count_out == NULL) return ZAG_ERR_ARG;
    if (changed == NULL && changed_count != 0) return ZAG_ERR_ARG;
    *count_out = 0;
    if (!zag_span_fits(cap, sizeof *order_out) ||
        !zag_span_fits(changed_count, sizeof *changed)) return ZAG_ERR_ARG;
    zag_span extra[3] = {
        { order_out, cap * sizeof *order_out },
        { changed, changed_count * sizeof *changed },
        { count_out, sizeof *count_out },
    };
    zag_status st = zag_dag_alias_ok(dag, extra, 3);
    if (st != ZAG_OK) return st;
    st = changed_ok(dag, changed, changed_count);
    if (st != ZAG_OK) return st;
    zag_work w;
    zag_work_view(dag, &w);
    uint32_t dirty = zag_reach_out(dag, &w, changed, changed_count);
    if ((size_t)dirty > cap) return ZAG_ERR_FULL;
    return zag_peel_order(dag, &w, 1, order_out, zag_cap_u32(cap), count_out);
}

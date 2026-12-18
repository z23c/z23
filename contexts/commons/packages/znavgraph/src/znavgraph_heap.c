/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: indexed binary min-heap over node identifiers. Entries leave in
 * ascending f and, on equal f, in ascending node identifier, so the same
 * graph always expands the same nodes in the same order. */
#include "znavgraph_internal.h"

/* True when a must leave the heap before b. */
static bool zng_before(const struct znavgraph_search_node *nodes, uint32_t a,
                       uint32_t b)
{
    if (nodes[a].f != nodes[b].f)
        return nodes[a].f < nodes[b].f;
    return a < b;
}

static void zng_heap_swap(struct znavgraph_workspace *work, uint32_t i,
                          uint32_t j)
{
    uint32_t tmp = work->heap[i];
    work->heap[i] = work->heap[j];
    work->heap[j] = tmp;
    work->nodes[work->heap[i]].heap_index = i;
    work->nodes[work->heap[j]].heap_index = j;
}

static void zng_heap_sift_up(struct znavgraph_workspace *work, uint32_t i)
{
    while (i > 0) {
        uint32_t parent = (i - 1) / 2;
        if (!zng_before(work->nodes, work->heap[i], work->heap[parent]))
            return;
        zng_heap_swap(work, i, parent);
        i = parent;
    }
}

static uint32_t zng_heap_child(struct znavgraph_workspace *work, uint32_t i)
{
    size_t left = 2 * (size_t)i + 1;
    size_t right = left + 1;
    if (right < work->heap_size
        && zng_before(work->nodes, work->heap[right], work->heap[left]))
        return (uint32_t)right;
    return (uint32_t)left;
}

static void zng_heap_sift_down(struct znavgraph_workspace *work, uint32_t i)
{
    while (2 * (size_t)i + 1 < work->heap_size) {
        uint32_t child = zng_heap_child(work, i);
        if (!zng_before(work->nodes, work->heap[child], work->heap[i]))
            return;
        zng_heap_swap(work, i, child);
        i = child;
    }
}

void zng_heap_push(struct znavgraph_workspace *work, uint32_t node)
{
    work->nodes[node].state = ZNG_OPEN;
    work->nodes[node].heap_index = (uint32_t)work->heap_size;
    work->heap[work->heap_size] = node;
    work->heap_size++;
    zng_heap_sift_up(work, (uint32_t)(work->heap_size - 1));
}

uint32_t zng_heap_pop(struct znavgraph_workspace *work)
{
    uint32_t top = work->heap[0];
    work->heap_size--;
    if (work->heap_size > 0) {
        work->heap[0] = work->heap[work->heap_size];
        work->nodes[work->heap[0]].heap_index = 0;
        zng_heap_sift_down(work, 0);
    }
    work->nodes[top].heap_index = ZNAVGRAPH_NONE;
    return top;
}

void zng_heap_decrease(struct znavgraph_workspace *work, uint32_t node)
{
    zng_heap_sift_up(work, work->nodes[node].heap_index);
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* purpose: declarations shared by the znavgraph translation units. Nothing
 * here is installed; the public header is the only interface. */
#ifndef ZNAVGRAPH_INTERNAL_H
#define ZNAVGRAPH_INTERNAL_H

#include "znavgraph/znavgraph.h"

enum { ZNG_UNSEEN = 0, ZNG_OPEN = 1, ZNG_CLOSED = 2 };

/* A byte range owned by the caller; a NULL base spans nothing. */
struct zng_span {
    const void *base;
    size_t bytes;
};

/* count * size without wrap; saturates at SIZE_MAX. size is never zero. */
size_t zng_bytes(size_t count, size_t size);
/* True when two non-empty ranges share at least one byte. */
bool zng_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
/* True when any two of the ranges alias each other. */
bool zng_spans_alias(const struct zng_span *spans, size_t count);
/* True when the range base..base+bytes overlaps one of the ranges. */
bool zng_span_hits(const struct zng_span *spans, size_t count, const void *base,
                   size_t bytes);
/* An edge that a search may traverse: unblocked, not a self-loop, and
 * ending at traversable nodes. */
bool zng_edge_usable(const struct znavgraph_graph *graph, size_t edge);

/* INVALID for malformed or aliasing storage, NO_SPACE for a workspace that
 * is smaller than the graph, OK otherwise. */
enum znavgraph_status zng_check_work(const struct znavgraph_graph *graph,
                                     const struct znavgraph_workspace *work);
/* Per-node state to unseen, parent and heap slot to none, heap empty. */
void zng_reset_nodes(struct znavgraph_workspace *work, size_t node_count);
/* Groups usable edge indices by source node into adjacency, in edge order,
 * and records each node's slice in first_edge and edge_count. */
void zng_build_adjacency(const struct znavgraph_graph *graph,
                         struct znavgraph_workspace *work);

/* Indexed binary min-heap keyed by f, then node identifier. */
void zng_heap_push(struct znavgraph_workspace *work, uint32_t node);
uint32_t zng_heap_pop(struct znavgraph_workspace *work);
void zng_heap_decrease(struct znavgraph_workspace *work, uint32_t node);

/* True when some node of region_to is reachable from the traversable nodes
 * of region_from over usable portal edges. Requires a built adjacency index
 * and a reset workspace; leaves the heap empty and parents as scratch. */
bool zng_portals_connect(const struct znavgraph_graph *graph,
                         struct znavgraph_workspace *work,
                         uint32_t region_from, uint32_t region_to);

#endif

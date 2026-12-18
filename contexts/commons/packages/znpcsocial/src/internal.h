/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNPCSOCIAL_INTERNAL_H
#define ZNPCSOCIAL_INTERNAL_H

#include "znpcsocial/znpcsocial.h"

bool znsoc__alias(const void *a, size_t a_size, const void *b, size_t b_size);
bool znsoc__edge_valid(const znsoc_edge *edge);
bool znsoc__gossip_valid(const znsoc_gossip *gossip);
bool znsoc__graph_valid(const znsoc_graph *graph);
znsoc_edge *znsoc__find(znsoc_graph *graph, uint64_t from_id, uint64_t to_id);
const znsoc_edge *znsoc__find_const(const znsoc_graph *graph, uint64_t from_id,
                                    uint64_t to_id);
void znsoc__normalize_bond(znsoc_edge *edge);
double znsoc__clamp(double value, double low, double high);

#endif

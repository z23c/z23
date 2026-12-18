/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDIALOGUE_UTIL_H
#define ZDIALOGUE_UTIL_H

#include "zdialogue/zdialogue.h"

uint64_t zdg_bit(uint16_t id);
const zdg_node *zdg_find(const zdg_graph *graph, uint16_t id);
int zdg_overlap(const void *a, size_t a_n, const void *b, size_t b_n);
int zdg_graph_span(const zdg_graph *graph);
int zdg_graph_alias(const zdg_graph *graph, const void *ptr, size_t bytes);
int zdg_state_alias(const zdg_state *st, const zdg_graph *graph);
int zdg_choice_reason(const zdg_state *st, const zdg_choice *choice);
int zdg_limits_ok(const zdg_graph *graph);
int zdg_apply_list(zdg_state *st, const zdg_effect *effect, uint8_t count);

#endif

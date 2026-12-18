/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFG_INTERNAL_H
#define ZFG_INTERNAL_H

#include "zframegraph/zframegraph.h"
#include <stdbool.h>
#include <string.h>

#define ZFG_LIVE 0x5A464731u

typedef struct {
    uint64_t offset;
    uint32_t current_layout, current_access, current_queue, current_pass;
    uint32_t final_layout, final_access, final_queue, final_pass;
    uint32_t first, last, slot, alias_from;
    uint8_t used, seen;
} zfg_work_resource;

typedef struct {
    uint64_t offset, size;
    uint32_t last_resource;
} zfg_slot;

typedef struct {
    uint32_t *live, *indegree, *position;
    zfg_work_resource *resources;
    zfg_slot *slots;
    uint32_t slot_count;
} zfg_work;

zfg_status zfg_graph_live(const zfg_graph *graph);
bool zfg_write_type(uint32_t type);
zfg_status zfg_usage_valid(const zfg_usage *usage);
uint32_t zfg_dependency_find(const zfg_graph *graph, uint32_t before, uint32_t after);
bool zfg_reaches(const zfg_graph *graph, uint32_t from, uint32_t to);
void zfg_dependency_append(zfg_graph *graph, uint32_t before, uint32_t after);
const zfg_usage *zfg_usage_find(const zfg_graph *graph, uint32_t pass_id,
                                uint32_t resource_id);
bool zfg_input_disjoint(const zfg_graph *graph, const void *input, size_t bytes);
bool zfg_plan_disjoint(const zfg_graph *graph, const zfg_workspace *workspace,
                       const zfg_plan *plan);

bool zfg_size_product(size_t a, size_t b, size_t *out);
bool zfg_align_up(uint64_t value, uint64_t alignment, uint64_t *out);
bool zfg_ranges_overlap(uint64_t a, uint64_t a_size, uint64_t b, uint64_t b_size);
void zfg_plan_clear(zfg_plan *plan);
bool zfg_work_view(const zfg_graph *graph, const zfg_workspace *workspace,
                   zfg_work *work);

zfg_status zfg_cull(const zfg_graph *graph, zfg_work *work);
zfg_status zfg_schedule(const zfg_graph *graph, zfg_work *work, zfg_plan *plan);
zfg_status zfg_lifetimes(const zfg_graph *graph, zfg_work *work, const zfg_plan *plan);
zfg_status zfg_allocate(const zfg_graph *graph, zfg_work *work, zfg_plan *plan);
zfg_status zfg_synchronize(const zfg_graph *graph, zfg_work *work, zfg_plan *plan);
uint64_t zfg_plan_digest(const zfg_plan *plan);

#endif

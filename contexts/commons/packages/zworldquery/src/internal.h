/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDQUERY_INTERNAL_H
#define ZWORLDQUERY_INTERNAL_H

#include "zworldquery/zworldquery.h"

#define ZWQ_NIL UINT32_MAX
#define ZWQ_MAGIC UINT32_C(0x5a575131)

static inline bool zwq_same_coord(zcell_coord a, zcell_coord b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static inline bool zwq_strict_box(struct zcol_aabb b)
{
    return b.min.x < b.max.x && b.min.y < b.max.y && b.min.z < b.max.z;
}

bool zwq_ready(const zwq_index *index);
bool zwq_external(const zwq_index *index, const void *ptr, size_t bytes);
bool zwq_disjoint(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zwq_output_ok(const zwq_index *index, const void *out, size_t capacity,
                   size_t element_size, const size_t *out_count);

bool zwq_aabb_valid(struct zcol_aabb box);
bool zwq_overlap(struct zcol_aabb a, struct zcol_aabb b);
bool zwq_sphere_overlap(struct zcol_sphere sphere, struct zcol_aabb box);
bool zwq_matches(const struct zwq_entity *entity, struct zwq_filter filter);
double zwq_distance2(struct zcol_aabb box, double x, double y, double z);

zcell_config zwq_grid_config(const zwq_index *index);
enum zcontract_err zwq_coord_point(const zwq_index *index, double x, double y,
                                   double z, zcell_coord *out);
enum zcontract_err zwq_range6(const zwq_index *index, const double min[3],
                              const double max[3], zcell_coord *cell_min,
                              zcell_coord *cell_max, uint64_t *cell_count);
enum zcontract_err zwq_range(const zwq_index *index, struct zcol_aabb box,
                             zcell_coord *cell_min, zcell_coord *cell_max,
                             uint64_t *cell_count);
uint32_t zwq_cell_hash(const zwq_index *index, zcell_coord cell);

void zwq_hit_offer(struct zwq_hit *out, size_t capacity, size_t *count,
                   struct zwq_hit hit);
void zwq_ray_offer(struct zwq_ray_hit *out, size_t capacity, size_t *count,
                   struct zwq_ray_hit hit);
uint64_t zwq_begin_query(zwq_index *index);

uint32_t zwq_find_entity(const zwq_index *index, zcontract_handle handle);
void zwq_handle_attach(zwq_index *index, uint32_t entity);
void zwq_handle_detach(zwq_index *index, uint32_t entity);
void zwq_component_attach(zwq_index *index, uint32_t entity, uint64_t mask);
void zwq_component_detach(zwq_index *index, uint32_t entity, uint64_t mask);
void zwq_links_attach(zwq_index *index, uint32_t entity);
void zwq_links_detach(zwq_index *index, uint32_t entity);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIGRID_INTERNAL_H
#define ZIGRID_INTERNAL_H

#include "zinstancegrid/zinstancegrid.h"

static inline uint32_t zi_base(const zigrid *g, uint32_t page)
{
    return page * g->storage.page_size;
}

static inline uint32_t zi_slots(const zigrid *g)
{
    return g->storage.page_count * g->storage.page_size;
}

static inline unsigned zi_key_count(const zigrid *g)
{
    return g->storage.meshes * g->storage.materials * ZIGRID_LODS;
}

static inline bool zi_array_fits(uint64_t count, size_t width)
{
    return count <= SIZE_MAX / width;
}

enum zcontract_err zi_prepare(const zigrid *g, const zigrid_instance *instance,
                              zigrid_entry *entry, zcell_coord *coord);
void zi_expand(struct zcol_aabb *a, struct zcol_aabb b);
bool zi_touches(struct zcol_aabb a, struct zcol_aabb b);
void zi_repair(zigrid *g, uint32_t page);
void zi_append(zigrid *g, uint32_t page, zigrid_entry entry, uint32_t slot);
uint32_t zi_take_slot(zigrid *g);
void zi_release_slot(zigrid *g, uint32_t slot);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZENTITYLIFE_INTERNAL_H
#define ZENTITYLIFE_INTERNAL_H

#include "zentitylife/zentitylife.h"

#define ZEL_MAGIC UINT32_C(0x5a454c31)
#define ZEL_NONE UINT32_MAX

bool zel_ready(const zel_world *world);
enum zcontract_err zel_resolve(const zel_world *world,
                               zcontract_handle handle, uint32_t *out);
uint32_t zel_cell_find(const zel_world *world, zcell_coord coord);
enum zcontract_err zel_cell_acquire(zel_world *world, zcell_coord coord,
                                    uint32_t *out);
void zel_cell_release(zel_world *world, uint32_t index);
void zel_link(zel_world *world, uint32_t index, uint32_t parent);
void zel_unlink(zel_world *world, uint32_t index);
uint32_t zel_next_subtree(const zel_world *world, uint32_t root,
                          uint32_t current, bool include_children);
void zel_emit(zel_world *world, zel_event_type type,
              const zel_entity *entity, zcell_coord from, zel_state_t state);
bool zel_coord_equal(zcell_coord a, zcell_coord b);

#endif

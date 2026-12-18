/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDEDIT_INTERNAL_H
#define ZWORLDEDIT_INTERNAL_H

#include "zworldedit/zworldedit.h"

bool zwe_runtime_ok(const zwe_world *world);
bool zwe_output_ok(const zwe_world *world, const void *output, size_t bytes);
uint32_t zwe_resolve(const zwe_entity *table, uint32_t cap, zwe_handle handle);
zwe_handle zwe_handle_at(const zwe_entity *table, uint32_t slot);
bool zwe_same_state(const zwe_entity *a, const zwe_entity *b);
uint64_t zwe_table_digest(const zwe_entity *table, uint32_t cap);
uint32_t zwe_mod_add(uint32_t value, uint32_t offset, uint32_t cap);
zwe_status zwe_journal_append(zwe_world *world);

#endif

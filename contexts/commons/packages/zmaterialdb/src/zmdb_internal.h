/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZMDB_INTERNAL_H
#define ZMDB_INTERNAL_H

#include "zmaterialdb/zmaterialdb.h"

/* Engineering catalog, shared between the src/eng_*.c units. */
extern const zmdb_material zmdb_internal_builtins[ZMDB_BUILTIN_COUNT];
bool zmdb_internal_text_ok(const char *text, size_t capacity);
bool zmdb_internal_material_valid(const zmdb_material *material);

/* Asset registry helpers. Slot lookups return NULL for any stale, dead,
 * null or out-of-range handle. */
bool zmdb_internal_db_ok(const zmdb_db *db);
zmdb_material_slot *zmdb_internal_material_slot(const zmdb_db *db,
                                                zmdb_handle handle);
zmdb_texture_slot *zmdb_internal_texture_slot(const zmdb_db *db,
                                              zmdb_handle handle);
zmdb_status zmdb_internal_asset_check(const zmdb_db *db,
                                      const zmdb_asset *asset);
zmdb_status zmdb_internal_texture_check(const zmdb_texture_desc *desc);
uint64_t zmdb_internal_texture_bytes(const zmdb_texture_desc *desc);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_INTERNAL_H
#define ZCP_INTERNAL_H

#include "zcellpatch/zcellpatch.h"

#define ZCP_LIVE UINT32_C(0x5a435031)
#define ZCP_KNOWN_FLAGS (ZCP_HAS_TRANSFORM | ZCP_HAS_STRUCTURE | \
                         ZCP_HAS_PROPERTY | ZCP_HAS_ASSET | ZCP_IS_SPAWN | \
                         ZCP_ANCHORED_TOMBSTONE)

bool zcp_coord_valid(zcell_coord coord);
bool zcp_coord_equal(zcell_coord a, zcell_coord b);
bool zcp_base_valid(const zcp_base_cell *base);
bool zcp_overlay_ready(const zcp_overlay *overlay);
bool zcp_overlay_valid(const zcp_overlay *overlay);
size_t zcp_patch_position(const zcp_overlay *overlay, uint64_t entity_id,
                          bool *found);
size_t zcp_base_position(const zcp_base_cell *base, uint64_t entity_id,
                         bool *found);
bool zcp_patch_valid(const zcp_overlay *overlay, const zcp_patch *patch);
uint64_t zcp_patch_fingerprint(const zcp_patch *patch);
int zcp_patch_compare(const zcp_patch *a, const zcp_patch *b);
uint64_t zcp_hash_word(uint64_t hash, uint64_t value);
uint64_t zcp_hash_bytes(uint64_t hash, const uint8_t *bytes, size_t count);
uint64_t zcp_hash_patch(uint64_t hash, const zcp_patch *patch);
zcp_status zcp_from_crdt(zcrdt_status status);
zcp_status zcp_from_cell(int status);
zcp_status zcp_mark_dirty(zcp_overlay *overlay);
void zcp_clear_effects(zcp_effects *effects);
zcp_status zcp_dirty_with_effects(zcp_overlay *overlay, const uint32_t *subjects,
                                  size_t count, zcp_effects *effects);
void zcp_entity_from_patch(zcp_entity *out, const zcp_patch *patch);

size_t zcp_encode(const zcp_overlay *overlay, uint8_t *out, size_t capacity);
zcp_status zcp_decode(zcp_overlay *overlay, const uint8_t *bytes,
                      size_t length, uint64_t now_ms);
#endif

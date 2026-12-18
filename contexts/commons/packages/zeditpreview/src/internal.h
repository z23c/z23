/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITPREVIEW_INTERNAL_H
#define ZEDITPREVIEW_INTERNAL_H

#include "zeditpreview/zeditpreview.h"

#define ZEP_MAGIC UINT32_C(0x5a455031)

typedef struct {
    uintptr_t first;
    uintptr_t last;
} zep_range;

bool zep_range_make(const void *ptr, size_t bytes, zep_range *out);
bool zep_ranges_overlap(zep_range a, zep_range b);
bool zep_world_valid(const zwe_world *world);
bool zep_scene_valid(const struct zscene *scene);
bool zep_view_valid(zep_view view);
bool zep_active(const zep_session *session);
bool zep_session_range(const zep_session *session, const void *ptr,
                       size_t bytes);
bool zep_output_ok(const zep_session *session, const void *ptr, size_t bytes);
void zep_close(zep_session *session);

uint64_t zep_epoch(const zwe_world *world);
uint64_t zep_table_digest(const zwe_entity *table, uint32_t cap);
uint64_t zep_fold(uint64_t hash, uint64_t value, unsigned bytes);
uint64_t zep_fold_double(uint64_t hash, double value);

uint32_t zep_resolve(const zep_slot *slots, uint32_t cap, bool preview,
                     zwe_handle handle);
zwe_handle zep_handle_at(const zwe_entity *entity, uint32_t slot);
bool zep_same_state(const zwe_entity *a, const zwe_entity *b);
bool zep_same_entity(const zwe_entity *a, const zwe_entity *b);
enum zcontract_err zep_apply(zep_slot *slots, uint32_t cap,
                             const zwe_op *op, zwe_handle *created);
enum zcontract_err zep_rebuild(zep_session *session);
enum zcontract_err zep_world_status(zwe_status status);

bool zep_scene_changed(const zep_session *session);
void zep_scene_restore(zep_session *session);
enum zcontract_err zep_scene_preflight(zep_session *session,
                                       bool *structural,
                                       bool *nonstructural);
enum zcontract_err zep_scene_apply(zep_session *session, bool structural,
                                   bool nonstructural);
void zep_scene_publish_nodes(zep_session *session);

#endif

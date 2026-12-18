/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPE_INTERNAL_H
#define ZPE_INTERNAL_H

#include "zprefabedit/zprefabedit.h"

#define ZPE_NONE UINT32_MAX
#define ZPE_TEMPLATE_TAG 1u
#define ZPE_NODE_TAG 2u

const zpe_state *zpe_current(const zpe_editor *editor);
zpe_state *zpe_draft(zpe_editor *editor);
zpe_handle zpe_new_handle(zpe_editor *editor, uint32_t index, uint8_t tag);
uint32_t zpe_prefab_index(const zpe_state *state, zpe_handle handle);
uint32_t zpe_node_index(const zpe_state *state, zpe_handle handle);
bool zpe_name_valid(const char *name);
bool zpe_offset_valid(const double offset[3]);
bool zpe_position_key(uint32_t key);
bool zpe_field_get(const zpe_fields *fields, uint32_t key, double *value);
zpe_status zpe_field_set(zpe_fields *fields, uint32_t key, double value);
void zpe_field_clear(zpe_fields *fields, uint32_t key);

zpe_status zpe_graph(zpe_state *state, bool resolve);
zpe_status zpe_live_commit(zpe_editor *editor);
zpe_status zpe_world_status(zwe_status status);

#endif

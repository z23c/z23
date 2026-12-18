/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPREFABEDIT_H
#define ZPREFABEDIT_H

#include "zcontract/zcontract.h"
#include "zprefab/zprefab.h"
#include "zscene/zscene.h"
#include "zworldedit/zworldedit.h"

#define ZPE_MAX_PREFABS 32u
#define ZPE_MAX_CHILDREN 8u
#define ZPE_MAX_NODES 256u
#define ZPE_MAX_DEPTH ZPFB_MAX_DEPTH
#define ZPE_MAX_FIELDS ZPFB_COMPONENTS_MAX
#define ZPE_NAME_MAX 31u
#define ZPE_POSITION_X UINT32_C(0xfffffff1)
#define ZPE_POSITION_Y UINT32_C(0xfffffff2)
#define ZPE_POSITION_Z UINT32_C(0xfffffff3)

typedef zcontract_handle zpe_handle;
typedef enum zcontract_err zpe_status;

#define ZPE_CYCLE ZCONTRACT_DENIED
#define ZPE_DEPTH ZCONTRACT_OUT_OF_RANGE

/* Storage layouts are public for static allocation. Treat their contents as
 * private. Handles belong to one initialized editor, including its history.
 * Discard all of its handles before reinitializing its storage. */
typedef struct {
    uint32_t key;
    double value;
} zpe_field;

typedef struct {
    zpe_field items[ZPE_MAX_FIELDS];
    uint32_t count;
} zpe_fields;

typedef struct {
    uint32_t target;
    double offset[3];
} zpe_link;

typedef struct {
    zpe_handle handle;
    uint32_t parent;
    char name[ZPE_NAME_MAX + 1];
    zpe_fields local, effective;
    zpe_link children[ZPE_MAX_CHILDREN];
    uint32_t child_count;
} zpe_prefab;

typedef struct {
    zpe_handle handle, parent;
    zwe_handle entity;
    uint32_t prefab, link, depth;
    double offset[3];
    zpe_fields overrides;
} zpe_node;

typedef struct {
    zpe_prefab prefabs[ZPE_MAX_PREFABS];
    zpe_node nodes[ZPE_MAX_NODES];
    uint32_t node_order[ZPE_MAX_NODES];
    uint32_t prefab_count, node_count;
    bool world_step;
} zpe_state;

typedef struct {
    zwe_world *world;
    zpe_state *draft, *history;
    uint32_t history_cap, length, cursor, generation;
    bool active;
} zpe_editor;

typedef struct {
    zpe_handle occurrence;
    zscene_node_t node;
} zpe_scene_binding;

typedef struct {
    zscene scene;
    zpe_scene_binding bindings[ZPE_MAX_NODES];
} zpe_scene_view;

/* Supply disjoint storage and an initialized world. The editor exclusively
 * owns world writes and history while attached. Readers may use zwe_world_get.
 * World history must hold history_cap - 1 maximum-size transactions.
 * The oldest editor checkpoint is evicted when the buffer fills. */
zpe_status zpe_init(zpe_editor *editor, zwe_world *world, zpe_state *draft,
                    zpe_state *history, uint32_t history_cap);

/* Mutation calls edit a draft. Failed calls preserve that draft. A failed
 * commit closes the draft and preserves the published editor and live world.
 * Read APIs observe only the published state. */
zpe_status zpe_begin(zpe_editor *editor);
zpe_status zpe_commit(zpe_editor *editor);
zpe_status zpe_abort(zpe_editor *editor);
zpe_status zpe_undo(zpe_editor *editor);
zpe_status zpe_redo(zpe_editor *editor);

/* Zero parent means base prefab. Names are printable ASCII. Child indices
 * are local to the declaring prefab. Variants inherit their ancestor links. */
zpe_status zpe_create(zpe_editor *editor, const char *name, zpe_handle parent,
                      zpe_handle *out);
zpe_status zpe_set_parent(zpe_editor *editor, zpe_handle prefab, zpe_handle parent);
zpe_status zpe_add_child(zpe_editor *editor, zpe_handle prefab, zpe_handle child,
                         const double offset[3]);
zpe_status zpe_prefab_at(const zpe_editor *editor, uint32_t index, zpe_handle *out);

/* Define introduces a key absent from the current template chain. Set
 * changes a known key locally. Keys are nonzero and values are finite.
 * The three position keys always exist and default to zero. Their values
 * are relative to the occurrence's placement offset. */
zpe_status zpe_define(zpe_editor *editor, zpe_handle prefab, uint32_t key, double value);
zpe_status zpe_set(zpe_editor *editor, zpe_handle prefab, uint32_t key, double value);
zpe_status zpe_instantiate(zpe_editor *editor, zpe_handle prefab,
                           const double offset[3], zpe_handle *out);
zpe_status zpe_child(const zpe_editor *editor, zpe_handle node, zpe_handle declaring_prefab,
                     uint32_t child_index, zpe_handle *out);
zpe_status zpe_get(const zpe_editor *editor, zpe_handle node, uint32_t key, double *out);
zpe_status zpe_entity(const zpe_editor *editor, zpe_handle node, zwe_handle *out);
zpe_status zpe_override(zpe_editor *editor, zpe_handle node, uint32_t key, double value);
zpe_status zpe_apply_override(zpe_editor *editor, zpe_handle node, uint32_t key);
zpe_status zpe_revert_override(zpe_editor *editor, zpe_handle node, uint32_t key);

/* Rebuild a scene hierarchy in disjoint caller storage. Scene handles are
 * local to the snapshot. On failure out stays unchanged; mem is scratch.
 * Scalar fields remain available at full precision through zpe_get. */
zpe_status zpe_scene_snapshot(const zpe_editor *editor, zpe_scene_view *out,
                              void *mem, size_t bytes);
zpe_status zpe_scene_lookup(const zpe_scene_view *view, zpe_handle occurrence,
                            zscene_node_t *out);

/* Canonical template library, including local properties and nested links.
 * Read into an empty draft and commit to publish. Instances and history are
 * runtime state. Size is the required byte count; a short write changes
 * neither destination nor used. Serialization uses checksummed records. */
size_t zpe_library_size(const zpe_editor *editor);
zpe_status zpe_library_write(const zpe_editor *editor, uint8_t *buf, size_t cap,
                              size_t *used);
zpe_status zpe_library_read(zpe_editor *editor, const uint8_t *buf, size_t size);

#endif

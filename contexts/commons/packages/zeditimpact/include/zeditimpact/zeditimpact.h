/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZEDITIMPACT_H
#define ZEDITIMPACT_H

#include "zassetgraph/zassetgraph.h"
#include "zcontract/zcontract.h"
#include "zhotload/zhotload.h"
#include "zworldedit/zworldedit.h"

#define ZEI_ABI_MAJOR 1
#define ZEI_ABI_MINOR 0

typedef enum {
    ZEI_GEOMETRY = 1u, ZEI_COLLISION = 2u, ZEI_NAVIGATION = 4u,
    ZEI_LIGHTING = 8u, ZEI_HOTLOAD = 16u
} zei_domain;

typedef enum {
    ZEI_PROP, ZEI_STRUCTURE, ZEI_LIGHT, ZEI_TERRAIN, ZEI_ROAD
} zei_entity_kind;

typedef enum {
    ZEI_MESH, ZEI_SURFACE, ZEI_CELL, ZEI_NAV_TILE, ZEI_LIGHT_SUBJECT, ZEI_ARTIFACT
} zei_product_kind;

typedef struct {
    zei_product_kind kind;
    /* Mesh and surface IDs name graph nodes. Light subjects use the reverse
     * lighting index namespace. Artifacts use stable zcontract handles.
     * Cells and navigation tiles use dense spatial IDs. */
    uint64_t id;
} zei_product;

typedef struct { size_t first, count; } zei_slice;

/* Slices address products in the original transaction direction, including
 * when analyzing undo. Use an empty footprint for an absent endpoint. */
typedef struct {
    zwe_handle entity;
    zei_entity_kind kind;
    zei_slice before, after;
} zei_binding;

typedef enum {
    ZEI_EDIT_MATERIAL, ZEI_EDIT_TEXTURE, ZEI_TOGGLE_LIGHT,
    ZEI_SCULPT_TERRAIN, ZEI_EDIT_ROAD
} zei_edit_kind;

/* Payload edits that are stored outside the entity schema. Equal endpoint
 * revisions describe a no-op. Slices select the precise products of this edit.
 * Anchor each edited entity in the native transaction and retain these rows
 * with its journal entry. */
typedef struct {
    zwe_handle entity;
    zei_edit_kind kind;
    uint64_t before_revision, after_revision;
    zei_slice before, after;
} zei_edit;

typedef enum {
    ZEI_PREVIEW, ZEI_COMMITTED, ZEI_UNDONE, ZEI_REDONE
} zei_phase;

typedef struct {
    const zwe_world *world;
    const zag_dag *graph;
    const zag_lightdep *lighting;
    const zei_binding *bindings; /* strictly ascending entity handles */
    size_t binding_count;
    const zei_product *products;
    size_t product_count;
    const zei_edit *edits;
    size_t edit_count;
    uint32_t cell_capacity, nav_capacity;
    bool indirect_lighting; /* enable explicitly modeled one-bounce links */
    zei_phase phase;
} zei_request;

typedef struct {
    const zwe_entity *before, *after;
} zei_delta;

typedef struct { uint32_t *data; uint32_t capacity; } zei_ids;

typedef struct {
    zei_ids recook, cells, nav;
    zag_invalid *lighting;
    uint32_t light_capacity;
    zcontract_handle *hotload;
    uint32_t hotload_capacity;

    zei_ids roots, subjects;
    zei_delta *deltas;
    uint32_t delta_capacity; /* at least world.entity_cap */
    /* Align to uint32_t and size with zag_work_bytes(graph.max_nodes). */
    void *graph_work;
    size_t graph_work_bytes;
} zei_buffers;

typedef struct {
    unsigned domains;
    uint32_t recook_count, collision_tiles, nav_tiles, light_tiles, hotload_count;
    uint64_t rebuild_cost, digest;
} zei_plan;

/* Preview reads an active transaction. Committed/redone read the last
 * applied journal entry, undone the first redo entry. Empty output buffers
 * use NULL and zero capacity. All storage is disjoint, except that footprint
 * slices may share products. Failure leaves the plan and input objects intact.
 * Buffer contents are defined only on success, up to the corresponding counts.
 * Calls must be synchronized with changes to world, bindings and graph. */
enum zcontract_err zei_plan_build(const zei_request *request,
                                 const zei_buffers *buffers, zei_plan *plan);

/* Opens and validates a swap transaction for the exact planned artifact IDs,
 * in canonical order. Commit at the caller's frame boundary. The caller owns
 * artifact revisions, compatibility validation and rollback history. */
zhotload_status zei_stage_hotload(zhotload *manager, const zei_buffers *buffers,
                                 const zei_plan *plan,
                                 const zhotload_candidate *candidates,
                                 size_t count, zhotload_validator validator,
                                 void *context);

#endif

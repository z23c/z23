/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINSTANCEGRID_H
#define ZINSTANCEGRID_H

#include <stdbool.h>
#include <zcell/zcell.h>
#include <zcollision/zcollision.h>
#include <zcontract/zcontract.h>
#include <zinstancing/zinstancing.h>

#define ZIGRID_NONE UINT32_MAX

enum zigrid_lod { ZIGRID_HERO, ZIGRID_MID, ZIGRID_LOW, ZIGRID_IMPOSTOR, ZIGRID_LODS };

typedef struct {
    struct zcol_vec3 position;
    struct zcontract_quatd rotation;
    float scale, radius; /* Uniform positive scale and unscaled bounding radius. */
    uint32_t mesh, material;
} zigrid_instance;

typedef struct {
    zcell_coord coord;
    uint32_t authored_count;
    uint32_t page; /* Maintained by the grid. */
} zigrid_cell;

typedef struct {
    zigrid_instance instance;
    struct zcol_aabb bounds;
    zcontract_handle handle;
} zigrid_entry;

typedef struct {
    struct zcol_aabb bounds;
    uint32_t cell, count, prev, next;
    bool dirty;
} zigrid_page;

typedef struct {
    zcontract_handle handle;
    uint32_t entry, next;
} zigrid_slot;

typedef struct {
    zigrid_cell *cells;
    zigrid_page *pages;
    zigrid_entry *entries;
    zigrid_slot *slots;
    uint32_t cell_count, page_count, page_size, meshes, materials;
    double cell_size;
} zigrid_storage;

typedef struct {
    zigrid_storage storage;
    zcell_config mapping;
    uint64_t authored_total;
    uint32_t resident_count, active, free_page, free_slot, slots_available;
} zigrid;

typedef struct {
    struct zcol_vec3 origin, forward;
    zins_plane plane[6]; /* Inward planes in camera-relative world axes. */
    float max_distance, near_z, focal_pixels, lod_pixels[3], min_pixels;
} zigrid_view;

typedef struct {
    uint64_t authored_total;
    uint32_t resident_count, visible_count;
    uint32_t cells_tested, cells_culled, cells_visible, draw_batches;
    uint32_t instances_tested;
} zigrid_stats;

/* Serialize one grid's calls. Supply disjoint typed buffers of the declared
 * sizes, with page_count * page_size entries and slots. Directory coordinates
 * must be unique and sorted lexicographically by signed x, y, then z.
 * After init, treat the grid and its storage as read-only outside these APIs.
 * Handles are scoped to one initialized grid lifetime. Failed calls preserve
 * state and outputs. */
enum zcontract_err zigrid_init(zigrid *grid, const zigrid_storage *storage);
const zigrid_cell *zigrid_find(const zigrid *grid, zcell_coord coord);
const zigrid_page *zigrid_resident(const zigrid *grid, zcell_coord coord);

/* Supply the full authored page in source order from a generator or backing
 * store. The input must be stable and disjoint from grid storage. count must
 * match the descriptor. An empty page can take future edits.
 * Edited pages are pinned until the caller persists the rows in
 * zigrid_page_entries() and acknowledges the save. */
enum zcontract_err zigrid_load(zigrid *grid, zcell_coord coord,
                              const zigrid_instance *instances, uint32_t count);
enum zcontract_err zigrid_mark_saved(zigrid *grid, zcell_coord coord);
enum zcontract_err zigrid_unload(zigrid *grid, zcell_coord coord);
const zigrid_entry *zigrid_page_entries(const zigrid *grid, zcell_coord coord);

/* Add and move require the destination cell to be resident. Edits change
 * authored counts immediately. Move preserves the handle. Remove and unload
 * invalidate affected handles. Rows are dense and may move on any edit. */
enum zcontract_err zigrid_add(zigrid *grid, const zigrid_instance *instance,
                             zcontract_handle *handle);
enum zcontract_err zigrid_remove(zigrid *grid, zcontract_handle handle);
enum zcontract_err zigrid_move(zigrid *grid, zcontract_handle handle,
                              const zigrid_instance *instance);
const zigrid_entry *zigrid_get(const zigrid *grid, zcontract_handle handle);

/* geometry has meshes * ZIGRID_LODS entries. Supply zins_output buffers with
 * room for all residents and meshes * materials * ZIGRID_LODS keys. The output
 * struct, its buffers, and stats must be mutually disjoint and separate from
 * the inputs and grid storage. ids are grid slot indices, valid until the
 * next edit. Authored descriptors provide no triangle counts, so
 * authored_triangles is zero. Batches are ordered by key.
 * Within a key, rows follow the resident page and dense row traversal order. */
enum zcontract_err zigrid_frame(const zigrid *grid, const zigrid_view *view,
                               const zins_geometry *geometry, zins_output *out,
                               zigrid_stats *stats);
const zigrid_entry *zigrid_frame_entry(const zigrid *grid, uint32_t id);


// Caller supplies disjoint scratch and order arrays of fixed entries each,
// and ceil(fixed/group) hulls. XZ or XYZ, nine bits per axis, 16 m cells.
uint32_t zigrid_morton(zins_sphere sphere, bool xyz);
bool zigrid_visibility_pages(const zins_bound *bounds, uint32_t fixed, uint32_t group,
                             bool xyz, uint64_t *scratch, uint32_t *order, zins_hull *pages);
#endif

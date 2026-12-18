/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTERRAINBRUSH_H
#define ZTERRAINBRUSH_H

#include <float.h>
#include <zcontract/zcontract.h>
#include <zterrain/zterrain.h>

#define ZTB_DRY (-DBL_MAX)
#define ZTB_CHANNELS 4

typedef enum {
    ZTB_RAISE, ZTB_LOWER, ZTB_FLATTEN, ZTB_SMOOTH, ZTB_RAMP, ZTB_NOISE,
    ZTB_THERMAL_EROSION, ZTB_HYDRAULIC_EROSION, ZTB_MATERIAL_SPLAT,
    ZTB_WATER, ZTB_VEGETATION
} ztb_mode;

typedef enum {
    ZTB_SMOOTHSTEP, ZTB_GAUSSIAN, ZTB_LINEAR, ZTB_FLAT
} ztb_falloff;

typedef struct {
    size_t width, depth, count;
    double spacing;
    double *height, *splat[ZTB_CHANNELS], *water_height, *foliage[ZTB_CHANNELS];
} ztb_field;

typedef struct {
    ztb_mode mode;
    ztb_falloff falloff;
    double x, z, radius, strength;
    double target;            // Flatten/water elevation or target foliage density.
    double ramp_x, ramp_z;    // Ramp endpoint. The dab center is the start point.
    double ramp_start, ramp_end;
    double talus;             // Thermal rise/run threshold (tangent of the angle).
    double max_slope;         // Maximum rise/run for vegetation.
    unsigned channel;        // Material or foliage channel.
    uint32_t seed;            // Noise seed.
} ztb_brush;

enum { ZTB_HEIGHT = 1, ZTB_SPLAT = 2, ZTB_WATER_HEIGHT = 4, ZTB_FOLIAGE = 8 };
typedef struct {
    size_t x0, z0, x1, z1;   // Half-open sample rectangle. All zeros for no change.
    unsigned layers;
} ztb_dirty;

// Storage element types. Their contents are managed by the engine.
typedef struct {
    unsigned char before[sizeof(double)], after[sizeof(double)];
    uint32_t key;
} ztb_delta;

typedef struct {
    ztb_delta delta;
    uint32_t next;
} ztb_pending;

typedef struct { size_t first, count; } ztb_entry;

typedef struct {
    double *heights;          // field.count scratch elements.
    uint32_t *heads;          // field.count scratch elements.
    ztb_pending *pending;
    size_t pending_capacity;
    ztb_delta *deltas;
    size_t delta_capacity;
    ztb_entry *strokes;
    size_t stroke_capacity;
    ztr_bounds *nodes;        // Optional native quadtree buffer.
    size_t node_capacity;
} ztb_storage;

// Caller-owned context. Read bounds and tree through a const view.
typedef struct {
    ztb_field field;
    ztb_storage storage;
    ztr_bounds bounds;
    ztr_tree tree;
    size_t pending_count, first_stroke, stroke_count, cursor, delta_count;
    bool ready, active;
} ztb_editor;

// All declared spans must be disjoint. Keep storage and field arrays alive
// and change them only through this editor until reinitialization.
enum zcontract_err ztb_init(ztb_editor *editor, ztb_field field, ztb_storage storage);
enum zcontract_err ztb_stroke_begin(ztb_editor *editor);
enum zcontract_err ztb_apply_brush(ztb_editor *editor, const ztb_brush *brush, ztb_dirty *dirty);
enum zcontract_err ztb_stroke_end(ztb_editor *editor);
enum zcontract_err ztb_stroke_abort(ztb_editor *editor, ztb_dirty *dirty);
enum zcontract_err ztb_undo(ztb_editor *editor, ztb_dirty *dirty);
enum zcontract_err ztb_redo(ztb_editor *editor, ztb_dirty *dirty);

// Returns the current depth mask value at a row-major index. Invalid index
// or editor returns zero.
double ztb_water_depth(const ztb_editor *editor, size_t index);

#endif

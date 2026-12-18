// SPDX-License-Identifier: Apache-2.0
#ifndef ZTERRAINPATCH_H
#define ZTERRAINPATCH_H

#include "zcontract/zcontract.h"

typedef enum {
    ZTP_CRATER = 1,
    ZTP_FLATTEN_PAD,
    ZTP_ROAD_GRADE,
    ZTP_RAISE_MOUND,
    ZTP_PAINT_MATERIAL
} ztp_kind;

typedef struct {
    ztp_kind kind;
    struct zcontract_vec3d p0, p1;
    double radius_m, skirt_m, delta_y;
    uint32_t material;
} ztp_stamp;

/* Storage for an ordered layer. Treat these two types as read-only after init. */
typedef struct {
    ztp_stamp stamp;
    double min_x, max_x, min_z, max_z;
    zcontract_handle handle;
} ztp_entry;

typedef struct {
    ztp_entry *entries;
    size_t count, capacity;
    uint64_t last_handle;
} ztp_layer;

typedef struct {
    size_t width, height, capacity;
    double x0, z0, step_m;
    const double *base_h;
    const uint32_t *base_mat;
    double *out_h;
    uint32_t *out_mat;
} ztp_tile;

/* Storage, input and output buffers must be disjoint and remain valid for each
 * call. Handles are local to a layer lifetime and survive ordered compaction. */
bool ztp_init(ztp_layer *layer, ztp_entry *storage, size_t capacity);
bool ztp_append(ztp_layer *layer, const ztp_stamp *stamp, zcontract_handle *out);
bool ztp_remove(ztp_layer *layer, zcontract_handle handle);
bool ztp_undo(ztp_layer *layer);

/* A point starts with material zero. A tile starts with its per-cell materials.
 * Tiles sample row-major at x0 + column * step_m, z0 + row * step_m. */
bool ztp_eval_height(const ztp_layer *layer, double base_h, double x, double z,
                     double *out_h, uint32_t *out_mat);
bool ztp_bake_tile(const ztp_layer *layer, const ztp_tile *tile);

/* Zero means an invalid size or failed encode. Decode replaces the active
 * stamps and invalidates old handles only after validating the entire blob. */
size_t ztp_encoded_size(const ztp_layer *layer);
size_t ztp_encode(const ztp_layer *layer, uint8_t *out, size_t capacity);
bool ztp_decode(ztp_layer *layer, const uint8_t *bytes, size_t size);

#endif

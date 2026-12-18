// SPDX-License-Identifier: Apache-2.0
// purpose: Caller-owned atlas packing and chart coordinate transforms.
#ifndef ZATLAS_H
#define ZATLAS_H

#include <stddef.h>
#include <stdint.h>

typedef struct { uint32_t id, w, h; } zatl_rect;
typedef struct {
    uint32_t atlas_w, atlas_h, gutter_px, max_pages;
    bool allow_rotation;
} zatl_config;

// Interior bounds in atlas pixels after rotation. The origin is top left.
typedef struct {
    uint32_t id, x, y, w, h, page_index, rotated_90;
} zatl_placement;

typedef struct { uint32_t x, y, right, bottom; } zatl_space;

typedef struct {
    uint32_t pages;
    uint64_t chart_px, gutter_px, free_px, wasted_px;
    double occupancy;
} zatl_stats;

typedef enum {
    ZATL_OK, ZATL_INVALID, ZATL_NO_SPACE, ZATL_SCRATCH_FULL
} zatl_status;

// Use disjoint buffers. On failure discard out and scratch. Stats stay unchanged.
// Supply cap placements and scratch_cap free rectangles (including transient splits).
zatl_status zatl_pack(zatl_config cfg, const zatl_rect *input, size_t count,
                      zatl_placement *out, size_t cap, zatl_space *scratch,
                      size_t scratch_cap, zatl_stats *stats);

// Stable non-cryptographic checksum of the ordered placement fields.
uint64_t zatl_digest(const zatl_placement *out, size_t count);

typedef struct {
    double scale_u, scale_v, bias_u, bias_v;
    bool rotated_90;
} zatl_transform;
typedef struct { double u, v; } zatl_uv;

// Inset requires at least two texels per axis for an invertible map.
bool zatl_make_transform(zatl_config cfg, const zatl_placement *p,
                         bool inset, zatl_transform *out);
zatl_uv zatl_forward(zatl_transform t, zatl_uv chart);
zatl_uv zatl_inverse(zatl_transform t, zatl_uv atlas);

#endif

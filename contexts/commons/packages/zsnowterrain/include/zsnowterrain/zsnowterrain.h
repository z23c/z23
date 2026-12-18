/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSNOWTERRAIN_H
#define ZSNOWTERRAIN_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t loose_um;
    uint8_t compaction, wetness; /* 0..255 */
} zst_cell;

typedef struct {
    uint16_t width, height;
    zst_cell *cells; /* caller-owned row-major width * height */
} zst_grid;

typedef struct {
    double nx, ny, nz, curvature; /* +Y up, +Z increasing row */
} zst_surface;

double zst_height(zst_cell cell); /* metres */
bool zst_sample(zst_grid g, unsigned x, unsigned row, double pitch_m, zst_surface *out);
/* Sweep inclusive centre rows. Positive yaw sends more snow right.
 * Requires space for both berms. Failure leaves the grid intact. */
bool zst_plow(zst_grid g, unsigned center, unsigned radius, unsigned first,
              unsigned last, double yaw_deg, uint32_t clearance_um);
/* Two tracks at center +/- offset. Row endpoints inclusive in either order. */
bool zst_drive(zst_grid g, unsigned center, unsigned offset, unsigned radius,
               unsigned from, unsigned to, uint8_t pressure);

size_t zst_bytes(zst_grid g);
bool zst_save(zst_grid g, uint8_t *dst, size_t size);
bool zst_load(zst_grid g, const uint8_t *src, size_t size);
#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDEBRIS_INT_H
#define ZDEBRIS_INT_H

#include "zdebris/zdebris.h"

#include <stddef.h>
#include <stdint.h>

struct zdb_span {
    const void *p;
    size_t n;
};

bool zdb_finite(float v);
bool zdb_v2_finite(struct zdb_v2 v);
bool zdb_v3_finite(struct zdb_v3 v);
bool zdb_overlap(const void *a, size_t an, const void *b, size_t bn);
int zdb_any_overlap(const struct zdb_span *s, uint32_t n);
bool zdb_pot(uint32_t n);
double zdb_sq(double v);
double zdb_dot2(double x, double y);
double zdb_dot3(double x, double y, double z);
float zdb_lerp(float a, float b, float t);
float zdb_madd(float a, float b, float c);
float zdb_unit_pow(float u, float e);
bool zdb_unit3(struct zdb_v3 v, struct zdb_v3 *out);
void zdb_basis(struct zdb_v3 n, struct zdb_v3 *t, struct zdb_v3 *b);
int zdb_axis_ok(float a, float b, float radius);

bool zdb_grid2_prepare(struct zdb_grid2 *g, float ox, float oy, float inv_cell);
bool zdb_grid3_prepare(struct zdb_grid3 *g, float ox, float oy, float oz,
                       float inv_cell);
bool zdb_grid2_add(struct zdb_grid2 *g, float x, float y, uint32_t index);
bool zdb_grid3_add(struct zdb_grid3 *g, float x, float y, float z,
                   uint32_t index);
int zdb_grid2_bucket(const struct zdb_grid2 *g, float x, float y, int ox,
                     int oy, uint32_t *out_head);
int zdb_grid3_bucket(const struct zdb_grid3 *g, float x, float y, float z,
                     int ox, int oy, int oz, uint32_t *out_head);
bool zdb_grid2_separated(const struct zdb_grid2 *g, const struct zdb_v2 *pts,
                         struct zdb_v2 q, double min_d2);
bool zdb_grid3_separated(const struct zdb_grid3 *g, const struct zdb_v3 *pts,
                         struct zdb_v3 q, double min_d2);
bool zdb_grid3_rubble_ok(const struct zdb_grid3 *g, const struct zdb_rubble *pts,
                         struct zdb_v3 q, float radius);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTTK_INTERNAL_H
#define ZTTK_INTERNAL_H

#include "ztiretrack/ztiretrack.h"
#include <math.h>
#include <string.h>

#define ZTTK_PI 3.14159265358979323846
#define ZTTK_QUANT_SCALE 1000000.0
#define ZTTK_MAX_COORD_M 1.0e7
#define ZTTK_CONFIG_SERIAL_BYTES 48u

bool zttk_cfg_valid(const struct zttk_config *cfg);
bool zttk_coord_valid(double coord);
bool zttk_world_valid(const struct zttk_world *world);
bool zttk_quad_valid(const struct zttk_track_quad *quad);
int32_t zttk_coord_to_cell(double coord, double cell_size_m);
int32_t zttk_find_cell(const struct zttk_world *world, int32_t cx, int32_t cz);

void zttk_put_u32_le(uint8_t *dst, uint32_t v);
void zttk_put_u64_le(uint8_t *dst, uint64_t v);
void zttk_put_i32_le(uint8_t *dst, int32_t v);
void zttk_put_f32_le(uint8_t *dst, float v);
void zttk_put_f64_le(uint8_t *dst, double v);
uint32_t zttk_get_u32_le(const uint8_t *src);
uint64_t zttk_get_u64_le(const uint8_t *src);
int32_t zttk_get_i32_le(const uint8_t *src);
float zttk_get_f32_le(const uint8_t *src);
double zttk_get_f64_le(const uint8_t *src);

void zttk_digest_i64(struct zcontract_digest *d, int64_t v);
void zttk_digest_u32(struct zcontract_digest *d, uint32_t v);
void zttk_digest_f64(struct zcontract_digest *d, double v);

#endif

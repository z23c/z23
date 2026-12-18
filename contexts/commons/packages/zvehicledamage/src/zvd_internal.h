/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVD_INTERNAL_H
#define ZVD_INTERNAL_H

#include "zvehicledamage/zvehicledamage.h"

uint64_t zvd_i_isqrt(uint64_t x);
bool zvd_i_vec_ok(struct zvd_vec3 v);
bool zvd_i_um(double metres, int64_t *out);
int64_t zvd_i_lim_um(int64_t delta);
bool zvd_i_um3(struct zvd_vec3 p, int64_t *x, int64_t *y, int64_t *z);
bool zvd_i_unit(struct zvd_vec3 n, int32_t *x, int32_t *y, int32_t *z);
int64_t zvd_i_weight(const struct zvd_zone_store *s, int64_t x, int64_t y, int64_t z,
                     int32_t nx, int32_t ny, int32_t nz);
int64_t zvd_i_damage_ppm(const struct zvd_zone_store *s);
int64_t zvd_i_crush_um(const struct zvd_zone_store *s);
double zvd_i_ppm(int64_t ppm);
void zvd_i_publish(struct zvd_vehicle *vehicle);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVEGAGEN_INTERNAL_H
#define ZVEGAGEN_INTERNAL_H

#include "zvegagen/zvegagen.h"

#include <stddef.h>

struct zvg_cover {
    float origin_x;
    float origin_z;
    float cell;
    int reach;
    uint32_t buckets;
};

uint64_t zvg_fnv_init(void);
uint64_t zvg_fnv_mem(uint64_t h, const void *p, size_t n);
uint64_t zvg_fnv_u32(uint64_t h, uint32_t v);
uint64_t zvg_fnv_u64(uint64_t h, uint64_t v);
void zvg_draws(uint64_t seed, uint32_t ix, uint32_t iz, uint32_t si,
               uint64_t out[4]);
float zvg_add(float a, float b);
float zvg_mul(float a, float b);
float zvg_unit(uint64_t x);
float zvg_phase(float x, float z);
uint64_t zvg_digest(uint64_t seed, const struct zvg_instance *v, uint32_t n,
                    const struct zvg_report *report);

int zvg_species_ok(const struct zvg_species *sp);
int zvg_species_all(const struct zvg_species *sp, uint32_t n);
int zvg_tile_shape(const struct zvg_tile *t, uint32_t *n_out);
int zvg_tile_values(const struct zvg_tile *t, uint32_t n);
float zvg_cos_lim(float deg);
int zvg_accept(const struct zvg_species *sp, float cos_lim, float sea,
               float h, float ny, float moist, uint16_t biome, uint64_t roll);
float zvg_sep(uint8_t ka, float ca, uint8_t kb, float cb);

int zvg_cover_make(const struct zvg_request *req, uint32_t cap,
                   struct zvg_cover *c);
void zvg_grid_reset(const struct zvg_grid *g, uint32_t buckets);
int zvg_blocked(const struct zvg_request *req, const struct zvg_cover *c,
                const struct zvg_instance *out, uint32_t count,
                uint32_t si, float x, float z);
void zvg_insert(const struct zvg_grid *g, const struct zvg_cover *c,
                uint32_t slot, float x, float z);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBLUENOISE_H
#define ZBLUENOISE_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y; } zbn_point;
typedef struct {
    double density, kernel;
    bool on, initial;
} zbn_cell;

bool zbn_sobol(uint32_t index, unsigned dimension, uint32_t *word);
uint32_t zbn_owen(uint32_t word, uint32_t key);
bool zbn_sample(uint32_t index, unsigned dimension, uint32_t seed, double *value);
zbn_point zbn_r2(uint64_t index);
bool zbn_shift(zbn_point point, zbn_point shift, zbn_point *out);

bool zbn_mask(size_t width, size_t height, uint32_t seed,
              uint32_t *rank, size_t capacity, zbn_cell *work, size_t cells);

bool zbn_star(const zbn_point *points, size_t n, size_t *order, size_t capacity,
              double *discrepancy);
bool zbn_distance(const zbn_point *points, size_t n, double *minimum);
bool zbn_power(const zbn_point *points, size_t n, unsigned radius, double *power);

#endif

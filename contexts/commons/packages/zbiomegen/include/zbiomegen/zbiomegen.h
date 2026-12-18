/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBIOMEGEN_H
#define ZBIOMEGEN_H

#include <stddef.h>

typedef struct {
    double *height;
    size_t width, rows, capacity;
} zb_grid;

typedef struct {
    double x, y, speed, water, sediment;
} zb_drop;

typedef struct {
    double min_slope, capacity, erosion, deposition, evaporation;
} zb_rates;

typedef struct {
    size_t downstream, flux, pending, order;
    bool river;
} zb_flow;

typedef enum {
    ZB_TUNDRA, ZB_TAIGA, ZB_FOREST, ZB_GRASSLAND, ZB_DESERT,
    ZB_RAINFOREST, ZB_ALPINE, ZB_OCEAN, ZB_BEACH, ZB_COUNT
} zb_biome;

typedef struct {
    double temperature, precipitation, weight[ZB_COUNT];
    zb_biome dominant;
} zb_climate;

bool zb_hydraulic(zb_grid g, zb_drop *drop, zb_rates rates, size_t steps);
bool zb_thermal(zb_grid g, double talus, double *delta, size_t capacity);
bool zb_drain(zb_grid g, zb_flow *flow, size_t capacity, size_t threshold);
bool zb_classify(zb_grid g, zb_climate *out, size_t capacity,
                 double north, double south, double rainfall);

#endif

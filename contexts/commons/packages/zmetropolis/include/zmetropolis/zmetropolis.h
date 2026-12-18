/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMETROPOLIS_H
#define ZMETROPOLIS_H
#include <stddef.h>
#include <stdint.h>

#define ZM_DIM 256

typedef struct zm_view zm_view;
typedef struct {
    double light;
    size_t bin;
} zm_hit;
typedef zm_hit (*zm_target)(zm_view *, const void *);

typedef struct {
    size_t dims, bins;
    double large, sigma_min, sigma_max, beta;
    zm_target target;
    const void *context;
} zm_config;

typedef struct {
    uint64_t time, reset, stamp[ZM_DIM];
    double u[ZM_DIM];
    zm_hit hit;
} zm_point;

typedef struct {
    zm_config config;
    zm_point point;
    uint64_t rng, steps, accepted, digest;
    double b;
} zm_chain;

double zm_get(zm_view *view, size_t axis);
double zm_accept(double current, double proposed);
double zm_rate(const zm_chain *chain);
bool zm_start(zm_chain *chain, const zm_config *config, uint64_t seed,
              size_t seeds, bool stratify_first);
bool zm_step(zm_chain *chain, double *film, size_t capacity);
bool zm_burn(zm_chain *chain, size_t steps);
bool zm_exchange(zm_chain *a, zm_chain *b);
#endif

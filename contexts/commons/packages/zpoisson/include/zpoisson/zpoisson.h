/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPOISSON_H
#define ZPOISSON_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    double x[3], radius;
} zpoisson_point;

typedef struct {
    unsigned dimensions;
    double extent[3], minimum;
    uint64_t seed;
    bool periodic;
    double (*radius)(const double x[3], void *context);
    void *context;
    size_t darts;
} zpoisson_config;

typedef struct {
    bool valid;
    double nearest, packing;
    uint64_t digest;
} zpoisson_stats;

/* Number of size_t elements required, or zero on invalid input. */
size_t zpoisson_workspace(const zpoisson_config *config, size_t capacity);

/* Returns the count or SIZE_MAX on error. Discard partial output on error. */
size_t zpoisson_generate(const zpoisson_config *config, zpoisson_point *points,
                         size_t capacity, size_t *workspace, size_t length);

zpoisson_stats zpoisson_check(const zpoisson_config *config,
                              const zpoisson_point *points, size_t count);

#endif

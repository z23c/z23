/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOPTFLOW_H
#define ZOPTFLOW_H
#include <stddef.h>

typedef struct {
    int width, height;
    const double *first, *second;
    size_t capacity; /* samples available in each image */
} zoptflow_pair;

typedef struct {
    double dx, dy, confidence;
} zoptflow_vector;

typedef struct {
    int levels, radius, iterations;
    double min_eigenvalue;
} zoptflow_options;

/* All capacities count elements. Buffers must be disjoint. */
size_t zoptflow_workspace(int width, int height);
bool zoptflow_lk(zoptflow_pair images, zoptflow_options options,
                 zoptflow_vector *flow, size_t count, double *work, size_t length);

/* Initialize flow to zero before the first sweep. Energy is measured afterwards. */
bool zoptflow_hs(zoptflow_pair images, double alpha, int sweeps,
                 zoptflow_vector *flow, size_t count, double *energy);

/* count covers each field. A one denotes a missing or inconsistent match. */
bool zoptflow_check(int width, int height, const zoptflow_vector *forward,
                    const zoptflow_vector *backward, size_t count,
                    double tolerance, unsigned char *mask, size_t length);
#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWAVEEQ_H
#define ZWAVEEQ_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    size_t nx, ny, nz;
    double c, dt, h;
    bool mur;
    size_t sponge;
    const unsigned char *solid;
    size_t solid_count;
} zwaveeq_config;

typedef struct {
    zwaveeq_config grid;
    double *previous, *pressure, *next;
    double lambda;
    size_t count;
} zwaveeq;

typedef struct {
    size_t x, y, z;
    double amplitude;
} zwaveeq_source;

bool zwaveeq_init(zwaveeq *s, zwaveeq_config grid, double *storage, size_t doubles);
bool zwaveeq_step(zwaveeq *s, const zwaveeq_source *source);
double zwaveeq_gaussian(double t, double center, double sigma);
double zwaveeq_ricker(double t, double center, double frequency);
double zwaveeq_probe(const zwaveeq *s, double x, double y, double z);
double zwaveeq_energy(const zwaveeq *s);

#endif

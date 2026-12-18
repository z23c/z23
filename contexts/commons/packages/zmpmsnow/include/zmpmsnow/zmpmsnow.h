/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMPMSNOW_H
#define ZMPMSNOW_H

#include <stddef.h>

typedef enum { ZMP_SNOW, ZMP_SAND, ZMP_MUD } zmp_material;
typedef enum { ZMP_STICKY, ZMP_SLIP, ZMP_SEPARATE } zmp_wall;
typedef double zmp_matrix[3][3];

typedef struct {
    double mass, volume, jp;
    double x[3], v[3];
    zmp_matrix c, f;
} zmp_particle;

typedef struct {
    double mass, v[3];
} zmp_node;

typedef struct {
    int dim, side;
    zmp_material material;
    zmp_wall wall;
    double dt, gravity[3];
    double mu, lambda, theta_c, theta_s, xi;
    double friction, cohesion;
} zmp_config;

zmp_config zmp_defaults(int dim, int side, zmp_material material);
zmp_particle zmp_rest(void);
double zmp_hardening(const zmp_config *cfg, double jp);
bool zmp_project(const zmp_config *cfg, zmp_particle *p);
bool zmp_step(const zmp_config *cfg, zmp_particle *particles, size_t count,
              zmp_node *grid, size_t capacity);

#endif

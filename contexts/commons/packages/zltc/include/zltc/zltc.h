/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLTC_H
#define ZLTC_H
#include <stddef.h>

#define ZLTC_MAX 16
typedef struct { double x, y, z; } zltc_vec;
typedef struct {
    double inverse[3][3];
    double amplitude;
} zltc_lobe;

typedef enum { ZLTC_FRONT, ZLTC_BOTH } zltc_side;

zltc_lobe zltc_diffuse(void);
bool zltc_ggx(zltc_lobe *out, double alpha, double theta, double f0, double f90);
double zltc_polygon(const zltc_lobe *lobe, const zltc_vec *vertices,
                    size_t count, zltc_side side);
double zltc_disk(const zltc_lobe *lobe, zltc_vec center, zltc_vec u,
                 zltc_vec v, zltc_side side);
#endif

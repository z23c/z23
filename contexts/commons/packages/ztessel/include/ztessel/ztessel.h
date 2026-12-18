/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTESSEL_H
#define ZTESSEL_H

#include <stddef.h>

typedef struct { double x, y, z; } zt_vec;
typedef struct { zt_vec p, n; } zt_vertex;
typedef struct { zt_vertex v[3]; } zt_triangle;
typedef struct {
    zt_vec b300, b030, b003, b210, b120, b021, b012, b102, b201, b111;
    zt_vec n200, n020, n002, n110, n011, n101;
} zt_patch;
typedef struct { double x, y; zt_vec n; } zt_screen;
typedef struct { unsigned ab, bc, ca; } zt_factors;
typedef double (*zt_height)(zt_vertex sample, const void *context);

bool zt_build(const zt_triangle *face, zt_patch *out);
bool zt_pn(const zt_patch *patch, zt_vec bary, zt_vertex *out);
bool zt_phong(const zt_triangle *face, zt_vec bary, double alpha, zt_vertex *out);
unsigned zt_factor(zt_screen a, zt_screen b, double pixels, double curvature);
size_t zt_count(zt_factors factors);
bool zt_emit(const zt_patch *patch, zt_factors factors, zt_height height,
             const void *context, zt_triangle *out, size_t capacity);

#endif

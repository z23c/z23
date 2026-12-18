/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSMOKE_INTERNAL_H
#define ZSMOKE_INTERNAL_H
#include "zsmoke/zsmoke.h"
#include <math.h>
#include <string.h>

enum { PLANES = 13 };
typedef struct {
    size_t n[3], stride[3], volume;
    double *f[PLANES];
} grid;

#define CELLS(g) for (size_t z = 0; z < (g).n[2]; ++z) \
                 for (size_t y = 0; y < (g).n[1]; ++y) \
                 for (size_t x = 0; x < (g).n[0]; ++x)
#define INDEX(g) (x + y * (g).stride[1] + z * (g).stride[2])

bool zs_open(zsmoke *state, grid *out);
#endif

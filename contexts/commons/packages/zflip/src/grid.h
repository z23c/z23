/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFLIP_GRID_H
#define ZFLIP_GRID_H
#include "zflip/zflip.h"
#include <math.h>

typedef struct {
    zflip_result out;
    size_t extent[3];
    int dim;
    double *before[3], *work[5];
    zflip_config cfg;
} grid;

bool zflip_project(grid *g, double dt);
#endif

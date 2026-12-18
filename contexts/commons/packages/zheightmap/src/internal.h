/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZH_INTERNAL_H
#define ZH_INTERNAL_H
#include "zheightmap/zheightmap.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef struct { double a[4][4]; } zh_patch;
bool zh_overlap(const void *a, size_t n, const void *b, size_t m);
bool zh_output(const zh_grid *g, const void *p, size_t bytes);
zh_patch zh_cell(const zh_grid *g, size_t x, size_t z);
#endif

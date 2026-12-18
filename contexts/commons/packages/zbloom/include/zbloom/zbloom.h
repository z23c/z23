/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBLOOM_H
#define ZBLOOM_H

#include <stddef.h>

typedef struct {
    double *data;
    size_t width, height, capacity;
} zbloom_plane;

typedef struct {
    unsigned blades;
    double rotation, scale, dispersion;
    double ghost_x, ghost_y;
} zbloom_lens;

bool zbloom_bright(zbloom_plane src, zbloom_plane dst, double threshold, double knee);
bool zbloom_down(zbloom_plane src, zbloom_plane dst, bool karis);
bool zbloom_up(zbloom_plane coarse, zbloom_plane fine, double alpha);
bool zbloom_chain(zbloom_plane base, double *scratch, size_t capacity,
                  unsigned levels, double alpha, bool karis);
bool zbloom_glare(zbloom_plane kernel, zbloom_lens lens, int channel);

#endif

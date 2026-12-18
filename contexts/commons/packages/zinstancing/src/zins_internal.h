// SPDX-License-Identifier: Apache-2.0
#ifndef ZINS_INTERNAL_H
#define ZINS_INTERNAL_H
#include "zinstancing/zinstancing.h"
#include <math.h>

typedef struct {
    struct { uintptr_t begin, end; } span[24];
    unsigned count;
} zins_ranges;

bool zins_add(zins_ranges *ranges, const void *p, size_t n, size_t width);
bool zins_validate(zins_ranges *ranges, const zins_world *w);
bool zins_buffers(zins_ranges *ranges, const zins_output *out);
bool zins_depth(const float *data, size_t samples, uint32_t side, float *build);
void zins_compact(const zins_world *w, zins_output *out);
#endif

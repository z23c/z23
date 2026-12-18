// SPDX-License-Identifier: Apache-2.0
#ifndef ZPFX_INTERNAL_H
#define ZPFX_INTERNAL_H
#include "zpostfx/zpostfx.h"
#include <math.h>

bool zpfx_overlap(const void *a, size_t na, const void *b, size_t nb);
bool zpfx_unit(double value);
double zpfx_pq(double nits);

#endif

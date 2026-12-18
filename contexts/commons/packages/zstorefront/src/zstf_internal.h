/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSTF_INTERNAL_H
#define ZSTF_INTERNAL_H

#include "zstorefront/zstorefront.h"
#include <math.h>
#include <string.h>

#define ZSTF_QUANT_SCALE 100000.0

float zstf_clampf(float v, float lo, float hi);
bool zstf_vec3_finite(const float v[3]);

#endif

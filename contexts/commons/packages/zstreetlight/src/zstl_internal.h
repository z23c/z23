/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSTL_INTERNAL_H
#define ZSTL_INTERNAL_H

#include "zstreetlight/zstreetlight.h"
#include <math.h>
#include <string.h>

#define ZSTL_PI 3.14159265358979323846f
#define ZSTL_QUANT_SCALE 100000.0

float zstl_clampf(float v, float lo, float hi);
bool zstl_in_rangef(float v, float lo, float hi);
bool zstl_vec3_finite(const float v[3]);
bool zstl_weather_valid(const struct zstl_weather_opt *w);
bool zstl_pole_valid(const struct zstl_pole *p);

#endif

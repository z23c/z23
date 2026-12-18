/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWRD_INTERNAL_H
#define ZWRD_INTERNAL_H

#include "zwinterroad/zwinterroad.h"
#include <math.h>
#include <string.h>

#define ZWRD_PI 3.14159265358979323846
#define ZWRD_EUTECTIC_FRAC 0.233
#define ZWRD_EUTECTIC_TEMP_C -21.1
#define ZWRD_LATENT_FUSION_J_KG 334000.0
#define ZWRD_QUANT_SCALE 1000000.0

double zwrd_clamp(double v, double lo, double hi);
bool zwrd_finite_range(double v, double lo, double hi);
bool zwrd_cell_valid(const struct zwrd_cell *cell);
bool zwrd_env_valid(const struct zwrd_env *env);
bool zwrd_grid_valid(const struct zwrd_grid *grid);

#endif

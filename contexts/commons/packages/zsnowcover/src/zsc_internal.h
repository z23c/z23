/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSC_INTERNAL_H
#define ZSC_INTERNAL_H

#include "zsnowcover/zsnowcover.h"

#define ZSC_FRESH_DENSITY 120.0
#define ZSC_WET_DENSITY 450.0
#define ZSC_FRESH_ALBEDO 0.85
#define ZSC_WET_ALBEDO 0.55

enum zcontract_err zsc_validate(const zsc_state *state, const zsc_config *config);
bool zsc_unit(zrc_vec3 v, zrc_vec3 *out);
double zsc_cover(double depth_m, double full_cover_depth_m);
double zsc_mix(double a, double b, double t);

#endif

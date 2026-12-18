/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZS_INTERNAL_H
#define ZS_INTERNAL_H
#include "zsnooker/zsnooker.h"
#include <math.h>
#include <stddef.h>
#define GRAVITY 9.80665
typedef struct { zs_vec acc; double duration; bool flight, skid; } phase;
zs_vec zs_add(zs_vec a, zs_vec b);
zs_vec zs_sub(zs_vec a, zs_vec b);
zs_vec zs_mul(zs_vec a, double k);
double zs_dot(zs_vec a, zs_vec b);
double zs_norm(zs_vec a);
bool zs_sane(zs_ball b);
bool zs_geometry(zs_table t);
phase zs_segment(zs_ball b, zs_cloth c);
bool zs_rebound(zs_ball *a, zs_vec n, double radius, double e, double mu);
#endif

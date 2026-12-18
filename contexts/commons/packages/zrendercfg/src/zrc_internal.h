/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRC_INTERNAL_H
#define ZRC_INTERNAL_H
#include "zrendercfg/zrendercfg.h"
#include <math.h>
#include <stddef.h>

#define ZRC_PI 3.14159265358979323846

bool zrc_disjoint(const void *a, size_t na, const void *b, size_t nb);
bool zrc_finite(zrc_vec3 v);
zrc_vec3 zrc_mul(zrc_mat3 a, zrc_vec3 v);
bool zrc_scalar(double value, double *out);
#endif

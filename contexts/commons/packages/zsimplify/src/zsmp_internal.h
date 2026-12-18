// SPDX-License-Identifier: Apache-2.0
#ifndef ZSMP_INTERNAL_H
#define ZSMP_INTERNAL_H

#include "zsimplify/zsimplify.h"
#include <math.h>

typedef struct { double x[3]; } zs_vec;
typedef struct { const void *ptr; size_t count, width; } zs_span;

double zs_distance(const double a[3], const double b[3]);
bool zs_disjoint(const zs_span *spans, size_t count);
bool zs_finite(zsim_point p);
zs_vec zs_sub(zsim_point a, zsim_point b);
zs_vec zs_cross(zs_vec a, zs_vec b);
double zs_dot(zs_vec a, zs_vec b);
zs_vec zs_normal(zsim_point a, zsim_point b, zsim_point c);
bool zs_prepare(zsim_mesh *m, float weight);
bool zs_merge(zsim_quadric a, zsim_quadric b, zsim_quadric *sum);
double zs_cost(zsim_quadric q, zsim_point p);
zsim_point zs_best(zsim_quadric q, zsim_point a, zsim_point b);
void zs_reduce(zsim_mesh *m, size_t target, zsim_result *result);

#endif

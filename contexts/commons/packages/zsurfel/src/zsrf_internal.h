/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSRF_INTERNAL_H
#define ZSRF_INTERNAL_H
#include "zsurfel/zsurfel.h"
#include <stddef.h>

typedef struct {
    zsr_vec sum;
    double total, coverage;
    uint32_t best, conflict;
} zsrf_sample;

bool zsrf_valid(const zsr_grid *g);
bool zsrf_external(const zsr_grid *g, const void *ptr, size_t size);
bool zsrf_point(zsr_vec p);
bool zsrf_normal(zsr_vec n);
bool zsrf_rgb(zsr_vec c, double limit);
bool zsrf_disk(zsr_disk d);
double zsrf_dot(zsr_vec a, zsr_vec b);
zsr_vec zsrf_delta(zsr_vec a, zsr_vec b);
zsrf_sample zsrf_lookup(const zsr_grid *g, zsr_vec p, zsr_vec n, double radius);
void zsrf_remove(zsr_grid *g, uint32_t i);
#endif

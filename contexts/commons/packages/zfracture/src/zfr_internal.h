// SPDX-License-Identifier: Apache-2.0
#ifndef ZFR_INTERNAL_H
#define ZFR_INTERNAL_H
#include <math.h>
#include <zfracture/zfracture.h>
bool zfr_overlap(const void *a, size_t n, const void *b, size_t m);
bool zfr_build(zfr_cell *c, const double *lo, const double *hi, const zfr_vec *sites, unsigned n,
               unsigned i);
bool zfr_integrate(zfr_cell *c, double density);
#endif

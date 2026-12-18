// SPDX-License-Identifier: Apache-2.0
#ifndef ZSAMPLE_H
#define ZSAMPLE_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double x, y; } zsmp_vec2;
typedef struct { double x, y, z; } zsmp_vec3;
typedef struct { double cutoff; size_t alias; } zsmp_bin;

// Dimensions 0..3. Invalid scalar requests return NaN.
double zsmp_sobol_owen(uint32_t index, unsigned dim, uint32_t seed);
double zsmp_halton(uint32_t index, unsigned dim);
zsmp_vec2 zsmp_r2(uint32_t index);

// Uniform inputs in [0,1). PDFs are densities per unit solid angle.
// ve points outward above +Z. The returned PDF is for h, before reflection.
bool zsmp_disk(double u, double v, zsmp_vec2 *p);
bool zsmp_cosine(double u, double v, zsmp_vec3 *w, double *pdf);
bool zsmp_ggx_vndf(zsmp_vec3 ve, double ax, double ay, double u, double v,
                   zsmp_vec3 *h, double *pdf);

// Inputs are finite nonnegative sample-count times density products.
// Two zero inputs split equally.
double zsmp_mis_balance(double a, double b);
double zsmp_mis_power2(double a, double b);

// Three disjoint arrays of n elements. Sample only a successfully built table.
// Invalid draws return SIZE_MAX.
bool zsmp_alias_build(const double *weights, size_t n, zsmp_bin *table, size_t *scratch);
size_t zsmp_alias_sample(const zsmp_bin *table, size_t n, double u);

uint64_t zsmp_digest(void);
#endif

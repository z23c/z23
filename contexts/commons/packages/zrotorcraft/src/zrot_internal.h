// SPDX-License-Identifier: Apache-2.0
#ifndef ZROT_INTERNAL_H
#define ZROT_INTERNAL_H

#include <zrotorcraft/zrotorcraft.h>
#include <math.h>
#include <stddef.h>

#define ZROT_PI 3.14159265358979323846
#define ZROT_G 9.80665
#define OVERLAP(a,b) zr_overlap((a), sizeof *(a), (b), sizeof *(b))

bool zr_overlap(const void *a, size_t n, const void *b, size_t m);
bool zr_finite(const double *v, size_t n);
bool zr_model(const zrot_model *m);
bool zr_state(const zrot_state *s);
void zr_rotate(const double q[4], const double v[3], double sign, double out[3]);
double zr_gain(const zrot_model *m);
double zr_ground(double radius, double height);
bool zr_flow(const zrot_model *m, double thrust, double planar, double vi,
             double height, zrot_flow *out);

#endif

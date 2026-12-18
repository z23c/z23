// SPDX-License-Identifier: Apache-2.0
#include "zopt_internal.h"

typedef struct {
    double fraction;
    unsigned stride;
} axis;

static void descending(axis *a, axis *b)
{
    if (a->fraction < b->fraction) {
        axis tmp = *a;
        *a = *b;
        *b = tmp;
    }
}

static bool interpolate(const zopt_rgb *lut, unsigned base, axis a[3], zopt_rgb *out)
{
    // Each permutation walks one tetrahedron from 000 to 111.
    descending(&a[0], &a[1]);
    descending(&a[1], &a[2]);
    descending(&a[0], &a[1]);
    double weights[] = {1 - a[0].fraction, a[0].fraction - a[1].fraction,
                        a[1].fraction - a[2].fraction, a[2].fraction};
    double sum[3] = {};
    for (unsigned k = 0; k < 4; ++k) {
        if (k)
            base += a[k - 1].stride;
        for (unsigned c = 0; c < 3; ++c) {
            float value = lut[base].v[c];
            if (!isfinite(value))
                return false;
            sum[c] += weights[k] * value;
        }
    }
    for (unsigned c = 0; c < 3; ++c)
        out->v[c] = (float)fmax(-FLT_MAX, fmin(FLT_MAX, sum[c]));
    return true;
}

bool zopt_grade(const zopt_rgb *lut, size_t entries, unsigned n,
                zopt_rgb input, zopt_rgb *out)
{
    if (!lut || !out || n < 2 || n > 33 || entries < n*n*n || !valid_rgb(input))
        return false;
    axis a[3];
    unsigned base = 0, stride = 1;
    for (unsigned i = 0; i < 3; ++i) {
        if (input.v[i] > 1)
            return false;
        double coordinate = (double)input.v[i] * (n - 1);
        unsigned cell = (unsigned)fmin(n - 2, coordinate);
        base += cell * stride;
        a[i] = (axis){coordinate - cell, stride};
        stride *= n;
    }
    return interpolate(lut, base, a, out);
}

bool zopt_coc(float focal_mm, float f_stop, float focus_m, float depth_m,
              float sensor_mm, uint32_t viewport_w, double *diameter_px)
{
    double focus_mm = 1000.0 * focus_m;
    if (!diameter_px || !positive(focal_mm) || !positive(f_stop)
        || !positive(focus_m) || !positive(depth_m) || !positive(sensor_mm)
        || !viewport_w || focus_mm <= focal_mm)
        return false;
    double scale = (double)focal_mm * focal_mm / (f_stop * (focus_mm - focal_mm));
    *diameter_px = scale * (((double)depth_m - focus_m) / depth_m)
                 * viewport_w / sensor_mm;
    return true;
}

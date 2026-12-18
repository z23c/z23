/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

static int zmip_ifloor(double x)
{
    int i = (int)x;
    if ((double)i > x) i--;
    return i;
}

static int zmip_iceil(double x)
{
    int i = (int)x;
    if ((double)i < x) i++;
    return i;
}

static void zmip_bounds(uint32_t dst_i, uint32_t src_n, uint32_t dst_n,
                        int *lo, int *hi, double *center, double *scale)
{
    double sc = (double)dst_n / (double)src_n;
    double c, support;
    int a, b;
    if (sc > 1.0) sc = 1.0;
    support = 2.0 / sc;
    c = ((double)dst_i + 0.5) * ((double)src_n / (double)dst_n) - 0.5;
    a = zmip_ifloor(c - support);
    b = zmip_iceil(c + support);
    if (a < 0) a = 0;
    if (b > (int)src_n) b = (int)src_n;
    if (a > b) a = b;
    *lo = a;
    *hi = b;
    *center = c;
    *scale = sc;
}

static double zmip_kernel(int filter, double dist, double beta)
{
    if (filter == ZMIP_FILTER_LANCZOS2) return zmip_lanczos2(dist);
    return zmip_kaiser_sinc(dist, beta);
}

static void zmip_write_avg(const double acc[4], double wsum, float *out)
{
    int c;
    if (wsum > -1e-15 && wsum < 1e-15) {
        for (c = 0; c < 4; c++) out[c] = 0.f;
        return;
    }
    for (c = 0; c < 4; c++) out[c] = (float)(acc[c] / wsum);
}

static void zmip_add_sample(double acc[4], double *wsum, double w,
                            const float s[4])
{
    int c;
    for (c = 0; c < 4; c++) acc[c] += w * (double)s[c];
    *wsum += w;
}

static void zmip_sinc_horizontal(const struct zmip_view *src, int transfer,
                                 int filter, double beta,
                                 float *horiz, uint32_t dst_w)
{
    uint32_t y, x;
    for (y = 0; y < src->height; y++) {
        for (x = 0; x < dst_w; x++) {
            int lo, hi, j;
            double center, scale, wsum = 0.0;
            double acc[4] = {0, 0, 0, 0};
            zmip_bounds(x, src->width, dst_w, &lo, &hi, &center, &scale);
            for (j = lo; j < hi; j++) {
                double dist = ((double)j - center) * scale;
                float s[4];
                zmip_load4(src, (size_t)y * src->width + (uint32_t)j,
                           transfer, s);
                zmip_add_sample(acc, &wsum, zmip_kernel(filter, dist, beta), s);
            }
            zmip_write_avg(acc, wsum, horiz + ((size_t)y * dst_w + x) * 4u);
        }
    }
}

static void zmip_sinc_vertical(const float *horiz, uint32_t src_h,
                               uint32_t dst_w, int filter, double beta,
                               float *tile, uint32_t dst_h)
{
    uint32_t y, x;
    for (y = 0; y < dst_h; y++) {
        int lo, hi, row;
        double center, scale;
        zmip_bounds(y, src_h, dst_h, &lo, &hi, &center, &scale);
        for (x = 0; x < dst_w; x++) {
            double acc[4] = {0, 0, 0, 0};
            double wsum = 0.0;
            for (row = lo; row < hi; row++) {
                double dist = ((double)row - center) * scale;
                const float *s = horiz + ((size_t)row * dst_w + x) * 4u;
                zmip_add_sample(acc, &wsum, zmip_kernel(filter, dist, beta), s);
            }
            zmip_write_avg(acc, wsum, tile + ((size_t)y * dst_w + x) * 4u);
        }
    }
}

void zmip_sinc_reduce(const struct zmip_view *src, int transfer,
                      int filter, float beta,
                      float *horiz, float *tile,
                      uint32_t dst_w, uint32_t dst_h)
{
    double b = (double)beta;
    if (!(b > 0.0)) b = 6.0;
    if (b > 20.0) b = 20.0;
    zmip_sinc_horizontal(src, transfer, filter, b, horiz, dst_w);
    zmip_sinc_vertical(horiz, src->height, dst_w, filter, b, tile, dst_h);
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmip_internal.h"

static void zmip_coverage(uint32_t dst_i, uint32_t src_n, uint32_t dst_n,
                          uint32_t *lo_out, uint32_t *hi_out,
                          double *start_out, double *stop_out)
{
    double start = (double)dst_i * (double)src_n / (double)dst_n;
    double stop = (double)(dst_i + 1u) * (double)src_n / (double)dst_n;
    uint32_t lo = (uint32_t)start;
    uint32_t hi = (uint32_t)stop;
    if ((double)hi < stop) hi++;
    if (hi > src_n) hi = src_n;
    if (lo >= hi && hi > 0) lo = hi - 1u;
    *lo_out = lo;
    *hi_out = hi;
    *start_out = start;
    *stop_out = stop;
}

static double zmip_overlap(uint32_t j, double start, double stop)
{
    double left = (double)j;
    double right = left + 1.0;
    if (left < start) left = start;
    if (right > stop) right = stop;
    if (right <= left) return 0.0;
    return right - left;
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

static void zmip_box_horizontal(const struct zmip_view *src, int transfer,
                                float *horiz, uint32_t dst_w)
{
    uint32_t y, x;
    for (y = 0; y < src->height; y++) {
        for (x = 0; x < dst_w; x++) {
            uint32_t lo, hi, j;
            double start, stop, wsum = 0.0;
            double acc[4] = {0, 0, 0, 0};
            zmip_coverage(x, src->width, dst_w, &lo, &hi, &start, &stop);
            for (j = lo; j < hi; j++) {
                double w = zmip_overlap(j, start, stop);
                float s[4];
                int c;
                zmip_load4(src, (size_t)y * src->width + j, transfer, s);
                for (c = 0; c < 4; c++) acc[c] += w * (double)s[c];
                wsum += w;
            }
            zmip_write_avg(acc, wsum, horiz + ((size_t)y * dst_w + x) * 4u);
        }
    }
}

static void zmip_box_vertical(const float *horiz, uint32_t src_h,
                              uint32_t dst_w, float *tile, uint32_t dst_h)
{
    uint32_t y, x;
    for (y = 0; y < dst_h; y++) {
        uint32_t lo, hi, row;
        double start, stop;
        zmip_coverage(y, src_h, dst_h, &lo, &hi, &start, &stop);
        for (x = 0; x < dst_w; x++) {
            double acc[4] = {0, 0, 0, 0};
            double wsum = 0.0;
            for (row = lo; row < hi; row++) {
                double w = zmip_overlap(row, start, stop);
                const float *s = horiz + ((size_t)row * dst_w + x) * 4u;
                int c;
                for (c = 0; c < 4; c++) acc[c] += w * (double)s[c];
                wsum += w;
            }
            zmip_write_avg(acc, wsum, tile + ((size_t)y * dst_w + x) * 4u);
        }
    }
}

void zmip_box_reduce(const struct zmip_view *src, int transfer,
                     float *horiz, float *tile,
                     uint32_t dst_w, uint32_t dst_h)
{
    zmip_box_horizontal(src, transfer, horiz, dst_w);
    zmip_box_vertical(horiz, src->height, dst_w, tile, dst_h);
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmips_internal.h"

#include <math.h>

static void add4(double *a0, double *a1, double *a2, double *a3, double *wsum,
                 double w, const float s[4])
{
    *a0 = fma(w, (double)s[0], *a0);
    *a1 = fma(w, (double)s[1], *a1);
    *a2 = fma(w, (double)s[2], *a2);
    *a3 = fma(w, (double)s[3], *a3);
    *wsum += w;
}

static void store_avg(float *dst, double a0, double a1, double a2, double a3,
                      double wsum)
{
    if (wsum > -1.0e-18 && wsum < 1.0e-18) {
        dst[0] = 0.f;
        dst[1] = 0.f;
        dst[2] = 0.f;
        dst[3] = 0.f;
        return;
    }
    dst[0] = (float)(a0 / wsum);
    dst[1] = (float)(a1 / wsum);
    dst[2] = (float)(a2 / wsum);
    dst[3] = (float)(a3 / wsum);
}

static void sample_at(const struct zmips_image *src, const float *buf,
                      uint32_t buf_w, int space, int x, int y, float out[4])
{
    size_t i;
    if (src) {
        i = (size_t)y * (size_t)src->width + (size_t)x;
        zmips_load4(src, i, space, out);
        return;
    }
    i = ((size_t)y * (size_t)buf_w + (size_t)x) * 4u;
    out[0] = buf[i];
    out[1] = buf[i + 1u];
    out[2] = buf[i + 2u];
    out[3] = buf[i + 3u];
}

static void conv(const struct zmips_image *src, const float *buf, uint32_t buf_w,
                 float *dst, uint32_t dst_w, int along_x,
                 uint32_t src_n, uint32_t dst_n, uint32_t side_n,
                 int space, int filter, int wrap, double beta)
{
    uint32_t a, b;
    for (a = 0; a < dst_n; a++) {
        struct zmips_span sp;
        zmips_span(filter, a, src_n, dst_n, &sp);
        for (b = 0; b < side_n; b++) {
            double a0 = 0.0;
            double a1 = 0.0;
            double a2 = 0.0;
            double a3 = 0.0;
            double wsum = 0.0;
            int j;
            float *out;
            for (j = sp.lo; j < sp.hi; j++) {
                float s[4];
                int idx = zmips_wrap(j, (int)src_n, wrap);
                int x;
                int y;
                double w = zmips_weight(filter, j, &sp, beta);
                if (along_x) {
                    x = idx;
                    y = (int)b;
                } else {
                    x = (int)b;
                    y = idx;
                }
                sample_at(src, buf, buf_w, space, x, y, s);
                add4(&a0, &a1, &a2, &a3, &wsum, w, s);
            }
            if (along_x) out = dst + ((size_t)b * dst_w + a) * 4u;
            else out = dst + ((size_t)a * dst_w + b) * 4u;
            store_avg(out, a0, a1, a2, a3, wsum);
        }
    }
}

void zmips_reduce(const struct zmips_image *src, int space, int filter, int wrap,
                  double beta, float *horiz, float *tile,
                  uint32_t dst_w, uint32_t dst_h)
{
    conv(src, NULL, 0, horiz, dst_w, 1, src->width, dst_w, src->height,
         space, filter, wrap, beta);
    conv(NULL, horiz, dst_w, tile, dst_w, 0, src->height, dst_h, dst_w,
         space, filter, wrap, beta);
}

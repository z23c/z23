/* SPDX-License-Identifier: Apache-2.0 */
#include "common.h"

static size_t valid_pair(const float *a, const float *b, uint32_t w, uint32_t h)
{
    size_t n = 3 * pixels(w, h);
    struct span s[] = {{a, n * sizeof *a}, {b, n * sizeof *b}};
    return layout(s, 2, 0) && finite_plane(a, n, false) && finite_plane(b, n, false) ? n : 0;
}

double zdn_metric_rmse(const float *a, const float *b, uint32_t w, uint32_t h)
{
    size_t n = valid_pair(a, b, w, h);
    if (!n)
        return -1;
    double sum = 0;
    for (size_t i = 0; i < n; ++i) {
        double diff = (double)a[i] - b[i];
        sum += diff * diff;
    }
    return sqrt(sum / n);
}

double zdn_metric_psnr(const float *a, const float *b, uint32_t w, uint32_t h)
{
    double e = zdn_metric_rmse(a, b, w, h);
    if (e < 0)
        return -INFINITY;
    return e == 0 ? INFINITY : -20 * log10(e);
}

/* Population covariance in a sliding 7x7 box with replicated borders. */
static double window(const float *a, const float *b, uint32_t w, uint32_t h,
                     int64_t x, int64_t y)
{
    double u = 0, v = 0, aa = 0, bb = 0, ab = 0;
    int n = 0;
    for (int j = -3; j <= 3; ++j)
        for (int i = -3; i <= 3; ++i) {
            size_t p = 3 * index_at(x + i, y + j, w, h);
            double du = a[p] - u, dv = b[p] - v;
            u += du / ++n;
            v += dv / n;
            aa += du * (a[p] - u);
            bb += dv * (b[p] - v);
            ab += du * (b[p] - v);
        }
    return clamp((2 * u * v + .0001) / (u*u + v*v + .0001) *
                 ((2 * ab + n * .0009) / (aa + bb + n * .0009)), -1, 1);
}

double zdn_metric_ssim(const float *a, const float *b, uint32_t w, uint32_t h)
{
    size_t n = valid_pair(a, b, w, h);
    if (!n)
        return -INFINITY;
    double sum = 0;
    for (size_t i = 0; i < n; ++i)
        sum += window(a + i%3, b + i%3, w, h, i/3%w, i/3/w);
    return sum / n;
}

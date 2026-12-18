/* SPDX-License-Identifier: Apache-2.0 */
#include "zocean/zocean.h"
#include <math.h>

static void transform(zoc_complex *a, size_t n, size_t stride, bool inverse)
{
    for (size_t i = 1, j = 0; i < n; ++i) {
        size_t bit = n >> 1;
        while (j & bit) {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if (i < j) {
            zoc_complex t = a[i * stride];
            a[i * stride] = a[j * stride];
            a[j * stride] = t;
        }
    }
    for (size_t half = 1; half < n; half *= 2) {
        double angle = (inverse ? 1 : -1) * 3.14159265358979323846 / half;
        for (size_t k = 0; k < half; ++k) {
            double c = cos(angle * k), s = sin(angle * k);
            for (size_t i = k; i < n; i += 2 * half) {
                zoc_complex *p = a + i * stride, *q = p + half * stride;
                double r = q->re * c - q->im * s, t = q->im * c + q->re * s;
                *q = (zoc_complex){p->re - r, p->im - t};
                *p = (zoc_complex){p->re + r, p->im + t};
            }
        }
    }
    if (inverse) {
        for (size_t i = 0; i < n; ++i) {
            a[i * stride].re /= n;
            a[i * stride].im /= n;
        }
    }
}

bool zoc_fft1d(zoc_complex *a, size_t n, bool inverse)
{
    if (!a || !n || (n & (n - 1)) || n > SIZE_MAX / sizeof *a)
        return false;
    transform(a, n, 1, inverse);
    return true;
}

bool zoc_fft2d(zoc_complex *a, size_t n, bool inverse)
{
    if (!a || !n || (n & (n - 1)) || n > SIZE_MAX / sizeof *a / n)
        return false;
    for (size_t i = 0; i < n; ++i)
        transform(a + i * n, n, 1, inverse);
    for (size_t i = 0; i < n; ++i)
        transform(a + i, n, n, inverse);
    return true;
}

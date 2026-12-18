/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZV_EXACT_H
#define ZV_EXACT_H
#include <float.h>
#include <string.h>

_Static_assert(sizeof(double) == 8 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);

static uint64_t bits(double x)
{
    uint64_t u;
    memcpy(&u, &x, sizeof u);
    return u;
}

/* Magnitude in units of 2^-1074, split into base 4096 digits. */
typedef struct {
    int64_t d[5];
    unsigned shift;
    int sign;
} factor;

static factor split(double x)
{
    uint64_t u = bits(x), m = u & ((UINT64_C(1) << 52) - 1);
    unsigned e = (unsigned)(u >> 52) & 2047;
    if (e) m |= UINT64_C(1) << 52;
    factor f = {.shift = e ? e - 1 : 0, .sign = u >> 63 ? -1 : 1};
    for (int i = 0; i < 5; ++i, m >>= 12) f.d[i] = m & 4095;
    return f;
}

/* At most 48 products of three 2098-bit integers. Each bin sums
   at most 48 * 125 terms smaller than 2^47 before propagation. */
enum { bins = 528 };
typedef struct { int64_t d[bins]; } accumulator;

static void product(accumulator *s, double x, double y, double z, int sign)
{
    if (!x || !y || !z) return;
    factor a = split(x), b = split(y), c = split(z);
    unsigned n = a.shift + b.shift + c.shift;
    int scale = sign * a.sign * b.sign * c.sign * (1 << (n % 12));
    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < 5; ++j) {
            int64_t ab = a.d[i] * b.d[j] * scale;
            for (int k = 0; k < 5; ++k)
                s->d[n/12 + i + j + k] += ab * c.d[k];
        }
}

static int polarity(const accumulator *s)
{
    int64_t carry = 0;
    bool nonzero = false;
    for (int i = 0; i < bins; ++i) {
        int64_t v = s->d[i] + carry;
        int64_t rem = (v % 4096 + 4096) % 4096;
        nonzero |= rem != 0;
        carry = (v - rem) / 4096;
    }
    return carry < 0 ? -1 : (int)nonzero;
}

static zv_vec rotate(zv_vec a)
{
    return (zv_vec){a.y,a.z,a.x};
}

/* Expand differences before multiplying to retain cancellation exactly. */
static int det(zv_vec a, zv_vec b, zv_vec c, zv_vec d, zv_vec e, zv_vec f)
{
    accumulator s = {0};
    zv_vec u[] = {a,b}, v[] = {c,d}, w[] = {e,f};
    for (unsigned mask = 0; mask < 8; ++mask) {
        zv_vec x = u[mask&1], y = v[(mask>>1)&1], z = w[mask>>2];
        int sign = ((mask ^ (mask>>1) ^ (mask>>2)) & 1) ? -1 : 1;
        for (int i = 0; i < 3; ++i) {
            product(&s,x.x,y.y,z.z,sign);
            product(&s,x.x,y.z,z.y,-sign);
            x = rotate(x);
            y = rotate(y);
            z = rotate(z);
        }
    }
    return polarity(&s);
}

static const zv_vec zero = {0};
static const zv_vec axis[] = {{1,0,0},{0,1,0},{0,0,1}};

static bool triangle(zv_vec a, zv_vec b, zv_vec c)
{
    for (int i = 0; i < 3; ++i)
        if (det(b,a,c,a,axis[i],zero)) return true;
    return false;
}
#endif

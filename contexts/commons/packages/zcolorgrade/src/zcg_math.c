/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcg_internal.h"

#include <string.h>

/* Elementary functions evaluated with one parenthesized double polynomial so
 * every translation of this file produces the same grade samples. */

static double zcg_exp_taylor(double u)
{
    double t = 1.0;
    for (int n = 16; n >= 1; --n)
        t = 1.0 + u * t / (double)n;
    return t;
}

static void zcg_mantissa(double x, double *mant, int *exp);

static int zcg_round_half(double x)
{
    if (x >= 0.0)
        return (int)(x + 0.5);
    return (int)(x - 0.5);
}

static double zcg_ldexp(double unit, int n)
{
    uint64_t bits;
    double mant;
    int exp;
    if (!(unit > 0.0))
        return 0.0;
    zcg_mantissa(unit, &mant, &exp);
    exp += n;
    if (exp > 1023)
        return 1.7976931348623157e308;
    if (exp < -1022)
        return 0.0;
    memcpy(&bits, &mant, sizeof bits);
    bits &= UINT64_C(0x800fffffffffffff);
    bits |= (uint64_t)(exp + 1023) << 52;
    memcpy(&mant, &bits, sizeof bits);
    return mant;
}

double zcg_d_exp2(double x)
{
    int n;
    double frac;
    if (x == 0.0)
        return 1.0;
    if (x > 1023.0)
        return 1.7976931348623157e308;
    if (x < -1074.0)
        return 0.0;
    n = zcg_round_half(x);
    frac = x - (double)n;
    return zcg_ldexp(zcg_exp_taylor(frac * 0.693147180559945309417), n);
}

static void zcg_mantissa(double x, double *mant, int *exp)
{
    uint64_t bits;
    int biased, shift = 0;
    memcpy(&bits, &x, sizeof bits);
    biased = (int)((bits >> 52) & 0x7ffu);
    if (biased == 0) {
        x *= 4503599627370496.0;
        memcpy(&bits, &x, sizeof bits);
        biased = (int)((bits >> 52) & 0x7ffu);
        shift = 52;
    }
    *exp = biased - 1023 - shift;
    bits = (bits & UINT64_C(0x800fffffffffffff)) | UINT64_C(0x3ff0000000000000);
    memcpy(mant, &bits, sizeof bits);
}

static double zcg_ln_reduced(double m)
{
    double z = (m - 1.0) / (m + 1.0);
    double z2 = z * z;
    double t = 0.0;
    for (int n = 15; n >= 0; --n)
        t = z2 * t + 1.0 / (double)(2 * n + 1);
    return 2.0 * z * t;
}

static double zcg_log2(double x)
{
    double m;
    int e;
    if (!(x > 0.0))
        return -1024.0;
    zcg_mantissa(x, &m, &e);
    if (m > 1.4142135623730951) {
        m *= 0.5;
        e += 1;
    }
    return zcg_ln_reduced(m) * 1.44269504088896340736 + (double)e;
}

double zcg_d_pow(double x, double y)
{
    if (y == 0.0 || x == 1.0)
        return 1.0;
    if (y == 1.0)
        return x;
    if (!(x > 0.0))
        return 0.0;
    return zcg_d_exp2(y * zcg_log2(x));
}

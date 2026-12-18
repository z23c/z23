/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zfl_internal.h"

#include <stdint.h>

int zfl_pcm_bytes(uint32_t frames, size_t *out)
{
    if (!out || frames == 0u)
        return 0;
    if (frames > 0x3fffffffu)
        return 0;
    *out = (size_t)frames * sizeof(float);
    return 1;
}

int zfl_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t a0;
    uintptr_t b0;
    uintptr_t a1;
    uintptr_t b1;
    if (!a || !b || a_bytes == 0u || b_bytes == 0u)
        return 0;
    a0 = (uintptr_t)a;
    b0 = (uintptr_t)b;
    if (a_bytes > UINTPTR_MAX - a0 || b_bytes > UINTPTR_MAX - b0)
        return 1;
    a1 = a0 + a_bytes;
    b1 = b0 + b_bytes;
    return a0 < b1 && b0 < a1;
}

int zfl_finite_f(float x)
{
    union {
        float f;
        uint32_t u;
    } bits;
    bits.f = x;
    return ((bits.u >> 23) & 0xffu) != 0xffu;
}

float zfl_flush(float x)
{
    union {
        float f;
        uint32_t u;
    } bits;
    uint32_t exp;
    bits.f = x;
    exp = (bits.u >> 23) & 0xffu;
    if (exp == 0u || exp == 0xffu)
        return 0.0f;
    return x;
}

float zfl_soft(float x)
{
    float mag;
    float x2;
    float y;
    if (x != x)
        return 0.0f;
    if (x > 3.0f)
        return 1.0f;
    if (x < -3.0f)
        return -1.0f;
    mag = x < 0.0f ? -x : x;
    if (!(mag > 1.0e-20f))
        return 0.0f;
    x2 = mag * mag;
    y = mag * (27.0f + x2) / (27.0f + 9.0f * x2);
    if (y > 1.0f)
        y = 1.0f;
    if (x < 0.0f)
        return -y;
    return y;
}

uint64_t zfl_splitmix(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

float zfl_unit_signed(uint64_t *state)
{
    uint32_t bits = (uint32_t)(zfl_splitmix(state) >> 40);
    int32_t centered = (int32_t)bits - 8388608;
    return (float)centered * (1.0f / 8388608.0f);
}

float zfl_sine_cycle(float phase)
{
    float x;
    float sign = 1.0f;
    if (!(phase > 0.0f))
        phase = 0.0f;
    if (phase >= 1.0f)
        phase -= (float)(int)phase;
    x = phase;
    if (x >= 0.5f) {
        x -= 0.5f;
        sign = -1.0f;
    }
    return sign * (16.0f * x * (0.5f - x));
}

void zfl_sincos(double radians, double *sin_out, double *cos_out)
{
    const double pi = 3.14159265358979323846;
    const double half_pi = 1.57079632679489661923;
    double x = radians;
    double x2;
    double sterm;
    double cterm;
    double s;
    double c;
    int i;
    int neg_cos = 0;
    if (x < 0.0)
        x = 0.0;
    if (x > pi)
        x = pi;
    if (x > half_pi) {
        x = pi - x;
        neg_cos = 1;
    }
    x2 = x * x;
    sterm = x;
    cterm = 1.0;
    s = x;
    c = 1.0;
    for (i = 1; i <= 10; i++) {
        cterm *= -x2 / (double)((2 * i - 1) * (2 * i));
        c += cterm;
        sterm *= -x2 / (double)((2 * i) * (2 * i + 1));
        s += sterm;
    }
    if (neg_cos)
        c = -c;
    if (sin_out)
        *sin_out = s;
    if (cos_out)
        *cos_out = c;
}

double zfl_exp_neg(double magnitude)
{
    double term = 1.0;
    double sum = 1.0;
    double neg;
    int i;
    if (!(magnitude > 0.0))
        return 1.0;
    if (magnitude > 40.0)
        return 0.0;
    neg = -magnitude;
    for (i = 1; i <= 20; i++) {
        term *= neg / (double)i;
        sum += term;
    }
    if (sum < 0.0)
        sum = 0.0;
    if (sum > 1.0)
        sum = 1.0;
    return sum;
}

double zfl_sqrt(double x)
{
    double guess;
    int i;
    if (!(x > 0.0))
        return 0.0;
    guess = x < 1.0 ? x : 1.0;
    for (i = 0; i < 24; i++)
        guess = 0.5 * (guess + x / guess);
    return guess;
}

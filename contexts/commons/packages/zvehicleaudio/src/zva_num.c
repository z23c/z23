/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zva_internal.h"

#include <math.h>
#include <stdint.h>

double zva_pi(void)
{
    return 0x1.921fb54442d18p+1;
}

int zva_finite(double x)
{
    return isfinite(x) ? 1 : 0;
}

double zva_clamp(double x, double lo, double hi)
{
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

double zva_smoothing(double alpha_48k, double rate)
{
    /* log1p(-alpha_48k) is -1 / (tau * 48000). */
    return -expm1(log1p(-alpha_48k) * (48000.0 / rate));
}

double zva_wrap(double phase, double period)
{
    double turns;
    if (!zva_finite(phase)) return 0;
    if (phase >= 0 && phase < period) return phase;
    turns = phase / period;
    if (!(turns < 1000000.0 && turns > -1000000.0)) return 0;
    if (turns > 0) phase -= period * (double)(uint64_t)turns;
    else phase -= period * (double)(int64_t)turns;
    if (phase < 0) phase += period;
    if (phase >= period) phase -= period;
    return phase;
}

double zva_noise(uint32_t *state)
{
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    if (x == 0) x = 0xA5A5u;
    *state = x;
    return (double)(x >> 8) * (1.0 / 8388608.0) - 1.0;
}

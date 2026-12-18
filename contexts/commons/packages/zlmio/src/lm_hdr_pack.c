// SPDX-License-Identifier: Apache-2.0
#include "zlmi_internal.h"

static uint32_t rounded(uint32_t n, unsigned shift)
{
    uint32_t q = n >> shift;
    uint32_t mid = 1u << (shift-1);
    return (n + mid - 1 + (q & 1)) >> shift;
}

uint16_t zlmi_half(float value)
{
    uint32_t u = zlmi_bits(value);
    uint32_t sign = (u >> 16) & 0x8000;
    uint32_t e = (u >> 23) & 255;
    uint32_t m = u & 0x7fffff;
    if (e == 255)
        return sign | (m ? 0x7e00 : 0x7c00);
    if (e < 102)
        return sign;
    if (e < 113)
        return sign | rounded(m | 0x800000, 126-e);
    if (e > 142)
        return sign | 0x7c00;
    return sign | (((e-112) << 10) + rounded(m, 13));
}

float zlmi_float(uint16_t half)
{
    uint32_t sign = (uint32_t)(half & 0x8000) << 16;
    uint32_t e = (half >> 10) & 31;
    uint32_t m = half & 1023;
    if (!e) {
        float v = m * 0x1p-24f;
        return sign ? -v : v;
    }
    return zlmi_value(sign | ((e == 31 ? 255u : e+112) << 23) | (m << 13));
}

// Quantize in units of 2^(e-24), with halfway cases rounded upwards.
static uint32_t channel(float v, unsigned e)
{
    double step = zlmi_value((103u+e) << 23);
    return (uint32_t)((double)v / step + 0.5);
}

uint32_t zlmi_pack(const float rgb[3])
{
    float c[3], peak = 0;
    for (unsigned i = 0; i < 3; ++i) {
        float v = rgb[i];
        c[i] = !(v > 0) ? 0 : v > 65408 ? 65408 : v;
        if (peak < c[i])
            peak = c[i];
    }
    unsigned exp = zlmi_bits(peak) >> 23;
    unsigned e = exp > 111 ? exp-111 : 0;
    if (channel(peak, e) == 512)
        ++e;
    return (e << 27) | (channel(c[2], e) << 18) |
           (channel(c[1], e) << 9) | channel(c[0], e);
}

void zlmi_unpack(uint32_t word, float rgb[3])
{
    float step = zlmi_value((103u + (word >> 27)) << 23);
    for (unsigned i = 0; i < 3; ++i)
        rgb[i] = ((word >> (9*i)) & 511) * step;
}

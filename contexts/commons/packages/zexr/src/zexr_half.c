/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr_internal.h"

#include <string.h>

static_assert(sizeof(float) == 4, "binary32 float");

uint32_t zexr_f32_bits(float f)
{
    uint32_t u;
    memcpy(&u, &f, 4);
    return u;
}

float zexr_bits_f32(uint32_t bits)
{
    float f;
    memcpy(&f, &bits, 4);
    return f;
}

static uint32_t f16_subnormal(uint32_t sign, uint32_t mant)
{
    uint32_t exp = 113u;
    while ((mant & 0x400u) == 0u) {
        mant <<= 1;
        exp--;
    }
    mant &= 0x3ffu;
    return sign | (exp << 23) | (mant << 13);
}

static uint32_t f16_special(uint32_t sign, uint32_t exp, uint32_t mant)
{
    uint32_t payload;
    if (exp == 31u) {
        payload = mant << 13;
        if (mant != 0u) payload |= 0x00400000u;
        return sign | 0x7f800000u | payload;
    }
    if (mant == 0u) return sign;
    return f16_subnormal(sign, mant);
}

uint32_t zexr_f16_to_f32_bits(uint16_t h)
{
    uint32_t sign = (uint32_t)(h & 0x8000u) << 16;
    uint32_t exp = ((uint32_t)h >> 10) & 0x1fu;
    uint32_t mant = (uint32_t)h & 0x3ffu;
    uint32_t e;
    if (exp == 0u || exp == 31u) return f16_special(sign, exp, mant);
    e = exp + (127u - 15u);
    return sign | (e << 23) | (mant << 13);
}

static uint16_t f32_nonfinite(uint32_t sign, uint32_t mant)
{
    uint32_t payload;
    if (mant == 0u) return (uint16_t)(sign | 0x7c00u);
    payload = (mant >> 13) | 0x200u;
    return (uint16_t)(sign | 0x7c00u | (payload & 0x3ffu));
}

static uint16_t f32_to_sub(uint32_t sign, uint32_t exp, uint32_t mant)
{
    uint32_t sig, shift, mag, halfb, rem;
    if (exp < 102u) return (uint16_t)sign;
    sig = mant | 0x00800000u;
    shift = 126u - exp;
    mag = sig >> shift;
    halfb = 1u << (shift - 1u);
    rem = sig & ((1u << shift) - 1u);
    if (rem > halfb || (rem == halfb && (mag & 1u) != 0u)) mag++;
    if (mag > 0x3ffu) return (uint16_t)(sign | 0x0400u);
    return (uint16_t)(sign | mag);
}

static uint16_t f32_to_norm(uint32_t sign, int32_t e, uint32_t mant)
{
    uint32_t mag = mant >> 13;
    uint32_t rem = mant & 0x1fffu;
    if (rem > 0x1000u || (rem == 0x1000u && (mag & 1u) != 0u)) {
        mag++;
        if (mag == 0x400u) {
            mag = 0u;
            e++;
            if (e >= 31) return (uint16_t)(sign | 0x7c00u);
        }
    }
    return (uint16_t)(sign | ((uint32_t)e << 10) | mag);
}

uint16_t zexr_f32_to_f16_bits(uint32_t f)
{
    uint32_t sign = (f >> 16) & 0x8000u;
    uint32_t exp = (f >> 23) & 0xffu;
    uint32_t mant = f & 0x7fffffu;
    int32_t e;
    if (exp == 255u) return f32_nonfinite(sign, mant);
    if (exp == 0u) return (uint16_t)sign;
    e = (int32_t)exp - 127 + 15;
    if (e >= 31) return (uint16_t)(sign | 0x7c00u);
    if (e <= 0) return f32_to_sub(sign, exp, mant);
    return f32_to_norm(sign, e, mant);
}

float zexr_f16_to_f32(uint16_t h)
{
    return zexr_bits_f32(zexr_f16_to_f32_bits(h));
}

uint16_t zexr_f32_to_f16(float x)
{
    return zexr_f32_to_f16_bits(zexr_f32_bits(x));
}

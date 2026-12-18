/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Shared predicates, little-endian primitives and FNV-1a-64. */
#include "zavt_internal.h"

#include <math.h>
#include <string.h>

bool zavt_canonical(double value)
{
    return isfinite(value) && (value != 0.0 || !signbit(value));
}

bool zavt_in_range(double value, double low, double high)
{
    return zavt_canonical(value) && value >= low && value <= high;
}

bool zavt_root_ok(const uint8_t *root)
{
    bool nonzero = false;
    if (!root)
        return false;
    for (size_t i = 0; i < ZAV_ROOT_BYTES; ++i)
        nonzero = nonzero || root[i] != 0;
    return nonzero;
}

bool zavt_overlaps(const void *a, size_t a_len, const void *b, size_t b_len)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;
    if (!a || !b || a_len == 0 || b_len == 0)
        return false;
    return x < y ? y - x < a_len : x - y < b_len;
}

void zavt_put_u32(uint8_t *out, uint32_t value)
{
    for (size_t i = 0; i < 4; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

void zavt_put_u64(uint8_t *out, uint64_t value)
{
    for (size_t i = 0; i < 8; ++i)
        out[i] = (uint8_t)(value >> (8 * i));
}

uint32_t zavt_get_u32(const uint8_t *bytes)
{
    uint32_t value = 0;
    for (size_t i = 0; i < 4; ++i)
        value |= (uint32_t)bytes[i] << (8 * i);
    return value;
}

uint64_t zavt_get_u64(const uint8_t *bytes)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

void zavt_put_double(uint8_t *out, double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    zavt_put_u64(out, bits);
}

double zavt_get_double(const uint8_t *bytes)
{
    uint64_t bits = zavt_get_u64(bytes);
    double value;
    memcpy(&value, &bits, sizeof value);
    return value;
}

uint64_t zavt_fnv1a64_from(uint64_t hash, const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        hash ^= bytes[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

uint64_t zavt_fnv1a64(const uint8_t *bytes, size_t len)
{
    return zavt_fnv1a64_from(UINT64_C(14695981039346656037), bytes, len);
}

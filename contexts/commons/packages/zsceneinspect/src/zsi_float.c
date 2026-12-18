/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

static int zsi_decimal_exponent(double *magnitude)
{
    int exponent = 0;
    while (*magnitude >= 10.0 && exponent < 400) {
        *magnitude /= 10.0;
        ++exponent;
    }
    while (*magnitude < 1.0 && exponent > -46) {
        *magnitude *= 10.0;
        --exponent;
    }
    return exponent;
}

static uint64_t zsi_round_nine(double magnitude, int *exponent)
{
    uint64_t digits = (uint64_t)(magnitude * 1.0e8 + 0.5);
    if (digits < UINT64_C(1000000000))
        return digits;
    ++*exponent;
    return UINT64_C(100000000);
}

static int zsi_digits(char output[9], uint64_t value)
{
    for (int i = 8; i >= 0; --i) {
        output[i] = (char)('0' + (int)(value % 10u));
        value /= 10u;
    }
    int last = 8;
    while (last > 0 && output[last] == '0')
        --last;
    return last;
}

static size_t zsi_exponent_text(char *out, size_t length, int exponent)
{
    out[length++] = 'e';
    out[length++] = exponent < 0 ? '-' : '+';
    if (exponent < 0)
        exponent = -exponent;
    if (exponent >= 100)
        out[length++] = (char)('0' + exponent / 100);
    out[length++] = (char)('0' + (exponent / 10) % 10);
    out[length++] = (char)('0' + exponent % 10);
    return length;
}

static size_t zsi_scientific(char *out, size_t length, const char digits[9],
                             int last, int exponent)
{
    out[length++] = digits[0];
    if (last > 0) {
        out[length++] = '.';
        for (int i = 1; i <= last; ++i)
            out[length++] = digits[i];
    }
    return zsi_exponent_text(out, length, exponent);
}

static size_t zsi_fixed(char *out, size_t length, const char digits[9],
                        int last, int exponent)
{
    if (exponent < 0) {
        out[length++] = '0';
        out[length++] = '.';
        for (int i = 0; i < -exponent - 1; ++i)
            out[length++] = '0';
        for (int i = 0; i <= last; ++i)
            out[length++] = digits[i];
        return length;
    }
    for (int i = 0; i < exponent + 1; ++i)
        out[length++] = i <= last ? digits[i] : '0';
    if (last <= exponent)
        return length;
    out[length++] = '.';
    for (int i = exponent + 1; i <= last; ++i)
        out[length++] = digits[i];
    return length;
}

size_t zsi_float_text(char output[64], float value)
{
    if (!isfinite(value)) {
        output[0] = '\0';
        return 0;
    }
    if (value == 0.0f) {
        output[0] = signbit(value) ? '-' : '0';
        if (signbit(value))
            output[1] = '0';
        size_t length = signbit(value) ? 2u : 1u;
        output[length] = '\0';
        return length;
    }
    char text[64];
    size_t length = 0;
    if (signbit(value))
        text[length++] = '-';
    double magnitude = fabs((double)value);
    int exponent = zsi_decimal_exponent(&magnitude);
    char digits[9];
    int last = zsi_digits(digits, zsi_round_nine(magnitude, &exponent));
    length = exponent < -4 || exponent >= 9 ?
             zsi_scientific(text, length, digits, last, exponent) :
             zsi_fixed(text, length, digits, last, exponent);
    text[length] = '\0';
    memcpy(output, text, length + 1u);
    return length;
}

/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Parse and format non-negative microsecond durations without allocation. */
#include "util/duration_parse.h"
#include <string.h>

static const struct {
    const char *name;
    int64_t scale;
} duration_units[] = {
    {"d", INT64_C(86400000000)}, {"h", INT64_C(3600000000)},
    {"m", INT64_C(60000000)}, {"s", INT64_C(1000000)},
    {"ms", INT64_C(1000)}, {"us", INT64_C(1)}
};

static bool duration_digits(const char **cursor, int64_t *value)
{
    const char *p = *cursor;
    if (*p < '0' || *p > '9') return false;
    int64_t n = 0;
    while (*p >= '0' && *p <= '9') {
        int digit = *p++ - '0';
        if (n > (INT64_MAX - digit) / 10) return false;
        n = n * 10 + digit;
    }
    *cursor = p;
    *value = n;
    return true;
}

static size_t duration_unit(const char **cursor)
{
    /* Longest match first: "ms" must not consume the "m" prefix. */
    for (size_t i = 6; i > 0; --i) {
        size_t index = i - 1;
        size_t len = strlen(duration_units[index].name);
        if (strncmp(*cursor, duration_units[index].name, len) == 0) {
            *cursor += len;
            return index;
        }
    }
    return 6;
}

bool zcl_duration_parse_us(const char *str, int64_t *out_us)
{
    if (!str || !out_us || !*str) return false;
    int64_t total = 0;
    if (strcmp(str, "0") != 0) {
        size_t previous = 0;
        while (*str) {
            int64_t value;
            if (!duration_digits(&str, &value)) return false;
            size_t unit = duration_unit(&str);
            if (unit == 6 || unit < previous) return false;
            int64_t scale = duration_units[unit].scale;
            if (value > (INT64_MAX - total) / scale) return false;
            total += value * scale;
            previous = unit + 1;
        }
    }
    *out_us = total;
    return true;
}

bool zcl_duration_parse_ms(const char *str, int64_t *out_ms)
{
    int64_t us;
    if (!out_ms || !zcl_duration_parse_us(str, &us)) return false;
    if (us % 1000 != 0) return false;
    *out_ms = us / 1000;
    return true;
}

static size_t duration_write_number(int64_t value, char *out)
{
    char reverse[19];
    size_t count = 0;
    do {
        reverse[count++] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    for (size_t i = 0; i < count; ++i) out[i] = reverse[count - i - 1];
    return count;
}

bool zcl_duration_format_us(int64_t us, char *out, size_t out_cap, size_t *out_len)
{
    if (us < 0 || !out || out_cap == 0) return false;
    /* Six segments of at most 19 digits + two unit bytes, plus NUL. */
    char buffer[128];
    size_t len = 0;
    if (us == 0) {
        memcpy(buffer, "0s", 2);
        len = 2;
    }
    for (size_t i = 0; i < 6; ++i) {
        int64_t value = us / duration_units[i].scale;
        us %= duration_units[i].scale;
        if (value == 0) continue;
        len += duration_write_number(value, buffer + len);
        size_t unit_len = strlen(duration_units[i].name);
        memcpy(buffer + len, duration_units[i].name, unit_len);
        len += unit_len;
    }
    if (len >= out_cap) return false;
    buffer[len] = '\0';
    memcpy(out, buffer, len + 1);
    if (out_len) *out_len = len;
    return true;
}

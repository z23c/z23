/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Declare strict integer duration parsing and canonical formatting. */
#ifndef ZCL_UTIL_DURATION_PARSE_H
#define ZCL_UTIL_DURATION_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Non-negative ASCII digits/unit segments, strictly descending d,h,m,s,ms,us.
 * No signs, whitespace or fractions. Leading zeros and zero segments are valid.
 * Only the exact bare string "0" may omit a unit. Values must fit INT64_MAX.
 * NULL arguments fail. Both parsers leave their output untouched on failure. */
bool zcl_duration_parse_us(const char *str, int64_t *out_us);
/* Succeeds only for an exact whole millisecond (including e.g. "1000us"). */
bool zcl_duration_parse_ms(const char *str, int64_t *out_ms);
/* Canonical descending non-zero segments; zero is "0s". Capacity includes NUL.
 * out_len is optional and excludes NUL. On failure neither output is changed.
 * No allocation, floating point, locale, clock or mutable global state. */
bool zcl_duration_format_us(int64_t us, char *out, size_t out_cap, size_t *out_len);

#endif

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Private add path shared by the contributor stats parsers. */
#ifndef ZCL_NATIVE_CONTRIB_STATS_INTERNAL_H
#define ZCL_NATIVE_CONTRIB_STATS_INTERNAL_H

#include "native_contrib_stats.h"

#include <limits.h>

/* Saturating signed arithmetic. Bounds checks only: no signed overflow. */
static inline int64_t cs_add_sat_i64(int64_t a, int64_t b)
{
    if (b > 0) return a > INT64_MAX - b ? INT64_MAX : a + b;
    if (b < 0) return a < INT64_MIN - b ? INT64_MIN : a + b;
    return a;
}

static inline int64_t cs_mul_sat_i64(int64_t a, int64_t b)
{
    int64_t aa;
    int64_t bb;
    int neg;
    if (a == 0 || b == 0) return 0;
    if (a == INT64_MIN || b == INT64_MIN)
        return ((a < 0) == (b < 0)) ? INT64_MAX : INT64_MIN;
    neg = (a < 0) != (b < 0);
    aa = a < 0 ? -a : a;
    bb = b < 0 ? -b : b;
    if (aa > INT64_MAX / bb) return neg ? INT64_MIN : INT64_MAX;
    return neg ? -(aa * bb) : (aa * bb);
}

static inline int cs_add_sat_int(int a, int b)
{
    int64_t s = cs_add_sat_i64(a, b);
    if (s > INT_MAX) return INT_MAX;
    if (s < INT_MIN) return INT_MIN;
    return (int)s;
}

bool cs_hex_copy(char *dst, size_t n, const char *src);
bool cs_i64(const char *text, int64_t *out, bool neg_ok);
int cs_add(struct zcl_contrib_stats_ledger *ledger,
           struct zcl_contrib_stat_event *event);
void cs_note(struct zcl_contrib_stats_ledger *ledger, int code);

#endif

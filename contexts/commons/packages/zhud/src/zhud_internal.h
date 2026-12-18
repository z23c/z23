/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * zhud internals: bound checks and UTF-8 stepping shared by the units.
 */
#ifndef ZHUD_INTERNAL_H
#define ZHUD_INTERNAL_H

#include "zhud/zhud.h"

#include <stddef.h>

/* Fused multiply-add would let replay digests differ between machines. */
#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

/* True when the byte ranges share a byte; an empty range never does. */
bool zhud_overlaps(const void *a, size_t a_bytes, const void *b,
                   size_t b_bytes);
/* NaN fails both comparisons, so these also reject non-finite values. */
bool zhud_in_range(double v, double lo, double hi);
bool zhud_viewport_ok(const zhud_viewport *vp);
/* Bytes in the code point at s[pos], or 0 if malformed or NUL. */
uint32_t zhud_utf8_step(const char *s, uint32_t len, uint32_t pos);
/* Square root without a math library dependency. */
double zhud_sqrt(double v);

#endif

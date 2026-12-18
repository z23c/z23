/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDELTA_H
#define ZDELTA_H

#include <stdbool.h>
#include <stdint.h>

enum { ZDL_OP_COPY = 1, ZDL_OP_LIT = 2 };

/* Null byte pointers denote empty spans. Supply a length variable for each result.
 * Writable spans, including length outputs, are disjoint from all other spans. */
bool zdelta_measure(const uint8_t *base, uint32_t base_len,
                    const uint8_t *target, uint32_t target_len, uint32_t *out_delta_bytes);
bool zdelta_compute(const uint8_t *base, uint32_t base_len,
                    const uint8_t *target, uint32_t target_len,
                    uint8_t *out_delta, uint32_t out_cap, uint32_t *out_len);

/* Stream framing and sizes. Application compares both FNV-1a digests. */
bool zdelta_validate(const uint8_t *delta, uint32_t delta_len,
                     uint32_t *out_base_len, uint32_t *out_target_len);
bool zdelta_apply(const uint8_t *base, uint32_t base_len,
                  const uint8_t *delta, uint32_t delta_len,
                  uint8_t *out_target, uint32_t out_cap, uint32_t *out_len);

/* Scratch space holds the intermediate and final states side by side. */
bool zdelta_compose(const uint8_t *base, uint32_t base_len,
                    const uint8_t *d1, uint32_t d1_len, const uint8_t *d2, uint32_t d2_len,
                    uint8_t *scratch, uint32_t scratch_cap,
                    uint8_t *out_delta, uint32_t out_cap, uint32_t *out_len);

#endif

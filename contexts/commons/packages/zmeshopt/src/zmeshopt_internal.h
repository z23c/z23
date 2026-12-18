/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMESHOPT_INTERNAL_H
#define ZMESHOPT_INTERNAL_H

#include "zmeshopt/zmeshopt.h"

int zmeshopt_overlap(const void *a, size_t a_n, const void *b, size_t b_n);
int zmeshopt_span(uint32_t count, size_t elem, size_t *out);
int zmeshopt_check_indices(const uint32_t *indices, uint32_t index_count,
                           uint32_t vertex_count);
uint64_t zmeshopt_isqrt_u64(uint64_t x);

#endif

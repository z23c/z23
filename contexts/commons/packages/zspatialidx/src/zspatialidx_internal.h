/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPATIALIDX_INTERNAL_H
#define ZSPATIALIDX_INTERNAL_H

#include "zspatialidx/zspatialidx.h"

#include <stddef.h>

/* Bit i of v moves to bit 3i; the inverse returns bit 3i of v as bit i. Both
 * drop every bit outside the low 21 of an axis. */
uint64_t zsi_spread(uint32_t v);
uint32_t zsi_compact(uint64_t v);

/* First position in [first, last) whose code is at least key, or above key
 * when above is set. */
uint32_t zsi_search(const struct zspatialidx_entry *entries, uint32_t first,
                    uint32_t last, uint64_t key, bool above);

/* True when the two byte ranges share an address. */
bool zsi_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);

#endif /* ZSPATIALIDX_INTERNAL_H */

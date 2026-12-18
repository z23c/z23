/* SPDX-License-Identifier: Apache-2.0
 * Purpose: internal arithmetic and deterministic hashing shared by zvram. */
#ifndef ZVRAM_INTERNAL_H
#define ZVRAM_INTERNAL_H

#include "zvram/zvram.h"

bool zvr_align_u64(uint64_t value, uint64_t alignment, uint64_t *out);
bool zvr_align_size(size_t value, size_t alignment, size_t *out);
bool zvr_power_of_two_u64(uint64_t value);
bool zvr_power_of_two_size(size_t value);
uint64_t zvr_hash_bytes(uint64_t hash, const void *bytes, size_t count);
uint64_t zvr_hash_u64(uint64_t hash, uint64_t value);

#endif

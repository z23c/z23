/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNS_INTERNAL_H
#define ZNS_INTERNAL_H

#include "znpcschedule/znpcschedule.h"

zns_err zns_block_validate(const zns_block *block);
zns_err zns_overrides_validate(const zns_override overrides[], size_t count);
bool zns_world_valid(double world_time_sec);
bool zns_weather_valid(uint32_t weather_flags);
bool zns_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
int32_t zns_jitter_for_key(uint64_t resident_id, uint64_t day_index,
                           uint64_t key_index, uint32_t jitter_sec);

#endif

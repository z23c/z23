/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLS_INTERNAL_H
#define ZLS_INTERNAL_H

#include "zlifesim/zlifesim.h"

bool zls_world_valid(const zls_world *world, bool complete);
zls_resident *zls_find_mut(zls_world *world, uint32_t id);
bool zls_known_other(const zls_world *world, uint32_t id, uint32_t other);
zls_block zls_block_at(const zls_profile *profile, uint16_t minute);
void zls_project(zls_world *world);
bool zls_record(zls_world *world, zls_resident *resident, zls_memory memory,
                bool retain);
bool zls_talk_pair(zls_world *world, zls_resident *first, zls_resident *second);
void zls_decay(zls_resident *resident);

#endif

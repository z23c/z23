/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCH_INTERNAL_H
#define ZCH_INTERNAL_H

#include "zcellhandoff/zcellhandoff.h"

bool zch_same_cell(zcell_coord a, zcell_coord b);
bool zch_slots_available(const zch_region *region, size_t count);
bool zch_sessions_present(const zch_island *island);
bool zch_border_crossed(const zch_island *island, const zch_region *target,
                        uint32_t *penetration);
bool zch_pack_offer(zch_island *island, const zch_region *target,
                    uint64_t sequence, uint64_t now, uint64_t deadline,
                    uint64_t commit);
enum zcontract_err zch_check_offer(zch_island *island, const zch_envelope *envelope);

#endif

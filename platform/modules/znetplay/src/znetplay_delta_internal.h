/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Shared snapshot wire magic and sorted-entity validation. */
#ifndef ZNETPLAY_DELTA_INTERNAL_H
#define ZNETPLAY_DELTA_INTERNAL_H

#include "znetplay/znetplay.h"

static const uint8_t k_wire_magic[3] = {'Z', 'N', 'P'};

static inline bool entities_strictly_sorted(const struct znetplay_entity_state *arr,
                                     size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        if (arr[i].entity_id <= arr[i - 1].entity_id) return false;
    }
    return true;
}

#endif

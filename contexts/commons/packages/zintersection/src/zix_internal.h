/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZIX_INTERNAL_H
#define ZIX_INTERNAL_H

#include "zintersection/zintersection.h"

#define ZIX_MOVEMENT_BIT(leg, move) (1u << (4u * (leg) + (move)))

enum zix_stage { ZIX_STAGE_GREEN, ZIX_STAGE_YELLOW, ZIX_STAGE_ALL_RED,
                 ZIX_STAGE_WALK, ZIX_STAGE_FLASHING };

unsigned zix_route_bit(const struct zix_junction *junction, struct zix_route route);
void zix_start_phase(struct zix_junction *junction);

#endif

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCELL_INTERNAL_H
#define ZCELL_INTERNAL_H

#include "zcell/zcell.h"

/* Largest cell index magnitude: 2^40 keeps centers exact in double. */
#define ZCELL_INDEX_LIMIT 1099511627776.0
/* Admissible indices are -ZCELL_INDEX_MAX .. ZCELL_INDEX_MAX. */
#define ZCELL_INDEX_MAX ((int64_t)ZCELL_INDEX_LIMIT - 1)

/* The player position and where the velocity will take it. */
typedef struct zcell_path {
    zcell_vec3 start;
    zcell_vec3 end;
    zcell_vec3 velocity;
    zcell_coord home; /* cell containing start */
} zcell_path;

int zcell_path_make(const zcell_config *config, zcell_vec3 player,
                    zcell_vec3 velocity, zcell_path *out);
double zcell_distance(const zcell_config *config, zcell_coord coord,
                      zcell_vec3 point);
double zcell_path_distance(const zcell_config *config, zcell_coord coord,
                           const zcell_path *path);
int zcell_coord_compare(zcell_coord a, zcell_coord b);
zcell_record *zcell_lookup(const zcell_world *world, zcell_coord coord);
/* Apply a move already known to be legal. */
void zcell_apply(zcell_world *world, zcell_record *record, zcell_state to);

#endif

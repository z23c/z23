/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAFF_INTERNAL_H
#define ZAFF_INTERNAL_H

#include "zaffordance/zaffordance.h"
#include <math.h>
#include <string.h>

#define ZAFF_MAGIC UINT32_C(0x5a414646)
#define ZAFF_SLOT_TAG 1u
#define ZAFF_CLAIM_TAG 2u

struct zaff_record {
    zaff_slot slot;
    uint32_t generation;
    bool alive;
};

struct zaff_reservation {
    uint32_t generation;
    uint32_t count;
    uint32_t indices[ZAFF_MAX_RESERVE_SLOTS];
    uint32_t generations[ZAFF_MAX_RESERVE_SLOTS];
    uint64_t occupant_id;
    double remaining;
    bool active;
};

bool zaff_registry_ok(const zaff_registry *reg);
enum zcontract_err zaff_record_lookup(const zaff_registry *reg, zaff_id id,
                                      uint32_t *index);
enum zcontract_err zaff_claim_lookup(zaff_registry *reg, zaff_claim claim,
                                     uint32_t *index);
zaff_id zaff_record_handle(const zaff_registry *reg, uint32_t index);
uint32_t zaff_generation_next(uint32_t generation);
bool zaff_vector_ok(const double v[3]);
bool zaff_capabilities_ok(uint32_t capabilities);
bool zaff_requirements_met(uint32_t requirements, uint32_t capabilities);
bool zaff_lock_open(const zaff_slot *slot, uint32_t capabilities);
void zaff_reservation_drop(zaff_registry *reg, uint32_t index, bool cooldown,
                           double elapsed_since_expiry);

#endif

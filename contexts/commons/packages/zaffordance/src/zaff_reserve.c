/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaff_internal.h"

static bool zaff_has_occupant(const zaff_slot *slot, uint64_t occupant_id)
{
    for (uint32_t i = 0; i < slot->occupant_count; ++i)
        if (slot->occupants[i] == occupant_id)
            return true;
    return false;
}

static void zaff_remove_occupant(zaff_slot *slot, uint64_t occupant_id)
{
    for (uint32_t i = 0; i < slot->occupant_count; ++i) {
        if (slot->occupants[i] != occupant_id)
            continue;
        for (uint32_t j = i + 1; j < slot->occupant_count; ++j)
            slot->occupants[j - 1] = slot->occupants[j];
        --slot->occupant_count;
        slot->occupants[slot->occupant_count] = 0;
        return;
    }
}

void zaff_reservation_drop(zaff_registry *reg, uint32_t index, bool cooldown,
                           double elapsed_since_expiry)
{
    struct zaff_reservation *reservation = &reg->reservations[index];
    if (!reservation->active)
        return;
    for (uint32_t i = 0; i < reservation->count; ++i) {
        struct zaff_record *record = &reg->records[reservation->indices[i]];
        if (!record->alive || record->generation != reservation->generations[i])
            continue;
        zaff_remove_occupant(&record->slot, reservation->occupant_id);
        if (cooldown) {
            zaff_slot *slot = &record->slot;
            /* Keep the cooldown from the latest expiry on a shared slot. */
            slot->cooldown_remaining = fmax(slot->cooldown_remaining,
                                            slot->cooldown_seconds - elapsed_since_expiry);
        }
    }
    uint32_t generation = zaff_generation_next(reservation->generation);
    memset(reservation, 0, sizeof *reservation);
    reservation->generation = generation;
}

static enum zcontract_err zaff_target_check(const zaff_slot *slot,
                                            uint64_t occupant_id,
                                            uint32_t capabilities)
{
    if (!slot->enabled || slot->cooldown_remaining > 0.0 ||
        !zaff_lock_open(slot, capabilities) ||
        !zaff_requirements_met(slot->requirements, capabilities))
        return ZCONTRACT_DENIED;
    if (slot->occupant_count >= slot->max_occupants ||
        zaff_has_occupant(slot, occupant_id))
        return ZCONTRACT_CAPACITY;
    return ZCONTRACT_OK;
}

static enum zcontract_err zaff_targets_lookup(zaff_registry *reg, const zaff_id *ids,
                                              size_t count, uint32_t *indices,
                                              uint32_t *generations)
{
    for (size_t i = 0; i < count; ++i) {
        enum zcontract_err error = zaff_record_lookup(reg, ids[i], &indices[i]);
        if (error != ZCONTRACT_OK)
            return error;
        generations[i] = reg->records[indices[i]].generation;
        for (size_t j = 0; j < i; ++j)
            if (indices[j] == indices[i])
                return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

static uint32_t zaff_free_claim(const zaff_registry *reg)
{
    for (uint32_t i = 0; i < reg->claim_capacity; ++i)
        if (!reg->reservations[i].active && reg->reservations[i].generation)
            return i;
    return reg->claim_capacity;
}

enum zcontract_err zaff_reserve(zaff_registry *reg, const zaff_id *ids, size_t id_count,
                                uint64_t occupant_id, uint32_t capabilities,
                                double timeout_seconds, zaff_claim *out)
{
    if (!zaff_registry_ok(reg) || !ids || !out || !occupant_id || !id_count ||
        id_count > ZAFF_MAX_RESERVE_SLOTS || !zaff_capabilities_ok(capabilities) ||
        !isfinite(timeout_seconds) || timeout_seconds < 0.0)
        return ZCONTRACT_INVALID_ARG;
    uint32_t indices[ZAFF_MAX_RESERVE_SLOTS];
    uint32_t generations[ZAFF_MAX_RESERVE_SLOTS];
    enum zcontract_err error = zaff_targets_lookup(reg, ids, id_count,
                                                   indices, generations);
    if (error != ZCONTRACT_OK)
        return error;
    for (size_t i = 0; i < id_count; ++i) {
        error = zaff_target_check(&reg->records[indices[i]].slot,
                                  occupant_id, capabilities);
        if (error != ZCONTRACT_OK)
            return error;
    }
    uint32_t claim_index = zaff_free_claim(reg);
    if (claim_index == reg->claim_capacity)
        return ZCONTRACT_CAPACITY;
    struct zaff_reservation *reservation = &reg->reservations[claim_index];
    reservation->count = (uint32_t)id_count;
    reservation->occupant_id = occupant_id;
    reservation->remaining = timeout_seconds;
    reservation->active = true;
    for (size_t i = 0; i < id_count; ++i) {
        zaff_slot *slot = &reg->records[indices[i]].slot;
        reservation->indices[i] = indices[i];
        reservation->generations[i] = generations[i];
        slot->occupants[slot->occupant_count++] = occupant_id;
    }
    *out = zcontract_handle_pack(claim_index, reservation->generation, ZAFF_CLAIM_TAG);
    return ZCONTRACT_OK;
}

enum zcontract_err zaff_release(zaff_registry *reg, zaff_claim claim)
{
    uint32_t index;
    enum zcontract_err error = zaff_claim_lookup(reg, claim, &index);
    if (error == ZCONTRACT_OK)
        zaff_reservation_drop(reg, index, true, 0.0);
    return error;
}

enum zcontract_err zaff_step(zaff_registry *reg, double dt)
{
    if (!zaff_registry_ok(reg) || !isfinite(dt) || dt < 0.0)
        return ZCONTRACT_INVALID_ARG;
    /* Age existing cooldowns before starting cooldowns for this step's expiries. */
    for (uint32_t i = 0; i < reg->slot_capacity; ++i) {
        zaff_slot *slot = &reg->records[i].slot;
        if (reg->records[i].alive)
            slot->cooldown_remaining = fmax(0.0, slot->cooldown_remaining - dt);
    }
    for (uint32_t i = 0; i < reg->claim_capacity; ++i) {
        struct zaff_reservation *reservation = &reg->reservations[i];
        if (!reservation->active || reservation->remaining == 0.0)
            continue;
        if (dt >= reservation->remaining)
            zaff_reservation_drop(reg, i, true, dt - reservation->remaining);
        else
            reservation->remaining -= dt;
    }
    return ZCONTRACT_OK;
}

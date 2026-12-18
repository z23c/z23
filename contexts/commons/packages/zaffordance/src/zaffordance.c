/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaff_internal.h"

struct zaff_layout {
    size_t records;
    size_t reservations;
    size_t bytes;
};

static bool zaff_layout_part(size_t *total, uint32_t count, size_t size,
                             size_t alignment, size_t *offset)
{
    if (*total > SIZE_MAX - (alignment - 1u))
        return false;
    size_t aligned = (*total + alignment - 1u) / alignment * alignment;
    if (count && size > (SIZE_MAX - aligned) / count)
        return false;
    *offset = aligned;
    *total = aligned + count * size;
    return true;
}

static bool zaff_layout_make(uint32_t slots, uint32_t claims,
                             struct zaff_layout *layout)
{
    if (!slots || !claims)
        return false;
    memset(layout, 0, sizeof *layout);
    size_t total = 0;
    if (!zaff_layout_part(&total, slots, sizeof(struct zaff_record),
                          _Alignof(struct zaff_record), &layout->records) ||
        !zaff_layout_part(&total, claims, sizeof(struct zaff_reservation),
                          _Alignof(struct zaff_reservation), &layout->reservations))
        return false;
    layout->bytes = total;
    return true;
}

size_t zaff_bytes_needed(uint32_t slot_capacity, uint32_t claim_capacity)
{
    struct zaff_layout layout;
    size_t padding = _Alignof(max_align_t) - 1u;
    if (!zaff_layout_make(slot_capacity, claim_capacity, &layout) ||
        layout.bytes > SIZE_MAX - padding)
        return 0;
    return layout.bytes + padding;
}

bool zaff_registry_ok(const zaff_registry *reg)
{
    return reg && reg->magic == ZAFF_MAGIC && reg->records && reg->reservations &&
           reg->slot_capacity && reg->claim_capacity;
}

zaff_id zaff_record_handle(const zaff_registry *reg, uint32_t index)
{
    return zcontract_handle_pack(index, reg->records[index].generation, ZAFF_SLOT_TAG);
}

uint32_t zaff_generation_next(uint32_t generation)
{
    return generation >= ZCONTRACT_GENERATION_MAX ? 0u : generation + 1u;
}

enum zcontract_err zaff_record_lookup(const zaff_registry *reg, zaff_id id,
                                      uint32_t *index)
{
    if (!zaff_registry_ok(reg) || !index)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_parts parts = zcontract_handle_unpack(id);
    if (!zcontract_handle_is_valid(id) || parts.type_tag != ZAFF_SLOT_TAG ||
        parts.index >= reg->slot_capacity)
        return ZCONTRACT_STALE_HANDLE;
    const struct zaff_record *record = &reg->records[parts.index];
    if (!record->alive || record->generation != parts.generation)
        return ZCONTRACT_STALE_HANDLE;
    *index = parts.index;
    return ZCONTRACT_OK;
}

enum zcontract_err zaff_claim_lookup(zaff_registry *reg, zaff_claim claim,
                                     uint32_t *index)
{
    if (!zaff_registry_ok(reg) || !index)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_parts parts = zcontract_handle_unpack(claim);
    if (!zcontract_handle_is_valid(claim) || parts.type_tag != ZAFF_CLAIM_TAG ||
        parts.index >= reg->claim_capacity)
        return ZCONTRACT_STALE_HANDLE;
    const struct zaff_reservation *reservation = &reg->reservations[parts.index];
    if (!reservation->active || reservation->generation != parts.generation)
        return ZCONTRACT_STALE_HANDLE;
    *index = parts.index;
    return ZCONTRACT_OK;
}

bool zaff_vector_ok(const double v[3])
{
    return v && isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

bool zaff_capabilities_ok(uint32_t capabilities)
{
    uint32_t audience = capabilities & (ZAFF_ALLOWS_NPC | ZAFF_ALLOWS_PLAYER);
    return !(capabilities & ~(uint32_t)ZAFF_CAPABILITY_ALL) &&
           (audience == ZAFF_ALLOWS_NPC || audience == ZAFF_ALLOWS_PLAYER);
}

bool zaff_requirements_met(uint32_t requirements, uint32_t capabilities)
{
    uint32_t required = requirements & (ZAFF_REQUIRES_FREE_HAND | ZAFF_REQUIRES_KEY |
                                       ZAFF_REQUIRES_POWER | ZAFF_REQUIRES_STANDING);
    uint32_t audience = requirements & capabilities &
                        (ZAFF_ALLOWS_NPC | ZAFF_ALLOWS_PLAYER);
    return audience && (capabilities & required) == required;
}

bool zaff_lock_open(const zaff_slot *slot, uint32_t capabilities)
{
    return !slot->locked || ((slot->requirements & ZAFF_REQUIRES_KEY) &&
                             (capabilities & ZAFF_REQUIRES_KEY));
}

static bool zaff_descriptor_scalars_ok(const zaff_slot *slot)
{
    unsigned verb = (unsigned)slot->verb;
    return slot->entity_id && verb && !(verb & (verb - 1u)) &&
           verb <= (unsigned)ZAFF_REPAIR && isfinite(slot->radius) && slot->radius > 0.0 &&
           isfinite(slot->cos_half_angle) && slot->cos_half_angle >= -1.0 &&
           slot->cos_half_angle <= 1.0 && isfinite(slot->min_y) &&
           isfinite(slot->max_y) && slot->min_y <= slot->max_y &&
           isfinite(slot->priority_weight) && isfinite(slot->cooldown_seconds) &&
           slot->cooldown_seconds >= 0.0;
}

static bool zaff_descriptor_state_ok(const zaff_slot *slot)
{
    uint32_t audience = slot->requirements & (ZAFF_ALLOWS_NPC | ZAFF_ALLOWS_PLAYER);
    if ((slot->requirements & ~(uint32_t)ZAFF_CAPABILITY_ALL) || !audience ||
        !slot->max_occupants || slot->max_occupants > ZAFF_MAX_OCCUPANTS ||
        slot->occupant_count || slot->cooldown_remaining != 0.0)
        return false;
    for (unsigned i = 0; i < ZAFF_MAX_OCCUPANTS; ++i)
        if (slot->occupants[i])
            return false;
    return true;
}

static bool zaff_descriptor_ok(const zaff_slot *slot)
{
    if (!slot || !zaff_vector_ok(slot->approach_pos) ||
        !zaff_vector_ok(slot->approach_dir))
        return false;
    double length = slot->approach_dir[0] * slot->approach_dir[0] +
                    slot->approach_dir[1] * slot->approach_dir[1] +
                    slot->approach_dir[2] * slot->approach_dir[2];
    return isfinite(length) && length > 0.0 && zaff_descriptor_scalars_ok(slot) &&
           zaff_descriptor_state_ok(slot);
}

enum zcontract_err zaff_init(zaff_registry *reg, void *storage, size_t storage_bytes,
                             uint32_t slot_capacity, uint32_t claim_capacity,
                             struct zscene *scene)
{
    struct zaff_layout layout;
    if (!reg || !storage || !zaff_layout_make(slot_capacity, claim_capacity, &layout))
        return ZCONTRACT_INVALID_ARG;
    size_t alignment = _Alignof(max_align_t);
    size_t misalignment = (size_t)((uintptr_t)storage % alignment);
    size_t padding = misalignment ? alignment - misalignment : 0;
    if (storage_bytes < padding || storage_bytes - padding < layout.bytes)
        return ZCONTRACT_CAPACITY;
    unsigned char *base = (unsigned char *)storage + padding;
    memset(base, 0, layout.bytes);
    zaff_registry next = {
        .storage = storage, .storage_bytes = storage_bytes,
        .records = (struct zaff_record *)(base + layout.records),
        .reservations = (struct zaff_reservation *)(base + layout.reservations),
        .scene = scene, .slot_capacity = slot_capacity,
        .claim_capacity = claim_capacity, .magic = ZAFF_MAGIC
    };
    for (uint32_t i = 0; i < slot_capacity; ++i)
        next.records[i].generation = 1;
    for (uint32_t i = 0; i < claim_capacity; ++i)
        next.reservations[i].generation = 1;
    *reg = next;
    return ZCONTRACT_OK;
}

enum zcontract_err zaff_add(zaff_registry *reg, const zaff_slot *slot, zaff_id *out)
{
    if (!zaff_registry_ok(reg) || !out || !zaff_descriptor_ok(slot))
        return ZCONTRACT_INVALID_ARG;
    if (slot->node != ZSCENE_NODE_NULL &&
        (!reg->scene || !zscene_node_exists(reg->scene, slot->node)))
        return ZCONTRACT_STALE_HANDLE;
    uint32_t index = reg->slot_capacity;
    for (uint32_t i = 0; i < reg->slot_capacity; ++i)
        if (!reg->records[i].alive && reg->records[i].generation) {
            index = i;
            break;
        }
    if (index == reg->slot_capacity)
        return ZCONTRACT_CAPACITY;
    reg->records[index].slot = *slot;
    reg->records[index].alive = true;
    ++reg->live_slots;
    *out = zaff_record_handle(reg, index);
    return ZCONTRACT_OK;
}

enum zcontract_err zaff_get(const zaff_registry *reg, zaff_id id, zaff_slot *out)
{
    uint32_t index;
    if (!out)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err error = zaff_record_lookup(reg, id, &index);
    if (error != ZCONTRACT_OK)
        return error;
    zaff_slot copy = reg->records[index].slot;
    *out = copy;
    return ZCONTRACT_OK;
}

enum zcontract_err zaff_set_state(zaff_registry *reg, zaff_id id,
                                  bool enabled, bool locked)
{
    uint32_t index;
    enum zcontract_err error = zaff_record_lookup(reg, id, &index);
    if (error == ZCONTRACT_OK) {
        reg->records[index].slot.enabled = enabled;
        reg->records[index].slot.locked = locked;
    }
    return error;
}

static bool zaff_reservation_touches(const zaff_registry *reg,
                                     const struct zaff_reservation *reservation,
                                     uint64_t entity_id)
{
    for (uint32_t i = 0; i < reservation->count; ++i) {
        const struct zaff_record *record = &reg->records[reservation->indices[i]];
        if (record->alive && record->slot.entity_id == entity_id)
            return true;
    }
    return false;
}

enum zcontract_err zaff_remove_entity(zaff_registry *reg, uint64_t entity_id)
{
    if (!zaff_registry_ok(reg) || !entity_id)
        return ZCONTRACT_INVALID_ARG;
    bool found = false;
    for (uint32_t i = 0; i < reg->slot_capacity; ++i)
        if (reg->records[i].alive && reg->records[i].slot.entity_id == entity_id)
            found = true;
    if (!found)
        return ZCONTRACT_NOT_FOUND;
    for (uint32_t i = 0; i < reg->claim_capacity; ++i)
        if (reg->reservations[i].active &&
            zaff_reservation_touches(reg, &reg->reservations[i], entity_id))
            zaff_reservation_drop(reg, i, false, 0.0);
    for (uint32_t i = 0; i < reg->slot_capacity; ++i) {
        struct zaff_record *record = &reg->records[i];
        if (record->alive && record->slot.entity_id == entity_id) {
            uint32_t generation = zaff_generation_next(record->generation);
            memset(record, 0, sizeof *record);
            record->generation = generation;
            --reg->live_slots;
        }
    }
    return ZCONTRACT_OK;
}

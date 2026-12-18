/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer_internal.h"

#include <string.h>

/* A limit is a finite positive number. */
static enum zcontract_err check_limit(double value)
{
    if (!zctr_finite(value)) return ZCONTRACT_INVALID_ARG;
    return (value > 0.0) ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

static enum zcontract_err check_type(const zctr_item_type *type)
{
    if (type->item_id == 0) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = check_limit(type->mass_kg);
    if (err != ZCONTRACT_OK) return err;
    if (!zctr_finite(type->volume_l) || !zctr_finite(type->spoil_per_s))
        return ZCONTRACT_INVALID_ARG;
    if (type->volume_l < 0.0 || type->spoil_per_s < 0.0)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

/* Every entry well formed and every item_id listed once. */
static enum zcontract_err check_catalog(const zctr_item_type *types, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        enum zcontract_err err = check_type(&types[i]);
        if (err != ZCONTRACT_OK) return err;
        for (size_t j = 0; j < i; ++j)
            if (types[j].item_id == types[i].item_id) return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_init(zctr_registry *reg, const zctr_item_type *types,
                             size_t count, double ambient_c)
{
    if (reg == NULL || (types == NULL && count != 0)) return ZCONTRACT_INVALID_ARG;
    if (count > ZCTR_TYPE_LIMIT) return ZCONTRACT_CAPACITY;
    if (!zctr_finite(ambient_c)) return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = check_catalog(types, count);
    if (err != ZCONTRACT_OK) return err;
    memset(reg, 0, sizeof *reg);
    reg->lifecycle = ZCONTRACT_READY;
    reg->ambient_c = ambient_c;
    reg->type_count = count;
    if (count != 0) memcpy(reg->types, types, count * sizeof *types);
    for (uint32_t i = 0; i < ZCTR_LIMIT; ++i) {
        reg->containers[i].handle = zcontract_handle_pack(i, 1, ZCTR_TAG);
        zctr_vacate(&reg->containers[i]);
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_set_ambient(zctr_registry *reg, double ambient_c)
{
    enum zcontract_err err = zctr_gate(reg);
    if (err != ZCONTRACT_OK) return err;
    if (!zctr_finite(ambient_c)) return ZCONTRACT_INVALID_ARG;
    reg->ambient_c = ambient_c;
    return ZCONTRACT_OK;
}

void zctr_vacate(zctr_container *c)
{
    zcontract_handle next = c->handle;
    memset(c, 0, sizeof *c);
    c->handle = next;
    for (size_t i = 0; i < ZCTR_SLOTS; ++i) c->fresh[i] = 1.0;
}

/* The kind and every limit of a registration. */
static enum zcontract_err check_spec(enum zctr_kind kind, const zctr_spec *spec)
{
    if (zctr_profile(kind) == NULL) return ZCONTRACT_OUT_OF_RANGE;
    if (spec->max_slots == 0 || spec->max_slots > ZCTR_SLOTS)
        return ZCONTRACT_OUT_OF_RANGE;
    if (kind == ZCTR_FRIDGE && !zctr_finite(spec->setpoint_c))
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = check_limit(spec->max_mass_kg);
    if (err != ZCONTRACT_OK) return err;
    return check_limit(spec->max_volume_l);
}

/* The first slot that is free and still has a generation to hand out. */
static zctr_container *free_slot(zctr_registry *reg)
{
    for (size_t i = 0; i < ZCTR_LIMIT; ++i) {
        zctr_container *c = &reg->containers[i];
        if (!c->in_use && c->handle != 0) return c;
    }
    return NULL;
}

enum zcontract_err zctr_register(zctr_registry *reg, uint32_t world_id,
                                 enum zctr_kind kind, uint32_t key_id,
                                 const zctr_spec *spec, zcontract_handle *out)
{
    enum zcontract_err err = zctr_gate(reg);
    if (err != ZCONTRACT_OK) return err;
    if (spec == NULL || out == NULL || world_id == 0) return ZCONTRACT_INVALID_ARG;
    err = check_spec(kind, spec);
    if (err != ZCONTRACT_OK) return err;
    if (zctr_find(reg, world_id) != 0) return ZCONTRACT_DENIED;
    zctr_container *c = free_slot(reg);
    if (c == NULL) return ZCONTRACT_CAPACITY;
    zctr_vacate(c);
    bool fridge = (kind == ZCTR_FRIDGE);
    c->in_use = true;
    c->world_id = world_id;
    c->key_id = key_id;
    c->kind = kind;
    c->lock = (key_id != 0) ? ZCTR_LOCKED : ZCTR_UNLOCKED;
    c->max_slots = spec->max_slots;
    c->bag.capacity = spec->max_slots;
    c->setpoint_c = fridge ? spec->setpoint_c : 0.0;
    c->temp_c = fridge ? spec->setpoint_c : reg->ambient_c;
    c->max_mass_kg = spec->max_mass_kg;
    c->max_volume_l = spec->max_volume_l;
    *out = c->handle;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_release(zctr_registry *reg, zcontract_handle handle)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    zctr_vacate(c);
    /* The next generation becomes live; an exhausted slot retires to 0. */
    (void)zcontract_handle_advance(&c->handle);
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_lookup(const zctr_registry *reg, zcontract_handle handle,
                               const zctr_container **out)
{
    return zctr_view(reg, handle, out);
}

zcontract_handle zctr_find(const zctr_registry *reg, uint32_t world_id)
{
    if (reg == NULL || world_id == 0) return 0;
    for (size_t i = 0; i < ZCTR_LIMIT; ++i) {
        const zctr_container *c = &reg->containers[i];
        if (c->in_use && c->world_id == world_id) return c->handle;
    }
    return 0;
}

size_t zctr_count(const zctr_registry *reg)
{
    if (reg == NULL) return 0;
    size_t count = 0;
    for (size_t i = 0; i < ZCTR_LIMIT; ++i) count += reg->containers[i].in_use ? 1u : 0u;
    return count;
}

enum zcontract_err zctr_kinematics(enum zctr_kind kind, struct zctr_kinematics *out)
{
    if (out == NULL) return ZCONTRACT_INVALID_ARG;
    const struct zctr_kinematics *profile = zctr_profile(kind);
    if (profile == NULL) return ZCONTRACT_OUT_OF_RANGE;
    *out = *profile;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_contents(const zctr_registry *reg, zcontract_handle handle,
                                 double *mass_kg, double *volume_l)
{
    const zctr_container *c = NULL;
    enum zcontract_err err = zctr_view(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (mass_kg != NULL) *mass_kg = zctr_bag_mass(reg, &c->bag);
    if (volume_l != NULL) *volume_l = zctr_bag_volume(reg, &c->bag);
    return ZCONTRACT_OK;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer_internal.h"

#include <math.h>
#include <string.h>

static_assert(sizeof(double) == sizeof(uint64_t), "a double is saved as 64 bits");

/* Per kind: how fast it opens and how far it must be open before items move. */
static const struct zctr_kinematics k_profiles[ZCTR_CRATE + 1] = {
    [ZCTR_DRAWER] = { 4.0, 0.5 },
    [ZCTR_CABINET] = { 3.0, 0.5 },
    [ZCTR_FRIDGE] = { 2.5, 0.4 },
    [ZCTR_LOCKER] = { 3.0, 0.5 },
    [ZCTR_TRUNK] = { 2.0, 0.5 },
    [ZCTR_CRATE] = { 3.5, 0.6 },
};

const struct zctr_kinematics *zctr_profile(enum zctr_kind kind)
{
    unsigned value = (unsigned)kind;
    if (value < ZCTR_DRAWER || value > ZCTR_CRATE) return NULL;
    return &k_profiles[value];
}

const zctr_item_type *zctr_type(const zctr_registry *reg, uint32_t item_id)
{
    for (size_t i = 0; i < reg->type_count; ++i)
        if (reg->types[i].item_id == item_id) return &reg->types[i];
    return NULL;
}

enum zcontract_err zctr_gate(const zctr_registry *reg)
{
    if (reg == NULL) return ZCONTRACT_INVALID_ARG;
    return (reg->lifecycle == ZCONTRACT_READY) ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

bool zctr_finite(double x)
{
    return isfinite(x);
}

bool zctr_unit(double x)
{
    return zctr_finite(x) && x >= 0.0 && x <= 1.0;
}

/* The container a handle names, or NULL when the handle is not live here. */
static const zctr_container *live(const zctr_registry *reg, zcontract_handle handle)
{
    if (!zcontract_handle_is_valid(handle)) return NULL;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZCTR_TAG || parts.index >= ZCTR_LIMIT) return NULL;
    const zctr_container *c = &reg->containers[parts.index];
    if (!c->in_use || c->handle != handle) return NULL;
    return c;
}

enum zcontract_err zctr_view(const zctr_registry *reg, zcontract_handle handle,
                             const zctr_container **out)
{
    enum zcontract_err err = zctr_gate(reg);
    if (err != ZCONTRACT_OK) return err;
    if (out == NULL) return ZCONTRACT_INVALID_ARG;
    const zctr_container *c = live(reg, handle);
    if (c == NULL) return ZCONTRACT_STALE_HANDLE;
    *out = c;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_resolve(zctr_registry *reg, zcontract_handle handle,
                                zctr_container **out)
{
    enum zcontract_err err = zctr_gate(reg);
    if (err != ZCONTRACT_OK) return err;
    if (out == NULL) return ZCONTRACT_INVALID_ARG;
    /* reg is mutable, so the container found through a const view is too. */
    const zctr_container *c = live(reg, handle);
    if (c == NULL) return ZCONTRACT_STALE_HANDLE;
    *out = (zctr_container *)c;
    return ZCONTRACT_OK;
}

/* Contents are valued slot by slot in slot order, so the sum is repeatable. */
static double zctr_bag_total(const zctr_registry *reg, const zinv_bag *bag, bool mass)
{
    double total = 0.0;
    for (size_t i = 0; i < ZCTR_SLOTS; ++i) {
        const zinv_slot *slot = &bag->slots[i];
        if (slot->qty == 0) continue;
        const zctr_item_type *type = zctr_type(reg, slot->item_id);
        if (type == NULL) continue;
        total += (double)slot->qty * (mass ? type->mass_kg : type->volume_l);
    }
    return total;
}

double zctr_bag_mass(const zctr_registry *reg, const zinv_bag *bag)
{
    return zctr_bag_total(reg, bag, true);
}

double zctr_bag_volume(const zctr_registry *reg, const zinv_bag *bag)
{
    return zctr_bag_total(reg, bag, false);
}

void zctr_put_u32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) out[i] = (uint8_t)(value >> (8u * i));
}

void zctr_put_u64(uint8_t *out, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) out[i] = (uint8_t)(value >> (8u * i));
}

uint32_t zctr_get_u32(const uint8_t *in)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) value |= (uint32_t)in[i] << (8u * i);
    return value;
}

uint64_t zctr_get_u64(const uint8_t *in)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)in[i] << (8u * i);
    return value;
}

uint64_t zctr_bits(double x)
{
    uint64_t bits = 0;
    memcpy(&bits, &x, sizeof bits);
    return bits;
}

double zctr_unbits(uint64_t bits)
{
    double x = 0.0;
    memcpy(&x, &bits, sizeof x);
    return x;
}

void zctr_digest_u64(struct zcontract_digest *digest, uint64_t value)
{
    uint8_t bytes[8];
    zctr_put_u64(bytes, value);
    zcontract_digest_update(digest, bytes, sizeof bytes);
}

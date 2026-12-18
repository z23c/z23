/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer_internal.h"

/* Units of item_id a bag holds, over every stack. */
static uint64_t count_units(const zinv_bag *bag, uint32_t item_id)
{
    uint64_t total = 0;
    for (size_t i = 0; i < bag->capacity; ++i) {
        if (bag->slots[i].item_id == item_id) total += bag->slots[i].qty;
    }
    return total;
}

static bool valid_player(const zctr_registry *reg, const zinv_bag *player)
{
    if (player == NULL || player->capacity > ZCTR_SLOTS) return false;
    for (size_t i = 0; i < ZCTR_LIMIT; ++i)
        if (player == &reg->containers[i].bag) return false;
    /* Match the slot invariants enforced by the inventory transfer. */
    for (size_t i = 0; i < player->capacity; ++i) {
        const zinv_slot *slot = &player->slots[i];
        if (slot->qty > slot->max_stack || (slot->qty != 0 && slot->item_id == 0))
            return false;
    }
    return true;
}

/* Whether a staged load stays within the mass and volume limits. */
static bool fits(const zctr_registry *reg, const zctr_container *c, const zinv_bag *staged)
{
    if (zctr_bag_mass(reg, staged) > c->max_mass_kg + ZCTR_MASS_SLACK_KG) return false;
    return zctr_bag_volume(reg, staged) <= c->max_volume_l + ZCTR_VOLUME_SLACK_L;
}

/* Items arrived: a newly filled slot takes the incoming freshness and a stack
 * that grew blends it in by unit count. */
static void merge_freshness(zctr_container *c, const zinv_bag *before, double incoming)
{
    for (size_t i = 0; i < ZCTR_SLOTS; ++i) {
        uint32_t was = before->slots[i].qty;
        uint32_t now = c->bag.slots[i].qty;
        if (now <= was) continue;
        if (was == 0) {
            c->fresh[i] = incoming;
            continue;
        }
        c->fresh[i] = (c->fresh[i] * was + incoming * (now - was)) / now;
    }
}

/* Items left: return the unit-weighted freshness of what left and reset every
 * slot that emptied. */
static double split_freshness(zctr_container *c, const zinv_bag *before)
{
    double sum = 0.0;
    double left = 0.0;
    for (size_t i = 0; i < ZCTR_SLOTS; ++i) {
        uint32_t was = before->slots[i].qty;
        uint32_t now = c->bag.slots[i].qty;
        if (now >= was) continue;
        sum += c->fresh[i] * (was - now);
        left += (double)(was - now);
        if (now == 0) c->fresh[i] = 1.0;
    }
    return (left > 0.0) ? sum / left : 1.0;
}

/* Items move only through an unlocked container that is open enough. */
static enum zcontract_err gate_access(const zctr_container *c)
{
    const struct zctr_kinematics *profile = zctr_profile(c->kind);
    if (c->lock != ZCTR_UNLOCKED || c->open_u < profile->min_access_u)
        return ZCONTRACT_DENIED;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_fresh(double fresh)
{
    if (!zctr_finite(fresh)) return ZCONTRACT_INVALID_ARG;
    return zctr_unit(fresh) ? ZCONTRACT_OK : ZCONTRACT_OUT_OF_RANGE;
}

enum zcontract_err zctr_deposit(zctr_registry *reg, zcontract_handle handle,
                                uint32_t actor, zinv_bag *player, uint32_t item_id,
                                uint32_t qty, double fresh_in)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (!valid_player(reg, player) || item_id == 0 || qty == 0) return ZCONTRACT_INVALID_ARG;
    err = check_fresh(fresh_in);
    if (err != ZCONTRACT_OK) return err;
    if (zctr_type(reg, item_id) == NULL) return ZCONTRACT_NOT_FOUND;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    err = gate_access(c);
    if (err != ZCONTRACT_OK) return err;
    if (count_units(player, item_id) < qty) return ZCONTRACT_NOT_FOUND;
    zinv_bag staged_player = *player;
    zinv_bag staged = c->bag;
    if (!zinv_transfer(&staged_player, &staged, item_id, qty)) return ZCONTRACT_CAPACITY;
    if (!fits(reg, c, &staged)) return ZCONTRACT_CAPACITY;
    zinv_bag before = c->bag;
    *player = staged_player;
    c->bag = staged;
    merge_freshness(c, &before, fresh_in);
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_withdraw(zctr_registry *reg, zcontract_handle handle,
                                 uint32_t actor, zinv_bag *player, uint32_t item_id,
                                 uint32_t qty, double *fresh_out)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (!valid_player(reg, player) || item_id == 0 || qty == 0) return ZCONTRACT_INVALID_ARG;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    err = gate_access(c);
    if (err != ZCONTRACT_OK) return err;
    if (count_units(&c->bag, item_id) < qty) return ZCONTRACT_NOT_FOUND;
    zinv_bag staged = c->bag;
    zinv_bag staged_player = *player;
    if (!zinv_transfer(&staged, &staged_player, item_id, qty)) return ZCONTRACT_CAPACITY;
    zinv_bag before = c->bag;
    c->bag = staged;
    *player = staged_player;
    double fresh = split_freshness(c, &before);
    if (fresh_out != NULL) *fresh_out = fresh;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_stock(zctr_registry *reg, zcontract_handle handle,
                              uint32_t item_id, uint32_t qty, uint32_t max_stack,
                              double fresh_in)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (item_id == 0 || qty == 0 || max_stack == 0) return ZCONTRACT_INVALID_ARG;
    err = check_fresh(fresh_in);
    if (err != ZCONTRACT_OK) return err;
    if (zctr_type(reg, item_id) == NULL) return ZCONTRACT_NOT_FOUND;
    zinv_bag staged = c->bag;
    if (!zinv_add(&staged, item_id, qty, max_stack)) return ZCONTRACT_CAPACITY;
    if (!fits(reg, c, &staged)) return ZCONTRACT_CAPACITY;
    zinv_bag before = c->bag;
    c->bag = staged;
    merge_freshness(c, &before, fresh_in);
    return ZCONTRACT_OK;
}

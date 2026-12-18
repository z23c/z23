/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer_internal.h"

/* Another actor's exclusive access refuses the call. */
enum zcontract_err zctr_gate_holder(const zctr_container *c, uint32_t actor)
{
    if (actor == 0) return ZCONTRACT_INVALID_ARG;
    if (c->holder != 0 && c->holder != actor) return ZCONTRACT_DENIED;
    return ZCONTRACT_OK;
}

/* Turn the lock with a key. An unlocked container needs no key. A locked one
 * opens for its own key; any other nonzero key counts toward a jam
 * and the third miss in a row jams the lock. */
static bool turn_key(zctr_container *c, uint32_t key_id)
{
    if (c->lock == ZCTR_UNLOCKED) return true;
    if (c->lock == ZCTR_LOCKED && key_id == c->key_id) {
        c->lock = ZCTR_UNLOCKED;
        c->fails = 0;
        return true;
    }
    if (c->lock == ZCTR_LOCKED && ++c->fails >= ZCTR_JAM_FAILURES)
        c->lock = ZCTR_JAMMED;
    return false;
}

enum zcontract_err zctr_open(zctr_registry *reg, zcontract_handle handle,
                             uint32_t actor, uint32_t key_id)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (key_id == 0 && c->lock != ZCTR_UNLOCKED) return ZCONTRACT_INVALID_ARG;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    if (!turn_key(c, key_id)) return ZCONTRACT_DENIED;
    c->holder = actor;
    c->target_u = 1.0;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_close(zctr_registry *reg, zcontract_handle handle, uint32_t actor)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    c->target_u = 0.0;
    c->holder = 0;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_force_close(zctr_registry *reg, zcontract_handle handle)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    c->target_u = 0.0;
    c->holder = 0;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_lock(zctr_registry *reg, zcontract_handle handle,
                             uint32_t actor, uint32_t key_id)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    if (c->key_id == 0) return ZCONTRACT_UNSUPPORTED;
    if (c->holder != 0 || c->open_u != 0.0 || c->target_u != 0.0 || c->lock == ZCTR_JAMMED)
        return ZCONTRACT_DENIED;
    if (key_id != c->key_id) return ZCONTRACT_DENIED;
    c->lock = ZCTR_LOCKED;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_unlock(zctr_registry *reg, zcontract_handle handle,
                               uint32_t actor, uint32_t key_id)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (key_id == 0) return ZCONTRACT_INVALID_ARG;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    if (!turn_key(c, key_id)) return ZCONTRACT_DENIED;
    return ZCONTRACT_OK;
}

enum zcontract_err zctr_service(zctr_registry *reg, zcontract_handle handle,
                                uint32_t actor, uint32_t key_id)
{
    zctr_container *c = NULL;
    enum zcontract_err err = zctr_resolve(reg, handle, &c);
    if (err != ZCONTRACT_OK) return err;
    if (key_id == 0) return ZCONTRACT_INVALID_ARG;
    err = zctr_gate_holder(c, actor);
    if (err != ZCONTRACT_OK) return err;
    if (c->lock != ZCTR_JAMMED) return ZCONTRACT_UNSUPPORTED;
    if (key_id != c->key_id) return ZCONTRACT_DENIED;
    c->lock = ZCTR_LOCKED;
    c->fails = 0;
    return ZCONTRACT_OK;
}

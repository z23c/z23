/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>

static enum zi_err zi_session_acquire(struct zi_registry *reg, uint32_t *slot)
{
    uint32_t i;
    for (i = 0; i < reg->session_cap; i++) {
        if (!reg->sessions[i].live && reg->sessions[i].generation != 0) {
            *slot = i;
            return ZI_OK;
        }
    }
    return ZI_ERR_FULL;
}

static void zi_retire(struct zi_session *session)
{
    zcontract_handle handle = zcontract_handle_pack(session->index, session->generation, ZI_TAG_SESSION);
    enum zcontract_err err = zcontract_handle_advance(&handle);
    session->live = 0;
    session->phase = ZI_IDLE;
    session->holds_lock = 0;
    session->held_s = 0.f;
    session->actor_id = 0;
    if (err != ZCONTRACT_OK) session->generation = 0;
    else session->generation = zcontract_handle_unpack(handle).generation;
}

static void zi_release_lock(struct zi_registry *reg, struct zi_session *session)
{
    struct zi_target *target;
    if (!session->holds_lock) return;
    target = &reg->targets[session->target_index];
    if (target->occupant == session->actor_id) target->occupant = 0;
    session->holds_lock = 0;
}

static void zi_promote(struct zi_registry *reg, struct zi_session *session,
                       const struct zi_actor *actor, struct zi_log *log)
{
    struct zi_target *target = &reg->targets[session->target_index];
    struct zi_aff_slot *slot = &target->aff[session->affordance_index];
    session->phase = ZI_EXECUTED;
    slot->cooldown_until = actor->time_s + slot->desc.cooldown_s;
    if (slot->desc.verb == ZI_LOCK) target->flags |= ZI_LOCKED;
    zi_log_write(log, ZI_EV_EXECUTED, slot->desc.verb, ZI_EXECUTED,
                 (uint16_t)session->affordance_index, session->actor_id, ZI_OK,
                 target->handle, actor->time_s);
}

static void zi_interrupt(struct zi_registry *reg, struct zi_session *session,
                         const struct zi_actor *actor, enum zi_err why, struct zi_log *log)
{
    struct zi_target *target = &reg->targets[session->target_index];
    uint16_t verb = target->aff[session->affordance_index].desc.verb;
    uint16_t affordance = (uint16_t)session->affordance_index;
    zcontract_handle handle = target->handle;
    uint32_t actor_id = session->actor_id;
    zi_release_lock(reg, session);
    zi_retire(session);
    zi_log_write(log, ZI_EV_INTERRUPT, verb, ZI_IDLE, affordance, actor_id,
                 (uint32_t)why, handle, actor->time_s);
}

static void zi_arm_lock(struct zi_target *target, struct zi_session *session, uint32_t actor_id)
{
    if ((target->aff[session->affordance_index].desc.flags & ZI_EXCLUSIVE) == 0) return;
    target->occupant = actor_id;
    session->holds_lock = 1;
}

enum zi_err zi_begin(struct zi_registry *reg, const struct zi_actor *actor,
                     zcontract_handle target_handle, uint32_t affordance_index,
                     struct zi_log *log, zcontract_handle *session_out)
{
    uint32_t target_slot = 0;
    uint32_t session_slot = 0;
    struct zi_target *target;
    struct zi_session *session;
    const struct zi_affordance *aff;
    enum zi_err err;
    float distance = 0.f;
    if (zi_reg_live(reg) != ZI_OK || !session_out) return ZI_ERR_ARG;
    err = zi_target_slot(reg, target_handle, &target_slot);
    if (err != ZI_OK) return err;
    target = &reg->targets[target_slot];
    if (affordance_index >= target->affordance_count) return ZI_ERR_RANGE;
    err = zi_gate(reg, actor, target, affordance_index, ZI_GATE_BEGIN, &distance);
    if (err != ZI_OK) return err;
    aff = &target->aff[affordance_index].desc;
    if ((aff->flags & ZI_EXCLUSIVE) != 0 && target->occupant != 0) {
        zi_log_write(log, ZI_EV_OCCUPIED, aff->verb, ZI_IDLE, (uint16_t)affordance_index,
                     actor->id, ZI_ERR_OCCUPIED, target->handle, actor->time_s);
        return ZI_ERR_OCCUPIED;
    }
    err = zi_session_acquire(reg, &session_slot);
    if (err != ZI_OK) return err;
    session = &reg->sessions[session_slot];
    session->live = 1;
    session->actor_id = actor->id;
    session->target_index = target_slot;
    session->affordance_index = affordance_index;
    session->held_s = 0.f;
    session->phase = ZI_FOCUSED;
    session->holds_lock = 0;
    zi_arm_lock(target, session, actor->id);
    zi_log_write(log, ZI_EV_FOCUS, aff->verb, ZI_FOCUSED, (uint16_t)affordance_index,
                 actor->id, ZI_OK, target->handle, actor->time_s);
    if (aff->hold_s <= 0.f) zi_promote(reg, session, actor, log);
    else {
        session->phase = ZI_HOLDING;
        zi_log_write(log, ZI_EV_HOLD, aff->verb, ZI_HOLDING, (uint16_t)affordance_index,
                     actor->id, ZI_OK, target->handle, actor->time_s);
    }
    *session_out = zcontract_handle_pack(session->index, session->generation, ZI_TAG_SESSION);
    (void)distance;
    return ZI_OK;
}

static enum zi_err zi_tick_hold(struct zi_registry *reg, struct zi_session *session,
                                const struct zi_actor *actor, float dt, struct zi_log *log)
{
    struct zi_target *target = &reg->targets[session->target_index];
    float distance = 0.f;
    enum zi_err err = zi_gate(reg, actor, target, session->affordance_index, ZI_GATE_HOLD, &distance);
    const struct zi_affordance *aff = &target->aff[session->affordance_index].desc;
    if (err != ZI_OK) {
        zi_interrupt(reg, session, actor, err, log);
        return ZI_ERR_INTERRUPTED;
    }
    session->held_s += dt;
    zi_log_write(log, ZI_EV_HOLD, aff->verb, ZI_HOLDING, (uint16_t)session->affordance_index,
                 actor->id, ZI_OK, target->handle, actor->time_s);
    if (session->held_s >= aff->hold_s) zi_promote(reg, session, actor, log);
    (void)distance;
    return ZI_OK;
}

static enum zi_err zi_tick_cool(struct zi_registry *reg, struct zi_session *session,
                                const struct zi_actor *actor)
{
    struct zi_target *target = &reg->targets[session->target_index];
    float until = target->aff[session->affordance_index].cooldown_until;
    if (actor->time_s >= until) zi_retire(session);
    return ZI_OK;
}

enum zi_err zi_tick(struct zi_registry *reg, zcontract_handle session_handle,
                    const struct zi_actor *actor, float dt, struct zi_log *log)
{
    uint32_t slot = 0;
    struct zi_session *session;
    enum zi_err err;
    if (zi_reg_live(reg) != ZI_OK || !actor) return ZI_ERR_ARG;
    if (!(dt >= 0.f) || !isfinite(dt)) return ZI_ERR_ARG;
    err = zi_session_slot(reg, session_handle, &slot);
    if (err != ZI_OK) return err;
    session = &reg->sessions[slot];
    if (session->actor_id != actor->id) return ZI_ERR_DENIED;
    if (session->phase == ZI_HOLDING) return zi_tick_hold(reg, session, actor, dt, log);
    if (session->phase == ZI_COOLDOWN) return zi_tick_cool(reg, session, actor);
    if (session->phase == ZI_EXECUTED || session->phase == ZI_FOCUSED) return ZI_OK;
    return ZI_ERR_STATE;
}

enum zi_err zi_cancel(struct zi_registry *reg, zcontract_handle session_handle,
                      const struct zi_actor *actor, struct zi_log *log)
{
    uint32_t slot = 0;
    struct zi_session *session;
    struct zi_target *target;
    enum zi_err err;
    uint16_t verb;
    uint16_t affordance;
    zcontract_handle handle;
    uint32_t actor_id;
    float time_s;
    if (zi_reg_live(reg) != ZI_OK || !actor) return ZI_ERR_ARG;
    err = zi_session_slot(reg, session_handle, &slot);
    if (err != ZI_OK) return err;
    session = &reg->sessions[slot];
    if (session->actor_id != actor->id) return ZI_ERR_DENIED;
    target = &reg->targets[session->target_index];
    verb = target->aff[session->affordance_index].desc.verb;
    affordance = (uint16_t)session->affordance_index;
    handle = target->handle;
    actor_id = session->actor_id;
    time_s = actor->time_s;
    zi_release_lock(reg, session);
    zi_retire(session);
    zi_log_write(log, ZI_EV_CANCEL, verb, ZI_IDLE, affordance, actor_id, ZI_OK, handle, time_s);
    return ZI_OK;
}

enum zi_err zi_complete(struct zi_registry *reg, zcontract_handle session_handle,
                        const struct zi_actor *actor, struct zi_log *log)
{
    uint32_t slot = 0;
    struct zi_session *session;
    struct zi_target *target;
    enum zi_err err;
    if (zi_reg_live(reg) != ZI_OK || !actor) return ZI_ERR_ARG;
    err = zi_session_slot(reg, session_handle, &slot);
    if (err != ZI_OK) return err;
    session = &reg->sessions[slot];
    if (session->actor_id != actor->id) return ZI_ERR_DENIED;
    target = &reg->targets[session->target_index];
    if (session->phase == ZI_HOLDING &&
        session->held_s >= target->aff[session->affordance_index].desc.hold_s)
        zi_promote(reg, session, actor, log);
    if (session->phase != ZI_EXECUTED) return ZI_ERR_STATE;
    zi_release_lock(reg, session);
    session->phase = ZI_COOLDOWN;
    zi_log_write(log, ZI_EV_COOLDOWN, target->aff[session->affordance_index].desc.verb,
                 ZI_COOLDOWN, (uint16_t)session->affordance_index, actor->id, ZI_OK,
                 target->handle, actor->time_s);
    return ZI_OK;
}

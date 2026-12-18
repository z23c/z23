/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

enum zi_err zi_reg_live(const struct zi_registry *reg)
{
    if (!reg || reg->magic != ZI_MAGIC) return ZI_ERR_ARG;
    return ZI_OK;
}

static int zi_mul(size_t count, size_t elem, size_t *out)
{
    if (elem != 0 && count > SIZE_MAX / elem) return 0;
    *out = count * elem;
    return 1;
}

static int zi_step(size_t *cursor, size_t cap, size_t align, size_t bytes, size_t *start)
{
    size_t mask = align - 1u;
    size_t cur = *cursor;
    size_t aligned;
    if (align == 0 || (align & mask) != 0) return 0;
    if (cur > SIZE_MAX - mask) return 0;
    aligned = (cur + mask) & ~mask;
    if (aligned > cap || bytes > cap - aligned) return 0;
    *start = aligned;
    *cursor = aligned + bytes;
    return 1;
}

struct zi_spans {
    size_t reg;
    size_t targets;
    size_t occluders;
    size_t sessions;
    size_t total;
};

static enum zi_err zi_spans(uint32_t targets, uint32_t occluders, uint32_t sessions,
                            size_t cap, struct zi_spans *sp)
{
    size_t target_bytes, box_bytes, session_bytes, cursor = 0;
    if (!zi_mul(targets, sizeof(struct zi_target), &target_bytes)) return ZI_ERR_RANGE;
    if (!zi_mul(occluders, sizeof(struct zcol_aabb), &box_bytes)) return ZI_ERR_RANGE;
    if (!zi_mul(sessions, sizeof(struct zi_session), &session_bytes)) return ZI_ERR_RANGE;
    if (!zi_step(&cursor, cap, _Alignof(struct zi_registry), sizeof(struct zi_registry), &sp->reg))
        return ZI_ERR_FULL;
    if (!zi_step(&cursor, cap, _Alignof(struct zi_target), target_bytes, &sp->targets))
        return ZI_ERR_FULL;
    if (!zi_step(&cursor, cap, _Alignof(struct zcol_aabb), box_bytes, &sp->occluders))
        return ZI_ERR_FULL;
    if (!zi_step(&cursor, cap, _Alignof(struct zi_session), session_bytes, &sp->sessions))
        return ZI_ERR_FULL;
    sp->total = cursor;
    return ZI_OK;
}

size_t zi_registry_bytes(uint32_t target_cap, uint32_t occluder_cap, uint32_t session_cap)
{
    struct zi_spans spans;
    if (zi_spans(target_cap, occluder_cap, session_cap, SIZE_MAX, &spans) != ZI_OK) return 0;
    return spans.total;
}

static void zi_sessions_reset(struct zi_registry *reg)
{
    uint32_t i;
    for (i = 0; i < reg->session_cap; i++) {
        reg->sessions[i].index = i;
        reg->sessions[i].generation = 1;
        reg->sessions[i].phase = ZI_IDLE;
    }
}

enum zi_err zi_registry_init(void *memory, size_t bytes, uint32_t target_cap,
                             uint32_t occluder_cap, uint32_t session_cap,
                             struct zi_registry **out)
{
    struct zi_spans spans;
    enum zi_err err;
    unsigned char *base;
    struct zi_registry *reg;
    if (!memory || !out) return ZI_ERR_ARG;
    if (((uintptr_t)memory % _Alignof(max_align_t)) != 0) return ZI_ERR_ARG;
    if (!zcontract_abi_compatible(ZCONTRACT_ABI_MAJOR, ZCONTRACT_ABI_MINOR)) return ZI_ERR_STATE;
    err = zi_spans(target_cap, occluder_cap, session_cap, bytes, &spans);
    if (err != ZI_OK) return err;
    memset(memory, 0, spans.total);
    base = memory;
    reg = (struct zi_registry *)(base + spans.reg);
    reg->magic = ZI_MAGIC;
    reg->target_cap = target_cap;
    reg->occ_cap = occluder_cap;
    reg->session_cap = session_cap;
    reg->targets = (struct zi_target *)(base + spans.targets);
    reg->occluders = (struct zcol_aabb *)(base + spans.occluders);
    reg->sessions = (struct zi_session *)(base + spans.sessions);
    zi_sessions_reset(reg);
    *out = reg;
    return ZI_OK;
}

enum zi_err zi_target_slot(const struct zi_registry *reg, zcontract_handle handle, uint32_t *slot)
{
    struct zcontract_parts parts;
    if (zi_reg_live(reg) != ZI_OK || !slot) return ZI_ERR_ARG;
    if (!zcontract_handle_is_valid(handle)) return ZI_ERR_STALE;
    parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZI_TAG_TARGET || parts.index >= reg->target_count) return ZI_ERR_STALE;
    if (!reg->targets[parts.index].live) return ZI_ERR_STALE;
    if (reg->targets[parts.index].generation != parts.generation) return ZI_ERR_STALE;
    *slot = parts.index;
    return ZI_OK;
}

enum zi_err zi_session_slot(const struct zi_registry *reg, zcontract_handle handle, uint32_t *slot)
{
    struct zcontract_parts parts;
    const struct zi_session *session;
    if (zi_reg_live(reg) != ZI_OK || !slot) return ZI_ERR_ARG;
    if (!zcontract_handle_is_valid(handle)) return ZI_ERR_STALE;
    parts = zcontract_handle_unpack(handle);
    if (parts.type_tag != ZI_TAG_SESSION || parts.index >= reg->session_cap) return ZI_ERR_STALE;
    session = &reg->sessions[parts.index];
    if (!session->live || session->generation != parts.generation) return ZI_ERR_STALE;
    *slot = parts.index;
    return ZI_OK;
}

enum zi_err zi_occluder_add(struct zi_registry *reg, struct zcol_aabb box)
{
    if (zi_reg_live(reg) != ZI_OK) return ZI_ERR_ARG;
    if (!zi_aabb_ok(box)) return ZI_ERR_ARG;
    if (reg->occ_count >= reg->occ_cap) return ZI_ERR_FULL;
    reg->occluders[reg->occ_count] = box;
    reg->occ_count += 1u;
    return ZI_OK;
}

static enum zi_err zi_aff_verb(const struct zi_affordance *aff)
{
    uint16_t allowed = (uint16_t)(ZI_EXCLUSIVE | ZI_NEED_LOS);
    if (aff->verb < ZI_OPEN || aff->verb > ZI_LOCK) return ZI_ERR_RANGE;
    if ((aff->flags & (uint16_t)~allowed) != 0) return ZI_ERR_ARG;
    return ZI_OK;
}

static enum zi_err zi_aff_times(const struct zi_affordance *aff)
{
    if (!isfinite(aff->radius) || !(aff->radius > 0.f)) return ZI_ERR_ARG;
    if (!isfinite(aff->facing_cos) || aff->facing_cos < -1.f || aff->facing_cos > 1.f)
        return ZI_ERR_ARG;
    if (!isfinite(aff->priority)) return ZI_ERR_ARG;
    if (!isfinite(aff->hold_s) || aff->hold_s < 0.f) return ZI_ERR_ARG;
    if (!isfinite(aff->cooldown_s) || aff->cooldown_s < 0.f) return ZI_ERR_ARG;
    return ZI_OK;
}

static enum zi_err zi_desc_ok(const struct zi_target_desc *desc)
{
    uint32_t i;
    if (!desc || desc->node == ZSCENE_NODE_NULL) return ZI_ERR_ARG;
    if (!zi_vfinite(desc->point) || !zi_aabb_ok(desc->bounds)) return ZI_ERR_ARG;
    if ((desc->flags & ~ZI_LOCKED) != 0) return ZI_ERR_ARG;
    if (desc->affordance_count == 0 || desc->affordance_count > ZI_AFFORDANCE_CAP)
        return ZI_ERR_RANGE;
    for (i = 0; i < desc->affordance_count; i++) {
        enum zi_err err = zi_aff_verb(&desc->affordances[i]);
        if (err != ZI_OK) return err;
        err = zi_aff_times(&desc->affordances[i]);
        if (err != ZI_OK) return err;
    }
    return ZI_OK;
}

enum zi_err zi_target_add(struct zi_registry *reg, const struct zi_target_desc *desc,
                          zcontract_handle *out)
{
    struct zi_target *target;
    enum zi_err err;
    uint32_t index;
    uint32_t i;
    if (zi_reg_live(reg) != ZI_OK || !out) return ZI_ERR_ARG;
    err = zi_desc_ok(desc);
    if (err != ZI_OK) return err;
    if (reg->target_count >= reg->target_cap) return ZI_ERR_FULL;
    index = reg->target_count;
    target = &reg->targets[index];
    memset(target, 0, sizeof *target);
    target->generation = 1;
    target->handle = zcontract_handle_pack(index, target->generation, ZI_TAG_TARGET);
    if (!zcontract_handle_is_valid(target->handle)) return ZI_ERR_STATE;
    target->node = desc->node;
    target->point = desc->point;
    target->bounds = desc->bounds;
    target->flags = desc->flags;
    target->affordance_count = desc->affordance_count;
    for (i = 0; i < desc->affordance_count; i++) target->aff[i].desc = desc->affordances[i];
    target->live = 1;
    reg->target_count = index + 1u;
    *out = target->handle;
    return ZI_OK;
}

enum zi_err zi_target_set_locked(struct zi_registry *reg, zcontract_handle target, bool locked)
{
    uint32_t slot = 0;
    enum zi_err err = zi_target_slot(reg, target, &slot);
    if (err != ZI_OK) return err;
    if (locked) reg->targets[slot].flags |= ZI_LOCKED;
    else reg->targets[slot].flags &= ~ZI_LOCKED;
    return ZI_OK;
}

enum zi_err zi_point_from_node(struct zscene *scene, zscene_node_t node, struct zcol_vec3 *out)
{
    float pos[3], rot[4], scale[3];
    if (!scene || !out) return ZI_ERR_ARG;
    if (!zscene_node_exists(scene, node)) return ZI_ERR_NOT_FOUND;
    if (!zscene_update_world_transforms(scene)) return ZI_ERR_STATE;
    if (!zscene_node_get_world_trs(scene, node, pos, rot, scale)) return ZI_ERR_STALE;
    if (!isfinite(pos[0]) || !isfinite(pos[1]) || !isfinite(pos[2])) return ZI_ERR_ARG;
    out->x = pos[0];
    out->y = pos[1];
    out->z = pos[2];
    return ZI_OK;
}

void zi_log_write(struct zi_log *log, uint16_t kind, uint16_t verb, uint16_t phase,
                  uint16_t affordance_index, uint32_t actor_id, uint32_t reason,
                  zcontract_handle target, float time_s)
{
    struct zi_event event;
    if (!log || !log->slots || log->capacity == 0) return;
    memset(&event, 0, sizeof event);
    event.kind = kind;
    event.verb = verb;
    event.phase = phase;
    event.affordance_index = affordance_index;
    event.actor_id = actor_id;
    event.reason = reason;
    event.target = target;
    event.time_s = time_s;
    log->slots[log->write % log->capacity] = event;
    log->write += 1u;
    if (log->count < log->capacity) log->count += 1u;
}

uint32_t zi_log_count(const struct zi_log *log)
{
    if (!log) return 0;
    return log->count;
}

const struct zi_event *zi_log_at(const struct zi_log *log, uint32_t oldest)
{
    uint32_t index;
    if (!log || !log->slots || log->capacity == 0 || oldest >= log->count) return NULL;
    index = (log->write - log->count + oldest) % log->capacity;
    return &log->slots[index];
}

static void zi_digest_u32(struct zcontract_digest *digest, uint32_t value)
{
    unsigned char bytes[4] = {
        (unsigned char)value, (unsigned char)(value >> 8),
        (unsigned char)(value >> 16), (unsigned char)(value >> 24)
    };
    zcontract_digest_update(digest, bytes, 4);
}

static void zi_digest_event(struct zcontract_digest *digest, const struct zi_event *event)
{
    struct zcontract_parts parts = zcontract_handle_unpack(event->target);
    zi_digest_u32(digest, event->kind);
    zi_digest_u32(digest, event->verb);
    zi_digest_u32(digest, event->phase);
    zi_digest_u32(digest, event->affordance_index);
    zi_digest_u32(digest, event->actor_id);
    zi_digest_u32(digest, event->reason);
    zi_digest_u32(digest, parts.index);
    zi_digest_u32(digest, parts.generation);
    zi_digest_u32(digest, parts.type_tag);
}

uint64_t zi_log_digest(const struct zi_log *log)
{
    struct zcontract_digest digest;
    uint32_t i;
    zcontract_digest_init(&digest);
    if (!log) return zcontract_digest_finish(&digest);
    for (i = 0; i < zi_log_count(log); i++) {
        const struct zi_event *event = zi_log_at(log, i);
        if (!event) break;
        zi_digest_event(&digest, event);
    }
    return zcontract_digest_finish(&digest);
}

const char *zi_err_name(enum zi_err err)
{
    static const char *const extra[] = {
        "OCCUPIED", "COOLDOWN", "REACH", "FACING", "CAPABILITY", "OCCLUDED", "INTERRUPTED"
    };
    unsigned index;
    if ((unsigned)err <= ZCONTRACT_DEVICE_LOST) return zcontract_err_str((enum zcontract_err)err);
    index = (unsigned)err - (unsigned)ZI_ERR_OCCUPIED;
    if (index < sizeof extra / sizeof extra[0]) return extra[index];
    return "UNKNOWN";
}

enum zi_phase zi_session_phase(const struct zi_registry *reg, zcontract_handle session)
{
    uint32_t slot = 0;
    if (zi_session_slot(reg, session, &slot) != ZI_OK) return ZI_IDLE;
    return (enum zi_phase)reg->sessions[slot].phase;
}

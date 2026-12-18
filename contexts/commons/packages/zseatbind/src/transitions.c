/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

enum { DOOR_TICKS = 12, ALIGN_TICKS = 10, TRANSFER_TICKS = 18 };

struct zsb_tick {
    const struct zsb_definition *def;
    const struct zchar_world *world;
    struct zsb_motion motion;
    struct zsb_pose seated, approach;
    struct zsb_binding bind;
    struct zsb_actor actor;
};

static struct zsb_pose standing(struct zsb_pose seat, zsb_vec point)
{
    zsb_vec forward = zsb_rotate(seat.orientation, (zsb_vec){0, 0, -1});
    double yaw = atan2(-forward.x, -forward.z);
    return (struct zsb_pose){point, zsb_turn((zsb_vec){0, 1, 0}, yaw)};
}

static void phase(struct zsb_tick *tick, enum zsb_phase next)
{
    tick->bind.phase = next;
    tick->bind.tick = 0;
}

static void place(struct zsb_tick *tick, struct zsb_pose root, enum zav_posture posture)
{
    tick->actor.root = root;
    tick->actor.pelvis = root;
    tick->actor.pelvis.position = zsb_add(root.position, zsb_rotate(root.orientation,
        (zsb_vec){0, zsb_hip_height(&tick->actor), 0}));
    tick->actor.posture = posture;
    tick->actor.character_state = posture == ZAV_WALK ? ZCHAR_WALK : ZCHAR_IDLE;
    tick->actor.targets = (struct zsb_targets){0};
}

static void finish(struct zsb_tick *tick, struct zsb_pose pose)
{
    place(tick, pose, ZAV_IDLE);
    tick->actor.world_collision = true;
    tick->bind = (struct zsb_binding){0};
}

static void seated(struct zsb_tick *tick)
{
    place(tick, tick->seated, tick->motion.air ? ZAV_FLY : ZAV_SEATED);
    tick->actor.pelvis.position = zsb_world_point(&tick->motion, tick->def->hip);
    tick->actor.targets = zsb_controls(tick->def, &tick->motion, &tick->actor);
    tick->actor.world_collision = false;
    tick->bind.door_locked = false;
    tick->bind.door_open = 0.0;
    phase(tick, ZSB_SEATED);
}

static void approach_step(struct zsb_tick *tick)
{
    const double stride = 1.8 * ZSB_DT;
    struct zsb_pose root = tick->actor.root;
    zsb_vec delta = zsb_sub(tick->approach.position, root.position);
    double distance = zsb_length(delta);
    if (distance > stride) {
        root.position = zsb_add(root.position, zsb_scale(delta, stride / distance));
        if (delta.x || delta.z)
            root.orientation = zsb_turn((zsb_vec){0, 1, 0}, atan2(-delta.x, -delta.z));
    } else {
        root.position = tick->approach.position;
    }
    if (!zsb_clear(tick->world, &tick->actor, tick->actor.root.position, root.position)) {
        finish(tick, tick->actor.root);
        return;
    }
    place(tick, root, ZAV_WALK);
    if (distance <= stride) {
        tick->bind.entry_origin = root;
        phase(tick, tick->def->door ? ZSB_OPENING_DOOR : ZSB_ALIGNING);
    }
}

static void align_step(struct zsb_tick *tick)
{
    double progress = (double)++tick->bind.tick / ALIGN_TICKS;
    if (!zsb_clear(tick->world, &tick->actor, tick->actor.root.position, tick->approach.position)) {
        finish(tick, tick->actor.root);
        return;
    }
    struct zsb_pose root = tick->approach;
    root.orientation = zsb_nlerp(tick->bind.entry_origin.orientation, root.orientation, progress);
    place(tick, root, ZAV_WALK);
    if (tick->bind.tick >= ALIGN_TICKS) {
        tick->bind.entry_origin = tick->actor.root;
        tick->actor.world_collision = false;
        phase(tick, ZSB_ENTERING);
    }
}

static void entering_step(struct zsb_tick *tick)
{
    unsigned elapsed = ++tick->bind.tick;
    unsigned close_ticks = tick->def->door ? DOOR_TICKS : 0;
    if (elapsed >= TRANSFER_TICKS + close_ticks) {
        seated(tick);
        return;
    }
    double progress = fmin(1.0, (double)elapsed / TRANSFER_TICKS);
    place(tick, zsb_lerp(tick->approach, tick->seated, progress), ZAV_WALK);
    if (elapsed > TRANSFER_TICKS)
        tick->bind.door_open = 1.0 - (double)(elapsed - TRANSFER_TICKS) / DOOR_TICKS;
}

static struct zsb_pose exit_pose(const struct zsb_tick *tick, unsigned index)
{
    zsb_vec local = index == 0 ? tick->def->approach : tick->def->alternate[index - 1];
    return standing(tick->seated, zsb_world_point(&tick->motion, local));
}

static bool exit_clear(const struct zsb_tick *tick, struct zsb_pose exit)
{
    zsb_vec start = tick->seated.position;
    /* The seated root is a rig reference and may be below the floor.
     * Sweep the floor-clamped path in two pieces when the root rises
     * through the lower access floor on the way to an elevated exit. */
    double floor_y = fmin(tick->approach.position.y, exit.position.y);
    if (start.y < floor_y) {
        double fraction = (floor_y - start.y) / (exit.position.y - start.y);
        zsb_vec crossing = zsb_add(start, zsb_scale(zsb_sub(exit.position, start), fraction));
        crossing.y = floor_y;
        start.y = floor_y;
        if (!zsb_clear(tick->world, &tick->actor, start, crossing))
            return false;
        start = crossing;
    }
    return zsb_clear(tick->world, &tick->actor, start, exit.position);
}

static void exiting_step(struct zsb_tick *tick)
{
    struct zsb_pose exit = exit_pose(tick, tick->bind.exit_index);
    if (tick->motion.speed > ZSB_MAX_ACCESS_SPEED_MPS || !exit_clear(tick, exit)) {
        seated(tick);
        return;
    }
    unsigned door = tick->def->door ? DOOR_TICKS : 0;
    unsigned elapsed = ++tick->bind.tick;
    if (elapsed >= door * 2 + TRANSFER_TICKS) {
        finish(tick, exit);
        return;
    }
    double travel = (double)elapsed - door;
    double progress = fmin(1.0, fmax(0.0, travel / TRANSFER_TICKS));
    if (door) {
        double remaining = (double)(door * 2 + TRANSFER_TICKS - elapsed);
        tick->bind.door_open = fmin(1.0, fmin(elapsed, remaining) / door);
    }
    place(tick, zsb_lerp(tick->seated, exit, progress), ZAV_WALK);
}

static void opening_step(struct zsb_tick *tick)
{
    tick->bind.door_open = (double)++tick->bind.tick / DOOR_TICKS;
    if (tick->bind.tick >= DOOR_TICKS) {
        tick->bind.entry_origin = tick->actor.root;
        phase(tick, ZSB_ALIGNING);
    }
}

static enum zsb_err advance(struct zsb_tick *tick)
{
    enum zsb_phase current = tick->bind.phase;
    if (current >= ZSB_APPROACHING && current <= ZSB_ENTERING
        && tick->motion.speed > ZSB_MAX_ACCESS_SPEED_MPS) {
        struct zsb_pose safe = current == ZSB_ENTERING ? tick->bind.entry_origin : tick->actor.root;
        if (current == ZSB_ENTERING &&
            !zsb_clear(tick->world, &tick->actor, safe.position, safe.position)) {
            seated(tick);
            return ZSB_OK;
        }
        if (!zsb_clear(tick->world, &tick->actor, safe.position, safe.position))
            return ZSB_ERR_BLOCKED;
        finish(tick, safe);
        return ZSB_OK;
    }
    switch (current) {
    case ZSB_APPROACHING: approach_step(tick); break;
    case ZSB_OPENING_DOOR: opening_step(tick); break;
    case ZSB_ALIGNING: align_step(tick); break;
    case ZSB_ENTERING: entering_step(tick); break;
    case ZSB_SEATED: seated(tick); break;
    case ZSB_EXITING: exiting_step(tick); break;
    default: return ZSB_ERR_BUSY;
    }
    return ZSB_OK;
}

static bool door_busy(const struct zsb_registry *reg, const struct zsb_tick *tick)
{
    if (!tick->def->door)
        return false;
    for (size_t i = 0; i < reg->capacity; ++i) {
        const struct zsb_slot *slot = &reg->slots[i];
        if (slot->binding.door_locked && slot->definition.door == tick->def->door)
            return true;
    }
    return false;
}

static enum zsb_err request_enter(const struct zsb_registry *reg, struct zsb_tick *tick)
{
    if (tick->bind.occupant)
        return ZSB_ERR_OCCUPIED;
    for (size_t i = 0; i < reg->capacity; ++i) {
        if (reg->slots[i].binding.occupant == tick->actor.id)
            return ZSB_ERR_BUSY;
    }
    if (!tick->actor.world_collision || door_busy(reg, tick))
        return ZSB_ERR_BUSY;
    if (tick->motion.speed > ZSB_MAX_ACCESS_SPEED_MPS)
        return ZSB_ERR_SPEED;
    tick->bind.occupant = tick->actor.id;
    tick->bind.door_locked = tick->def->door != 0;
    phase(tick, ZSB_APPROACHING);
    return ZSB_OK;
}

static enum zsb_err request_exit(const struct zsb_registry *reg, struct zsb_tick *tick)
{
    if (tick->bind.phase != ZSB_SEATED || door_busy(reg, tick))
        return ZSB_ERR_BUSY;
    if (tick->motion.speed > ZSB_MAX_ACCESS_SPEED_MPS)
        return ZSB_ERR_SPEED;
    for (unsigned i = 0; i <= tick->def->alternate_count; ++i) {
        if (exit_clear(tick, exit_pose(tick, i))) {
            tick->bind.exit_index = i;
            tick->bind.door_locked = tick->def->door != 0;
            phase(tick, ZSB_EXITING);
            return ZSB_OK;
        }
    }
    return ZSB_ERR_BLOCKED;
}

static enum zsb_err dispatch(const struct zsb_registry *reg, struct zsb_tick *tick,
                              enum zsb_command command)
{
    if (command == ZSB_ENTER)
        return request_enter(reg, tick);
    if (tick->bind.occupant != tick->actor.id)
        return tick->bind.occupant ? ZSB_ERR_OCCUPIED : ZSB_ERR_BUSY;
    if (command == ZSB_EXIT)
        return request_exit(reg, tick);
    if (command == ZSB_ABORT) {
        if (tick->bind.phase < ZSB_APPROACHING || tick->bind.phase > ZSB_ALIGNING)
            return ZSB_ERR_BUSY;
        finish(tick, tick->actor.root);
        return ZSB_OK;
    }
    return advance(tick);
}

enum zsb_err zsb_step(struct zsb_registry *registry, zcontract_handle seat,
                      struct zsb_actor *actor, enum zsb_command command,
                      const struct zsb_frame *frame, const struct zchar_world *world)
{
    const struct zsb_slot *slot = zsb_lookup(registry, seat);
    if (!slot)
        return ZSB_ERR_HANDLE;
    if (!zsb_actor_valid(actor) || command < ZSB_TICK || command > ZSB_ABORT)
        return ZSB_ERR_INVALID;
    struct zsb_tick tick = {
        .def = &slot->definition, .world = world, .bind = slot->binding, .actor = *actor
    };
    if (command != ZSB_ABORT) {
        if (!zsb_motion_read(tick.def->kind, frame, &tick.motion) || !zsb_world_valid(world))
            return ZSB_ERR_INVALID;
        tick.seated = zsb_seat_root(tick.def, &tick.motion, zsb_hip_height(actor));
        tick.approach = standing(tick.seated, zsb_world_point(&tick.motion, tick.def->approach));
    }
    enum zsb_err result = dispatch(registry, &tick, command);
    if (result == ZSB_OK) {
        registry->slots[zcontract_handle_unpack(seat).index].binding = tick.bind;
        *actor = tick.actor;
    }
    return result;
}

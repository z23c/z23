/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

static bool control_valid(struct zsb_control control)
{
    return zsb_pose_valid(control.rest, 1e4) && zsb_vec_valid(control.travel, 1e4)
        && zsb_vec_valid(control.fit, 1e4);
}

static bool wheel_valid(struct zsb_wheel wheel)
{
    return zsb_vec_valid(wheel.center, 1e4) && zsb_unit(wheel.axis)
        && zsb_unit(wheel.left_spoke) && fabs(zsb_dot(wheel.axis, wheel.left_spoke)) <= 1e-12
        && zsb_between(wheel.radius, 1e-4, 1e4)
        && zsb_between(wheel.steering_ratio, 1e-4, 100);
}

static bool controls_valid(const struct zsb_definition *def)
{
    if (!control_valid(def->left_grip) || !control_valid(def->right_grip)
        || !control_valid(def->left_pedal) || !control_valid(def->right_pedal))
        return false;
    if (def->kind == ZSB_CAR_DRIVER)
        return wheel_valid(def->wheel) && control_valid(def->brake_pedal);
    return control_valid(def->throttle_lever) && zsb_vec_valid(def->stick_pivot, 1e4)
        && zsb_between(def->stick_pitch_rad, 0, ZAV_PI)
        && zsb_between(def->stick_roll_rad, 0, ZAV_PI);
}

static bool definition_valid(const struct zsb_definition *def)
{
    if (!def || def->kind < ZSB_CHAIR || def->kind > ZSB_COCKPIT_COPILOT)
        return false;
    if (!zsb_vec_valid(def->hip, 1e4) || !zsb_vec_valid(def->approach, 1e4)
        || !zsb_unit(def->backrest_normal) || def->alternate_count > ZSB_EXIT_ALTERNATES)
        return false;
    double up = zsb_air(def->kind) ? def->backrest_normal.z : def->backrest_normal.y;
    if (!zsb_between(up, -0.999999, 0.999999))
        return false;
    for (unsigned i = 0; i < def->alternate_count; ++i) {
        if (!zsb_vec_valid(def->alternate[i], 1e4))
            return false;
    }
    if (def->kind == ZSB_CAR_DRIVER || zsb_air(def->kind))
        return controls_valid(def);
    return true;
}

enum zsb_err zsb_init(struct zsb_registry *registry, struct zsb_slot *slots,
                      size_t capacity)
{
    if (!registry || !slots || !capacity || capacity > UINT32_MAX
        || capacity > SIZE_MAX / sizeof(*slots))
        return ZSB_ERR_INVALID;
    for (size_t i = 0; i < capacity; ++i)
        slots[i] = (struct zsb_slot){.handle = zcontract_handle_pack((uint32_t)i, 1, ZSB_SEAT_TAG)};
    *registry = (struct zsb_registry){slots, capacity};
    return ZSB_OK;
}

enum zsb_err zsb_register(struct zsb_registry *registry,
                          const struct zsb_definition *definition, zcontract_handle *seat)
{
    if (!registry || !registry->slots || !seat || !definition_valid(definition))
        return ZSB_ERR_INVALID;
    if (definition->door && !zcontract_handle_is_valid(definition->door))
        return ZSB_ERR_INVALID;
    for (size_t i = 0; i < registry->capacity; ++i) {
        struct zsb_slot *slot = &registry->slots[i];
        if (!slot->registered && slot->handle) {
            slot->definition = *definition;
            slot->registered = true;
            *seat = slot->handle;
            return ZSB_OK;
        }
    }
    return ZSB_ERR_CAPACITY;
}

const struct zsb_slot *zsb_lookup(const struct zsb_registry *registry, zcontract_handle seat)
{
    struct zcontract_parts key = zcontract_handle_unpack(seat);
    if (!registry || !registry->slots || key.type_tag != ZSB_SEAT_TAG
        || key.index >= registry->capacity)
        return NULL;
    const struct zsb_slot *slot = &registry->slots[key.index];
    return slot->registered && slot->handle == seat ? slot : NULL;
}

enum zsb_err zsb_unregister(struct zsb_registry *registry, zcontract_handle seat)
{
    const struct zsb_slot *slot = zsb_lookup(registry, seat);
    if (!slot)
        return ZSB_ERR_HANDLE;
    if (slot->binding.occupant)
        return ZSB_ERR_OCCUPIED;
    zcontract_handle next = seat;
    (void)zcontract_handle_advance(&next);
    registry->slots[zcontract_handle_unpack(seat).index] = (struct zsb_slot){.handle = next};
    return ZSB_OK;
}

static bool actor_id_valid(zcontract_handle id)
{
    return zcontract_handle_is_valid(id) && zcontract_handle_unpack(id).type_tag == ZSB_ACTOR_TAG;
}

bool zsb_actor_valid(const struct zsb_actor *actor)
{
    return actor && actor_id_valid(actor->id)
        && zsb_pose_valid(actor->root, 1e10)
        && zsb_between(actor->height_m, ZAV_MIN_HEIGHT_M, ZAV_MAX_HEIGHT_M)
        && zsb_between(actor->torso_ratio, ZAV_MIN_PROPORTION, ZAV_MAX_PROPORTION)
        && zsb_between(actor->limb_ratio, ZAV_MIN_PROPORTION, ZAV_MAX_PROPORTION)
        && zsb_between(actor->capsule_radius, 1e-4, actor->capsule_height * 0.5)
        && zsb_between(actor->capsule_height, 2e-4, 1e4);
}

enum zsb_err zsb_actor_init(struct zsb_actor *actor, zcontract_handle id,
                            const struct zav_avatar *avatar,
                            const struct zchar_controller *controller)
{
    if (!actor || !controller || !zav_validate(avatar)
        || controller->state < ZCHAR_IDLE || controller->state > ZCHAR_CROUCH)
        return ZSB_ERR_INVALID;
    struct zsb_actor next = {
        .id = id,
        .root = {{controller->position[0], controller->position[1], controller->position[2]},
                 zsb_turn((zsb_vec){0, 1, 0}, avatar->yaw_rad + ZAV_PI)},
        .height_m = avatar->height_m, .torso_ratio = avatar->torso_ratio,
        .limb_ratio = avatar->limb_ratio, .capsule_radius = controller->radius,
        .capsule_height = controller->height, .posture = avatar->posture,
        .character_state = controller->state, .world_collision = true
    };
    if (!zsb_actor_valid(&next))
        return ZSB_ERR_INVALID;
    next.pelvis = next.root;
    next.pelvis.position.y += zsb_hip_height(&next);
    *actor = next;
    return ZSB_OK;
}

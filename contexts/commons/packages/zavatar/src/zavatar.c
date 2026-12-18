/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zavatar/zavatar.h"
#include "zavt_internal.h"

#include <float.h>
#include <math.h>
#include <string.h>

static bool printable(unsigned char c)
{
    return c >= 0x20u && c <= 0x7eu;
}

static bool name_input_ok(const char *name)
{
    if (!name)
        return false;
    for (size_t i = 0; i < ZAV_NAME_CAP; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == 0)
            return i > 0;
        if (!printable(c))
            return false;
    }
    return false;
}

static bool name_field_ok(const char name[ZAV_NAME_CAP])
{
    size_t i = 0;
    while (i < ZAV_NAME_CAP && name[i] != '\0') {
        if (!printable((unsigned char)name[i]))
            return false;
        ++i;
    }
    if (i == 0 || i == ZAV_NAME_CAP)
        return false;
    while (i < ZAV_NAME_CAP) {
        if (name[i] != '\0')
            return false;
        ++i;
    }
    return true;
}

static void copy_name(char out[ZAV_NAME_CAP], const char *name)
{
    size_t i = 0;
    memset(out, 0, ZAV_NAME_CAP);
    while (name[i] != '\0') {
        out[i] = name[i];
        ++i;
    }
}

static bool palette_ok(const struct zav_avatar *avatar)
{
    for (size_t color = 0; color < ZAV_PALETTE_COLORS; ++color) {
        for (size_t component = 0; component < ZAV_RGB_COMPONENTS; ++component) {
            if (!zavt_in_range(avatar->palette_rgb[color][component], 0.0, 1.0))
                return false;
        }
    }
    return true;
}

static bool appearance_ok(const struct zav_avatar *avatar)
{
    return zavt_in_range(avatar->head_ratio, ZAV_MIN_PROPORTION, ZAV_MAX_PROPORTION)
           && zavt_in_range(avatar->torso_ratio, ZAV_MIN_PROPORTION,
                       ZAV_MAX_PROPORTION)
           && zavt_in_range(avatar->limb_ratio, ZAV_MIN_PROPORTION,
                       ZAV_MAX_PROPORTION)
           && palette_ok(avatar);
}

static bool posture_ok(enum zav_posture posture)
{
    switch (posture) {
    case ZAV_IDLE:
    case ZAV_WALK:
    case ZAV_RUN:
    case ZAV_CROUCH:
    case ZAV_SWIM:
    case ZAV_SEATED:
    case ZAV_FLY:
        return true;
    }
    return false;
}

static bool transform_ok(const struct zav_avatar *avatar)
{
    return zavt_canonical(avatar->x) && zavt_canonical(avatar->y)
           && zavt_canonical(avatar->z)
           && zavt_in_range(avatar->yaw_rad, -ZAV_PI, ZAV_PI)
           && posture_ok(avatar->posture);
}

static bool item_empty(const struct zav_item *item)
{
    for (size_t i = 0; i < ZAV_ROOT_BYTES; ++i) {
        if (item->design_root[i] != 0)
            return false;
    }
    return item->quantity == 0 && item->mass_kg == 0.0
           && !signbit(item->mass_kg) && item->equipped_mask == 0;
}

static bool item_ok(const struct zav_item *item)
{
    return zavt_root_ok(item->design_root) && item->quantity > 0
           && zavt_canonical(item->mass_kg) && item->mass_kg > 0.0;
}

static bool items_unique(const struct zav_avatar *avatar)
{
    for (size_t i = 0; i < avatar->item_count; ++i) {
        for (size_t j = i + 1; j < avatar->item_count; ++j) {
            if (memcmp(avatar->items[i].design_root,
                       avatar->items[j].design_root, ZAV_ROOT_BYTES) == 0)
                return false;
        }
    }
    return true;
}

static bool carried_mass(const struct zav_avatar *avatar, double *out)
{
    double total = 0.0;
    *out = 0.0;
    if (avatar->item_count > ZAV_SLOT_LIMIT
        || !zavt_canonical(avatar->max_carry_mass_kg)
        || avatar->max_carry_mass_kg < 0.0)
        return false;
    for (size_t i = 0; i < ZAV_SLOT_LIMIT; ++i) {
        const struct zav_item *item = &avatar->items[i];
        if (i >= avatar->item_count) {
            if (!item_empty(item))
                return false;
            continue;
        }
        if (!item_ok(item)
            || item->mass_kg > DBL_MAX / (double)item->quantity)
            return false;
        double contribution = item->mass_kg * (double)item->quantity;
        if (contribution > DBL_MAX - total)
            return false;
        total += contribution;
        if (total > avatar->max_carry_mass_kg)
            return false;
    }
    *out = total;
    return true;
}

bool zav_validate(const struct zav_avatar *avatar)
{
    double mass;
    if (!avatar)
        return false;
    return zavt_root_ok(avatar->avatar_id) && name_field_ok(avatar->name)
           && zavt_in_range(avatar->height_m, ZAV_MIN_HEIGHT_M, ZAV_MAX_HEIGHT_M)
           && appearance_ok(avatar) && transform_ok(avatar)
           && !avatar->authority_verified && carried_mass(avatar, &mass)
           && items_unique(avatar);
}

bool zav_init(struct zav_avatar *avatar,
              const uint8_t avatar_id[ZAV_ROOT_BYTES], const char *name,
              double height_m, uint32_t skeleton_preset_id,
              double max_carry_mass_kg)
{
    struct zav_avatar next;
    if (!avatar)
        return false;
    memset(&next, 0, sizeof next);
    if (!zavt_root_ok(avatar_id) || !name_input_ok(name)
        || !zavt_in_range(height_m, ZAV_MIN_HEIGHT_M, ZAV_MAX_HEIGHT_M)
        || !zavt_canonical(max_carry_mass_kg) || max_carry_mass_kg < 0.0)
        goto fail;
    memcpy(next.avatar_id, avatar_id, ZAV_ROOT_BYTES);
    copy_name(next.name, name);
    next.height_m = height_m;
    next.skeleton_preset_id = skeleton_preset_id;
    next.head_ratio = 1.0;
    next.torso_ratio = 1.0;
    next.limb_ratio = 1.0;
    for (size_t color = 0; color < ZAV_PALETTE_COLORS; ++color) {
        for (size_t component = 0; component < ZAV_RGB_COMPONENTS; ++component)
            next.palette_rgb[color][component] = 1.0;
    }
    next.posture = ZAV_IDLE;
    next.max_carry_mass_kg = max_carry_mass_kg;
    next.authority_verified = false;
    if (!zav_validate(&next))
        goto fail;
    *avatar = next;
    return true;
fail:
    memset(avatar, 0, sizeof *avatar);
    return false;
}

static bool commit_mutation(struct zav_avatar *avatar,
                            const struct zav_avatar *next)
{
    struct zav_avatar committed;
    if (!avatar || next->revision == UINT64_MAX || !zav_validate(next))
        return false;
    committed = *next;
    committed.revision = next->revision + 1;
    committed.authority_verified = false;
    *avatar = committed;
    return true;
}

bool zav_set_name(struct zav_avatar *avatar, const char *name)
{
    struct zav_avatar next;
    if (!zav_validate(avatar) || !name_input_ok(name))
        return false;
    next = *avatar;
    copy_name(next.name, name);
    return commit_mutation(avatar, &next);
}

bool zav_set_appearance(
    struct zav_avatar *avatar, double head_ratio, double torso_ratio,
    double limb_ratio,
    const double palette_rgb[ZAV_PALETTE_COLORS][ZAV_RGB_COMPONENTS])
{
    struct zav_avatar next;
    if (!zav_validate(avatar) || !palette_rgb)
        return false;
    next = *avatar;
    next.head_ratio = head_ratio;
    next.torso_ratio = torso_ratio;
    next.limb_ratio = limb_ratio;
    for (size_t color = 0; color < ZAV_PALETTE_COLORS; ++color) {
        for (size_t component = 0; component < ZAV_RGB_COMPONENTS; ++component)
            next.palette_rgb[color][component] = palette_rgb[color][component];
    }
    return commit_mutation(avatar, &next);
}

bool zav_move(struct zav_avatar *avatar, int32_t sx, int32_t sy, int32_t sz,
              double x, double y, double z, double yaw_rad,
              enum zav_posture posture)
{
    struct zav_avatar next;
    if (!zav_validate(avatar))
        return false;
    next = *avatar;
    next.sx = sx;
    next.sy = sy;
    next.sz = sz;
    next.x = x;
    next.y = y;
    next.z = z;
    next.yaw_rad = yaw_rad;
    next.posture = posture;
    return commit_mutation(avatar, &next);
}

bool zav_inv_add(struct zav_avatar *avatar,
                 const uint8_t design_root[ZAV_ROOT_BYTES], uint32_t quantity,
                 double mass_kg)
{
    struct zav_avatar next;
    size_t slot = 0;
    if (!zav_validate(avatar) || !zavt_root_ok(design_root) || quantity == 0
        || !zavt_canonical(mass_kg) || mass_kg <= 0.0)
        return false;
    next = *avatar;
    while (slot < next.item_count
           && memcmp(next.items[slot].design_root, design_root,
                     ZAV_ROOT_BYTES) != 0)
        ++slot;
    if (slot < next.item_count) {
        if (next.items[slot].mass_kg != mass_kg
            || quantity > UINT32_MAX - next.items[slot].quantity)
            return false;
        next.items[slot].quantity += quantity;
    } else {
        if (next.item_count == ZAV_SLOT_LIMIT)
            return false;
        memcpy(next.items[slot].design_root, design_root, ZAV_ROOT_BYTES);
        next.items[slot].quantity = quantity;
        next.items[slot].mass_kg = mass_kg;
        next.items[slot].equipped_mask = 0;
        ++next.item_count;
    }
    return commit_mutation(avatar, &next);
}

bool zav_inv_remove(struct zav_avatar *avatar, size_t slot, uint32_t quantity)
{
    struct zav_avatar next;
    if (!zav_validate(avatar) || slot >= avatar->item_count || quantity == 0
        || quantity > avatar->items[slot].quantity)
        return false;
    next = *avatar;
    if (quantity < next.items[slot].quantity) {
        next.items[slot].quantity -= quantity;
    } else {
        for (size_t i = slot; i + 1 < next.item_count; ++i)
            next.items[i] = next.items[i + 1];
        --next.item_count;
        memset(&next.items[next.item_count], 0, sizeof next.items[0]);
    }
    return commit_mutation(avatar, &next);
}

bool zav_inv_equip(struct zav_avatar *avatar, size_t slot,
                   uint32_t equipped_mask)
{
    struct zav_avatar next;
    if (!zav_validate(avatar) || slot >= avatar->item_count)
        return false;
    next = *avatar;
    next.items[slot].equipped_mask = equipped_mask;
    return commit_mutation(avatar, &next);
}

bool zav_total_mass_kg(const struct zav_avatar *avatar, double *out)
{
    if (!out)
        return false;
    *out = 0.0;
    return zav_validate(avatar) && carried_mass(avatar, out);
}

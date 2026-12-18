/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Legacy "ZAVR" snapshot codec for struct zav_avatar. */
#include "zavatar/zavatar.h"
#include "zavt_internal.h"

#include <float.h>
#include <string.h>

_Static_assert(sizeof(double) == sizeof(uint64_t) && DBL_MANT_DIG == 53
                   && DBL_MAX_EXP == 1024 && FLT_RADIX == 2,
               "zavatar snapshots require IEEE-754 binary64 doubles");

enum {
    ZAV_OFF_ID = 8,
    ZAV_OFF_NAME = 40,
    ZAV_OFF_HEIGHT = 88,
    ZAV_OFF_SKELETON = 96,
    ZAV_OFF_PROPORTIONS = 100,
    ZAV_OFF_PALETTE = 124,
    ZAV_OFF_SECTOR = 196,
    ZAV_OFF_POSITION = 208,
    ZAV_OFF_YAW = 232,
    ZAV_OFF_POSTURE = 240,
    ZAV_OFF_REVISION = 244,
    ZAV_OFF_MAX_CARRY = 252,
    ZAV_OFF_ITEM_COUNT = 260,
    ZAV_OFF_ITEMS = 264,
    ZAV_ITEM_BYTES = 48,
    ZAV_OFF_CHECKSUM = 1800
};

static int32_t get_i32(const uint8_t *bytes)
{
    int64_t value = (int64_t)zavt_get_u32(bytes);
    if (value > INT32_MAX)
        value -= INT64_C(4294967296);
    return (int32_t)value;
}

static void encode_palette(const struct zav_avatar *avatar, uint8_t *out)
{
    size_t offset = ZAV_OFF_PALETTE;
    for (size_t color = 0; color < ZAV_PALETTE_COLORS; ++color) {
        for (size_t component = 0; component < ZAV_RGB_COMPONENTS; ++component) {
            zavt_put_double(out + offset, avatar->palette_rgb[color][component]);
            offset += 8;
        }
    }
}

static void encode_items(const struct zav_avatar *avatar, uint8_t *out)
{
    for (size_t i = 0; i < ZAV_SLOT_LIMIT; ++i) {
        uint8_t *item = out + ZAV_OFF_ITEMS + i * ZAV_ITEM_BYTES;
        memcpy(item, avatar->items[i].design_root, ZAV_ROOT_BYTES);
        zavt_put_u32(item + 32, avatar->items[i].quantity);
        zavt_put_double(item + 36, avatar->items[i].mass_kg);
        zavt_put_u32(item + 44, avatar->items[i].equipped_mask);
    }
}

static void encode_fields(const struct zav_avatar *avatar, uint8_t *out)
{
    memset(out, 0, ZAV_SNAPSHOT_BYTES);
    memcpy(out, "ZAVR", 4);
    out[4] = ZAV_SNAPSHOT_VERSION;
    memcpy(out + ZAV_OFF_ID, avatar->avatar_id, ZAV_ROOT_BYTES);
    memcpy(out + ZAV_OFF_NAME, avatar->name, ZAV_NAME_CAP);
    zavt_put_double(out + ZAV_OFF_HEIGHT, avatar->height_m);
    zavt_put_u32(out + ZAV_OFF_SKELETON, avatar->skeleton_preset_id);
    zavt_put_double(out + ZAV_OFF_PROPORTIONS, avatar->head_ratio);
    zavt_put_double(out + ZAV_OFF_PROPORTIONS + 8, avatar->torso_ratio);
    zavt_put_double(out + ZAV_OFF_PROPORTIONS + 16, avatar->limb_ratio);
    encode_palette(avatar, out);
    zavt_put_u32(out + ZAV_OFF_SECTOR, (uint32_t)avatar->sx);
    zavt_put_u32(out + ZAV_OFF_SECTOR + 4, (uint32_t)avatar->sy);
    zavt_put_u32(out + ZAV_OFF_SECTOR + 8, (uint32_t)avatar->sz);
    zavt_put_double(out + ZAV_OFF_POSITION, avatar->x);
    zavt_put_double(out + ZAV_OFF_POSITION + 8, avatar->y);
    zavt_put_double(out + ZAV_OFF_POSITION + 16, avatar->z);
    zavt_put_double(out + ZAV_OFF_YAW, avatar->yaw_rad);
    out[ZAV_OFF_POSTURE] = (uint8_t)avatar->posture;
    zavt_put_u64(out + ZAV_OFF_REVISION, avatar->revision);
    zavt_put_double(out + ZAV_OFF_MAX_CARRY, avatar->max_carry_mass_kg);
    zavt_put_u32(out + ZAV_OFF_ITEM_COUNT, avatar->item_count);
    encode_items(avatar, out);
    zavt_put_u64(out + ZAV_OFF_CHECKSUM, zavt_fnv1a64(out, ZAV_OFF_CHECKSUM));
}

size_t zav_encode_snapshot(const struct zav_avatar *avatar, uint8_t *out,
                           size_t cap)
{
    uint8_t encoded[ZAV_SNAPSHOT_BYTES];
    if (!out || cap == 0)
        return 0;
    if (cap < ZAV_SNAPSHOT_BYTES || !zav_validate(avatar)) {
        memset(out, 0, cap);
        return 0;
    }
    encode_fields(avatar, encoded);
    memmove(out, encoded, sizeof encoded);
    return sizeof encoded;
}

static bool header_ok(const uint8_t *bytes, size_t len)
{
    if (!bytes || len != ZAV_SNAPSHOT_BYTES)
        return false;
    return memcmp(bytes, "ZAVR", 4) == 0
           && bytes[4] == ZAV_SNAPSHOT_VERSION && bytes[5] == 0
           && bytes[6] == 0 && bytes[7] == 0 && bytes[241] == 0
           && bytes[242] == 0 && bytes[243] == 0
           && zavt_get_u64(bytes + ZAV_OFF_CHECKSUM)
                  == zavt_fnv1a64(bytes, ZAV_OFF_CHECKSUM);
}

static void decode_items(struct zav_avatar *avatar, const uint8_t *bytes)
{
    for (size_t i = 0; i < ZAV_SLOT_LIMIT; ++i) {
        const uint8_t *item = bytes + ZAV_OFF_ITEMS + i * ZAV_ITEM_BYTES;
        memcpy(avatar->items[i].design_root, item, ZAV_ROOT_BYTES);
        avatar->items[i].quantity = zavt_get_u32(item + 32);
        avatar->items[i].mass_kg = zavt_get_double(item + 36);
        avatar->items[i].equipped_mask = zavt_get_u32(item + 44);
    }
}

static bool decode_fields(struct zav_avatar *avatar, const uint8_t *bytes)
{
    uint8_t posture = bytes[ZAV_OFF_POSTURE];
    if (posture > ZAV_FLY)
        return false;
    memcpy(avatar->avatar_id, bytes + ZAV_OFF_ID, ZAV_ROOT_BYTES);
    memcpy(avatar->name, bytes + ZAV_OFF_NAME, ZAV_NAME_CAP);
    avatar->height_m = zavt_get_double(bytes + ZAV_OFF_HEIGHT);
    avatar->skeleton_preset_id = zavt_get_u32(bytes + ZAV_OFF_SKELETON);
    avatar->head_ratio = zavt_get_double(bytes + ZAV_OFF_PROPORTIONS);
    avatar->torso_ratio = zavt_get_double(bytes + ZAV_OFF_PROPORTIONS + 8);
    avatar->limb_ratio = zavt_get_double(bytes + ZAV_OFF_PROPORTIONS + 16);
    for (size_t i = 0; i < ZAV_PALETTE_COLORS * ZAV_RGB_COMPONENTS; ++i)
        avatar->palette_rgb[i / ZAV_RGB_COMPONENTS][i % ZAV_RGB_COMPONENTS]
            = zavt_get_double(bytes + ZAV_OFF_PALETTE + i * 8);
    avatar->sx = get_i32(bytes + ZAV_OFF_SECTOR);
    avatar->sy = get_i32(bytes + ZAV_OFF_SECTOR + 4);
    avatar->sz = get_i32(bytes + ZAV_OFF_SECTOR + 8);
    avatar->x = zavt_get_double(bytes + ZAV_OFF_POSITION);
    avatar->y = zavt_get_double(bytes + ZAV_OFF_POSITION + 8);
    avatar->z = zavt_get_double(bytes + ZAV_OFF_POSITION + 16);
    avatar->yaw_rad = zavt_get_double(bytes + ZAV_OFF_YAW);
    avatar->posture = (enum zav_posture)posture;
    avatar->revision = zavt_get_u64(bytes + ZAV_OFF_REVISION);
    avatar->max_carry_mass_kg = zavt_get_double(bytes + ZAV_OFF_MAX_CARRY);
    avatar->item_count = zavt_get_u32(bytes + ZAV_OFF_ITEM_COUNT);
    avatar->authority_verified = false;
    decode_items(avatar, bytes);
    return true;
}

bool zav_decode_snapshot(struct zav_avatar *avatar, const uint8_t *bytes,
                         size_t len)
{
    struct zav_avatar next;
    uint8_t canonical[ZAV_SNAPSHOT_BYTES];
    if (!avatar)
        return false;
    memset(&next, 0, sizeof next);
    if (!header_ok(bytes, len) || !decode_fields(&next, bytes)
        || !zav_validate(&next)
        || zav_encode_snapshot(&next, canonical, sizeof canonical)
               != ZAV_SNAPSHOT_BYTES
        || memcmp(canonical, bytes, len) != 0)
        goto fail;
    *avatar = next;
    return true;
fail:
    memset(avatar, 0, sizeof *avatar);
    return false;
}

uint64_t zav_state_hash(const struct zav_avatar *avatar)
{
    uint8_t encoded[ZAV_SNAPSHOT_BYTES];
    if (zav_encode_snapshot(avatar, encoded, sizeof encoded) == 0)
        return 0;
    return zavt_get_u64(encoded + ZAV_OFF_CHECKSUM);
}

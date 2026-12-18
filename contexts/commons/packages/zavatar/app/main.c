/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zavatar/zavatar.h"

#include <stdio.h>
#include <string.h>

static void fill_root(uint8_t root[ZAV_ROOT_BYTES], uint8_t marker)
{
    memset(root, 0, ZAV_ROOT_BYTES);
    root[0] = marker;
    root[31] = (uint8_t)(marker ^ 0xffu);
}

static bool inventory_ok(struct zav_avatar *avatar)
{
    uint8_t root[ZAV_ROOT_BYTES];
    double mass = 0.0;
    fill_root(root, 1);
    if (!zav_inv_add(avatar, root, 2, 2.5)
        || !zav_inv_equip(avatar, 0, 5u))
        return false;
    fill_root(root, 2);
    if (!zav_inv_add(avatar, root, 3, 1.25)
        || !zav_total_mass_kg(avatar, &mass) || mass != 8.75)
        return false;
    return zav_inv_remove(avatar, 0, 1)
           && zav_total_mass_kg(avatar, &mass) && mass == 6.25;
}

static bool snapshot_ok(const struct zav_avatar *avatar)
{
    uint8_t bytes[ZAV_SNAPSHOT_BYTES];
    uint8_t again[ZAV_SNAPSHOT_BYTES];
    struct zav_avatar decoded;
    if (zav_encode_snapshot(avatar, bytes, sizeof bytes) != sizeof bytes)
        return false;
    if (!zav_decode_snapshot(&decoded, bytes, sizeof bytes))
        return false;
    return zav_state_hash(avatar) == zav_state_hash(&decoded)
           && !decoded.authority_verified
           && zav_encode_snapshot(&decoded, again, sizeof again) == sizeof again
           && memcmp(bytes, again, sizeof bytes) == 0;
}

static bool portable_ok(void)
{
    const struct zavt_morph morph = {1.76, 1.05, 1.0, 0.98, 1.02, 0.95};
    struct zavt_attachment visor = {.socket = ZAVT_HEAD_VISOR,
                                    .local = {.rot = {0, 0, 0, 1},
                                              .scale = 1.0}};
    struct zavt_layer helmet = {.slot = ZAVT_HELMET,
                                .flags = ZAVT_FULL_COVERAGE};
    struct zavt_profile profile, decoded;
    uint8_t hash[ZAVT_HASH_BYTES];
    uint8_t wire[ZAVT_WIRE_BYTES];
    uint32_t hidden = 0;
    fill_root(hash, 7);
    fill_root(visor.item_hash, 8);
    fill_root(helmet.layer_hash, 9);
    if (!zavt_profile_init(&profile, hash, &morph, hash, hash)
        || !zavt_profile_attach(&profile, &visor)
        || !zavt_profile_wear(&profile, &helmet))
        return false;
    return zavt_encode(&profile, wire, sizeof wire) == sizeof wire
           && zavt_decode(&decoded, wire, sizeof wire)
           && zavt_occlusion_mask(&decoded, &hidden)
           && (hidden & (1u << ZAVT_HAIR)) != 0
           && zavt_digest(&decoded) == zavt_digest(&profile);
}

static bool selftest(void)
{
    struct zav_avatar avatar;
    uint8_t id[ZAV_ROOT_BYTES];
    const double palette[ZAV_PALETTE_COLORS][ZAV_RGB_COMPONENTS] = {
        {0.8, 0.2, 0.1}, {0.1, 0.4, 0.9}, {0.2, 0.7, 0.3}
    };
    fill_root(id, 42);
    if (!zav_init(&avatar, id, "Sector Walker", 1.76, 3, 25.0))
        return false;
    if (!zav_set_appearance(&avatar, 1.1, 0.95, 1.05, palette)
        || !zav_move(&avatar, -2, 1, 8, 12.5, 64.0, -4.25, 0.75, ZAV_RUN))
        return false;
    return inventory_ok(&avatar) && snapshot_ok(&avatar) && portable_ok();
}

int main(int argc, char **argv)
{
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "selftest") != 0)) {
        fputs("usage: zavatar [selftest]\n", stderr);
        return 2;
    }
    if (!selftest()) {
        fputs("zavatar selftest failed\n", stderr);
        return 1;
    }
    return puts("zavatar selftest passed") < 0 || fflush(stdout) != 0;
}

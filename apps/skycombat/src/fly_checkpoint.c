/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/fly_checkpoint.h"

#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static_assert(CHAR_BIT == 8 && sizeof(float) == sizeof(uint32_t) &&
              FLT_RADIX == 2 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128,
              "flight checkpoints require IEEE binary32");
static_assert(INT_MAX == INT32_MAX && INT_MIN == INT32_MIN,
              "flight checkpoints require 32-bit model integers");

enum { CHECKPOINT_MAGIC = 0x594c465a, BULLET_WIRE_BYTES = 44 }; /* ZFLY */

struct checkpoint_codec {
    const unsigned char *in;
    unsigned char *out;
    size_t size, pos;
    uint64_t digest;
    bool ok;
};

static uint32_t checkpoint_word(struct checkpoint_codec *codec, uint32_t value)
{
    if (!codec->ok || codec->size - codec->pos < 4) {
        codec->ok = false;
        return 0;
    }
    const unsigned char *input = codec->in;
    if (input) value = 0;
    for (unsigned shift = 0; shift < 32; shift += 8) {
        size_t pos = codec->pos++;
        unsigned char byte = input ? input[pos] : (unsigned char)(value >> shift);
        if (input) value |= (uint32_t)byte << shift;
        if (codec->out) codec->out[pos] = byte;
        codec->digest = (codec->digest ^ byte) * UINT64_C(0x100000001b3);
    }
    return value;
}

static uint64_t checkpoint_wide(struct checkpoint_codec *codec, uint64_t value)
{
    uint64_t lo = checkpoint_word(codec, (uint32_t)value);
    uint64_t hi = checkpoint_word(codec, (uint32_t)(value >> 32));
    return lo | (hi << 32);
}

static int checkpoint_int(struct checkpoint_codec *codec, int value)
{
    uint32_t bits = checkpoint_word(codec, (uint32_t)value);
    int32_t signed_bits;
    memcpy(&signed_bits, &bits, sizeof signed_bits);
    return signed_bits;
}

static bool checkpoint_bool(struct checkpoint_codec *codec, bool value)
{
    uint32_t word = checkpoint_word(codec, (uint32_t)value);
    if (word > 1) codec->ok = false;
    return word == 1;
}

static float checkpoint_float(struct checkpoint_codec *codec, float value)
{
    uint32_t bits = 0;
    if (!codec->in) memcpy(&bits, &value, sizeof bits);
    bits = checkpoint_word(codec, bits);
    if ((bits & UINT32_C(0x7f800000)) == UINT32_C(0x7f800000)) {
        codec->ok = false;
        return 0;
    }
    memcpy(&value, &bits, sizeof value);
    return value;
}

/* The field tables below are the revision-1 order for both reading and writing.
 * Encoding runs them on local model copies. Decoding runs on staged storage. */
#define CP_U(field) ((field) = checkpoint_word(codec, (field)))
#define CP_I(field) ((field) = checkpoint_int(codec, (field)))
#define CP_B(field) ((field) = checkpoint_bool(codec, (field)))
#define CP_F(field) ((field) = checkpoint_float(codec, (field)))
#define CP_V(field) do { CP_F((field).x); CP_F((field).y); CP_F((field).z); } while (0)
#define CP_E(field, type, low, high) do { \
    int decoded = checkpoint_int(codec, (int)(field)); \
    if (decoded < (low) || decoded > (high)) codec->ok = false; \
    (field) = (type)decoded; \
} while (0)

static void checkpoint_session(struct checkpoint_codec *codec, struct fly_flight *flight)
{
    struct fly_observation *session = &flight->session.state;
    CP_U(session->config.simulation_revision);
    CP_U(session->config.seed);
    CP_U(session->config.epoch);
    CP_U(session->config.host_slot);
    CP_U(session->tick);
    if (fly_init(&(struct fly_session){0}, &session->config) != FLY_OK)
        codec->ok = false;
    session->has_confirmed_tick = session->tick != 0;
    session->confirmed_tick = session->tick ? session->tick - 1 : 0;
    for (unsigned slot = 0; slot < FLY_PILOT_SLOTS; ++slot) {
        CP_I(flight->aircraft_ids[slot]);
        CP_F(flight->boost_timer[slot]);
        CP_B(session->pending[slot].present);
        uint64_t actions = session->pending[slot].present ? session->pending[slot].actions : 0;
        session->pending[slot].actions = checkpoint_wide(codec, actions);
        if (!session->pending[slot].present && session->pending[slot].actions)
            codec->ok = false;
    }
    CP_U(flight->rng);
    CP_B(flight->waiting_to_start);
}

static void checkpoint_match(struct checkpoint_codec *codec, match_state_t *match)
{
    match_rules_t *rules = &match->rules;
    CP_E(rules->type, match_type_t, MATCH_TYPE_DEATHMATCH, MATCH_TYPE_CAPTURE_FLAG);
    CP_I(rules->score_limit);
    CP_F(rules->time_limit);
    CP_F(rules->respawn_time);
    CP_B(rules->allow_respawn);
    CP_I(rules->lives_per_player);
    CP_B(rules->teams_enabled);
    CP_I(rules->team_count);
    CP_B(rules->friendly_fire);
    CP_I(rules->points_per_kill);
    CP_I(rules->points_per_death);
    CP_I(rules->points_per_assist);
    CP_I(rules->points_per_objective);
    CP_F(rules->zone_capture_time);
    CP_F(rules->zone_points_per_second);
    CP_F(match->elapsed_time);
    CP_B(match->match_started);
    CP_B(match->match_ended);
    CP_I(match->winning_team);
    CP_I(match->winning_player);
    for (unsigned team = 0; team < 4; ++team) CP_I(match->team_scores[team]);
    CP_I(match->zone_controller);
    CP_F(match->zone_control_time);
    CP_F(match->zone_contest_time);
}

static void checkpoint_effects(struct checkpoint_codec *codec, powerup_effects_t *effects)
{
    CP_B(effects->shield_active);
    CP_F(effects->shield_timer);
    CP_B(effects->rapid_fire_active);
    CP_F(effects->rapid_fire_timer);
    CP_F(effects->fire_rate_multiplier);
    CP_B(effects->speed_boost_active);
    CP_F(effects->speed_boost_timer);
    CP_F(effects->speed_multiplier);
    CP_B(effects->double_damage_active);
    CP_F(effects->double_damage_timer);
    CP_I(effects->missile_count);
    CP_B(effects->laser_equipped);
    CP_F(effects->laser_ammo);
}

static void checkpoint_pickup(struct checkpoint_codec *codec, powerup_t *pickup, int spawn_count)
{
    CP_B(pickup->active);
    bool reserved = pickup->active || pickup->respawn_timer > 0.0f;
    CP_B(reserved);
    if (reserved) {
        CP_E(pickup->type, powerup_type_t, POWERUP_HEALTH, POWERUP_TYPE_COUNT - 1);
        CP_V(pickup->position);
        CP_F(pickup->respawn_timer);
        CP_I(pickup->spawn_point_id);
        CP_F(pickup->duration);
        CP_F(pickup->value);
        if ((!pickup->active && pickup->respawn_timer <= 0.0f) ||
            pickup->spawn_point_id < -1 || pickup->spawn_point_id >= spawn_count)
            codec->ok = false;
        if (codec->in) {
            pickup->color = powerup_get_color(pickup->type);
            pickup->size = 10.0f;
        }
    } else if (pickup->active) {
        codec->ok = false;
    } else if (codec->in) {
        *pickup = (powerup_t){0};
    }
}

static void checkpoint_powerups(struct checkpoint_codec *codec, powerup_manager_t *manager)
{
    CP_F(manager->spawn_check_timer);
    CP_F(manager->spawn_check_interval);
    CP_I(manager->spawn_point_count);
    CP_I(manager->powerup_count);
    if (!codec->ok || manager->spawn_point_count < 0 || manager->spawn_point_count > 16 ||
        manager->powerup_count < 0 || manager->powerup_count > 32) {
        codec->ok = false;
        return;
    }

    /* Array indices are stable within a step. Free pickup slots have no
     * retained payload: spawning overwrites them before their next use. */
    for (int i = 0; i < manager->spawn_point_count; ++i) {
        powerup_spawn_point_t *point = &manager->spawn_points[i];
        CP_V(point->position);
        CP_E(point->preferred_type, powerup_type_t, -1, POWERUP_TYPE_COUNT - 1);
        CP_F(point->respawn_time);
    }
    for (int i = 0; i < manager->powerup_count; ++i)
        checkpoint_pickup(codec, &manager->powerups[i], manager->spawn_point_count);
}

static void checkpoint_bullet(struct checkpoint_codec *codec, bullet_t *bullet)
{
    CP_V(bullet->position);
    CP_V(bullet->velocity);
    CP_V(bullet->bend_force);
    CP_F(bullet->life);
    CP_I(bullet->damage);
}

static void checkpoint_bullets(struct checkpoint_codec *codec, weapons_system_t *weapons)
{
    /* List order is the collision order. The length prefix also reconstructs
     * bullet_count. Neither links nor allocation addresses enter the image. */
    CP_I(weapons->bullet_count);
    if (!codec->ok || weapons->bullet_count < 0 ||
        (size_t)weapons->bullet_count > (codec->size - codec->pos) / BULLET_WIRE_BYTES) {
        codec->ok = false;
        return;
    }
    if (codec->in) {
        bullet_t **tail = &weapons->bullets_head;
        for (int i = 0; i < weapons->bullet_count && codec->ok; ++i) {
            bullet_t *bullet = malloc(sizeof *bullet);
            if (!bullet) {
                fprintf(stderr, "flight checkpoint: cannot restore bullet %d\n", i);
                codec->ok = false;
                return;
            }
            *bullet = (bullet_t){.active = true, .color = YELLOW, .size = 2.0f};
            *tail = bullet;
            tail = &bullet->next;
            checkpoint_bullet(codec, bullet);
        }
    } else {
        const bullet_t *bullet = weapons->bullets_head;
        for (int i = 0; i < weapons->bullet_count && codec->ok; ++i) {
            if (!bullet) {
                codec->ok = false;
                return;
            }
            bullet_t entry = *bullet;
            checkpoint_bullet(codec, &entry);
            bullet = bullet->next;
        }
        if (bullet) codec->ok = false;
    }
}

static void checkpoint_weapons(struct checkpoint_codec *codec, weapons_system_t *weapons)
{
    CP_I(weapons->fire_pattern);
    if (weapons->fire_pattern < 0 || weapons->fire_pattern > 2) codec->ok = false;
    CP_E(weapons->current_weapon, weapon_type_t, WEAPON_MACHINE_GUN, WEAPON_COUNT - 1);
    for (unsigned i = 0; i < WEAPON_COUNT; ++i) {
        CP_F(weapons->fire_cooldown[i]);
        CP_F(weapons->weapon_heat[i]);
        CP_I(weapons->ammo[i]);
    }
    CP_E(weapons->current_upgrade, weapon_upgrade_t, WEAPON_UPGRADE_NONE, WEAPON_UPGRADE_COUNT - 1);
    CP_F(weapons->upgrade_timer);
    CP_F(weapons->damage_multiplier);
    CP_F(weapons->fire_rate_multiplier);
    CP_F(weapons->bullet_bend_x);
    CP_F(weapons->bullet_bend_y);
    CP_F(weapons->bend_strength);
    /* Fixed slots preserve the first-free lookup order. The live flight
     * world has no course and cannot bind a missile to a course ring. */
    for (unsigned i = 0; i < MAX_MISSILES; ++i) {
        missile_t *object = &weapons->missiles[i];
        CP_B(object->active);
        if (!object->active) continue;
        if (object->target) codec->ok = false;
        CP_V(object->position);
        CP_V(object->velocity);
        CP_F(object->life);
        CP_B(object->is_rocket);
        CP_I(object->damage);
    }
    for (unsigned i = 0; i < MAX_LASERS; ++i) {
        laser_t *object = &weapons->lasers[i];
        CP_B(object->active);
        if (!object->active) continue;
        CP_V(object->position);
        CP_V(object->velocity);
        CP_V(object->end_position);
        CP_F(object->life);
        CP_I(object->damage);
        CP_F(object->charge);
    }
    for (unsigned i = 0; i < MAX_PLASMA; ++i) {
        plasma_t *object = &weapons->plasma[i];
        CP_B(object->active);
        if (!object->active) continue;
        CP_V(object->position);
        CP_V(object->velocity);
        CP_F(object->life);
        CP_I(object->damage);
        if (codec->in) object->size = 3.0f;
    }
    checkpoint_bullets(codec, weapons);
}

static void checkpoint_aircraft(struct checkpoint_codec *codec, managed_aircraft_t *pilot)
{
    CP_B(pilot->is_ai);
    CP_F(pilot->health);
    CP_F(pilot->max_health);
    CP_I(pilot->kills);
    CP_I(pilot->deaths);
    CP_I(pilot->assists);
    CP_F(pilot->respawn_timer);
    CP_I(pilot->team_id);
    CP_I(pilot->target_id);
    CP_F(pilot->ai_skill);
    CP_F(pilot->ai_aggression);
    checkpoint_effects(codec, &pilot->powerup_effects);

    aircraft_t plane = *pilot->aircraft;
    CP_V(plane.position);
    CP_F(plane.yaw);
    CP_F(plane.pitch);
    CP_F(plane.roll);
    CP_F(plane.speed);
    CP_I(plane.score);
    CP_I(plane.rings);
    CP_F(plane.fireTimer);
    CP_F(plane.missileTimer);
    CP_I(plane.missileSide);
    weapons_system_t weapons = codec->in ? (weapons_system_t){0} : *pilot->weapons;
    checkpoint_weapons(codec, &weapons);
    if (codec->in) {
        plane.altitude = plane.position.y;
        *pilot->aircraft = plane;
        *pilot->weapons = weapons;
    }
}

static bool checkpoint_world_ready(const struct fly_flight *flight)
{
    if (!flight || !flight->aircraft || !flight->powerups || !flight->match ||
        flight->aircraft->aircraft_count < 0 ||
        flight->aircraft->aircraft_count > MAX_MANAGED_AIRCRAFT)
        return false;
    for (int i = 0; i < flight->aircraft->aircraft_count; ++i) {
        const managed_aircraft_t *pilot = &flight->aircraft->aircraft[i];
        if (!pilot->aircraft || !pilot->weapons) return false;
    }
    return true;
}

static void checkpoint_roster(struct checkpoint_codec *codec, aircraft_manager_t *manager)
{
    int count = manager->aircraft_count;
    /* Slot order is both stable ID order and the authoritative order for
     * AI, collisions and pickup collection. The manager maintains id == index. */
    for (int i = 0; i < count && codec->ok; ++i) {
        managed_aircraft_t *pilot = &manager->aircraft[i];
        if (!codec->in && pilot->id != i) codec->ok = false;
        pilot->id = i;
        checkpoint_aircraft(codec, pilot);
        if (pilot->target_id < -1 || pilot->target_id >= count ||
            pilot->team_id < -1 || pilot->team_id > 3)
            codec->ok = false;
    }
}

static void checkpoint_world(struct checkpoint_codec *codec, struct fly_flight *flight)
{
    uint32_t magic = checkpoint_word(codec, CHECKPOINT_MAGIC);
    uint32_t revision = checkpoint_word(codec, FLY_CHECKPOINT_REVISION);
    if (!codec->ok || magic != CHECKPOINT_MAGIC || revision != FLY_CHECKPOINT_REVISION) {
        codec->ok = false;
        return;
    }

    checkpoint_session(codec, flight);
    aircraft_manager_t *manager = flight->aircraft;
    int count = checkpoint_int(codec, manager->aircraft_count);
    CP_I(manager->spawn_count);
    if (!codec->ok || count != manager->aircraft_count ||
        manager->spawn_count < 0 || manager->spawn_count > MAX_SPAWN_POINTS) {
        codec->ok = false;
        return;
    }
    for (unsigned slot = 0; slot < FLY_PILOT_SLOTS; ++slot) {
        if (flight->aircraft_ids[slot] < -1 || flight->aircraft_ids[slot] >= count)
            codec->ok = false;
    }
    CP_F(manager->collision_radius);
    CP_F(manager->projectile_radius);
    for (int i = 0; i < manager->spawn_count; ++i) CP_V(manager->spawn_points[i]);
    checkpoint_roster(codec, manager);
    checkpoint_powerups(codec, flight->powerups);
    checkpoint_match(codec, flight->match);
}

static struct checkpoint_codec checkpoint_encode(const struct fly_flight *flight,
                                                  void *out, size_t size)
{
    struct checkpoint_codec codec = {
        .out = out, .size = size, .digest = UINT64_C(0xcbf29ce484222325),
        .ok = checkpoint_world_ready(flight),
    };
    if (codec.ok) {
        aircraft_manager_t manager = *flight->aircraft;
        powerup_manager_t powerups = *flight->powerups;
        match_state_t match = *flight->match;
        struct fly_flight snapshot = *flight;
        snapshot.aircraft = &manager;
        snapshot.powerups = &powerups;
        snapshot.match = &match;
        checkpoint_world(&codec, &snapshot);
    }
    return codec;
}

bool fly_checkpoint_save(const struct fly_flight *flight, void *buffer,
                         size_t capacity, size_t *size)
{
    if (!size || (!buffer && capacity)) return false;
    struct checkpoint_codec measure = checkpoint_encode(flight, NULL, SIZE_MAX - sizeof(uint64_t));
    if (!measure.ok) return false;
    size_t bytes = measure.pos + sizeof(uint64_t);
    if (buffer) {
        if (capacity < bytes) return false;
        struct checkpoint_codec codec = checkpoint_encode(flight, buffer, bytes);
        checkpoint_wide(&codec, codec.digest);
    }
    *size = bytes;
    return true;
}

bool fly_checkpoint_digest(const struct fly_flight *flight, uint64_t *digest)
{
    if (!digest) return false;
    struct checkpoint_codec codec = checkpoint_encode(flight, NULL, SIZE_MAX - sizeof(uint64_t));
    if (!codec.ok) return false;
    *digest = codec.digest;
    return true;
}

static void checkpoint_discard_bullets(bullet_t *bullet)
{
    while (bullet) {
        bullet_t *next = bullet->next;
        free(bullet);
        bullet = next;
    }
}

static void checkpoint_install(struct fly_flight *flight, struct fly_flight *staged)
{
    aircraft_manager_t *manager = staged->aircraft;
    for (int i = 0; i < manager->aircraft_count; ++i) {
        managed_aircraft_t *pilot = &manager->aircraft[i];
        managed_aircraft_t *live = &flight->aircraft->aircraft[i];
        bullet_t *old_bullets = live->weapons->bullets_head;
        *live->aircraft = *pilot->aircraft;
        *live->weapons = *pilot->weapons;
        pilot->weapons->bullets_head = NULL;
        pilot->aircraft = live->aircraft;
        pilot->weapons = live->weapons;
        checkpoint_discard_bullets(old_bullets);
    }
    *flight->aircraft = *manager;
    *flight->powerups = *staged->powerups;
    *flight->match = *staged->match;
    staged->aircraft = flight->aircraft;
    staged->powerups = flight->powerups;
    staged->match = flight->match;
    *flight = *staged;
}

bool fly_checkpoint_load(struct fly_flight *flight, const void *buffer, size_t size)
{
    if (!buffer || size < 16 || !checkpoint_world_ready(flight)) return false;
    struct checkpoint_codec codec = {
        .in = buffer, .size = size - sizeof(uint64_t),
        .digest = UINT64_C(0xcbf29ce484222325), .ok = true,
    };
    aircraft_manager_t manager = *flight->aircraft;
    powerup_manager_t powerups = {0};
    match_state_t match = {0};
    aircraft_t planes[MAX_MANAGED_AIRCRAFT] = {0};
    weapons_system_t weapons[MAX_MANAGED_AIRCRAFT] = {0};
    struct fly_flight staged = *flight;
    staged.aircraft = &manager;
    staged.powerups = &powerups;
    staged.match = &match;
    for (int i = 0; i < manager.aircraft_count; ++i) {
        manager.aircraft[i].aircraft = &planes[i];
        manager.aircraft[i].weapons = &weapons[i];
    }

    checkpoint_world(&codec, &staged);
    uint64_t digest = codec.digest;
    if (codec.ok && codec.pos == codec.size) {
        codec.size = size;
        if (checkpoint_wide(&codec, 0) == digest) {
            checkpoint_install(flight, &staged);
            return true;
        }
    }
    for (int i = 0; i < manager.aircraft_count; ++i)
        checkpoint_discard_bullets(weapons[i].bullets_head);
    return false;
}

#undef CP_U
#undef CP_I
#undef CP_B
#undef CP_F
#undef CP_V
#undef CP_E

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZABILITY_H
#define ZABILITY_H

#include <stdint.h>

enum {
    ZAB_MAX_ATTRS = 16, ZAB_MAX_EFFECTS = 16,
    ZAB_MAX_ABILITIES = 16, ZAB_MAX_TARGETS = 16
};

enum zab_mod { ZAB_MOD_ADD, ZAB_MOD_MUL, ZAB_MOD_OVERRIDE };
enum zab_deny_reason {
    ZAB_OK, ZAB_INVALID, ZAB_ACTIVE, ZAB_REQUIRED, ZAB_BLOCKED,
    ZAB_COOLDOWN, ZAB_COST, ZAB_OVERFLOW
};

struct zab_attr {
    float base_value, min_value, max_value;
    bool defined;
};

struct zab_attr_set {
    struct zab_attr slots[ZAB_MAX_ATTRS];
};

struct zab_effect {
    uint32_t attr_id;
    enum zab_mod mod;
    float magnitude;
    int32_t priority;
    uint64_t duration_ms, granted_tags;
};

struct zab_spec {
    uint32_t ability_id, cost_attr;
    float cost_amount;
    uint64_t cooldown_ms, required_tags, blocked_by_tags, active_tags;
};

struct zab_ability {
    struct zab_spec spec;
    uint64_t ready_ms;
    bool active;
};

struct zab_status {
    struct zab_effect effect;
    uint64_t expires_ms;
};

struct zab_actor {
    struct zab_attr_set attrs;
    uint64_t base_tags;
    struct zab_ability abilities[ZAB_MAX_ABILITIES];
    struct zab_status effects[ZAB_MAX_EFFECTS];
};

struct zab_sensor {
    float pos[3], forward[3];
    float sight_range, fov_cos, hearing_range;
};

struct zab_observation {
    uint32_t target_id;
    float pos[3], confidence;
    uint64_t seen_ms;
};

struct zab_memory {
    struct zab_observation targets[ZAB_MAX_TARGETS];
};

/* Start with zeroed storage. IDs start at one. Zero duration is permanent. */
/* Use nondecreasing actor times and separate output storage from inputs. */
bool zab_attr_define(struct zab_attr_set *set, uint32_t id, float base,
                     float min, float max);
bool zab_attr_value(const struct zab_actor *actor, uint32_t id, uint64_t now_ms,
                    float *out_value);
bool zab_apply_effect(struct zab_actor *actor, const struct zab_effect *effect,
                      uint64_t now_ms);
uint64_t zab_tags(const struct zab_actor *actor, uint64_t now_ms);
bool zab_grant(struct zab_actor *actor, const struct zab_spec *spec);
bool zab_can_activate(const struct zab_actor *actor, uint32_t ability_id,
                      uint64_t now_ms, enum zab_deny_reason *reason_out);
bool zab_activate(struct zab_actor *actor, uint32_t ability_id, uint64_t now_ms);
bool zab_cancel(struct zab_actor *actor, uint32_t ability_id);
void zab_tick(struct zab_actor *actor, uint64_t now_ms);

bool zab_perception_check_vision(const struct zab_sensor *s, const float target_pos[3],
                                 bool occluded, float *out_confidence);
bool zab_perception_check_sound(const struct zab_sensor *s, const float sound_pos[3],
                                float loudness, float *out_confidence);
bool zab_memory_record(struct zab_memory *mem, uint32_t target_id, const float pos[3],
                       float confidence, uint64_t now_ms);
bool zab_memory_select_target(const struct zab_memory *mem, uint64_t now_ms,
                              uint64_t max_age_ms, uint32_t *out_target_id,
                              float *out_score);

#endif

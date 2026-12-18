/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zability/zability.h"

#include <float.h>
#include <math.h>
#include <stddef.h>

/* Even sixteen factors at the limit fit comfortably in binary64. */
static_assert(DBL_MAX_10_EXP >= 105, "Modifier products require a wide double");
static bool bounded(float x)
{
    return isfinite(x) && fabsf(x) <= 1000000.0f;
}

static bool attr_valid(const struct zab_attr_set *set, uint32_t id)
{
    if (!set || !id || id > ZAB_MAX_ATTRS) return false;
    const struct zab_attr *a = &set->slots[id - 1];
    return a->defined && bounded(a->min_value) && bounded(a->max_value)
        && a->min_value <= a->base_value && a->base_value <= a->max_value;
}

bool zab_attr_define(struct zab_attr_set *set, uint32_t id, float base,
                     float min, float max)
{
    if (!set || !id || id > ZAB_MAX_ATTRS || !bounded(min) || !bounded(max)
        || !bounded(base) || base < min || base > max) return false;
    set->slots[id - 1] = (struct zab_attr){base, min, max, true};
    return true;
}

static bool live(const struct zab_status *s, uint64_t now)
{
    return s->effect.attr_id && (!s->effect.duration_ms || now < s->expires_ms);
}

static bool valid_modifier(const struct zab_effect *e)
{
    return bounded(e->magnitude) && (e->mod == ZAB_MOD_ADD
        || e->mod == ZAB_MOD_MUL || e->mod == ZAB_MOD_OVERRIDE);
}

bool zab_attr_value(const struct zab_actor *actor, uint32_t id, uint64_t now,
                    float *out)
{
    if (!out) return false;
    *out = 0;
    if (!actor || !attr_valid(&actor->attrs, id)) return false;
    const struct zab_attr *a = &actor->attrs.slots[id - 1];
    const struct zab_effect *winner = NULL;
    double add = 0, mul = 1;
    for (int i = 0; i < ZAB_MAX_EFFECTS; ++i) {
        const struct zab_status *s = &actor->effects[i];
        const struct zab_effect *e = &s->effect;
        if (e->attr_id != id || !live(s, now)) continue;
        if (!valid_modifier(e)) return false;
        if (e->mod == ZAB_MOD_ADD) add += e->magnitude;
        else if (e->mod == ZAB_MOD_MUL) mul *= e->magnitude;
        else if (!winner || e->priority > winner->priority) winner = e;
    }
    double value = winner ? winner->magnitude : (a->base_value + add) * mul;
    *out = (float)fmin(a->max_value, fmax(a->min_value, value));
    return true;
}

bool zab_apply_effect(struct zab_actor *actor, const struct zab_effect *e, uint64_t now)
{
    if (!actor || !e || !attr_valid(&actor->attrs, e->attr_id)
        || !valid_modifier(e) || e->duration_ms > UINT64_MAX - now) return false;
    for (int i = 0; i < ZAB_MAX_EFFECTS; ++i) {
        if (live(&actor->effects[i], now)) continue;
        actor->effects[i] = (struct zab_status){*e, now + e->duration_ms};
        return true;
    }
    return false;
}

void zab_tick(struct zab_actor *actor, uint64_t now)
{
    if (!actor) return;
    for (int i = 0; i < ZAB_MAX_EFFECTS; ++i)
        if (!live(&actor->effects[i], now))
            actor->effects[i] = (struct zab_status){0};
}

uint64_t zab_tags(const struct zab_actor *actor, uint64_t now)
{
    if (!actor) return 0;
    uint64_t tags = actor->base_tags;
    for (int i = 0; i < ZAB_MAX_EFFECTS; ++i)
        if (live(&actor->effects[i], now))
            tags |= actor->effects[i].effect.granted_tags;
    for (int i = 0; i < ZAB_MAX_ABILITIES; ++i)
        if (actor->abilities[i].active)
            tags |= actor->abilities[i].spec.active_tags;
    return tags;
}

static bool valid_spec(const struct zab_actor *actor, const struct zab_spec *s)
{
    if (!actor || !s || !s->ability_id || s->ability_id > ZAB_MAX_ABILITIES
        || !bounded(s->cost_amount) || s->cost_amount < 0) return false;
    return (!s->cost_attr && !s->cost_amount) || attr_valid(&actor->attrs, s->cost_attr);
}

bool zab_grant(struct zab_actor *actor, const struct zab_spec *s)
{
    if (!valid_spec(actor, s)) return false;
    struct zab_ability *slot = &actor->abilities[s->ability_id - 1];
    if (slot->spec.ability_id) return false;
    *slot = (struct zab_ability){.spec = *s};
    return true;
}

static enum zab_deny_reason check(const struct zab_actor *actor, uint32_t id,
                                  uint64_t now)
{
    if (!actor || !id || id > ZAB_MAX_ABILITIES) return ZAB_INVALID;
    const struct zab_ability *slot = &actor->abilities[id - 1];
    const struct zab_spec *s = &slot->spec;
    if (s->ability_id != id || !valid_spec(actor, s)) return ZAB_INVALID;
    if (slot->active) return ZAB_ACTIVE;
    uint64_t tags = zab_tags(actor, now);
    if ((tags & s->required_tags) != s->required_tags) return ZAB_REQUIRED;
    if (tags & s->blocked_by_tags) return ZAB_BLOCKED;
    if (now < slot->ready_ms) return ZAB_COOLDOWN;
    if (s->cooldown_ms > UINT64_MAX - now) return ZAB_OVERFLOW;
    if (s->cost_amount > 0) {
        const struct zab_attr *a = &actor->attrs.slots[s->cost_attr - 1];
        double balance = (double)a->base_value - s->cost_amount;
        if (balance < a->min_value || (float)balance == a->base_value) return ZAB_COST;
    }
    return ZAB_OK;
}

bool zab_can_activate(const struct zab_actor *actor, uint32_t id, uint64_t now,
                      enum zab_deny_reason *reason)
{
    enum zab_deny_reason result = check(actor, id, now);
    if (reason) *reason = result;
    return result == ZAB_OK;
}

bool zab_activate(struct zab_actor *actor, uint32_t id, uint64_t now)
{
    if (check(actor, id, now) != ZAB_OK) return false;
    struct zab_ability *slot = &actor->abilities[id - 1];
    if (slot->spec.cost_amount > 0)
        actor->attrs.slots[slot->spec.cost_attr - 1].base_value -= slot->spec.cost_amount;
    slot->ready_ms = now + slot->spec.cooldown_ms;
    slot->active = true;
    return true;
}

bool zab_cancel(struct zab_actor *actor, uint32_t id)
{
    if (!actor || !id || id > ZAB_MAX_ABILITIES) return false;
    struct zab_ability *slot = &actor->abilities[id - 1];
    if (!slot->active || slot->spec.ability_id != id) return false;
    slot->active = false;
    return true;
}

static bool point(const float p[3])
{
    return p && bounded(p[0]) && bounded(p[1]) && bounded(p[2]);
}

static double distance_to(const float a[3], const float b[3])
{
    double x = (double)a[0] - b[0], y = (double)a[1] - b[1], z = (double)a[2] - b[2];
    return sqrt(x*x + y*y + z*z);
}

static bool in_cone(const struct zab_sensor *s, const float p[3], double distance)
{
    const float origin[3] = {0};
    double norm = distance_to(s->forward, origin);
    if (!norm) return false;
    if (!distance) return true;
    double dot = 0;
    for (int i = 0; i < 3; ++i)
        dot += ((double)p[i] - s->pos[i]) * s->forward[i];
    return dot >= s->fov_cos * norm * distance;
}

bool zab_perception_check_vision(const struct zab_sensor *s, const float p[3],
                                 bool occluded, float *out)
{
    if (!out) return false;
    *out = 0;
    if (!s || occluded || !point(p) || !point(s->pos) || !point(s->forward)
        || !bounded(s->sight_range) || s->sight_range <= 0
        || !bounded(s->fov_cos) || fabsf(s->fov_cos) > 1) return false;
    double d = distance_to(s->pos, p);
    if (d > s->sight_range || !in_cone(s, p, d)) return false;
    *out = (float)(1 / (1 + d / s->sight_range));
    return true;
}

bool zab_perception_check_sound(const struct zab_sensor *s, const float p[3],
                                float loudness, float *out)
{
    if (!out) return false;
    *out = 0;
    if (!s || !point(p) || !point(s->pos) || !bounded(s->hearing_range)
        || s->hearing_range <= 0 || !bounded(loudness) || loudness <= 0) return false;
    double d = distance_to(s->pos, p);
    if (d > (double)s->hearing_range * loudness) return false;
    *out = (float)fmin(1, loudness / (1 + d));
    return *out > 0;
}

bool zab_memory_record(struct zab_memory *mem, uint32_t id, const float pos[3],
                       float confidence, uint64_t now)
{
    if (!mem || !id || !point(pos) || !bounded(confidence)
        || confidence <= 0 || confidence > 1) return false;
    struct zab_observation *slot = &mem->targets[0];
    for (int i = 0; i < ZAB_MAX_TARGETS; ++i) {
        struct zab_observation *t = &mem->targets[i];
        if (t->target_id == id || !t->target_id) {
            slot = t;
            break;
        }
        if (t->seen_ms < slot->seen_ms) slot = t;
    }
    if (slot->target_id && now < slot->seen_ms) return false;
    *slot = (struct zab_observation){id, {pos[0], pos[1], pos[2]}, confidence, now};
    return true;
}

static double decayed_score(const struct zab_observation *t, uint64_t now,
                            uint64_t max_age)
{
    if (!t->target_id || now < t->seen_ms) return 0;
    uint64_t age = now - t->seen_ms;
    if (age > max_age || !(t->confidence > 0 && t->confidence <= 1)) return 0;
    return t->confidence * ((double)(max_age - age) + 1) / ((double)max_age + 1);
}

bool zab_memory_select_target(const struct zab_memory *mem, uint64_t now,
                              uint64_t max_age, uint32_t *id, float *score)
{
    if (id) *id = 0;
    if (score) *score = 0;
    if (!mem || !id || !score) return false;
    double best = 0;
    for (int i = 0; i < ZAB_MAX_TARGETS; ++i) {
        const struct zab_observation *t = &mem->targets[i];
        double value = decayed_score(t, now, max_age);
        if ((float)value > 0 && (value > best || (value == best && t->target_id < *id))) {
            best = value;
            *id = t->target_id;
        }
    }
    *score = (float)best;
    return *id != 0;
}

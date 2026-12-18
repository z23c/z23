/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlookat_internal.h"
#include <math.h>

static bool valid_target(const zlookat_target *t)
{
    if (!t->id || !zlookat_finite_vec(t->world)) return false;
    if (!(t->priority >= 0 && t->priority <= 1 && t->salience >= 0 && t->salience <= 1 &&
          t->decay_per_s >= 0 && t->decay_per_s <= 1)) return false;
    if (t->kind == ZLOOKAT_POINT) return true;
    double unused;
    zdq_vec direction = t->world;
    return t->kind == ZLOOKAT_DIRECTION && zlookat_unit_vector(&direction, &unused);
}

static size_t target_index(const zlookat_state *s, uint64_t id)
{
    for (size_t i = 0; i < s->count; ++i)
        if (s->targets[i].id == id) return i;
    return s->count;
}

enum zcontract_err zlookat_set_target(zlookat_state *s, const zlookat_target *target)
{
    if (!s || !target || !zlookat_state_valid(s) || !valid_target(target))
        return ZCONTRACT_INVALID_ARG;
    size_t i = target_index(s, target->id);
    if (i == s->capacity) return ZCONTRACT_CAPACITY;
    s->targets[i] = *target;
    if (i == s->count) ++s->count;
    return ZCONTRACT_OK;
}

enum zcontract_err zlookat_remove_target(zlookat_state *s, uint64_t id)
{
    if (!s || !id || !zlookat_state_valid(s)) return ZCONTRACT_INVALID_ARG;
    size_t i = target_index(s, id);
    if (i == s->count) return ZCONTRACT_NOT_FOUND;
    s->targets[i] = s->targets[--s->count];
    return ZCONTRACT_OK;
}

static double feather(double angle, double limit)
{
    double fraction = fmin((10 * ZLOOKAT_DEG) / limit, 0.25);
    if (fabs(angle) >= limit) return 0;
    double t = fmin(1, ((limit - fabs(angle)) / limit) / fraction);
    return t * t * (3 - 2 * t);
}

static bool target_focus(zlookat_target t, const zlookat_config *c, zdq_pose inverse,
                         zlookat_focus *focus)
{
    zdq_vec v = t.world;
    double inverse_range = 0;
    if (t.kind == ZLOOKAT_POINT) {
        if (!zdq_point(inverse, v, &v)) return false;
        v = (zdq_vec){v.x - c->eye_center_m.x, v.y - c->eye_center_m.y, v.z - c->eye_center_m.z};
        if (!zlookat_finite_vec(v)) return false;
        if (!zlookat_unit_vector(&v, &inverse_range)) {
            v = (zdq_vec){0, 0, -1};
            inverse_range = 4;
        }
        inverse_range = fmin(inverse_range, 1 / fmax(0.25, c->ipd_m));
    } else {
        double unused;
        if (!zlookat_unit_vector(&v, &unused) || !zdq_direction(inverse, v, &v))
            return false;
    }
    zlookat_angles angles = zlookat_aim(v);
    *focus = (zlookat_focus){
        .direction = v, .angles = angles, .inverse_range = inverse_range, .id = t.id,
        .visibility = feather(angles.yaw, c->max_total_yaw) *
                      feather(angles.pitch, c->max_total_pitch)
    };
    return true;
}

bool zlookat_select(zlookat_state *s, zdq_pose inverse, double dt, zlookat_focus *focus)
{
    double best = -1;
    *focus = (zlookat_focus){0};
    for (size_t i = 0; i < s->count; ++i) {
        zlookat_target *target = &s->targets[i];
        if (!valid_target(target)) return false;
        target->salience = fmax(0, target->salience - target->decay_per_s * dt);
        zlookat_focus candidate;
        if (!target_focus(*target, &s->config, inverse, &candidate)) continue;
        if (candidate.visibility == 0 || target->salience == 0) continue;
        double score = target->priority * target->salience;
        if (target->id == s->active_target_id) score += s->config.hysteresis;
        if (score > best || (score == best && target->id < focus->id)) {
            *focus = candidate;
            best = score;
        }
    }
    return true;
}

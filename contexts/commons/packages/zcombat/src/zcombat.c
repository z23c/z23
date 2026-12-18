/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcombat/zcombat.h"

static bool valid_type(zcombat_type type)
{
    return type == ZCOMBAT_PHYSICAL || type == ZCOMBAT_FIRE ||
           type == ZCOMBAT_ICE || type == ZCOMBAT_TRUE;
}

uint32_t zcombat_damage(zcombat_actor *target, zcombat_type type, uint32_t power)
{
    if (!target || !valid_type(type))
        return 0;
    const uint32_t defense[] = {target->armor, target->fire, target->ice, 0};
    uint64_t reduced = (uint64_t)power * 100 / (100ULL + defense[type]);
    uint32_t loss = reduced > target->hp ? target->hp : (uint32_t)reduced;
    target->hp -= loss;
    return loss;
}

static uint32_t boosted(const zcombat_actor *source, uint32_t power, bool critical)
{
    uint64_t total = power;
    for (size_t i = 0; i < source->count; ++i) {
        const zcombat_status *s = &source->effects[i];
        if (s->ticks && s->buff)
            total += s->amount;
        if (total >= UINT32_MAX)
            return UINT32_MAX;
    }
    if (critical)
        total *= 2;
    return total > UINT32_MAX ? UINT32_MAX : (uint32_t)total;
}

bool zcombat_cast(zcombat_actor *source, zcombat_actor *target,
                  zcombat_ability *ability, uint32_t *rng)
{
    if (!source || !target || !ability || !rng || !source->hp || !target->hp)
        return false;
    if (ability->remaining || source->resource < ability->cost ||
        ability->crit_per_10000 > 10000 || !valid_type(ability->type) ||
        (source->count && !source->effects))
        return false;

    *rng = (uint32_t)(1664525ULL * *rng + 1013904223ULL);
    bool critical = ((uint64_t)*rng * 10000 >> 32) < ability->crit_per_10000;
    source->resource -= ability->cost;
    ability->remaining = ability->cooldown;
    zcombat_damage(target, ability->type, boosted(source, ability->power, critical));
    return true;
}

void zcombat_tick(zcombat_actor *actor)
{
    if (!actor || !actor->effects)
        return;
    for (size_t i = 0; i < actor->count; ++i) {
        zcombat_status *s = &actor->effects[i];
        if (!s->ticks)
            continue;
        if (!s->buff)
            zcombat_damage(actor, s->type, s->amount);
        --s->ticks;
    }
}

void zcombat_cooldown(zcombat_ability *ability)
{
    if (ability && ability->remaining)
        --ability->remaining;
}

static bool bounded(zcombat_vec v)
{
    return v.x >= -10000 && v.x <= 10000 && v.y >= -10000 &&
           v.y <= 10000 && v.z >= -10000 && v.z <= 10000;
}

static int64_t dot(zcombat_vec a, zcombat_vec b)
{
    return (int64_t)a.x * b.x + (int64_t)a.y * b.y + (int64_t)a.z * b.z;
}

/* Compare squared distance at the clamped projection, without division. */
static bool intersects(zcombat_vec offset, zcombat_vec velocity, uint32_t radius)
{
    int64_t excess = dot(offset, offset) - (int64_t)radius * radius;
    int64_t projection = dot(offset, velocity);
    int64_t length2 = dot(velocity, velocity);
    if (projection <= 0)
        return excess <= 0;
    if (projection >= length2)
        return excess - 2 * projection + length2 <= 0;
    return excess * length2 <= projection * projection;
}

zcombat_step zcombat_travel(zcombat_projectile *shot, zcombat_vec center, uint32_t radius)
{
    if (!shot || !bounded(center) || !bounded(shot->velocity) || radius > 10000)
        return ZCOMBAT_INVALID;
    if (!shot->ticks)
        return ZCOMBAT_EXPIRED;
    zcombat_vec p = shot->position, v = shot->velocity;
    if (!bounded(p))
        return ZCOMBAT_INVALID;
    zcombat_vec offset = {center.x - p.x, center.y - p.y, center.z - p.z};
    shot->position = (zcombat_vec){p.x + v.x, p.y + v.y, p.z + v.z};
    --shot->ticks;
    if (intersects(offset, v, radius)) {
        shot->ticks = 0;
        return ZCOMBAT_HIT;
    }
    if (!bounded(shot->position))
        shot->ticks = 0;
    return shot->ticks ? ZCOMBAT_MOVED : ZCOMBAT_EXPIRED;
}

bool zcombat_score(zcombat_team *team, uint32_t points)
{
    if (!team || points > UINT32_MAX - team->score)
        return false;
    team->score += points;
    return true;
}

static bool precedes(zcombat_team a, zcombat_team b)
{
    if (a.score != b.score)
        return a.score > b.score;
    if (a.rating != b.rating)
        return a.rating > b.rating;
    return a.id < b.id;
}

void zcombat_scoreboard(zcombat_team *teams, size_t count)
{
    if (!teams)
        return;
    for (size_t i = 1; i < count; ++i) {
        zcombat_team current = teams[i];
        size_t j = i;
        while (j && precedes(current, teams[j - 1])) {
            teams[j] = teams[j - 1];
            --j;
        }
        teams[j] = current;
    }
}

/* Logistic expected score in basis points, interpolated at 50-point knots. */
static int64_t expected(int64_t gap)
{
    static const int points[] = {
        5000, 5715, 6401, 7034, 7597, 8083, 8490, 8823, 9091,
        9302, 9468, 9595, 9693, 9768, 9825, 9868, 9901
    };
    int64_t distance = gap < 0 ? -gap : gap;
    if (distance > 800)
        distance = 800;
    size_t i = (size_t)distance / 50;
    int64_t score = points[i];
    if (distance % 50)
        score += ((points[i + 1] - points[i]) * (distance % 50) + 25) / 50;
    return gap < 0 ? 10000 - score : score;
}

bool zcombat_elo_update(zcombat_team *a, zcombat_team *b, unsigned result, uint16_t k)
{
    if (!a || !b || a == b || result > 2)
        return false;
    int64_t change = k * (5000LL * result - expected((int64_t)a->rating - b->rating));
    int64_t delta = (change + (change < 0 ? -5000 : 5000)) / 10000;
    int64_t first = a->rating + delta, second = b->rating - delta;
    if (first < INT32_MIN || first > INT32_MAX || second < INT32_MIN || second > INT32_MAX)
        return false;
    a->rating = (int32_t)first;
    b->rating = (int32_t)second;
    return true;
}

static bool distinct(const zcombat_team *teams, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!teams[i].id)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (teams[i].id == teams[j].id)
                return false;
    }
    return true;
}

bool zcombat_bracket_seed(zcombat_bracket *bracket, const zcombat_team *ranked, size_t count)
{
    if (!bracket || !bracket->slots || !ranked || !count || count > UINT32_MAX)
        return false;
    size_t width = 1;
    while (width < count) {
        if (width > SIZE_MAX / 2 || width > UINT32_MAX / 2)
            return false;
        width *= 2;
    }
    if (width > bracket->capacity || !distinct(ranked, count))
        return false;

    /* Expand seeds backwards so each meets its complement. */
    uint32_t *slots = bracket->slots;
    slots[0] = 1;
    for (size_t n = 1; n < width; n *= 2) {
        for (size_t i = n; i > 0; --i) {
            uint32_t seed = slots[i - 1];
            slots[2 * i - 2] = seed;
            slots[2 * i - 1] = (uint32_t)(2 * n + 1 - seed);
        }
    }
    for (size_t i = 0; i < width; ++i)
        slots[i] = slots[i] <= count ? ranked[slots[i] - 1].id : 0;
    bracket->count = width;
    return true;
}

bool zcombat_advance(zcombat_bracket *bracket, const uint32_t *winners, size_t count)
{
    if (!bracket || !bracket->slots || !winners || !count ||
        bracket->count > bracket->capacity || bracket->count / 2 != count ||
        (bracket->count & (bracket->count - 1)))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (!winners[i] || (winners[i] != bracket->slots[2 * i] &&
                            winners[i] != bracket->slots[2 * i + 1]))
            return false;
    }
    for (size_t i = 0; i < count; ++i)
        bracket->slots[i] = winners[i];
    bracket->count = count;
    return true;
}

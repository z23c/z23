/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zduel/zduel.h"
#include <math.h>

#define BODY_RADIUS 0.35f
#define MIN_GAP 0.6f
#define WALK_SPEED 0.06f
#define DODGE_SPEED 0.14f
enum { COMBO_TICKS = 40, COMBO_CAP = 3, HITSTUN_TICKS = 20,
       PARRY_STAGGER_TICKS = 36, PARRY_POSTURE = 50, REARM_TICKS = 12, MAX_HITSTOP = 6 };

typedef struct move_data {
    uint32_t startup, active, recovery, hitstop;
    int32_t damage, posture, cost;
    float reach, sweep_from, sweep_to; /* bearing, + is the attacker's right */
} move_data;

static const move_data moves[ZDUEL_MOVE_COUNT] = {
    [ZDUEL_DODGE_STEP] = {2, 8, 8, 0, 0, 0, 20, 0.0f, 0.0f, 0.0f},
    [ZDUEL_JAB] = {4, 3, 7, 4, 12, 10, 8, 1.2f, 0.2f, -0.2f},
    [ZDUEL_ROUNDHOUSE_KICK] = {9, 4, 14, 5, 24, 22, 16, 1.6f, 1.1f, -1.1f},
    [ZDUEL_SWORD_DIAG_SLASH] = {10, 5, 14, 5, 30, 25, 18, 2.0f, 1.0f, -1.0f},
    [ZDUEL_SWORD_OVERHEAD_CLEAVE] = {16, 4, 20, 6, 40, 35, 24, 2.0f, 0.2f, -0.2f},
    [ZDUEL_SWORD_THRUST] = {8, 3, 16, 4, 22, 18, 14, 2.4f, 0.1f, -0.1f},
};

static bool is_attack(uint32_t move)
{
    return move >= ZDUEL_JAB && move <= ZDUEL_SWORD_THRUST;
}

static void set_move(zduel_fighter *f, uint32_t move)
{
    f->move_kind = move;
    f->move_tick = f->has_hit = 0;
}

zduel_phase zduel_fighter_phase(const zduel_fighter *f)
{
    if (f == nullptr || f->move_kind >= ZDUEL_MOVE_COUNT)
        return ZDUEL_PHASE_NONE;
    const move_data *m = &moves[f->move_kind];
    if (m->active == 0 || f->move_tick == 0 || f->move_tick > m->startup + m->active + m->recovery)
        return ZDUEL_PHASE_NONE;
    if (f->move_tick <= m->startup)
        return ZDUEL_PHASE_STARTUP;
    return f->move_tick <= m->startup + m->active ? ZDUEL_PHASE_ACTIVE : ZDUEL_PHASE_RECOVERY;
}

static bool in_range(float v, float limit)
{
    return isfinite(v) && v >= -limit && v <= limit;
}

static uint32_t duration(const zduel_fighter *f)
{
    const move_data *m = &moves[f->move_kind];
    return f->move_kind == ZDUEL_STAGGERED ? f->stagger_ticks
        : m->startup + m->active + m->recovery;
}

static bool timers_ok(const zduel_fighter *f)
{
    uint32_t limit = duration(f);
    return (!limit || f->move_tick <= limit) && f->has_hit <= 1
        && f->guard_rearm <= REARM_TICKS && f->combo_ticks <= COMBO_TICKS
        && f->stagger_ticks <= PARRY_STAGGER_TICKS && f->hitstop_ticks <= MAX_HITSTOP
        && (f->move_kind != ZDUEL_STAGGERED || limit != 0);
}

static bool fighter_ok(const zduel_fighter *f)
{
    bool spatial = in_range(f->pos[0], ZDUEL_ARENA) && in_range(f->pos[1], ZDUEL_ARENA)
        && in_range(f->pos[2], ZDUEL_ARENA) && in_range(f->facing_yaw, 3.2f);
    bool meters = (uint32_t)f->hp <= ZDUEL_MAX && (uint32_t)f->stamina <= ZDUEL_MAX
        && (uint32_t)f->posture <= ZDUEL_MAX; /* negatives wrap high */
    return spatial && meters && f->move_kind < ZDUEL_MOVE_COUNT
        && f->combo_step <= COMBO_CAP && timers_ok(f);
}

static bool match_ok(const zduel_match *match)
{
    return match != nullptr && fighter_ok(&match->fighter[0]) && fighter_ok(&match->fighter[1]);
}

static bool input_ok(const zduel_input *in)
{
    return in->move < ZDUEL_STAGGERED && in_range(in->dir[0], 1.0f) && in_range(in->dir[1], 1.0f);
}

bool zduel_init(zduel_match *match)
{
    if (match == nullptr) return false;
    *match = (zduel_match){0};
    for (uint32_t i = 0; i < ZDUEL_FIGHTERS; ++i) {
        zduel_fighter *f = &match->fighter[i];
        f->pos[2] = i == 0 ? -0.8f : 0.8f;
        f->facing_yaw = i == 0 ? 0.0f : 3.14159265f;
        f->hp = f->stamina = ZDUEL_MAX;
    }
    return true;
}

static void shift(zduel_fighter *f, float x, float z)
{
    f->pos[0] = fminf(ZDUEL_ARENA, fmaxf(-ZDUEL_ARENA, f->pos[0] + x));
    f->pos[2] = fminf(ZDUEL_ARENA, fmaxf(-ZDUEL_ARENA, f->pos[2] + z));
}

/* A free fighter, or one cancelling a landed attack, may start a move. */
static void apply_input(zduel_fighter *f, uint32_t want)
{
    uint32_t limit = duration(f);
    if (limit && f->move_tick == limit)
        set_move(f, ZDUEL_IDLE);
    bool cancel = is_attack(f->move_kind) && f->has_hit && f->combo_step > 0 && is_attack(want)
        && f->stamina >= moves[want].cost;
    if (f->move_kind > ZDUEL_GUARD && !cancel)
        return;
    want = f->stamina < moves[want].cost ? (uint32_t)ZDUEL_IDLE : want;
    if (f->move_kind == ZDUEL_GUARD) {
        if (want == ZDUEL_GUARD)
            return;
        f->guard_rearm = REARM_TICKS;
    }
    if (want == ZDUEL_GUARD) /* re-tapping guard cannot refresh the parry */
        f->guard_ticks = f->guard_rearm > 0 ? ZDUEL_PARRY_TICKS : 0;
    f->stamina -= moves[want].cost;
    set_move(f, want);
}

static void move_body(zduel_fighter *f, const zduel_input *in)
{
    double len = hypot(in->dir[0], in->dir[1]);
    float x = len > 0.0f ? (float)(in->dir[0] / len) : 0.0f;
    float z = len > 0.0f ? (float)(in->dir[1] / len) : 0.0f;
    if (f->move_kind == ZDUEL_WALK)
        shift(f, x * WALK_SPEED, z * WALK_SPEED);
    if (f->move_kind != ZDUEL_DODGE_STEP || zduel_fighter_phase(f) != ZDUEL_PHASE_ACTIVE)
        return;
    if (!(len > 0.0f)) { /* no heading: hop backward */
        x = -sinf(f->facing_yaw);
        z = -cosf(f->facing_yaw);
    }
    shift(f, x * DODGE_SPEED, z * DODGE_SPEED);
}

static void advance(zduel_fighter *f, uint32_t tick)
{
    if (f->move_tick < UINT32_MAX)
        f->move_tick++;
    if (f->move_kind == ZDUEL_GUARD && f->guard_ticks < UINT32_MAX)
        f->guard_ticks++;
    if (f->guard_rearm > 0)
        f->guard_rearm--;
    if (f->combo_ticks > 0 && --f->combo_ticks == 0)
        f->combo_step = 0;
    if (f->move_kind <= ZDUEL_WALK && f->stamina < ZDUEL_MAX)
        f->stamina++;
    if (tick % 4u == 0 && f->posture > 0 && f->move_kind != ZDUEL_STAGGERED)
        f->posture--;
}

static void separate(zduel_fighter *a, zduel_fighter *b)
{
    float dx = b->pos[0] - a->pos[0], dz = b->pos[2] - a->pos[2];
    float d = sqrtf(dx * dx + dz * dz);
    if (d >= MIN_GAP)
        return;
    float ux = d > 0.0f ? dx / d : 1.0f, uz = d > 0.0f ? dz / d : 0.0f, push = (MIN_GAP - d) * 0.5f;
    shift(a, -ux * push, -uz * push);
    shift(b, ux * push, uz * push);
}

static void face(zduel_fighter *f, const zduel_fighter *foe)
{
    if (f->move_kind <= ZDUEL_GUARD)
        f->facing_yaw = atan2f(foe->pos[0] - f->pos[0], foe->pos[2] - f->pos[2]);
}

/* Target offset in the fighter's own frame: right and forward. */
static void local_of(const zduel_fighter *f, const zduel_fighter *to, float *right, float *fwd)
{
    float dx = to->pos[0] - f->pos[0], dz = to->pos[2] - f->pos[2], s = sinf(f->facing_yaw),
        c = cosf(f->facing_yaw);
    *right = dx * c - dz * s;
    *fwd = dx * s + dz * c;
}

/* Does this tick's slice of the sweep cross the target's body? */
static bool connects(const zduel_fighter *a, const zduel_fighter *d)
{
    if (!is_attack(a->move_kind) || a->has_hit || zduel_fighter_phase(a) != ZDUEL_PHASE_ACTIVE
        || d->move_kind == ZDUEL_KO)
        return false;
    if (d->move_kind == ZDUEL_DODGE_STEP && zduel_fighter_phase(d) == ZDUEL_PHASE_ACTIVE)
        return false;
    const move_data *m = &moves[a->move_kind];
    float right, fwd;
    local_of(a, d, &right, &fwd);
    float dist = sqrtf(right * right + fwd * fwd);
    if (dist > m->reach + BODY_RADIUS || fabsf(d->pos[1] - a->pos[1]) > 1.0f)
        return false;
    float step = (m->sweep_to - m->sweep_from) / (float)m->active;
    float k = (float)(a->move_tick - m->startup);
    float hi = m->sweep_from + step * (k - 1.0f), lo = m->sweep_from + step * k;
    float bearing = atan2f(right, fwd), half = atan2f(BODY_RADIUS, dist);
    return bearing + half >= lo && bearing - half <= hi;
}

static void stagger(zduel_fighter *f, uint32_t ticks)
{
    set_move(f, ZDUEL_STAGGERED);
    f->stagger_ticks = ticks;
    f->combo_step = f->combo_ticks = 0;
}

static uint32_t add_posture(zduel_fighter *f, int32_t amount)
{
    f->posture += amount;
    if (f->posture < ZDUEL_MAX)
        return 0;
    f->posture = 0;
    stagger(f, PARRY_STAGGER_TICKS);
    return ZDUEL_EV_POSTURE_BREAK;
}

static void parry(zduel_fighter *a, zduel_fighter *d, uint32_t *af, uint32_t *df)
{
    *df |= ZDUEL_EV_PARRIED;
    *af |= ZDUEL_EV_DEFLECTED | add_posture(a, PARRY_POSTURE);
    stagger(a, PARRY_STAGGER_TICKS);
    a->hitstop_ticks = d->hitstop_ticks = 6;
}

/* A late guard takes posture damage and non-lethal chip. */
static void block(zduel_fighter *d, const move_data *m, uint32_t *df)
{
    int32_t chip = m->damage / 10;
    d->hp = d->hp > chip ? d->hp - chip : 1;
    *df |= ZDUEL_EV_BLOCKED | add_posture(d, m->posture);
}

static void take_hit(zduel_fighter *d, const move_data *m, uint32_t combo, uint32_t *df)
{
    int32_t damage = m->damage + m->damage * (int32_t)combo / 4;
    d->hp = d->hp > damage ? d->hp - damage : 0;
    stagger(d, HITSTUN_TICKS);
    *df |= ZDUEL_EV_HIT | add_posture(d, m->posture);
    if (d->hp == 0) {
        set_move(d, ZDUEL_KO);
        *df |= ZDUEL_EV_KO;
    }
}

static void contact(zduel_fighter *a, zduel_fighter *d, const move_data *m, uint32_t *af,
                    uint32_t *df)
{
    float right, fwd;
    local_of(d, a, &right, &fwd);
    a->has_hit = 1;
    if (d->move_kind != ZDUEL_GUARD || !(fwd > 0.0f)) {
        take_hit(d, m, a->combo_step, df);
        if (a->combo_step < COMBO_CAP)
            a->combo_step++;
        a->combo_ticks = COMBO_TICKS;
        a->hitstop_ticks = d->hitstop_ticks = m->hitstop;
        return;
    }
    a->combo_step = 0;
    if (d->guard_ticks <= ZDUEL_PARRY_TICKS)
        parry(a, d, af, df);
    else
        block(d, m, df);
}

/* Contacts are judged before either applies, so a trade hits both. */
static void resolve(zduel_fighter *f, zduel_events *events)
{
    bool hit[ZDUEL_FIGHTERS] = {connects(&f[0], &f[1]), connects(&f[1], &f[0])};
    const move_data *m[ZDUEL_FIGHTERS] = {&moves[f[0].move_kind], &moves[f[1].move_kind]};
    if (hit[0] && hit[1]) {
        /* Both attacks land with their pre-impact bonuses. Both combos end. */
        uint32_t combo = f[0].combo_step;
        take_hit(&f[0], m[1], f[1].combo_step, &events->flags[0]);
        take_hit(&f[1], m[0], combo, &events->flags[1]);
        f[0].hitstop_ticks = f[1].hitstop_ticks =
            m[0]->hitstop > m[1]->hitstop ? m[0]->hitstop : m[1]->hitstop;
        return;
    }
    for (uint32_t i = 0; i < ZDUEL_FIGHTERS; ++i)
        if (hit[i])
            contact(&f[i], &f[1 - i], m[i], &events->flags[i], &events->flags[1 - i]);
}

bool zduel_step(zduel_match *match, const zduel_input input[ZDUEL_FIGHTERS],
                zduel_events *events)
{
    if (events == nullptr) return false;
    *events = (zduel_events){0};
    if (!match_ok(match) || input == nullptr || !input_ok(&input[0]) || !input_ok(&input[1]))
        return false;
    zduel_fighter *f = match->fighter;
    match->tick++;
    if (f[0].hitstop_ticks || f[1].hitstop_ticks) {
        for (uint32_t i = 0; i < ZDUEL_FIGHTERS; ++i)
            if (f[i].hitstop_ticks)
                f[i].hitstop_ticks--;
        return true;
    }
    for (uint32_t i = 0; i < ZDUEL_FIGHTERS; ++i) {
        apply_input(&f[i], input[i].move);
        advance(&f[i], match->tick);
        move_body(&f[i], &input[i]);
    }
    separate(&f[0], &f[1]);
    face(&f[0], &f[1]);
    face(&f[1], &f[0]);
    resolve(f, events);
    return true;
}

bool zduel_blade_plane(const zduel_match *match, uint32_t who, zduel_plane *out)
{
    if (out == nullptr) return false;
    *out = (zduel_plane){0};
    if (!match_ok(match) || who >= ZDUEL_FIGHTERS)
        return false;
    const zduel_fighter *f = &match->fighter[who];
    bool diag = f->move_kind == ZDUEL_SWORD_DIAG_SLASH;
    if ((!diag && f->move_kind != ZDUEL_SWORD_OVERHEAD_CLEAVE)
        || zduel_fighter_phase(f) != ZDUEL_PHASE_ACTIVE)
        return false;
    const move_data *m = &moves[f->move_kind];
    float s = sinf(f->facing_yaw), c = cosf(f->facing_yaw), fwd = m->reach * 0.6f;
    /* Blade travels from high to low across the active frames. */
    float t = 0.5f - ((float)(f->move_tick - m->startup) - 0.5f) / (float)m->active;
    float side = diag ? t : 0.0f;
    out->point[0] = f->pos[0] + s * fwd + c * side;
    out->point[1] = f->pos[1] + 1.2f + t;
    out->point[2] = f->pos[2] + c * fwd - s * side;
    /* Overhead: normal is the right axis. Diagonal: (up - right) / sqrt 2. */
    float r = diag ? -0.70710678f : 1.0f;
    out->normal[0] = c * r;
    out->normal[1] = diag ? 0.70710678f : 0.0f;
    out->normal[2] = -s * r;
    return true;
}

/* Should the fighter raise its guard against what the foe is doing? */
static bool threatened(const zduel_fighter *foe, float dist, uint32_t difficulty)
{
    if (difficulty == 0 || !is_attack(foe->move_kind) || foe->has_hit)
        return false;
    const move_data *m = &moves[foe->move_kind];
    uint32_t lead = difficulty == 2 ? 3u : 7u; /* sparring guards too early */
    return dist <= m->reach + BODY_RADIUS && foe->move_tick + lead >= m->startup
        && foe->move_tick < m->startup + m->active;
}

static uint32_t pick_attack(const zduel_match *match, uint32_t who, float dist,
                            uint32_t difficulty)
{
    static const uint32_t book[6] = {
        ZDUEL_JAB, ZDUEL_SWORD_DIAG_SLASH, ZDUEL_ROUNDHOUSE_KICK, ZDUEL_SWORD_THRUST,
        ZDUEL_SWORD_OVERHEAD_CLEAVE, ZDUEL_SWORD_DIAG_SLASH};
    static const uint32_t period[ZDUEL_DIFFICULTIES] = {150u, 45u, 24u};
    if (difficulty == 2 && match->fighter[1u - who].move_kind == ZDUEL_STAGGERED)
        return ZDUEL_SWORD_DIAG_SLASH;
    uint32_t beat = match->tick + who * 11u;
    if (beat % period[difficulty] != 0)
        return ZDUEL_IDLE;
    if (difficulty == 0)
        return ZDUEL_SWORD_OVERHEAD_CLEAVE; /* slow and easy to read */
    uint32_t move = book[(beat / period[difficulty] + who) % 6u];
    return dist <= moves[move].reach ? move : (uint32_t)ZDUEL_SWORD_THRUST;
}

bool zduel_ai_decide(const zduel_match *match, uint32_t who, uint32_t difficulty,
                     zduel_input *out)
{
    if (out == nullptr) return false;
    *out = (zduel_input){0};
    if (!match_ok(match) || who >= ZDUEL_FIGHTERS || difficulty >= ZDUEL_DIFFICULTIES)
        return false;
    const zduel_fighter *me = &match->fighter[who], *foe = &match->fighter[1u - who];
    if (me->move_kind == ZDUEL_KO || foe->move_kind == ZDUEL_KO)
        return true;
    float dx = foe->pos[0] - me->pos[0], dz = foe->pos[2] - me->pos[2];
    double dist = hypot(dx, dz);
    if (threatened(foe, (float)dist, difficulty)) {
        out->move = ZDUEL_GUARD;
        return true;
    }
    float toward = me->stamina < 20 ? -1.0f : 1.0f; /* tired: give ground */
    if (dist > 1.8f || (toward < 0.0f && difficulty > 0)) {
        out->move = ZDUEL_WALK;
        out->dir[0] = dist > 0.0f ? (float)(toward * dx / dist) : 0.0f;
        out->dir[1] = dist > 0.0f ? (float)(toward * dz / dist) : 0.0f;
        return true;
    }
    out->move = pick_attack(match, who, (float)dist, difficulty);
    return true;
}

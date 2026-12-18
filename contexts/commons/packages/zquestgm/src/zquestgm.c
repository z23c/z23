/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zquestgm/zquestgm.h"
#include <string.h>

#define MAGIC UINT32_C(0x4d47515a) /* "ZQGM" */
#define VERSION 1u
#define BODY (ZQGM_WIRE_SIZE - 8u)

static int16_t clamp_rep(int64_t value)
{
    if (value > ZQGM_REP_LIMIT)
        return ZQGM_REP_LIMIT;
    return (int16_t)(value < -ZQGM_REP_LIMIT ? -ZQGM_REP_LIMIT : value);
}

static bool rep_ok(int value)
{
    return value >= -ZQGM_REP_LIMIT && value <= ZQGM_REP_LIMIT;
}

static bool stage_ok(const zqgm_stage *s, unsigned index)
{
    if (!s->dc || s->dc > ZQGM_DC_MAX || s->omen >= ZQGM_OMEN_COUNT ||
        s->on_success > ZQGM_LOSS || s->on_fail > ZQGM_LOSS)
        return false;
    return !s->omen || (index && s->on_success > index);
}

static bool def_ok(const zqgm_quest_def *d)
{
    if (!d->id || d->faction >= ZQGM_FACTIONS)
        return false;
    if (!rep_ok(d->win_rep) || !rep_ok(d->fail_rep))
        return false;
    for (unsigned i = 0; i < ZQGM_STAGES; ++i)
        if (!stage_ok(&d->stages[i], i))
            return false;
    return true;
}

static const zqgm_quest *find(const zqgm_state *s, unsigned limit, uint16_t id)
{
    for (unsigned i = 0; i < limit; ++i)
        if (s->quests[i].def.id == id)
            return &s->quests[i];
    return NULL;
}

static uint8_t secret_mask(const zqgm_quest_def *d, unsigned omen)
{
    unsigned mask = 0;
    for (unsigned i = 0; i < ZQGM_STAGES; ++i)
        if (d->stages[i].omen && (!omen || d->stages[i].omen == omen))
            mask |= 1u << i;
    return (uint8_t)mask;
}

static bool progress_ok(const zqgm_quest *q, unsigned omen)
{
    if (q->stage >= ZQGM_STAGES || (q->status == ZQGM_LOCKED && q->stage))
        return false;
    if (q->revealed & ~secret_mask(&q->def, ZQGM_OMEN_NONE))
        return false;
    if (q->def.stages[q->stage].omen && !(q->revealed & (1u << q->stage)))
        return false;
    if (omen && q->status <= ZQGM_ACTIVE) {
        unsigned required = secret_mask(&q->def, omen);
        if ((q->revealed & required) != required)
            return false;
    }
    return true;
}

/* A quest is valid only relative to the quests added before it. */
static bool quest_ok(const zqgm_state *s, unsigned index)
{
    const zqgm_quest *q = &s->quests[index];
    if (!def_ok(&q->def) || find(s, index, q->def.id))
        return false;
    const zqgm_quest *before = find(s, index, q->def.prereq);
    if (q->def.prereq && !before)
        return false;
    bool locked = q->def.prereq && before->status != ZQGM_WON;
    if (q->status < ZQGM_LOCKED || q->status > ZQGM_LOST)
        return false;
    return locked == (q->status == ZQGM_LOCKED) && progress_ok(q, s->omen);
}

static bool state_ok(const zqgm_state *s)
{
    if (!s || s->count > ZQGM_QUESTS || s->omen >= ZQGM_OMEN_COUNT)
        return false;
    for (unsigned i = 0; i < ZQGM_FACTIONS; ++i)
        if (!rep_ok(s->rep[i]))
            return false;
    for (unsigned i = 0; i < s->count; ++i)
        if (!quest_ok(s, i))
            return false;
    return true;
}

bool zqgm_init(zqgm_state *state)
{
    if (!state)
        return false;
    memset(state, 0, sizeof *state);
    return true;
}

bool zqgm_add_quest(zqgm_state *state, const zqgm_quest_def *def)
{
    if (!state_ok(state) || !def || state->count >= ZQGM_QUESTS)
        return false;
    if (!def_ok(def) || find(state, state->count, def->id))
        return false;
    const zqgm_quest *before = find(state, state->count, def->prereq);
    if (def->prereq && !before)
        return false;
    zqgm_quest *q = &state->quests[state->count];
    q->def = *def;
    q->status = def->prereq && before->status != ZQGM_WON ? ZQGM_LOCKED
                                                          : ZQGM_ACTIVE;
    q->stage = 0;
    q->revealed = state->omen ? secret_mask(def, state->omen) : 0;
    ++state->count;
    return true;
}

static uint8_t resolve(const zqgm_quest *q, bool passed)
{
    const zqgm_stage *stage = &q->def.stages[q->stage];
    uint8_t target = passed ? stage->on_success : stage->on_fail;
    while (target < ZQGM_STAGES && q->def.stages[target].omen &&
           !(q->revealed & (1u << target))) {
        if (!passed)
            return ZQGM_LOSS;
        target = q->def.stages[target].on_success;
    }
    return target;
}

static uint8_t effective_dc(uint8_t base, unsigned omen)
{
    int dc = base + (omen == ZQGM_OMEN_ECLIPSE ? 3 : 0) -
             (omen == ZQGM_OMEN_TRINE ? 2 : 0);
    return (uint8_t)(dc < 1 ? 1 : dc);
}

static uint32_t add_sat(uint32_t a, uint32_t b)
{
    return b > UINT32_MAX - a ? UINT32_MAX : a + b;
}

static uint8_t open_dependents(zqgm_state *s, uint16_t id)
{
    uint8_t opened = 0;
    for (unsigned i = 0; i < s->count; ++i) {
        zqgm_quest *q = &s->quests[i];
        if (q->def.prereq == id && q->status == ZQGM_LOCKED) {
            q->status = ZQGM_ACTIVE;
            ++opened;
        }
    }
    return opened;
}

static void finish(zqgm_state *s, zqgm_quest *q, uint8_t target,
                   zqgm_event *out)
{
    bool won = target == ZQGM_WIN;
    int rep = won ? q->def.win_rep : q->def.fail_rep;
    q->status = won ? ZQGM_WON : ZQGM_LOST;
    s->rep[q->def.faction] = clamp_rep((int64_t)s->rep[q->def.faction] + rep);
    if (!won)
        return;
    s->xp = add_sat(s->xp, q->def.xp);
    s->gold = add_sat(s->gold, q->def.gold);
    out->opened = open_dependents(s, q->def.id);
}

bool zqgm_advance_event(zqgm_state *state, uint16_t quest_id, uint8_t roll,
                        zqgm_event *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!state_ok(state) || !quest_id)
        return false;
    const zqgm_quest *found = find(state, state->count, quest_id);
    if (!found || found->status != ZQGM_ACTIVE)
        return false;
    zqgm_quest *q = &state->quests[found - state->quests];
    const zqgm_stage *stage = &q->def.stages[q->stage];
    out->quest_id = quest_id;
    out->from_stage = q->stage;
    out->dc = effective_dc(stage->dc, state->omen);
    out->passed = roll >= out->dc;
    out->to_stage = resolve(q, out->passed);
    if (out->to_stage < ZQGM_STAGES)
        q->stage = out->to_stage;
    else
        finish(state, q, out->to_stage, out);
    out->status = q->status;
    return true;
}

static zqgm_standing standing(int rep)
{
    if (rep <= -500)
        return ZQGM_HOSTILE;
    if (rep <= -100)
        return ZQGM_UNFRIENDLY;
    if (rep < 100)
        return ZQGM_NEUTRAL;
    if (rep < 500)
        return ZQGM_FRIENDLY;
    return rep < 900 ? ZQGM_HONORED : ZQGM_EXALTED;
}

bool zqgm_adjust_rep(zqgm_state *state, uint8_t faction, int32_t delta,
                     zqgm_standing *out)
{
    if (!out)
        return false;
    *out = (zqgm_standing)0;
    if (!state_ok(state) || faction >= ZQGM_FACTIONS)
        return false;
    state->rep[faction] = clamp_rep((int64_t)state->rep[faction] + delta);
    *out = standing(state->rep[faction]);
    return true;
}

bool zqgm_apply_omen(zqgm_state *state, zqgm_omen omen, uint32_t *revealed)
{
    if (!revealed)
        return false;
    *revealed = 0;
    if (!state_ok(state) || (unsigned)omen >= ZQGM_OMEN_COUNT)
        return false;
    state->omen = (uint8_t)omen;
    for (unsigned i = 0; omen && i < state->count; ++i) {
        zqgm_quest *q = &state->quests[i];
        if (q->status > ZQGM_ACTIVE)
            continue;
        unsigned fresh = secret_mask(&q->def, omen) & ~(unsigned)q->revealed;
        q->revealed = (uint8_t)(q->revealed | fresh);
        for (; fresh; fresh &= fresh - 1)
            ++*revealed;
    }
    return true;
}

static uint64_t fnv1a(const uint8_t *data, size_t len)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i)
        hash = (hash ^ data[i]) * UINT64_C(1099511628211);
    return hash;
}

/* One field walk serves both directions: writes when out is set, else reads. */
typedef struct {
    uint8_t *out;
    const uint8_t *in;
    size_t at;
} cursor;

static uint64_t field(cursor *c, uint64_t value, size_t width)
{
    if (!c->out)
        value = 0;
    for (size_t i = 0; i < width; ++i, ++c->at) {
        if (c->out)
            c->out[c->at] = (uint8_t)(value >> (8 * i));
        else
            value |= (uint64_t)c->in[c->at] << (8 * i);
    }
    return value;
}

/* The wire width of a member is its own width; signed members wrap. */
#define IO(c, member) \
    ((member) = (typeof(member))field((c), (uint64_t)(member), sizeof(member)))

static void walk_quest(cursor *c, zqgm_quest *q)
{
    IO(c, q->def.id);
    IO(c, q->def.prereq);
    IO(c, q->def.xp);
    IO(c, q->def.gold);
    IO(c, q->def.faction);
    IO(c, q->def.win_rep);
    IO(c, q->def.fail_rep);
    IO(c, q->status);
    IO(c, q->stage);
    IO(c, q->revealed);
    for (unsigned i = 0; i < ZQGM_STAGES; ++i) {
        IO(c, q->def.stages[i].dc);
        IO(c, q->def.stages[i].on_success);
        IO(c, q->def.stages[i].on_fail);
        IO(c, q->def.stages[i].omen);
    }
}

static void walk_header(cursor *c, zqgm_state *s)
{
    IO(c, s->count);
    IO(c, s->omen);
    IO(c, s->xp);
    IO(c, s->gold);
    for (unsigned i = 0; i < ZQGM_FACTIONS; ++i)
        IO(c, s->rep[i]);
}

bool zqgm_encode(const zqgm_state *state, uint8_t *out, size_t cap,
                 size_t *len)
{
    if (len)
        *len = 0;
    if (out)
        memset(out, 0, cap);
    if (!out || !len || cap < ZQGM_WIRE_SIZE || !state_ok(state))
        return false;
    zqgm_state copy = *state;
    cursor c = {.out = out};
    field(&c, MAGIC, 4);
    field(&c, VERSION, 2);
    walk_header(&c, &copy);
    for (unsigned i = 0; i < copy.count; ++i)
        walk_quest(&c, &copy.quests[i]);
    c.at = BODY; /* unused slots stay zero */
    field(&c, fnv1a(out, BODY), 8);
    *len = ZQGM_WIRE_SIZE;
    return true;
}

static bool parse(const uint8_t *wire, zqgm_state *s)
{
    cursor c = {.in = wire, .at = BODY};
    if (field(&c, 0, 8) != fnv1a(wire, BODY))
        return false;
    c.at = 0;
    if (field(&c, 0, 4) != MAGIC || field(&c, 0, 2) != VERSION)
        return false;
    walk_header(&c, s);
    if (s->count > ZQGM_QUESTS)
        return false;
    for (unsigned i = 0; i < s->count; ++i)
        walk_quest(&c, &s->quests[i]);
    for (; c.at < BODY; ++c.at)
        if (wire[c.at]) /* unused slots are canonically zero */
            return false;
    return state_ok(s);
}

bool zqgm_decode(const uint8_t *wire, size_t len, zqgm_state *state)
{
    if (!zqgm_init(state))
        return false;
    if (wire && len == ZQGM_WIRE_SIZE && parse(wire, state))
        return true;
    memset(state, 0, sizeof *state);
    return false;
}

bool zqgm_digest(const zqgm_state *state, uint64_t *out)
{
    uint8_t wire[ZQGM_WIRE_SIZE];
    size_t len;
    if (!out)
        return false;
    *out = 0;
    if (!zqgm_encode(state, wire, sizeof wire, &len))
        return false;
    cursor c = {.in = wire, .at = BODY};
    *out = field(&c, 0, 8); /* encode already hashed the canonical body */
    return true;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zduel/zduel.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x)                                                  \
    do {                                                          \
        if (!(x)) {                                               \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);  \
            return false;                                         \
        }                                                         \
    } while (0)

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(int64_t v)
{
    digest = (digest ^ (uint64_t)v) * UINT64_C(1099511628211);
}

static bool tick(zduel_match *m, uint32_t a, uint32_t b, zduel_events *ev)
{
    zduel_input in[2] = {{.move = a}, {.move = b}};
    return zduel_step(m, in, ev);
}

static bool test_frames(void)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    m.fighter[1].pos[2] = 5.0f; /* out of reach: a clean whiff */
    for (uint32_t t = 1; t <= 14; ++t) {
        CHECK(tick(&m, t == 1 ? ZDUEL_JAB : ZDUEL_IDLE, ZDUEL_IDLE, &ev));
        zduel_phase want = t <= 4 ? ZDUEL_PHASE_STARTUP
            : t <= 7 ? ZDUEL_PHASE_ACTIVE : ZDUEL_PHASE_RECOVERY;
        CHECK(m.fighter[0].move_kind == ZDUEL_JAB);
        CHECK(zduel_fighter_phase(&m.fighter[0]) == want);
        CHECK(ev.flags[1] == 0);
    }
    CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
    CHECK(m.fighter[0].move_kind == ZDUEL_IDLE);
    CHECK(m.fighter[1].hp == ZDUEL_MAX);
    return true;
}

/* Attack with a diagonal slash; defender raises guard at tick `from`. */
static bool exchange(zduel_match *m, uint32_t from, uint32_t *flags)
{
    zduel_events ev;
    CHECK(zduel_init(m));
    *flags = 0;
    for (uint32_t t = 1; t <= 20 && *flags == 0; ++t) {
        CHECK(tick(m, t == 1 ? ZDUEL_SWORD_DIAG_SLASH : ZDUEL_IDLE,
                   t >= from ? ZDUEL_GUARD : ZDUEL_IDLE, &ev));
        *flags = ev.flags[1];
    }
    return true;
}

static bool test_parry_and_block(void)
{
    zduel_match m;
    zduel_events ev;
    uint32_t flags;
    CHECK(exchange(&m, 8, &flags));
    CHECK(flags == ZDUEL_EV_PARRIED);
    CHECK(m.fighter[1].hp == ZDUEL_MAX);
    CHECK(m.fighter[0].move_kind == ZDUEL_STAGGERED);
    CHECK(m.fighter[0].posture >= 50);
    CHECK(m.fighter[0].hitstop_ticks >= 4 && m.fighter[0].hitstop_ticks <= 6);
    /* The opening is real: a counter lands on the staggered attacker. */
    uint32_t got = 0;
    for (uint32_t t = 0; t < 30; ++t) {
        CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_SWORD_THRUST, &ev));
        got |= ev.flags[0];
    }
    CHECK((got & ZDUEL_EV_HIT) != 0);
    CHECK(exchange(&m, 1, &flags)); /* held too long: only a block */
    CHECK(flags == ZDUEL_EV_BLOCKED);
    CHECK(m.fighter[1].hp == ZDUEL_MAX - 3);
    CHECK(m.fighter[0].move_kind == ZDUEL_SWORD_DIAG_SLASH);
    return true;
}

static bool test_hitstop_freezes(void)
{
    zduel_match m;
    zduel_events ev;
    uint32_t flags;
    CHECK(exchange(&m, 99, &flags));
    CHECK(flags == ZDUEL_EV_HIT);
    CHECK(m.fighter[0].hitstop_ticks == 5);
    uint32_t held = m.fighter[0].move_tick;
    for (unsigned i = 0; i < 5; ++i) {
        CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
        CHECK(m.fighter[0].move_tick == held);
    }
    CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
    CHECK(m.fighter[0].move_tick == held + 1);
    return true;
}

static bool test_combo_ko(void)
{
    static const uint32_t chain[3] = {ZDUEL_SWORD_DIAG_SLASH,
        ZDUEL_ROUNDHOUSE_KICK, ZDUEL_SWORD_OVERHEAD_CLEAVE};
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    unsigned landed = 0;
    for (unsigned t = 0; t < 200 && landed < 3; ++t) {
        CHECK(tick(&m, chain[landed], ZDUEL_IDLE, &ev));
        if (ev.flags[1] & ZDUEL_EV_HIT) {
            ++landed;
            CHECK(m.fighter[0].combo_step == landed);
            CHECK(((ev.flags[1] & ZDUEL_EV_KO) != 0) == (landed == 3));
        }
    }
    CHECK(landed == 3);
    CHECK(m.fighter[1].hp == 0 && m.fighter[1].move_kind == ZDUEL_KO);
    return true;
}

static bool test_trade(void)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    m.fighter[1].pos[2] = 0.2f; /* inside jab reach */
    for (unsigned t = 1; t <= 5; ++t)
        CHECK(tick(&m, t == 1 ? ZDUEL_JAB : ZDUEL_IDLE,
                   t == 1 ? ZDUEL_JAB : ZDUEL_IDLE, &ev));
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(ev.flags[i] == ZDUEL_EV_HIT);
        CHECK(m.fighter[i].hp == ZDUEL_MAX - 12);
        CHECK(m.fighter[i].move_kind == ZDUEL_STAGGERED);
    }
    return true;
}

static bool test_exhausted_cancel(void)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    m.fighter[1].pos[2] = 0.2f;
    m.fighter[0].stamina = 8; /* exactly one jab, nothing left to cancel into */
    CHECK(tick(&m, ZDUEL_JAB, ZDUEL_IDLE, &ev));
    while (!m.fighter[0].has_hit && m.tick < 10)
        CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
    CHECK(m.fighter[0].has_hit && m.fighter[0].stamina == 0);
    while (m.fighter[0].move_tick < 14 && m.tick < 40) {
        CHECK(tick(&m, ZDUEL_SWORD_DIAG_SLASH, ZDUEL_IDLE, &ev));
        CHECK(m.fighter[0].move_kind == ZDUEL_JAB);
    }
    CHECK(zduel_fighter_phase(&m.fighter[0]) == ZDUEL_PHASE_RECOVERY);
    return true;
}

static bool test_dodge_evades(void)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    for (unsigned t = 1; t <= 30; ++t) {
        CHECK(tick(&m, t == 1 ? ZDUEL_SWORD_DIAG_SLASH : ZDUEL_IDLE,
                   t == 8 ? ZDUEL_DODGE_STEP : ZDUEL_IDLE, &ev));
        CHECK(ev.flags[1] == 0);
    }
    CHECK(m.fighter[1].hp == ZDUEL_MAX && m.fighter[1].pos[2] > 1.5f);
    return true;
}

static bool plane_of(uint32_t move, zduel_plane *plane)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    m.fighter[1].pos[2] = 5.0f;
    CHECK(tick(&m, move, ZDUEL_IDLE, &ev));
    CHECK(!zduel_blade_plane(&m, 0, plane)); /* startup: no cut yet */
    while (zduel_fighter_phase(&m.fighter[0]) == ZDUEL_PHASE_STARTUP)
        CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
    CHECK(zduel_blade_plane(&m, 0, plane));
    float len = 0.0f;
    for (unsigned i = 0; i < 3; ++i) {
        len += plane->normal[i] * plane->normal[i];
        mix(lroundf(plane->normal[i] * 1000.0f));
        mix(lroundf(plane->point[i] * 1000.0f));
    }
    CHECK(fabsf(len - 1.0f) < 1e-5f);
    return true;
}

static bool test_blade_planes(void)
{
    zduel_plane diag, over;
    CHECK(plane_of(ZDUEL_SWORD_DIAG_SLASH, &diag));
    CHECK(plane_of(ZDUEL_SWORD_OVERHEAD_CLEAVE, &over));
    float dot = 0.0f;
    for (unsigned i = 0; i < 3; ++i)
        dot += diag.normal[i] * over.normal[i];
    CHECK(fabsf(dot) < 0.8f);               /* clearly different cuts */
    CHECK(fabsf(diag.normal[1]) > 0.7f);    /* tilted */
    CHECK(fabsf(over.normal[1]) < 1e-5f);   /* vertical */
    return true;
}

typedef struct bout {
    uint32_t ticks, parries;
    int32_t hp[2];
} bout;

static bool spar(uint32_t a, uint32_t b, bout *out)
{
    zduel_match m;
    zduel_events ev;
    *out = (bout){0};
    CHECK(zduel_init(&m));
    while (m.tick < 20000 && m.fighter[0].hp > 0 && m.fighter[1].hp > 0) {
        zduel_input in[2];
        CHECK(zduel_ai_decide(&m, 0, a, &in[0]));
        CHECK(zduel_ai_decide(&m, 1, b, &in[1]));
        CHECK(zduel_step(&m, in, &ev));
        out->parries += (ev.flags[1] & ZDUEL_EV_PARRIED) != 0;
        mix(m.fighter[0].hp * 1000 + m.fighter[1].hp);
        mix(m.fighter[0].move_kind * 16 + m.fighter[1].move_kind);
    }
    out->ticks = m.tick;
    out->hp[0] = m.fighter[0].hp;
    out->hp[1] = m.fighter[1].hp;
    return true;
}

static bool test_ai(void)
{
    bout first, again, master;
    CHECK(spar(1, 1, &first));
    CHECK(spar(1, 1, &again));
    CHECK(memcmp(&first, &again, sizeof first) == 0);
    CHECK(first.hp[0] == 0 || first.hp[1] == 0);
    CHECK(spar(0, 2, &master));
    CHECK(master.hp[0] == 0 && master.hp[1] > 0);
    CHECK(master.parries > 0);
    return true;
}

static bool zeroed(const void *p, size_t n)
{
    const unsigned char *b = p;
    while (n > 0)
        if (b[--n] != 0)
            return false;
    return true;
}

static bool test_fail_closed(void)
{
    zduel_match m, keep;
    zduel_events ev;
    zduel_plane plane;
    zduel_input out, in[2] = {{.move = ZDUEL_IDLE}, {.move = ZDUEL_IDLE}};
    CHECK(!zduel_init(nullptr));
    CHECK(zduel_init(&m));
    keep = m;
    in[0].dir[0] = NAN;
    CHECK(!zduel_step(&m, in, &ev) && zeroed(&ev, sizeof ev));
    in[0] = (zduel_input){.move = ZDUEL_KO};
    CHECK(!zduel_step(&m, in, &ev));
    in[0] = (zduel_input){.move = 99u};
    CHECK(!zduel_step(&m, in, &ev));
    CHECK(!zduel_step(&m, nullptr, &ev) && !zduel_step(&m, in, nullptr));
    CHECK(memcmp(&m, &keep, sizeof m) == 0);
    memset(&out, 0xff, sizeof out);
    CHECK(!zduel_ai_decide(&m, 0, 3, &out) && zeroed(&out, sizeof out));
    CHECK(!zduel_ai_decide(&m, 2, 0, &out));
    m.fighter[1].pos[0] = INFINITY;
    in[0] = (zduel_input){0};
    memset(&plane, 0xff, sizeof plane);
    CHECK(!zduel_step(&m, in, &ev));
    CHECK(!zduel_blade_plane(&m, 0, &plane) && zeroed(&plane, sizeof plane));
    CHECK(!zduel_ai_decide(&m, 0, 1, &out));
    return true;
}

static bool mixed_trade(unsigned jab)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    m.fighter[1].pos[2] = 0.2f;
    zduel_fighter *a = &m.fighter[jab], *b = &m.fighter[1 - jab];
    a->move_kind = ZDUEL_JAB;
    a->move_tick = 4;
    a->combo_step = 1;
    b->move_kind = ZDUEL_SWORD_OVERHEAD_CLEAVE;
    b->move_tick = 16;
    b->combo_step = 2;
    a->combo_ticks = b->combo_ticks = 10;
    CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
    CHECK(a->hp == 40 && b->hp == 85);
    for (unsigned i = 0; i < 2; ++i) {
        CHECK(ev.flags[i] == ZDUEL_EV_HIT);
        CHECK(m.fighter[i].hitstop_ticks == 6);
        CHECK(!m.fighter[i].combo_step && !m.fighter[i].has_hit);
    }
    return true;
}

static bool test_guard_timing(void)
{
    zduel_match m;
    zduel_events ev;
    uint32_t flags;
    CHECK(exchange(&m, 5, &flags));
    CHECK(flags == ZDUEL_EV_PARRIED);
    CHECK(exchange(&m, 4, &flags));
    CHECK(flags == ZDUEL_EV_BLOCKED);
    CHECK(zduel_init(&m));
    for (unsigned i = 1; i <= 12; ++i)
        CHECK(tick(&m, i == 1 ? ZDUEL_SWORD_DIAG_SLASH : ZDUEL_IDLE,
                   i == 11 ? ZDUEL_IDLE : ZDUEL_GUARD, &ev));
    CHECK(ev.flags[1] == ZDUEL_EV_BLOCKED);
    m.fighter[1].guard_ticks = UINT32_MAX;
    CHECK(tick(&m, ZDUEL_IDLE, ZDUEL_GUARD, &ev));
    CHECK(m.fighter[1].guard_ticks > ZDUEL_PARRY_TICKS);
    return true;
}

static bool test_resume(void)
{
    zduel_match m;
    zduel_events ev;
    CHECK(zduel_init(&m));
    m.fighter[0].move_kind = ZDUEL_JAB;
    m.fighter[0].move_tick = 14;
    m.fighter[0].hitstop_ticks = UINT32_MAX;
    m.fighter[1].pos[2] = -0.7f;
    zduel_match expected = m;
    memset(&ev, 0xff, sizeof ev);
    CHECK(!tick(&m, ZDUEL_IDLE, ZDUEL_IDLE, &ev));
    CHECK(zeroed(&ev, sizeof ev) && memcmp(&m, &expected, sizeof m) == 0);
    m.fighter[0].hitstop_ticks = 1;
    expected.tick++;
    expected.fighter[0].hitstop_ticks = 0;
    CHECK(tick(&m, ZDUEL_GUARD, ZDUEL_JAB, &ev));
    CHECK(memcmp(&m, &expected, sizeof m) == 0);
    CHECK(tick(&m, ZDUEL_JAB, ZDUEL_IDLE, &ev));
    CHECK(m.fighter[0].move_kind == ZDUEL_JAB && m.fighter[0].move_tick == 1);
    return true;
}

static bool test_facing(void)
{
    zduel_match m;
    zduel_plane p;
    CHECK(zduel_init(&m));
    m.fighter[0].move_kind = ZDUEL_SWORD_OVERHEAD_CLEAVE;
    m.fighter[0].move_tick = 17;
    m.fighter[0].facing_yaw = 1.57079633f;
    CHECK(zduel_blade_plane(&m, 0, &p));
    CHECK(fabsf(p.normal[2] + 1.0f) < 1e-5f);
    CHECK(fabsf(p.point[0] - 1.2f) < 1e-5f);
    const float bad[] = {NAN, INFINITY, -INFINITY, 4.0f};
    for (unsigned i = 0; i < 4; ++i) {
        m.fighter[0].facing_yaw = bad[i];
        memset(&p, 0xff, sizeof p);
        CHECK(!zduel_blade_plane(&m, 0, &p));
        CHECK(zeroed(&p, sizeof p));
    }
    return true;
}

static bool test_tiny_heading(void)
{
    zduel_match m;
    zduel_events ev;
    zduel_input in[2] = {{ZDUEL_WALK, {FLT_TRUE_MIN, FLT_TRUE_MIN}}, {0}};
    CHECK(zduel_init(&m));
    CHECK(zduel_step(&m, in, &ev));
    CHECK(fabsf(m.fighter[0].pos[0] - 0.06f / sqrtf(2.0f)) < 1e-6f);
    return true;
}

static bool test_boundaries(void)
{
    return mixed_trade(0) && mixed_trade(1) && test_guard_timing()
        && test_resume() && test_facing() && test_tiny_heading();
}

int main(void)
{
    bool ok = test_frames() && test_parry_and_block() && test_hitstop_freezes()
        && test_combo_ko() && test_trade() && test_exhausted_cancel()
        && test_dodge_evades() && test_blade_planes()
        && test_ai() && test_fail_closed();
    if (!ok || !test_boundaries())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

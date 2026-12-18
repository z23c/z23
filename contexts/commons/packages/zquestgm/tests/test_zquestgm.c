/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zquestgm/zquestgm.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(x)                                                    \
    do {                                                            \
        if (!(x)) {                                                 \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);    \
            return false;                                           \
        }                                                           \
    } while (0)

static bool zeroed(const void *data, size_t size)
{
    const unsigned char *p = data;
    for (size_t i = 0; i < size; ++i)
        if (p[i])
            return false;
    return true;
}

/* Quest 1: stage 0 branches to 1 (pass) or 3 (fail). Stage 2 is secret
 * behind the solstice and sits on the success path out of stage 1. */
static const zqgm_quest_def harbor = {
    .id = 1, .xp = 100, .gold = 40, .faction = 2,
    .win_rep = 150, .fail_rep = -120,
    .stages = {{10, 1, 3, 0}, {12, 2, 1, 0},
               {15, ZQGM_WIN, ZQGM_WIN, ZQGM_OMEN_SOLSTICE},
               {8, ZQGM_WIN, ZQGM_LOSS, 0}},
};

static const zqgm_quest_def tower = {
    .id = 2, .prereq = 1, .xp = 500, .gold = 9, .faction = 5,
    .win_rep = 1000, .fail_rep = -1000,
    .stages = {{14, ZQGM_WIN, ZQGM_LOSS, 0}, {1, ZQGM_WIN, 0, 0},
               {1, ZQGM_WIN, 0, 0}, {1, ZQGM_WIN, 0, 0}},
};

static bool campaign(zqgm_state *s)
{
    CHECK(zqgm_init(s));
    CHECK(zqgm_add_quest(s, &harbor));
    CHECK(zqgm_add_quest(s, &tower));
    CHECK(s->quests[0].status == ZQGM_ACTIVE);
    CHECK(s->quests[1].status == ZQGM_LOCKED);
    return true;
}

/* Played after the solstice has revealed quest 1's secret stage. */
static bool branch_to_victory(zqgm_state *s)
{
    zqgm_event e;
    CHECK(zqgm_advance_event(s, 1, 10, &e));
    CHECK(e.passed && e.dc == 10 && e.from_stage == 0 && e.to_stage == 1);
    CHECK(zqgm_advance_event(s, 1, 11, &e));
    CHECK(!e.passed && e.to_stage == 1 && e.status == ZQGM_ACTIVE);
    CHECK(zqgm_advance_event(s, 1, 12, &e));
    CHECK(e.to_stage == 2);
    CHECK(zqgm_advance_event(s, 1, 1, &e));
    CHECK(e.status == ZQGM_WON && e.opened == 1);
    CHECK(s->xp == 100 && s->gold == 40 && s->rep[2] == 150);
    CHECK(s->quests[1].status == ZQGM_ACTIVE);
    CHECK(!zqgm_advance_event(s, 1, 40, &e) && zeroed(&e, sizeof e));
    CHECK(zqgm_advance_event(s, 2, 40, &e) && e.status == ZQGM_WON);
    CHECK(s->xp == 600 && s->gold == 49 && s->rep[5] == ZQGM_REP_LIMIT);
    return true;
}

static bool secret_arc(void)
{
    zqgm_state s;
    zqgm_event e;
    uint32_t revealed;
    CHECK(campaign(&s));
    CHECK(!zqgm_advance_event(&s, 2, 40, &e) && zeroed(&e, sizeof e));
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_SOLSTICE, &revealed));
    CHECK(revealed == 1 && s.quests[0].revealed == 4);
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_SOLSTICE, &revealed) && !revealed);
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_NONE, &revealed) && !revealed);
    return branch_to_victory(&s);
}

static bool omen_difficulty_and_failure(void)
{
    zqgm_state s;
    zqgm_event e;
    uint32_t revealed;
    CHECK(campaign(&s));
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_ECLIPSE, &revealed) && !revealed);
    CHECK(zqgm_advance_event(&s, 1, 12, &e));
    CHECK(!e.passed && e.dc == 13 && e.to_stage == 3);
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_TRINE, &revealed));
    CHECK(zqgm_advance_event(&s, 1, 5, &e));
    CHECK(e.dc == 6 && !e.passed && e.status == ZQGM_LOST && !e.opened);
    CHECK(!s.xp && !s.gold && s.rep[2] == -120);
    CHECK(s.quests[1].status == ZQGM_LOCKED);
    return true;
}

static bool hidden_stage_skipped(void)
{
    zqgm_state s;
    zqgm_event e;
    CHECK(campaign(&s));
    CHECK(zqgm_advance_event(&s, 1, 20, &e) && e.to_stage == 1);
    CHECK(zqgm_advance_event(&s, 1, 20, &e));
    CHECK(e.to_stage == ZQGM_WIN && e.status == ZQGM_WON);
    return true;
}

static bool secret_failure(void)
{
    zqgm_state s;
    zqgm_event e;
    zqgm_quest_def d = harbor;
    d.stages[0].on_fail = 2;
    CHECK(zqgm_init(&s));
    CHECK(zqgm_add_quest(&s, &d));
    CHECK(zqgm_add_quest(&s, &tower));
    CHECK(zqgm_advance_event(&s, 1, 9, &e));
    CHECK(!e.passed && e.to_stage == ZQGM_LOSS && e.status == ZQGM_LOST);
    CHECK(!s.xp && !s.gold && s.rep[2] == d.fail_rep);
    CHECK(!e.opened && s.quests[1].status == ZQGM_LOCKED);
    return true;
}

static bool secret_omens(void)
{
    zqgm_state s;
    zqgm_event e;
    uint32_t n;
    zqgm_quest_def d = harbor;
    d.stages[0].on_fail = 1;
    d.stages[1].omen = ZQGM_OMEN_ECLIPSE;
    d.stages[2].omen = ZQGM_OMEN_TRINE;
    CHECK(zqgm_init(&s));
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_ECLIPSE, &n) && !n);
    CHECK(zqgm_add_quest(&s, &d) && s.quests[0].revealed == 2);
    CHECK(zqgm_advance_event(&s, 1, 12, &e));
    CHECK(!e.passed && e.to_stage == 1);
    CHECK(zqgm_apply_omen(&s, ZQGM_OMEN_TRINE, &n) && n == 1);
    CHECK(s.quests[0].revealed == 6);
    CHECK(zqgm_advance_event(&s, 1, 10, &e) && e.to_stage == 2);
    CHECK(zqgm_advance_event(&s, 1, 13, &e) && e.passed && e.dc == 13);
    return true;
}

static bool standing_clamps(void)
{
    zqgm_state s;
    zqgm_standing st;
    CHECK(zqgm_init(&s));
    CHECK(zqgm_adjust_rep(&s, 0, INT32_MAX, &st));
    CHECK(st == ZQGM_EXALTED && s.rep[0] == 1000);
    CHECK(zqgm_adjust_rep(&s, 0, INT32_MIN, &st));
    CHECK(st == ZQGM_HOSTILE && s.rep[0] == -1000);
    CHECK(zqgm_adjust_rep(&s, 1, -100, &st) && st == ZQGM_UNFRIENDLY);
    CHECK(zqgm_adjust_rep(&s, 1, 1, &st) && st == ZQGM_NEUTRAL);
    CHECK(zqgm_adjust_rep(&s, 1, 199, &st) && st == ZQGM_FRIENDLY);
    CHECK(zqgm_adjust_rep(&s, 1, 400, &st) && st == ZQGM_HONORED);
    CHECK(zqgm_adjust_rep(&s, 1, 399, &st) && st == ZQGM_HONORED);
    CHECK(zqgm_adjust_rep(&s, 1, 1, &st) && st == ZQGM_EXALTED);
    CHECK(zqgm_adjust_rep(&s, 2, -500, &st) && st == ZQGM_HOSTILE);
    CHECK(zqgm_adjust_rep(&s, 2, 1, &st) && st == ZQGM_UNFRIENDLY);
    st = ZQGM_EXALTED;
    CHECK(!zqgm_adjust_rep(&s, ZQGM_FACTIONS, 1, &st) && !st);
    return true;
}

static bool rejects(void)
{
    zqgm_state s, before;
    zqgm_event e;
    uint32_t revealed = 7;
    CHECK(campaign(&s));
    memcpy(&before, &s, sizeof s);
    zqgm_quest_def bad = harbor;
    CHECK(!zqgm_add_quest(&s, &bad)); /* duplicate id */
    bad.id = 9;
    bad.prereq = 77;
    CHECK(!zqgm_add_quest(&s, &bad));
    bad.prereq = 9;
    CHECK(!zqgm_add_quest(&s, &bad));
    bad.prereq = 0;
    bad.stages[2].on_success = 2; /* secret stage must point forward */
    CHECK(!zqgm_add_quest(&s, &bad));
    memset(&e, 0xff, sizeof e);
    CHECK(!zqgm_advance_event(&s, 99, 20, &e) && zeroed(&e, sizeof e));
    CHECK(!zqgm_advance_event(&s, 0, 20, &e));
    CHECK(!zqgm_apply_omen(&s, ZQGM_OMEN_COUNT, &revealed) && !revealed);
    CHECK(!memcmp(&before, &s, sizeof s));
    for (uint16_t id = 3; id <= ZQGM_QUESTS; ++id) {
        zqgm_quest_def more = harbor;
        more.id = id;
        CHECK(zqgm_add_quest(&s, &more));
    }
    bad = harbor;
    bad.id = 100;
    CHECK(!zqgm_add_quest(&s, &bad) && s.count == ZQGM_QUESTS);
    return true;
}

static uint64_t reseal(uint8_t *wire)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < ZQGM_WIRE_SIZE - 8; ++i)
        h = (h ^ wire[i]) * UINT64_C(1099511628211);
    for (unsigned i = 0; i < 8; ++i)
        wire[ZQGM_WIRE_SIZE - 8 + i] = (uint8_t)(h >> (8 * i));
    return h;
}

static bool refused(const uint8_t *wire, size_t len)
{
    zqgm_state s;
    memset(&s, 0xff, sizeof s);
    return !zqgm_decode(wire, len, &s) && zeroed(&s, sizeof s);
}

static bool wire_round_trip(uint64_t *digest)
{
    zqgm_state s, copy;
    zqgm_event e;
    uint8_t a[ZQGM_WIRE_SIZE], b[ZQGM_WIRE_SIZE];
    size_t len;
    uint64_t other;
    CHECK(campaign(&s));
    CHECK(zqgm_advance_event(&s, 1, 1, &e));
    CHECK(zqgm_encode(&s, a, sizeof a, &len) && len == ZQGM_WIRE_SIZE);
    CHECK(zqgm_decode(a, len, &copy));
    CHECK(zqgm_encode(&copy, b, sizeof b, &len) && !memcmp(a, b, len));
    CHECK(zqgm_digest(&s, digest) && zqgm_digest(&copy, &other));
    CHECK(*digest == other);
    CHECK(*digest == reseal(b) && (*digest >> 32) != 0);
    for (size_t i = 0; i < len; ++i) {
        b[i] ^= 1;
        CHECK(refused(b, len));
        b[i] ^= 1;
    }
    CHECK(refused(a, len - 1) && refused(NULL, len));
    b[ZQGM_WIRE_SIZE - 9] = 1; /* dirty unused slot, valid checksum */
    reseal(b);
    CHECK(refused(b, len));
    memcpy(b, a, len);
    b[6] = ZQGM_QUESTS + 1; /* oversized count, valid checksum */
    reseal(b);
    CHECK(refused(b, len));
    memset(b, 0xff, sizeof b);
    CHECK(!zqgm_encode(&s, b, sizeof b - 1, &len) && !len);
    CHECK(zeroed(b, sizeof b - 1));
    s.count = ZQGM_QUESTS + 1;
    other = 5;
    CHECK(!zqgm_digest(&s, &other) && !other);
    return true;
}

/* Well-formed, correctly sealed wire that describes an impossible campaign. */
static bool wire_semantics(void)
{
    zqgm_state s;
    zqgm_event e;
    uint8_t w[ZQGM_WIRE_SIZE];
    size_t len;
    uint64_t fresh, played;
    CHECK(campaign(&s));
    CHECK(zqgm_encode(&s, w, sizeof w, &len));
    CHECK(zqgm_digest(&s, &fresh));
    CHECK(zqgm_advance_event(&s, 1, 20, &e));
    CHECK(zqgm_digest(&s, &played) && played != fresh);
    w[32 + 36 + 18] = 1; /* locked quest cannot have advanced */
    reseal(w);
    CHECK(refused(w, len));
    w[32 + 36 + 18] = 0;
    w[7] = ZQGM_OMEN_SOLSTICE; /* missing required reveal */
    reseal(w);
    CHECK(refused(w, len));
    w[7] = ZQGM_OMEN_NONE;
    /* quest 1: header 32 bytes, then stage at +18 */
    w[32 + 18] = 2;
    reseal(w);
    CHECK(refused(w, len));
    w[32 + 18] = 1;
    reseal(w);
    CHECK(zqgm_decode(w, len, &s) && s.quests[0].stage == 1);
    w[32 + 17] = 9; /* no such status */
    reseal(w);
    CHECK(refused(w, len));
    return true;
}

int main(void)
{
    uint64_t digest = 0;
    if (!secret_failure() || !secret_omens() ||
        !secret_arc() || !omen_difficulty_and_failure() ||
        !hidden_stage_skipped() || !standing_clamps() || !rejects() ||
        !wire_round_trip(&digest) || !wire_semantics())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpeerratio/zpeerratio.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x)                                                     \
    do {                                                             \
        if (!(x)) {                                                  \
            fprintf(stderr, "check failed at line %d\n", __LINE__);  \
            exit(1);                                                 \
        }                                                            \
    } while (0)

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i, v >>= 8)
        digest = (digest ^ (v & 255u)) * UINT64_C(1099511628211);
}

static const uint8_t *key(unsigned n)
{
    static uint8_t k[8][ZPR_ID_BYTES];
    static unsigned next;
    uint8_t *out = k[next++ % 8u];
    memset(out, 0, ZPR_ID_BYTES);
    out[0] = (uint8_t)n;
    out[31] = (uint8_t)(n >> 8);
    return out;
}

enum { SEEDERS = 4, LEECH = 4, LEECHERS = 2, ATTACKER = 6, SYBIL = 7,
       SYBILS = 16, SWARM = 23 };

static const struct zpr_config cfg = {
    .global_bps_cap = 10000, .peer_bps_cap = 2000, .grace_bytes = 4000,
    .min_ratio_milli = 500, .unchoke_slots = 4};

/* A ledger is about 24 KiB with ZPR_MAX_PEERS entries, so every ledger in
 * this file is static: zpr_init zeroes it on entry and no test frame
 * carries more than a few KiB. */

static enum zpr_slot slot_of(const struct zpr_ledger *l, unsigned n)
{
    enum zpr_slot s;
    CHECK(zpr_peer_slot(l, key(n), &s));
    return s;
}

static void swarm_setup(struct zpr_ledger *l)
{
    CHECK(zpr_init(l, &cfg));
    /* Hostile peers register first so seeders win on merit, not order. */
    for (unsigned n = SYBIL; n < SWARM; ++n)
        CHECK(zpr_add_peer(l, key(n)));
    for (unsigned n = SYBIL; n < SYBIL + 8; ++n)
        CHECK(zpr_record_upload(l, key(n), 1)); /* free "infinite" ratio */
    for (unsigned n = LEECH; n < LEECH + LEECHERS; ++n)
        CHECK(zpr_record_download(l, key(n), cfg.grace_bytes + 1));
    CHECK(zpr_record_upload(l, key(ATTACKER), 1000000));
    for (unsigned n = 0; n < SEEDERS; ++n)
        CHECK(zpr_record_upload(l, key(n), 100000));
}

/* One round: hostile peers flood first, seeders ask last. */
static void swarm_round(struct zpr_ledger *l, uint64_t got[SWARM])
{
    struct zpr_round r;
    for (unsigned n = 0; n < SEEDERS; ++n)
        CHECK(zpr_record_upload(l, key(n), 3000 + n));
    CHECK(zpr_record_fault(l, key(ATTACKER)));
    CHECK(zpr_schedule_round(l, &r));
    CHECK(r.reciprocal == SEEDERS && r.optimistic <= 1);
    uint64_t total = 0;
    unsigned optimistic = 0;
    for (unsigned k = 0; k < SWARM; ++k) {
        unsigned n = SWARM - 1 - k;
        for (unsigned flood = 0; flood < 3; ++flood) {
            uint64_t g = 99;
            bool ok = zpr_admit_request(l, key(n), UINT64_MAX, &g);
            CHECK(ok == (g != 0));
            got[n] += g;
            total += g;
        }
        if (slot_of(l, n) == ZPR_SLOT_OPTIMISTIC) {
            CHECK(n >= SYBIL);
            ++optimistic;
        }
        mix((uint64_t)slot_of(l, n));
        mix(got[n]);
    }
    CHECK(optimistic == r.optimistic);
    CHECK(total <= cfg.global_bps_cap);
    mix(total);
}

static void swarm(void)
{
    static struct zpr_ledger l;
    uint64_t got[SWARM] = {0};
    swarm_setup(&l);
    for (unsigned round = 1; round <= 48; ++round) {
        uint64_t before[SEEDERS];
        memcpy(before, got, sizeof(before));
        swarm_round(&l, got);
        for (unsigned n = 0; n < SEEDERS; ++n) {
            uint32_t ratio;
            CHECK(slot_of(&l, n) == ZPR_SLOT_RECIPROCAL);
            CHECK(got[n] - before[n] == 2000);
            CHECK(zpr_peer_ratio_milli(&l, key(n), &ratio) && ratio >= 1500);
        }
        for (unsigned n = LEECH; n <= ATTACKER; ++n)
            CHECK(slot_of(&l, n) == ZPR_SLOT_CHOKED && got[n] == 0);
        /* Fair rotation: every newcomer is probed once in 16 rounds. */
        if (round == SYBILS)
            for (unsigned n = SYBIL; n < SWARM; ++n)
                CHECK(got[n] == 2000);
    }
    for (unsigned n = SYBIL; n < SWARM; ++n) {
        CHECK(got[n] == cfg.grace_bytes); /* grace, never more */
        CHECK(slot_of(&l, n) == ZPR_SLOT_CHOKED);
    }
}

static uint32_t ratio_after(uint64_t up, uint64_t down)
{
    static struct zpr_ledger l;
    uint32_t ratio = 7;
    CHECK(zpr_init(&l, &cfg));
    CHECK(zpr_add_peer(&l, key(1)));
    if (up)
        CHECK(zpr_record_upload(&l, key(1), up));
    if (down)
        CHECK(zpr_record_download(&l, key(1), down));
    CHECK(zpr_peer_ratio_milli(&l, key(1), &ratio));
    mix(ratio);
    return ratio;
}

static void ratios(void)
{
    CHECK(ratio_after(0, 0) == 0);
    CHECK(ratio_after(5, 0) == UINT32_MAX);
    CHECK(ratio_after(3, 2) == 1500);
    CHECK(ratio_after(2, 3) == 666);
    CHECK(ratio_after(UINT64_MAX, UINT64_MAX) == 1000);
    CHECK(ratio_after(UINT64_MAX - 1, UINT64_MAX) == 999);
    CHECK(ratio_after(UINT64_MAX, 1) == UINT32_MAX);
    CHECK(ratio_after(UINT64_MAX / 2, UINT64_MAX) == 499);
    CHECK(ratio_after(4294967, 1) == 4294967000u);
    CHECK(ratio_after(4294968, 1) == UINT32_MAX);
}

static void cooldown(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    uint64_t g;
    uint32_t ratio;
    CHECK(zpr_init(&l, &cfg));
    CHECK(zpr_record_upload(&l, key(1), 3000));
    CHECK(zpr_record_download(&l, key(1), 1000));
    CHECK(zpr_schedule_round(&l, &r) && r.reciprocal == 1);
    CHECK(zpr_record_fault(&l, key(1)));
    CHECK(!zpr_admit_request(&l, key(1), 10, &g) && g == 0);
    CHECK(zpr_peer_ratio_milli(&l, key(1), &ratio) && ratio == 1500);
    CHECK(zpr_schedule_round(&l, &r) && r.reciprocal == 0);
    CHECK(zpr_schedule_round(&l, &r) && r.reciprocal == 1);
    CHECK(zpr_record_fault(&l, key(1)));
    for (unsigned i = 0; i < 3; ++i)
        CHECK(zpr_schedule_round(&l, &r) && r.reciprocal == 0);
    CHECK(zpr_schedule_round(&l, &r) && r.reciprocal == 1);
    CHECK(r.optimistic == 0);
}

static void rejected_ledger(void)
{
    static struct zpr_ledger l;
    struct zpr_round r = {9, 9};
    struct zpr_config bad = cfg;
    uint64_t g = 9;
    uint32_t ratio = 9;
    bad.global_bps_cap = 0;
    CHECK(!zpr_init(&l, &bad) && !l.cfg.peer_bps_cap);
    CHECK(!zpr_add_peer(&l, key(1)));
    CHECK(!zpr_schedule_round(&l, &r) && !r.reciprocal && !r.optimistic);
    CHECK(!zpr_init(&l, NULL) && !zpr_init(NULL, &cfg));
    bad = cfg;
    bad.unchoke_slots = ZPR_MAX_PEERS + 1;
    CHECK(!zpr_init(&l, &bad));
    CHECK(zpr_init(&l, &cfg));
    CHECK(!zpr_add_peer(&l, NULL) && !zpr_record_fault(NULL, key(1)));
    CHECK(!zpr_record_upload(&l, key(1), 0) && l.peer_count == 0);
    CHECK(zpr_record_upload(&l, key(1), UINT64_MAX));
    CHECK(!zpr_record_upload(&l, key(1), 1));
    CHECK(l.peers[0].uploaded == UINT64_MAX);
    CHECK(!zpr_admit_request(&l, key(2), 1, &g) && g == 0);
    CHECK(!zpr_admit_request(&l, key(1), 1, NULL));
    CHECK(!zpr_peer_ratio_milli(&l, key(2), &ratio) && ratio == 0);
}

static void full_table(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    CHECK(zpr_init(&l, &cfg));
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n)
        CHECK(zpr_add_peer(&l, key(100 + n)));
    CHECK(zpr_record_upload(&l, key(1), 5000)); /* reclaims the oldest */
    CHECK(l.peer_count == ZPR_MAX_PEERS);
    enum zpr_slot s;
    CHECK(!zpr_peer_slot(&l, key(100), &s));
    CHECK(zpr_schedule_round(&l, &r) && r.reciprocal == 1);
    CHECK(slot_of(&l, 1) == ZPR_SLOT_RECIPROCAL);
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n)
        CHECK(zpr_record_download(&l, l.peers[n].id, 1));
    CHECK(!zpr_add_peer(&l, key(2))); /* no history-free entry left */
}

/* ---- capacity: every entry in use at once ---- */

static_assert(ZPR_MAX_PEERS == 256u, "the table holds 256 peers");
enum { MANY_SEEDERS = 128, MANY_NEWCOMERS = 128, MANY_LEECHERS = 64,
       WIDE_GRANT = 775, WIDE_TOTAL = 129 * 775 };
static_assert(MANY_SEEDERS + MANY_NEWCOMERS == ZPR_MAX_PEERS,
              "the rotation fills the table");

/* 100000 / 129 = 775, so a full round grants exactly WIDE_TOTAL: 775 to each
 * unchoked peer, leaving 25 bytes of the global cap unassigned. */
static const struct zpr_config wide = {
    .global_bps_cap = 100000, .peer_bps_cap = 2000, .grace_bytes = 4000,
    .min_ratio_milli = 500, .unchoke_slots = MANY_SEEDERS};

/* Every peer asks for far more than its budget, three times. Returns the
 * round's total and the number of optimistic peers; only an unchoked peer is
 * granted anything, and never more than the per-peer cap. */
static uint64_t capacity_flood(struct zpr_ledger *l,
                               uint64_t got[ZPR_MAX_PEERS],
                               unsigned *optimistic)
{
    uint64_t total = 0;
    *optimistic = 0;
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n) {
        uint64_t sum = 0;
        for (unsigned ask = 0; ask < 3; ++ask) {
            uint64_t g = 99;
            bool ok = zpr_admit_request(l, key(1000 + n), UINT64_MAX, &g);
            CHECK(ok == (g != 0) && g <= wide.peer_bps_cap);
            sum += g;
        }
        enum zpr_slot s = slot_of(l, 1000 + n);
        CHECK((sum != 0) == (s != ZPR_SLOT_CHOKED));
        *optimistic += s == ZPR_SLOT_OPTIMISTIC;
        got[n] += sum;
        total += sum;
    }
    return total;
}

/* Registers ZPR_MAX_PEERS peers; the first `seeders` have uploaded. */
static void capacity_fill(struct zpr_ledger *l, const struct zpr_config *c,
                          unsigned seeders)
{
    CHECK(zpr_init(l, c));
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n) {
        CHECK(zpr_add_peer(l, key(1000 + n)));
        if (n < seeders) CHECK(zpr_record_upload(l, key(1000 + n), 100000 + n));
    }
    CHECK(l->peer_count == ZPR_MAX_PEERS);
}

/* A full table: the 257th peer reclaims the oldest entry with no history,
 * and fails closed without touching an entry once all of them have one. */
static void capacity_table(void)
{
    static struct zpr_ledger l;
    enum zpr_slot s;
    capacity_fill(&l, &cfg, 0);
    CHECK(slot_of(&l, 1000 + ZPR_MAX_PEERS - 1) == ZPR_SLOT_CHOKED);
    CHECK(zpr_record_download(&l, key(1000), 1)); /* protects the oldest */
    CHECK(zpr_add_peer(&l, key(2000))); /* reclaims 1001, the oldest bare one */
    CHECK(l.peer_count == ZPR_MAX_PEERS && l.next_seq == ZPR_MAX_PEERS + 1);
    CHECK(!zpr_peer_slot(&l, key(1001), &s));
    CHECK(zpr_peer_slot(&l, key(1000), &s) && zpr_peer_slot(&l, key(2000), &s));
    for (unsigned n = 2; n < ZPR_MAX_PEERS; ++n)
        CHECK(zpr_record_download(&l, key(1000 + n), 1));
    CHECK(zpr_record_download(&l, key(2000), 1));
    /* 257th peer: no entry is history-free, so nothing is reclaimed. */
    CHECK(!zpr_add_peer(&l, key(2001)) && !zpr_record_upload(&l, key(2001), 1));
    CHECK(!zpr_peer_slot(&l, key(2001), &s) && l.next_seq == ZPR_MAX_PEERS + 1);
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n) {
        if (n == 1) continue;
        CHECK(zpr_peer_slot(&l, key(1000 + n), &s));
    }
    CHECK(zpr_peer_slot(&l, key(2000), &s) && l.peer_count == ZPR_MAX_PEERS);
    CHECK(zpr_add_peer(&l, key(1000))); /* a known peer stays idempotent */
    CHECK(l.peer_count == ZPR_MAX_PEERS && l.next_seq == ZPR_MAX_PEERS + 1);
}

/* 128 contributors take the reciprocal slots and the optimistic probe
 * reaches each of the 128 newcomers exactly once in 128 rounds; every round
 * hands out WIDE_TOTAL and nothing more. */
static void capacity_rotation(void)
{
    static struct zpr_ledger l;
    uint64_t got[ZPR_MAX_PEERS] = {0};
    const uint64_t seeder_total = (uint64_t)MANY_NEWCOMERS * WIDE_GRANT;
    struct zpr_round r;
    capacity_fill(&l, &wide, MANY_SEEDERS);
    for (unsigned round = 1; round <= MANY_NEWCOMERS; ++round) {
        unsigned optimistic;
        CHECK(zpr_schedule_round(&l, &r));
        CHECK(r.reciprocal == MANY_SEEDERS && r.optimistic == 1);
        uint64_t total = capacity_flood(&l, got, &optimistic);
        CHECK(optimistic == 1 && total == WIDE_TOTAL);
        CHECK(total <= wide.global_bps_cap &&
              l.tokens + total == wide.global_bps_cap);
        CHECK(got[MANY_SEEDERS - 1 + round] == WIDE_GRANT); /* probe moved on */
        mix(l.tokens);
    }
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n) {
        CHECK(got[n] == (n < MANY_SEEDERS ? seeder_total : WIDE_GRANT));
        mix(got[n]);
    }
}

/* Merit, not order, at a full table: of 192 peers with uploads the 128
 * larger ones are reciprocal, the 64 that took their grace stay choked and
 * a newcomer gets the probe. */
static void capacity_ranking(void)
{
    static struct zpr_ledger l;
    uint64_t got[ZPR_MAX_PEERS] = {0};
    unsigned optimistic;
    struct zpr_round r;
    capacity_fill(&l, &wide, MANY_LEECHERS + MANY_SEEDERS);
    for (unsigned n = 0; n < MANY_LEECHERS; ++n)
        CHECK(zpr_record_download(&l, key(1000 + n), wide.grace_bytes));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(r.reciprocal == MANY_SEEDERS && r.optimistic == 1);
    uint64_t total = capacity_flood(&l, got, &optimistic);
    CHECK(optimistic == 1 && total == WIDE_TOTAL);
    CHECK(total <= wide.global_bps_cap &&
          l.tokens + total == wide.global_bps_cap);
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n) {
        /* The 128 larger contributors and the one newcomer that was probed. */
        bool fed = n >= MANY_LEECHERS && n <= MANY_LEECHERS + MANY_SEEDERS;
        CHECK(got[n] == (fed ? WIDE_GRANT : 0u));
        mix(got[n]);
    }
    CHECK(slot_of(&l, 1000) == ZPR_SLOT_CHOKED);
    CHECK(slot_of(&l, 1000 + MANY_LEECHERS) == ZPR_SLOT_RECIPROCAL);
}

/* A slot per peer: all 256 contributors are reciprocal, nobody is named
 * optimistic, and the shares still fit under the global cap. */
static void capacity_all_reciprocal(void)
{
    static struct zpr_ledger l;
    struct zpr_config c = wide;
    uint64_t got[ZPR_MAX_PEERS] = {0};
    uint64_t budget = 0, total;
    unsigned optimistic;
    struct zpr_round r;
    c.unchoke_slots = ZPR_MAX_PEERS;
    capacity_fill(&l, &c, ZPR_MAX_PEERS);
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(r.reciprocal == ZPR_MAX_PEERS && !r.optimistic);
    for (unsigned n = 0; n < ZPR_MAX_PEERS; ++n) {
        CHECK(slot_of(&l, 1000 + n) == ZPR_SLOT_RECIPROCAL);
        budget += l.peers[n].budget;
    }
    /* 256 * (100000 / 256): the shares leave 160 bytes unassigned. */
    CHECK(budget == 256 * 390 && budget <= c.global_bps_cap);
    total = capacity_flood(&l, got, &optimistic);
    CHECK(optimistic == 0 && total == budget);
    CHECK(total <= c.global_bps_cap && l.tokens + total == c.global_bps_cap);
    mix(total);
}

static void check_store(const struct zpr_store *s)
{
    uint64_t used = 0, pinned = 0;
    for (uint32_t i = 0; i < s->count; ++i) {
        used += s->objects[i].bytes;
        pinned += s->objects[i].pinned ? s->objects[i].bytes : 0;
        mix(s->objects[i].root[0]);
    }
    CHECK(used == s->used_bytes && pinned == s->pinned_bytes);
    CHECK(used <= s->quota_bytes);
    mix(used);
}

static bool has(const struct zpr_store *s, unsigned n)
{
    for (uint32_t i = 0; i < s->count; ++i)
        if (memcmp(s->objects[i].root, key(n), ZPR_ID_BYTES) == 0)
            return true;
    return false;
}

static void storage(void)
{
    struct zpr_store s;
    struct zpr_evicted e;
    CHECK(zpr_store_init(&s, 1000));
    CHECK(zpr_store_admit(&s, key(1), 300, 0, 1, &e));
    CHECK(zpr_store_admit(&s, key(2), 300, 0, 2, &e));
    CHECK(zpr_store_pin(&s, key(1), true) && zpr_store_pin(&s, key(2), true));
    CHECK(zpr_store_pin(&s, key(2), true) && s.pinned_bytes == 600);
    CHECK(zpr_store_admit(&s, key(3), 100, 9, 10, &e));
    CHECK(zpr_store_admit(&s, key(4), 100, 1, 10, &e)); /* less rare */
    CHECK(zpr_store_admit(&s, key(5), 100, 0, 11, &e));
    CHECK(zpr_store_admit(&s, key(6), 100, 0, 12, &e) && e.count == 0);
    check_store(&s);
    CHECK(zpr_store_admit(&s, key(7), 150, 0, 13, &e) && e.count == 2);
    CHECK(e.roots[0][0] == 4 && e.roots[1][0] == 3);
    CHECK(has(&s, 1) && has(&s, 2) && has(&s, 7));
    check_store(&s);
    CHECK(zpr_store_admit(&s, key(5), 100, 0, 20, &e)); /* touch */
    CHECK(!zpr_store_admit(&s, key(5), 101, 0, 21, &e));
    CHECK(zpr_store_evict_lru(&s, 100, &e) && e.count == 1);
    CHECK(e.roots[0][0] == 6 && has(&s, 5));
    check_store(&s);
}

/* Fill the quota exactly, then fail closed on pinned bytes. */
static void storage_full(void)
{
    struct zpr_store s;
    struct zpr_evicted e;
    CHECK(zpr_store_init(&s, 1000));
    CHECK(zpr_store_admit(&s, key(1), 300, 0, 1, &e));
    CHECK(zpr_store_admit(&s, key(2), 300, 0, 2, &e));
    CHECK(zpr_store_pin(&s, key(1), true) && zpr_store_pin(&s, key(2), true));
    CHECK(zpr_store_admit(&s, key(5), 100, 0, 20, &e));
    CHECK(zpr_store_admit(&s, key(7), 150, 0, 13, &e));
    uint64_t used = s.used_bytes;
    CHECK(!zpr_store_admit(&s, key(8), 401, 0, 30, &e) && e.count == 0);
    CHECK(!zpr_store_evict_lru(&s, UINT64_MAX, &e) && e.count == 0);
    CHECK(s.used_bytes == used);
    CHECK(zpr_store_admit(&s, key(8), 400, 0, 30, &e));
    CHECK(has(&s, 1) && has(&s, 2) && s.used_bytes == 1000);
    check_store(&s);
    CHECK(zpr_store_pin(&s, key(8), true));
    CHECK(!zpr_store_admit(&s, key(9), 1, 0, 31, &e) && e.count == 0);
    CHECK(zpr_store_pin(&s, key(8), false) && s.pinned_bytes == 600);
}

static void storage_limits(void)
{
    struct zpr_store s;
    struct zpr_evicted e = {.count = 9};
    CHECK(!zpr_store_init(&s, 0) && !zpr_store_init(NULL, 1));
    CHECK(!zpr_store_admit(&s, key(1), 1, 0, 1, &e) && e.count == 0);
    CHECK(!zpr_store_pin(&s, key(1), true));
    CHECK(zpr_store_init(&s, UINT64_MAX));
    CHECK(!zpr_store_admit(&s, NULL, 1, 0, 1, &e));
    CHECK(!zpr_store_admit(&s, key(1), 0, 0, 1, &e));
    CHECK(!zpr_store_admit(&s, key(1), 1, 0, 1, NULL));
    for (unsigned n = 0; n < ZPR_MAX_OBJECTS; ++n)
        CHECK(zpr_store_admit(&s, key(n), 1, 0, n + 1, &e));
    CHECK(zpr_store_admit(&s, key(200), 1, 0, 100, &e) && e.count == 1);
    CHECK(e.roots[0][0] == 0 && s.count == ZPR_MAX_OBJECTS);
    for (uint32_t i = 0; i < s.count; ++i)
        CHECK(zpr_store_pin(&s, s.objects[i].root, true));
    CHECK(!zpr_store_admit(&s, key(201), 1, 0, 101, &e) && e.count == 0);
    check_store(&s);
}

static void last_round(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    CHECK(zpr_init(&l, &cfg));
    l.round = UINT64_MAX - 2;
    CHECK(zpr_record_upload(&l, key(1), 1));
    CHECK(zpr_record_fault(&l, key(1)));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(zpr_record_upload(&l, key(2), 1));
    CHECK(zpr_record_fault(&l, key(2)));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(slot_of(&l, 1) == ZPR_SLOT_RECIPROCAL);
    CHECK(slot_of(&l, 2) == ZPR_SLOT_CHOKED);
    CHECK(!zpr_schedule_round(&l, &r));
    CHECK(!r.reciprocal && !r.optimistic);
}

static void wide_allowance(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    uint64_t g;
    uint32_t ratio;
    CHECK(zpr_init(&l, &cfg));
    CHECK(zpr_record_upload(&l, key(1), UINT64_MAX));
    CHECK(zpr_record_fault(&l, key(1)));
    CHECK(zpr_record_download(&l, key(1), UINT64_MAX - 1));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(zpr_admit_request(&l, key(1), UINT64_MAX, &g) && g == 1);
    CHECK(!zpr_admit_request(&l, key(1), 1, &g) && !g);
    CHECK(zpr_record_upload(&l, key(2), 1));
    for (unsigned i = 0; i < 32; ++i)
        CHECK(zpr_record_fault(&l, key(2)));
    CHECK(zpr_peer_ratio_milli(&l, key(2), &ratio) && !ratio);
}

static void isolated_slots(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    struct zpr_config c = cfg;
    uint64_t g;
    c.unchoke_slots = 1;
    c.global_bps_cap = 10;
    CHECK(zpr_init(&l, &c));
    CHECK(zpr_record_upload(&l, key(1), 5000));
    CHECK(zpr_record_download(&l, key(1), c.grace_bytes - 1));
    CHECK(zpr_record_upload(&l, key(2), 5001));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(slot_of(&l, 1) == ZPR_SLOT_OPTIMISTIC);
    CHECK(zpr_admit_request(&l, key(1), 10, &g) && g == 1);
    CHECK(!zpr_admit_request(&l, key(1), 10, &g) && !g);
    CHECK(zpr_admit_request(&l, key(2), 10, &g) && g == 5);
    CHECK(l.tokens == 4);
}

static void tiny_cap(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    struct zpr_config c = cfg;
    uint64_t g;
    c.global_bps_cap = 1;
    CHECK(zpr_init(&l, &c));
    CHECK(zpr_add_peer(&l, key(1)));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(zpr_admit_request(&l, key(1), 2, &g) && g == 1);
    CHECK(zpr_record_upload(&l, key(2), 1));
    CHECK(zpr_record_upload(&l, key(3), 2));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(r.reciprocal == 1 && !r.optimistic);
    CHECK(zpr_admit_request(&l, key(3), 2, &g) && g == 1);
    CHECK(!l.tokens);
}

static void spare_byte(void)
{
    static struct zpr_ledger l;
    struct zpr_round r;
    struct zpr_config c = cfg;
    c.global_bps_cap = 2;
    CHECK(zpr_init(&l, &c));
    CHECK(zpr_add_peer(&l, key(1)));
    CHECK(zpr_record_upload(&l, key(2), 1));
    CHECK(zpr_schedule_round(&l, &r));
    CHECK(r.reciprocal == 1 && r.optimistic == 1);
    CHECK(l.peers[0].budget == 1 && l.peers[1].budget == 1);
}

static void wide_quota(void)
{
    struct zpr_store s;
    struct zpr_evicted e;
    CHECK(zpr_store_init(&s, UINT64_MAX));
    CHECK(zpr_store_admit(&s, key(1), UINT64_MAX - 1, 0, 1, &e));
    CHECK(zpr_store_pin(&s, key(1), true));
    CHECK(zpr_store_admit(&s, key(2), 1, 0, 2, &e));
    memset(&e, 255, sizeof(e));
    CHECK(!zpr_store_admit(&s, key(3), 2, 0, 3, &e));
    CHECK(!e.count && !e.roots[0][0] && s.used_bytes == UINT64_MAX);
    CHECK(zpr_store_admit(&s, key(3), 1, 0, 3, &e));
    CHECK(e.count == 1 && e.roots[0][0] == 2 && has(&s, 1));
    CHECK(zpr_store_pin(&s, key(3), true) && s.pinned_bytes == UINT64_MAX);
}

int main(void)
{
    swarm();
    ratios();
    cooldown();
    last_round();
    wide_allowance();
    isolated_slots();
    tiny_cap();
    spare_byte();
    wide_quota();
    rejected_ledger();
    full_table();
    capacity_table();
    capacity_rotation();
    capacity_ranking();
    capacity_all_reciprocal();
    storage();
    storage_full();
    storage_limits();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}

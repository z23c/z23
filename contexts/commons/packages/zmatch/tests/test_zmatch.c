/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmatch/zmatch.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t hash = UINT64_C(14695981039346656037);

static void mix(uint32_t x)
{
    for (unsigned i = 0; i < 4; ++i) {
        hash ^= x & 255u;
        hash *= UINT64_C(1099511628211);
        x >>= 8;
    }
}

static struct zmt_ticket party(uint32_t id, uint32_t rating, uint32_t size)
{
    return (struct zmt_ticket){id, rating, size, 3, 50, 10, {30, 45}};
}

static void add(struct zmt_queue *q, struct zmt_ticket t)
{
    assert(zmt_queue_enqueue(q, &t));
}

static void waiting(struct zmt_queue *q, uint64_t now)
{
    struct zmt_match m;
    memset(&m, 255, sizeof m);
    bool found = true;
    uint32_t before = q->count;
    assert(zmt_queue_matchmake(q, now, &m, &found));
    assert(!found);
    assert(q->count == before);
    unsigned char zero[sizeof m] = {0};
    assert(memcmp(&m, zero, sizeof m) == 0);
}

static struct zmt_match match(struct zmt_queue *q, uint64_t now)
{
    struct zmt_match m;
    bool found;
    uint32_t before = q->count;
    assert(zmt_queue_matchmake(q, now, &m, &found));
    assert(found);
    assert(m.ticket_count <= 32);
    assert(m.ticket_count == before - q->count);
    mix(m.region_idx);
    mix(m.max_pair_rtt_ms);
    mix(m.mmr_spread);
    mix(m.team_mmr_delta);
    mix(m.ticket_count);
    for (uint32_t i = 0; i < m.ticket_count; ++i) {
        assert(m.team_assignments[i] < q->cfg.team_count);
        mix(m.ticket_ids[i]);
        mix(m.team_assignments[i]);
    }
    return m;
}

static uint8_t team(const struct zmt_match *m, uint32_t id)
{
    for (uint32_t i = 0; i < m->ticket_count; ++i)
        if (m->ticket_ids[i] == id)
            return m->team_assignments[i];
    assert(false);
    return UINT8_MAX;
}

static void test_parties(void)
{
    struct zmt_ticket storage[8];
    struct zmt_queue q;
    struct zmt_cfg c = {2, 2, 500, 0, 500, 60};
    assert(zmt_queue_init(&q, &c, storage, 8));
    add(&q, party(1, 1500, 2));
    add(&q, party(2, 1400, 1));
    waiting(&q, 10);
    add(&q, party(3, 1600, 1));
    struct zmt_match m = match(&q, 10);
    assert(m.ticket_count == 3);
    assert(team(&m, 1) != team(&m, 2));
    assert(team(&m, 2) == team(&m, 3));
    assert(m.team_mmr_delta == 0);
    c.team_size = 3;
    assert(zmt_queue_init(&q, &c, storage, 8));
    add(&q, party(1, 1000, 2));
    add(&q, party(2, 1050, 2));
    add(&q, party(3, 1200, 2));
    waiting(&q, 10);
    add(&q, party(4, 1100, 1));
    add(&q, party(5, 1000, 1));
    m = match(&q, 10);
    assert(q.count == 1);
    assert(storage[0].ticket_id == 3);
    assert(team(&m, 1) != team(&m, 2));
    assert(team(&m, 1) == team(&m, 4));
    assert(team(&m, 2) == team(&m, 5));
    assert(m.team_mmr_delta == 0);
}

static void test_region(void)
{
    struct zmt_queue q;
    struct zmt_ticket storage[4];
    struct zmt_cfg c = {2, 1, 0, 0, 0, 60};
    assert(zmt_queue_init(&q, &c, storage, 4));
    struct zmt_ticket us = party(1, 0, 1), eu = party(2, 0, 1);
    us.region_rtt_ms[1] = 110;
    eu.region_rtt_ms[0] = 130;
    add(&q, us);
    add(&q, eu);
    waiting(&q, 10);
    assert(zmt_queue_cancel(&q, 1));
    us.region_mask = 1;
    us.region_rtt_ms[1] = 50;
    add(&q, us);
    waiting(&q, 10);
    assert(zmt_queue_cancel(&q, 1));
    us.region_mask = 3;
    add(&q, us);
    struct zmt_match m = match(&q, 10);
    assert(m.region_idx == 1);
    assert(m.max_pair_rtt_ms == 50);
}

static void test_window(void)
{
    struct zmt_queue q;
    struct zmt_ticket storage[4];
    struct zmt_cfg c = {2, 1, 10, 5, 60, 60};
    assert(zmt_queue_init(&q, &c, storage, 4));
    add(&q, party(3, 1101, 1));
    add(&q, party(1, 1000, 1));
    struct zmt_ticket late = party(2, 1050, 1);
    late.enqueue_s = 17;
    add(&q, late);
    waiting(&q, 9);
    waiting(&q, 17);
    struct zmt_match m = match(&q, 18);
    assert(m.mmr_spread == 50);
    assert(m.team_mmr_delta == 50);
    assert(storage[0].ticket_id == 3);
    add(&q, party(4, 1040, 1));
    waiting(&q, UINT64_MAX);
    c.max_mmr_window = UINT32_MAX;
    c.mmr_expand_per_s = UINT32_MAX;
    assert(zmt_queue_init(&q, &c, storage, 4));
    add(&q, party(1, 0, 1));
    add(&q, party(2, UINT32_MAX, 1));
    m = match(&q, UINT64_MAX);
    assert(m.team_mmr_delta == UINT32_MAX);
    assert(m.mmr_spread == UINT32_MAX);
}

static void test_expiry(void)
{
    struct zmt_queue q;
    struct zmt_ticket storage[5];
    struct zmt_cfg c = {2, 2, 0, 0, 0, 10};
    assert(zmt_queue_init(&q, &c, storage, 5));
    uint32_t ids[3] = {1, 2, 3}, n = 9;
    struct zmt_ticket future = party(3, 0, 1);
    future.enqueue_s = UINT64_MAX;
    add(&q, party(1, 0, 1));
    add(&q, future);
    add(&q, party(2, 0, 1));
    assert(zmt_queue_expire(&q, 20, ids, 3, &n));
    assert(n == 0);
    ids[0] = 9;
    assert(!zmt_queue_expire(&q, 21, ids, 1, &n));
    assert(ids[0] == 0);
    assert(n == 0);
    assert(q.count == 3);
    assert(zmt_queue_expire(&q, 21, ids, 3, &n));
    assert(n == 2);
    assert(ids[0] == 1);
    assert(ids[1] == 2);
    assert(q.count == 1);
    assert(storage[0].ticket_id == 3);
    assert(!zmt_queue_cancel(&q, 2));
    assert(zmt_queue_cancel(&q, 3));
    waiting(&q, 21);
}

static void test_invalid(void)
{
    struct zmt_ticket storage[2], t = party(0, 0, 1);
    struct zmt_queue q;
    struct zmt_cfg c = {2, 2, 0, 0, 0, 10};
    assert(!zmt_queue_init(NULL, &c, storage, 1));
    assert(!zmt_queue_init(&q, NULL, storage, 1));
    assert(!zmt_queue_init(&q, &c, NULL, 1));
    assert(!zmt_queue_init(&q, &c, storage, 0));
    assert(!q.tickets);
    assert(zmt_queue_init(&q, &c, storage, 2));
    assert(!zmt_queue_enqueue(&q, &t));
    t.ticket_id = 1;
    t.party_size = 3;
    assert(!zmt_queue_enqueue(&q, &t));
    t.party_size = 0;
    assert(!zmt_queue_enqueue(&q, &t));
    t.party_size = 1;
    t.region_mask = 0;
    assert(!zmt_queue_enqueue(&q, &t));
    t.region_mask = 256;
    assert(!zmt_queue_enqueue(&q, &t));
    add(&q, party(1, 0, 1));
    t.region_mask = 1;
    assert(!zmt_queue_enqueue(&q, &t));
    add(&q, party(2, 0, 1));
    t.ticket_id = 3;
    assert(!zmt_queue_enqueue(&q, &t));
}

static void test_errors(void)
{
    struct zmt_ticket storage[2], t = party(1, 0, 5);
    struct zmt_queue q;
    struct zmt_cfg c = {2, 8, 0, 0, 0, 10};
    assert(zmt_queue_init(&q, &c, storage, 2));
    assert(!zmt_queue_enqueue(&q, &t));
    assert(!zmt_queue_enqueue(&q, NULL));
    assert(!zmt_queue_cancel(NULL, 1));
    struct zmt_match m = {.ticket_count = 32};
    bool found = true;
    assert(!zmt_queue_matchmake(NULL, 0, &m, &found));
    assert(!found);
    assert(!m.ticket_count);
    assert(!zmt_queue_matchmake(&q, 0, NULL, &found));
    assert(!zmt_queue_matchmake(&q, 0, &m, NULL));
    uint32_t n = 9;
    assert(!zmt_queue_expire(&q, 0, NULL, 1, &n));
    assert(n == 0);
    assert(!zmt_queue_expire(&q, 0, &n, 1, NULL));
}

static void test_limits(void)
{
    struct zmt_ticket storage[32];
    struct zmt_queue q;
    const struct zmt_cfg bad[] = {
        {1, 1, 0, 0, 0, 0}, {5, 1, 0, 0, 0, 0}, {2, 0, 0, 0, 0, 0},
        {2, 9, 0, 0, 0, 0}, {2, 1, 2, 0, 1, 0}
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        assert(!zmt_queue_init(&q, &bad[i], storage, 32));
    struct zmt_cfg c = {4, 8, 0, 0, 0, 0};
    assert(zmt_queue_init(&q, &c, storage, 32));
    for (unsigned i = 1; i <= 32; ++i)
        add(&q, party(i, UINT32_MAX, 1));
    struct zmt_match m = match(&q, 10);
    assert(m.ticket_count == 32);
    assert(m.team_mmr_delta == 0);
    unsigned counts[4] = {0};
    for (unsigned i = 1; i <= 32; ++i)
        ++counts[team(&m, i)];
    for (unsigned i = 0; i < 4; ++i)
        assert(counts[i] == 8);
    c.base_mmr_window = c.max_mmr_window = UINT32_MAX;
    assert(zmt_queue_init(&q, &c, storage, 32));
    for (uint32_t i = 0; i < 32; ++i)
        add(&q, party(i + 1, (i == 31 ? 32 : i) * 8000, 1));
    m = match(&q, 10);
    assert(m.team_mmr_delta == 1000);
}

static uint32_t difference(uint32_t a, uint32_t b)
{
    return a > b ? a - b : b - a;
}

static void test_optimum(void)
{
    struct zmt_cfg c = {2, 3, 100, 0, 100, 60};
    struct zmt_ticket storage[6];
    struct zmt_queue q;
    for (uint32_t k = 0; k < 100; ++k) {
        uint32_t v[6], total = 0, best = UINT32_MAX;
        assert(zmt_queue_init(&q, &c, storage, 6));
        for (uint32_t i = 0; i < 6; ++i) {
            v[i] = (k * (i + 3) + 7 * i * i) % 101;
            total += v[i];
            add(&q, party(i + 1, v[i], 1));
        }
        for (unsigned i = 1; i < 5; ++i)
            for (unsigned j = i + 1; j < 6; ++j) {
                uint32_t sum = v[0] + v[i] + v[j];
                uint32_t delta = difference(sum / 3, (total - sum) / 3);
                if (delta < best)
                    best = delta;
            }
        struct zmt_match m = match(&q, 10);
        assert(m.team_mmr_delta == best);
        uint32_t sum = 0, count = 0;
        for (unsigned i = 0; i < 6; ++i)
            if (team(&m, i + 1) == 0) {
                sum += v[i];
                ++count;
            }
        assert(count == 3);
        assert(difference(sum / 3, (total - sum) / 3) == best);
    }
}

int main(void)
{
    test_invalid();
    test_errors();
    test_expiry();
    test_region();
    test_window();
    test_parties();
    test_limits();
    test_optimum();
    assert(hash == UINT64_C(0x17816d9ea32e3440));
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}

// SPDX-License-Identifier: Apache-2.0
#include "zworldcrdt/zworldcrdt.h"
#include <assert.h>
#include <stdio.h>

#define OK(call) assert((call) == ZCRDT_OK)
static zcrdt_delta buf[ZCRDT_KEYS], other[ZCRDT_KEYS];

static void equal(const zcrdt_state *a, const zcrdt_state *b)
{
    assert(a->count == b->count);
    assert(!zcrdt_hlc_cmp(a->horizon, b->horizon));
    for (size_t i = 0; i < a->count; ++i) {
        const zcrdt_delta *x = &a->records[i], *y = &b->records[i];
        assert(x->key == y->key && x->value == y->value && x->deleted == y->deleted);
        assert(!zcrdt_hlc_cmp(x->reset, y->reset));
        assert(!zcrdt_hlc_cmp(x->latest, y->latest));
        for (size_t j = 0; j < ZCRDT_WRITERS; ++j)
            assert(x->increments[j] == y->increments[j]);
    }
    assert(zcrdt_state_digest(a) == zcrdt_state_digest(b));
}

static void clocks(void)
{
    zcrdt_state a, b;
    OK(zcrdt_init(&a, 1, 5));
    OK(zcrdt_init(&b, 2, 5));
    OK(zcrdt_tick(&a, 100));
    zcrdt_hlc first = a.clock;
    OK(zcrdt_tick(&a, 99));
    assert(zcrdt_hlc_cmp(a.clock, first) > 0);
    assert(zcrdt_tick(&a, 94) == ZCRDT_DRIFT);
    OK(zcrdt_put(&b, 0, 77, 105));
    assert(zcrdt_merge_delta(&a, b.records, 99) == ZCRDT_DRIFT);
    assert(!a.count && a.clock.phys_ms == 100);
    OK(zcrdt_merge_delta(&a, b.records, 100));
    OK(zcrdt_tick(&a, 100));
    assert(zcrdt_hlc_cmp(a.clock, b.clock) > 0);
    a.clock.logical = UINT64_MAX;
    assert(zcrdt_delete(&a, 0, 105) == ZCRDT_OVERFLOW);
    assert(!a.records[0].deleted);
    OK(zcrdt_tick(&a, 106));
    assert(!a.clock.logical);
    OK(zcrdt_put(&b, 1, 1, UINT64_MAX));
    assert(zcrdt_merge_delta(&a, zcrdt_find(&b, 1), 0) == ZCRDT_DRIFT);
}

static void merge(zcrdt_state *a, const zcrdt_state *b)
{
    for (size_t i = 0; i < b->count; ++i)
        OK(zcrdt_merge_delta(a, &b->records[i], 1000));
}

static void shuffled(const zcrdt_state *expected, size_t n)
{
    unsigned seed = 1;
    for (size_t round = 0; round < 256; ++round) {
        zcrdt_state s;
        OK(zcrdt_init(&s, 99, 0));
        for (size_t i = 0; i < n; ++i) {
            seed = seed * 1664525u + 1013904223u;
            size_t j = seed % (i + 1);
            zcrdt_delta tmp = buf[i];
            buf[i] = buf[j];
            buf[j] = tmp;
        }
        for (size_t i = 0; i < n; ++i) {
            OK(zcrdt_merge_delta(&s, buf + i, 1000));
            OK(zcrdt_merge_delta(&s, buf + i, 1000));
        }
        equal(&s, expected);
    }
}

static void laws(void)
{
    zcrdt_state a, b, c;
    OK(zcrdt_init(&a, 1, 0));
    OK(zcrdt_init(&b, 2, 0));
    OK(zcrdt_init(&c, 3, 0));
    OK(zcrdt_put(&a, 7, 10, 1));
    merge(&b, &a);
    merge(&c, &a);
    size_t n = 0;
    buf[n++] = a.records[0];
    OK(zcrdt_put(&a, 42, 9, 50));
    buf[n++] = *zcrdt_find(&a, 42);
    OK(zcrdt_put(&a, 42, 11, 100));
    OK(zcrdt_delete(&b, 42, 100));
    OK(zcrdt_delete(&b, 81, 101));
    OK(zcrdt_put(&c, 81, 88, 101));
    OK(zcrdt_add(&a, 7, 2, 102));
    buf[n++] = *zcrdt_find(&a, 7);
    OK(zcrdt_add(&a, 7, 3, 103));
    OK(zcrdt_add(&b, 7, 7, 102));
    OK(zcrdt_add(&c, 7, 9, 102));
    n += zcrdt_drain(&a, buf + n, 8);
    n += zcrdt_drain(&b, buf + n, 8);
    n += zcrdt_drain(&c, buf + n, 8);

    zcrdt_state ab = a, ba = b, aa = a;
    merge(&ab, &b);
    merge(&ba, &a);
    equal(&ab, &ba);
    merge(&aa, &a);
    equal(&aa, &a);
    assert(!aa.pending_count);
    zcrdt_state bc = b, right = a;
    merge(&bc, &c);
    merge(&right, &bc);
    merge(&ab, &c);
    equal(&ab, &right);
    assert(zcrdt_find(&ab, 42)->deleted);
    assert(zcrdt_find(&ab, 81)->value == 88);
    uint64_t total;
    OK(zcrdt_total(zcrdt_find(&ab, 7), &total));
    assert(total == 31);
    shuffled(&ab, n);
}

static void reconnect(void)
{
    zcrdt_state a, b;
    OK(zcrdt_init(&a, 1, 0));
    OK(zcrdt_init(&b, 2, 0));
    OK(zcrdt_put(&a, 8, 8, 1));
    OK(zcrdt_put(&a, 9, 9, 2));
    merge(&b, &a);
    zcrdt_hlc common = a.clock;
    OK(zcrdt_put(&a, 4, 1, 4));
    OK(zcrdt_put(&a, 4, 2, 5));
    OK(zcrdt_delete(&b, 9, 3));
    assert(zcrdt_drain(&a, buf, ZCRDT_KEYS) == 3);
    assert(zcrdt_diff_since(&a, common, buf) == 1);
    assert(buf[0].key == 4 && buf[0].value == 2);
    assert(zcrdt_diff_since(&b, common, other) == 1);
    assert(other[0].key == 9 && other[0].deleted);
    OK(zcrdt_merge_delta(&b, buf, 5));
    OK(zcrdt_merge_delta(&a, other, 5));
    equal(&a, &b);
    assert(!zcrdt_diff_since(&a, a.clock, buf));
}

static void checkpoint(void)
{
    zcrdt_state s, late;
    OK(zcrdt_init(&s, 1, 0));
    OK(zcrdt_init(&late, 2, 0));
    OK(zcrdt_put(&s, 1, 8, 1));
    zcrdt_delta stale = s.records[0];
    merge(&late, &s);
    OK(zcrdt_add(&late, 1, 4, 5));
    OK(zcrdt_delete(&s, 1, 2));
    OK(zcrdt_put(&s, 2, 9, 3));
    zcrdt_hlc fence = s.clock;
    OK(zcrdt_delete(&s, 3, 4));
    merge(&s, &late);
    assert(s.records[0].deleted);
    assert(zcrdt_compact_epoch(&s, fence) == ZCRDT_BACKPRESSURE);
    assert(zcrdt_drain(&s, buf, 3) == 3);
    OK(zcrdt_compact_epoch(&s, fence));
    assert(s.count == 2 && !zcrdt_find(&s, 1));
    assert(zcrdt_find(&s, 2)->value == 9 && zcrdt_find(&s, 3)->deleted);
    assert(zcrdt_merge_delta(&s, &stale, 5) == ZCRDT_EXPIRED);
    assert(zcrdt_merge_delta(&s, late.records, 5) == ZCRDT_EXPIRED);
    assert(zcrdt_compact_epoch(&s, stale.reset) == ZCRDT_INVALID);
    uint64_t hash = zcrdt_state_digest(&s);
    OK(zcrdt_compact_epoch(&s, fence));
    assert(hash == zcrdt_state_digest(&s));
    zcrdt_state fresh;
    OK(zcrdt_init(&fresh, 3, 0));
    assert(zcrdt_restore(&fresh, fence, s.records, s.count, hash ^ 1, 5) == ZCRDT_INVALID);
    assert(!fresh.count);
    OK(zcrdt_restore(&fresh, fence, s.records, s.count, hash, 5));
    equal(&fresh, &s);
    OK(zcrdt_delete(&s, 2, 6));
    assert(zcrdt_drain(&s, buf, 1) == 1);
    OK(zcrdt_compact_epoch(&s, s.clock));
    OK(zcrdt_restore(&fresh, s.horizon, NULL, 0, zcrdt_state_digest(&s), 6));
    equal(&fresh, &s);
    OK(zcrdt_put(&fresh, 1, 42, 6));
    assert(zcrdt_hlc_cmp(fresh.clock, s.horizon) > 0);
}

static void limits(void)
{
    zcrdt_state s;
    OK(zcrdt_init(&s, 1, 0));
    for (size_t i = 0; i < 128; ++i) OK(zcrdt_put(&s, 255 - i, 0, 1));
    OK(zcrdt_put(&s, 255, 1, 1));
    zcrdt_hlc before = s.clock;
    assert(zcrdt_put(&s, 0, 0, 1) == ZCRDT_BACKPRESSURE);
    assert(!zcrdt_hlc_cmp(s.clock, before));
    assert(zcrdt_drain(&s, buf, 1) == 1 && buf[0].value == 1);
    assert(zcrdt_drain(&s, buf, 256) == 127);
    for (size_t i = 0; i < 128; ++i) OK(zcrdt_put(&s, i, 0, 1));
    assert(zcrdt_diff_since(&s, (zcrdt_hlc){0}, buf) == 256);
    for (size_t i = 0; i < 256; ++i) assert(buf[i].key == i);
    assert(zcrdt_delete(&s, 256, 1) == ZCRDT_FULL);
    OK(zcrdt_add(&s, 0, UINT64_MAX, 2));
    assert(zcrdt_add(&s, 0, 1, 2) == ZCRDT_OVERFLOW);
    zcrdt_delta bad = {0};
    assert(zcrdt_merge_delta(&s, &bad, 2) == ZCRDT_INVALID);
}

int main(void)
{
    clocks();
    laws();
    reconnect();
    checkpoint();
    limits();
    puts("zworldcrdt tests passed");
    return 0;
}

/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zconc/zconc.h"
#include <assert.h>
#include <stdio.h>

static void capacities(void)
{
    uint32_t words[4];
    zconc_mpmc_slot slots[4];
    zconc_spsc s;
    zconc_mpmc m;
    const uint32_t invalid[] = {0, 1, 3};
    for (unsigned i = 0; i < 3; ++i) {
        assert(!zconc_spsc_init(&s, words, invalid[i]));
        assert(!zconc_mpmc_init(&m, slots, invalid[i]));
    }
    assert(zconc_spsc_init(&s, words, 2));
    assert(zconc_mpmc_init(&m, slots, 2));
}

static void spsc_wrap(void)
{
    uint32_t words[4], out[5] = {99};
    const uint32_t in[] = {1, 2, 3, 4, 5};
    zconc_spsc q;
    assert(zconc_spsc_init(&q, words, 4));
    q.head = UINT32_MAX - 2;
    q.tail = UINT32_MAX - 2;
    assert(!zconc_spsc_pop(&q, out));
    assert(out[0] == 99);
    assert(zconc_spsc_push_batch(&q, in, 0) == 0);
    assert(zconc_spsc_push_batch(&q, in, 5) == 4);
    assert(q.head == 1);
    assert(!zconc_spsc_push(&q, 6));
    assert(zconc_spsc_pop(&q, out));
    assert(out[0] == 1);
    assert(zconc_spsc_push(&q, 5));
    assert(zconc_spsc_pop_batch(&q, out, 5) == 4);
    for (unsigned i = 0; i < 4; ++i)
        assert(out[i] == in[i + 1]);
    assert(q.tail == 2);
    assert(zconc_spsc_pop_batch(&q, out, 5) == 0);
}

static void mpmc_wrap(uint64_t base)
{
    zconc_mpmc_slot slots[4];
    zconc_mpmc q;
    uint32_t out = 99;
    assert(zconc_mpmc_init(&q, slots, 4));
    q.head = base;
    q.tail = base;
    for (unsigned i = 0; i < 4; ++i)
        slots[(base + i) & 3].sequence = base + i;
    for (unsigned round = 0; round < 8; ++round) {
        assert(!zconc_mpmc_pop(&q, &out));
        for (unsigned i = 0; i < 4; ++i)
            assert(zconc_mpmc_push(&q, round * 4 + i));
        assert(!zconc_mpmc_push(&q, 99));
        for (unsigned i = 0; i < 4; ++i) {
            assert(zconc_mpmc_pop(&q, &out));
            assert(out == round * 4 + i);
        }
    }
    assert(q.head == base + 32);
    assert(q.tail == q.head);
}

static void snapshot(void)
{
    zconc_seqlock lock;
    _Atomic uint32_t x = 1, y = 2;
    zconc_seqlock_init(&lock);
    uint64_t before = zconc_seqlock_read_begin(&lock);
    uint32_t a = atomic_load(&x);
    assert(zconc_seqlock_write_begin(&lock));
    atomic_store(&x, 3);
    uint64_t odd = zconc_seqlock_read_begin(&lock);
    assert(odd & 1);
    assert(zconc_seqlock_read_retry(&lock, odd));
    assert(!zconc_seqlock_write_begin(&lock));
    atomic_store(&y, 4);
    zconc_seqlock_write_end(&lock);
    uint32_t b = atomic_load(&y);
    assert(a == 1 && b == 4);
    assert(zconc_seqlock_read_retry(&lock, before));
    uint64_t after = zconc_seqlock_read_begin(&lock);
    a = atomic_load(&x);
    b = atomic_load(&y);
    assert(!zconc_seqlock_read_retry(&lock, after));
    assert(a == 3 && b == 4);
}

int main(void)
{
    capacities();
    spsc_wrap();
    mpmc_wrap(UINT32_MAX - 2);
    mpmc_wrap(UINT64_MAX - 2);
    snapshot();
    puts("zconc tests passed");
    return 0;
}

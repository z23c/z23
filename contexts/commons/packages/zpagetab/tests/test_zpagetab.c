/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "zpagetab/zpagetab.h"
#include "zpt_test_checks.h"
#include "zpt_test_guards.h"

/* ---------- lifecycle: fault, queue, install, evict ---------- */

static uint64_t lifecycle_release(struct fixture *x, struct zpt_token token)
{
    struct zpt_table *t = &x->table;
    struct zpt_token victim;
    uint32_t frame = 99;
    assert(zpt_evict_begin(t, &victim) == ZPT_OK && victim.frame == 0);
    assert(zpt_evict_commit(t, victim) == ZPT_OK);
    assert(zpt_evict_commit(t, victim) == ZPT_STALE && zpt_evict_abort(t, victim) == ZPT_STALE);
    assert(at(t, 0, ZPT_UNMAPPED, 0) && look(t, 0).token.generation == 0);
    assert(zpt_access(t, token, &frame) == ZPT_STALE && frame == 0);
    assert(zpt_unmap(t, 0, 0) == ZPT_NOT_RESIDENT);
    assert(t->resident_count == 0 && t->free_count == 2 && t->active_bytes == 0);
    assert(zpt_unmap(t, 2, 1) == ZPT_OK && t->requested_count == 0);   /* page 7 was in flight */
    return zpt_digest(t);
}

static uint64_t lifecycle_evicting(struct fixture *x, struct zpt_token token)
{
    struct zpt_table *t = &x->table;
    struct zpt_token victim;
    uint32_t frame = 99;
    assert(zpt_evict_begin(t, &victim) == ZPT_OK && victim.generation == 1);
    assert(at(t, 0, ZPT_EVICTING, 0) && t->evicting_count == 1);
    assert(zpt_access(t, token, &frame) == ZPT_MID_EVICTION && frame == 0);
    const uint64_t before = zpt_digest(t);
    const uint64_t faults = t->faults;
    assert(fault(t, 0) == ZPT_MID_EVICTION);
    assert(t->faults == faults);
    assert(zpt_digest(t) == before);
    assert(zpt_pin(t, token) == ZPT_MID_EVICTION && zpt_unmap(t, 0, 0) == ZPT_MID_EVICTION);
    assert(zpt_evict_abort(t, victim) == ZPT_OK && at(t, 0, ZPT_RESIDENT, 0));
    assert(t->evicting_count == 0 && t->active_bytes == 1024);
    return lifecycle_release(x, token);
}

static uint64_t lifecycle_resident(struct fixture *x)
{
    struct zpt_table *t = &x->table;
    struct zpt_token token = must(x, ZPT_OK, 0, 1024, false);
    uint32_t frame = 99;
    assert(token.frame == 0 && token.generation == 1);
    assert(token.resource_id == 0 && token.page_index == 0);
    assert(t->active_bytes == 1024 && t->requested_count == 1 && t->queue_count == 0);
    assert(zpt_access(t, token, &frame) == ZPT_OK && frame == 0);
    /* The pending fault from the queue step counted too. */
    assert(fault(t, 0) == ZPT_HIT && t->hits == 1 && t->faults == 4);
    return lifecycle_evicting(x, token);
}

static uint64_t lifecycle_queue(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_request request;
    fixture_init(&x, 2, 2, 4096);
    assert(t->free_count == 2 && t->resident_count == 0 && t->active_bytes == 0);
    assert(fault(t, 0) == ZPT_MISS && fault(t, 7) == ZPT_MISS);
    assert(fault(t, 0) == ZPT_PENDING && t->queue_count == 2);
    assert(look(t, 0).state == ZPT_REQUESTED && look(t, 7).state == ZPT_REQUESTED);
    assert(zpt_request_front(t, &request) == ZPT_OK && request.resource_id == 0);
    assert(zpt_request_front(t, &request) == ZPT_OK && t->queue_count == 2);   /* a peek keeps it */
    assert(zpt_request_pop(t, &request) == ZPT_OK && request.page_index == 0);
    assert(zpt_request_pop(t, &request) == ZPT_OK && request.resource_id == 2);
    request.resource_id = 9;
    assert(zpt_request_pop(t, &request) == ZPT_EMPTY && request.resource_id == 0);
    return lifecycle_resident(&x);
}

/* ---------- stale generation tokens after eviction and reinstall ---------- */

static uint64_t stale_tokens(struct fixture *x, struct zpt_token second, struct zpt_token again)
{
    struct zpt_table *t = &x->table;
    struct zpt_token zero = {0};
    uint32_t frame;
    assert(zpt_access(t, second, &frame) == ZPT_OK && frame == 1);
    /* Another page's generation, a wrong frame, a wrong identity or an
     * all-zero token are all stale; an unknown page is malformed. */
    assert(zpt_pin(t, (struct zpt_token){ second.generation, 0, 0, 0 }) == ZPT_STALE);
    assert(zpt_pin(t, (struct zpt_token){ again.generation, 0, 0, 1 }) == ZPT_STALE);
    assert(zpt_pin(t, (struct zpt_token){ again.generation, 1, 0, 0 }) == ZPT_STALE);
    assert(zpt_pin(t, zero) == ZPT_STALE && zpt_unpin(t, zero) == ZPT_STALE);
    assert(zpt_access(t, zero, &frame) == ZPT_STALE && frame == 0);
    assert(zpt_evict_commit(t, zero) == ZPT_STALE && zpt_evict_abort(t, zero) == ZPT_STALE);
    assert(zpt_access(t, (struct zpt_token){ 3, 3, 0, 0 }, &frame) == ZPT_INVALID);
    assert(zpt_pin(t, (struct zpt_token){ 3, 0, 4, 0 }) == ZPT_INVALID);
    assert(at(t, 1, ZPT_RESIDENT, 1) && x->frames[1].pin_count == 0);   /* untouched */
    return zpt_digest(t);
}

static uint64_t stale_generation(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token first, second, again, victim;
    uint32_t frame;
    fixture_init(&x, 2, 2, 4096);
    first = must(&x, ZPT_OK, 0, 16, false);    /* frame 0, generation 1 */
    second = must(&x, ZPT_OK, 1, 16, false);   /* frame 1, generation 2 */
    assert(first.frame == 0 && second.frame == 1 && second.generation == 2);
    victim = must_evict(&x, ZPT_OK, 0);
    assert(zpt_evict_commit(t, victim) == ZPT_OK);
    again = must(&x, ZPT_OK, 0, 16, false);    /* back in frame 0, generation 3 */
    assert(again.frame == 0 && again.generation == 3);
    /* Same page in the same frame: only the generation tells the two
     * residencies apart, and the old token must not reach the new one. */
    assert(zpt_access(t, first, &frame) == ZPT_STALE && frame == 0);
    assert(zpt_pin(t, first) == ZPT_STALE && zpt_unpin(t, first) == ZPT_STALE);
    assert(zpt_evict_commit(t, first) == ZPT_STALE && zpt_evict_abort(t, first) == ZPT_STALE);
    assert(x.frames[0].pin_count == 0 && at(t, 0, ZPT_RESIDENT, 0));
    assert(zpt_access(t, again, &frame) == ZPT_OK && frame == 0);
    return stale_tokens(&x, second, again);
}

/* ---------- pinned pages survive an exhausted pool ---------- */

static uint64_t pinned_tail(struct fixture *x, const struct zpt_token *tokens,
                            struct zpt_token token)
{
    struct zpt_table *t = &x->table;
    struct zpt_token victim;
    uint64_t before;
    /* Page 1 is unpinned and least recently used. Once its eviction begins
     * the frame is still held, so the pool stays exhausted until the commit. */
    victim = must_evict(x, ZPT_OK, 1);
    assert(victim.frame == 1 && victim.page_index == 1 && victim.resource_id == 0);
    before = zpt_digest(t);
    must(x, ZPT_ALL_PINNED, 4, 16, true);      /* the only candidate is mid-eviction */
    must_evict(x, ZPT_ALL_PINNED, UINT32_MAX);
    assert(zpt_unmap(t, 0, 1) == ZPT_MID_EVICTION && zpt_digest(t) == before);
    assert(zpt_evict_abort(t, victim) == ZPT_OK);
    victim = must_evict(x, ZPT_OK, 1);         /* the abort restored the order exactly */
    assert(victim.frame == 1 && zpt_evict_commit(t, victim) == ZPT_OK);
    assert(at(t, 1, ZPT_UNMAPPED, 0) && t->evicting_count == 0);
    token = must(x, ZPT_OK, 4, 16, true);      /* the released frame serves the demand */
    assert(token.frame == 1 && t->resident_count == 3);
    assert(zpt_unpin(t, tokens[2]) == ZPT_OK && zpt_unpin(t, token) == ZPT_STATE);
    return zpt_digest(t);
}

static uint64_t pinned_exhaustion(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token tokens[3], token;
    uint64_t before;
    uint32_t page;
    fixture_init(&x, 3, 2, 4096);
    for (page = 0; page < 3; ++page)
        tokens[page] = must(&x, ZPT_OK, page, 16, false);
    assert(t->free_count == 0 && t->resident_count == 3);
    before = zpt_digest(t);
    must(&x, ZPT_CAPACITY, 3, 16, false);      /* a strict install never evicts */
    assert(zpt_digest(t) == before && t->resident_count == 3);
    token = must(&x, ZPT_OK, 3, 16, true);     /* demand replaces page 0 */
    assert(token.frame == 0 && at(t, 0, ZPT_UNMAPPED, 0));
    assert(t->resident_count == 3 && t->free_count == 0 && t->active_bytes == 48);
    assert(zpt_pin(t, tokens[1]) == ZPT_OK && zpt_pin(t, tokens[1]) == ZPT_OK);
    assert(zpt_pin(t, tokens[2]) == ZPT_OK && zpt_pin(t, token) == ZPT_OK);
    assert(x.frames[0].pin_count == 1 && x.frames[1].pin_count == 2 && x.frames[2].pin_count == 1);
    before = zpt_digest(t);
    must(&x, ZPT_ALL_PINNED, 4, 16, true);     /* every frame is pinned */
    must_evict(&x, ZPT_ALL_PINNED, UINT32_MAX);
    assert(zpt_unmap(t, 0, 1) == ZPT_PINNED && zpt_unmap(t, 0, 2) == ZPT_PINNED);
    assert(zpt_unmap(t, 0, 3) == ZPT_PINNED);
    assert(zpt_digest(t) == before);           /* the table is untouched */
    assert(zpt_unpin(t, tokens[1]) == ZPT_OK && zpt_unpin(t, tokens[1]) == ZPT_OK);
    assert(zpt_pin(t, tokens[0]) == ZPT_STALE);   /* page 0 was replaced */
    return pinned_tail(&x, tokens, token);
}

/* ---------- exact least-recently-used victim order ---------- */

static uint64_t lru_drain(struct fixture *x, struct zpt_token page1)
{
    struct zpt_table *t = &x->table;
    struct zpt_token victim;
    assert(zpt_unpin(t, page1) == ZPT_OK);     /* unpinning does not refresh recency */
    victim = must_evict(x, ZPT_OK, 1);
    assert(victim.frame == 1 && zpt_evict_commit(t, victim) == ZPT_OK);
    victim = must_evict(x, ZPT_OK, 6);
    assert(victim.frame == 3 && zpt_evict_abort(t, victim) == ZPT_OK);
    victim = must_evict(x, ZPT_OK, 6);         /* the abort restored the order exactly */
    assert(victim.frame == 3 && zpt_evict_commit(t, victim) == ZPT_OK);
    victim = must_evict(x, ZPT_OK, 4);
    assert(victim.frame == 0 && zpt_evict_commit(t, victim) == ZPT_OK);
    victim = must_evict(x, ZPT_OK, 7);
    assert(victim.frame == 2 && zpt_evict_commit(t, victim) == ZPT_OK);
    assert(t->resident_count == 0 && t->free_count == 4);
    must_evict(x, ZPT_EMPTY, UINT32_MAX);
    return zpt_digest(t);
}

static uint64_t lru_order(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token page[4], token;
    uint32_t frame, i;
    fixture_init(&x, 4, 4, 4096);
    for (i = 0; i < 4; ++i)
        page[i] = must(&x, ZPT_OK, i, 16, false);
    /* Installation stamped ticks 1..4. Touch page 1, then page 3. */
    assert(zpt_access(t, page[1], &frame) == ZPT_OK && frame == 1);
    assert(zpt_access(t, page[3], &frame) == ZPT_OK && frame == 3);
    /* Recency from oldest: 0, 2, 1, 3. */
    token = must(&x, ZPT_OK, 4, 16, true);
    assert(token.frame == 0 && at(t, 0, ZPT_UNMAPPED, 0));
    token = must(&x, ZPT_OK, 5, 16, true);
    assert(token.frame == 2 && at(t, 2, ZPT_UNMAPPED, 0));
    /* A pin lifts page 1 out of the order, so page 3 is next. */
    assert(zpt_pin(t, page[1]) == ZPT_OK);
    token = must(&x, ZPT_OK, 6, 16, true);
    assert(token.frame == 3 && at(t, 3, ZPT_UNMAPPED, 0));
    assert(at(t, 1, ZPT_RESIDENT, 1) && x.frames[1].pin_count == 1);
    /* A resident fault is a touch: page 4 becomes the newest and page 5 goes. */
    assert(fault(t, 4) == ZPT_HIT);
    token = must(&x, ZPT_OK, 7, 16, true);
    assert(token.frame == 2 && at(t, 5, ZPT_UNMAPPED, 0));
    return lru_drain(&x, page[1]);
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    const uint64_t scenarios[] = {
        lifecycle_queue(), stale_generation(), pinned_exhaustion(), lru_order(),
        queue_order(), budget(), stress(), digest_determinism(),
    };
    init_guards();
    guards();
    guards_dead();
    status_strings();
    saturation();
    for (size_t i = 0; i < sizeof scenarios / sizeof scenarios[0]; ++i)
        digest = (digest ^ scenarios[i]) * UINT64_C(1099511628211);
    if (printf("zpagetab tests: ok, digest %016" PRIx64 "\n", digest) < 0)
        return 1;
    return fflush(stdout) != 0;
}

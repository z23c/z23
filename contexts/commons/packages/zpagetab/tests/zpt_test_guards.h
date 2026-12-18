/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPT_TEST_GUARDS_H
#define ZPT_TEST_GUARDS_H

/* Edge scenarios included once by test_zpagetab.c after zpt_test_checks.h:
 * fault queue order and overflow, byte budget, null / aliasing / range
 * guards, initialization guards, status text, saturating counters and the
 * deterministic digest. */

/* ---------- fault queue order, wrap, removal and overflow ---------- */

/* True when the head request (or the popped one) is the given page. */
static bool request_is(enum zpt_status status, struct zpt_request request, uint32_t r, uint32_t p)
{
    return status == ZPT_OK && request.resource_id == r && request.page_index == p;
}

static bool pop_is(struct zpt_table *t, uint32_t r, uint32_t p)
{
    struct zpt_request request;
    return request_is(zpt_request_pop(t, &request), request, r, p);
}

static bool front_is(struct zpt_table *t, uint32_t r, uint32_t p)
{
    struct zpt_request request;
    return request_is(zpt_request_front(t, &request), request, r, p);
}

static uint64_t queue_wrap(struct fixture *x)
{
    struct zpt_table *t = &x->table;
    struct zpt_request request;
    struct zpt_token token;
    /* The ring holds 5, 3, 8 across a wrap; popping and faulting must keep
     * first-in order through every head position. */
    assert(pop_is(t, 1, 1) && t->queue_count == 2);
    assert(pop_is(t, 0, 3) && fault(t, 1) == ZPT_MISS);   /* page 1 joins behind page 8 */
    assert(t->requested_count == 4);                      /* popped pages stay requested */
    assert(front_is(t, 2, 2) && t->queue_count == 2);     /* a peek keeps page 8 */
    assert(pop_is(t, 2, 2) && front_is(t, 0, 1));         /* then page 1 */
    token = must(x, ZPT_OK, 1, 16, false);   /* installing a queued page removes its request */
    assert(token.frame == 0 && t->queue_count == 0);
    /* Pages 5, 3 and 8 were popped and are still in flight. */
    assert(t->requested_count == 3);
    assert(zpt_request_pop(t, &request) == ZPT_EMPTY && request.resource_id == 0);
    assert(zpt_unmap(t, 0, 3) == ZPT_OK && t->requested_count == 2);
    assert(zpt_unmap(t, 1, 1) == ZPT_OK && zpt_unmap(t, 2, 2) == ZPT_OK);
    assert(t->requested_count == 0 && t->queue_count == 0);
    return zpt_digest(t);
}

static uint64_t queue_order(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    uint64_t before;
    fixture_init(&x, 4, 3, 4096);
    assert(fault(t, 8) == ZPT_MISS && fault(t, 5) == ZPT_MISS);
    assert(fault(t, 8) == ZPT_PENDING && fault(t, 3) == ZPT_MISS);
    assert(t->queue_count == 3 && t->requested_count == 3 && t->faults == 4);
    before = zpt_digest(t);
    assert(fault(t, 0) == ZPT_CAPACITY && zpt_digest(t) == before);   /* queue full */
    assert(at(t, 0, ZPT_UNMAPPED, 0) && t->requested_count == 3);
    assert(fault(t, 0) == ZPT_CAPACITY && t->faults == 4);            /* not recorded */
    /* Unmapping a queued page drops it from the queue and keeps the rest. */
    assert(zpt_unmap(t, 2, 2) == ZPT_OK && t->queue_count == 2);
    assert(zpt_unmap(t, 2, 2) == ZPT_NOT_RESIDENT);
    assert(fault(t, 8) == ZPT_MISS && t->queue_count == 3);
    return queue_wrap(&x);
}

/* ---------- byte budget ---------- */

static uint64_t budget(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token big, token;
    uint32_t frame;
    uint64_t before;
    fixture_init(&x, 2, 2, 100);
    big = must(&x, ZPT_OK, 0, 60, false);
    must(&x, ZPT_BUDGET, 1, 50, false);         /* 60 + 50 exceeds the budget */
    assert(t->active_bytes == 60 && at(t, 1, ZPT_UNMAPPED, 0));
    must(&x, ZPT_OK, 1, 40, false);
    assert(t->active_bytes == 100 && t->free_count == 0);
    must(&x, ZPT_CAPACITY, 2, 10, false);       /* a strict install never evicts */
    before = zpt_digest(t);
    must(&x, ZPT_BUDGET, 2, 70, true);          /* 100 - 60 + 70 exceeds the budget */
    assert(zpt_digest(t) == before && at(t, 0, ZPT_RESIDENT, 0));   /* the victim survives */
    assert(zpt_access(t, big, &frame) == ZPT_OK && frame == 0);
    token = must(&x, ZPT_OK, 2, 40, true);      /* page 1 is now the victim: exactly 100 */
    assert(token.frame == 1 && at(t, 1, ZPT_UNMAPPED, 0) && t->active_bytes == 100);
    must(&x, ZPT_BUDGET, 3, 61, true);          /* replacing page 0 would need 101 */
    token = must(&x, ZPT_OK, 3, 60, true);
    assert(token.frame == 0 && t->active_bytes == 100 && t->resident_count == 2);
    must(&x, ZPT_INVALID, 4, 0, false);         /* a page weighs at least one byte */
    must(&x, ZPT_INVALID, 4, 0, true);
    fixture_init(&x, 2, 2, 0);
    must(&x, ZPT_BUDGET, 0, 1, false);          /* an empty budget admits nothing */
    fixture_init(&x, 2, 2, UINT64_MAX);
    must(&x, ZPT_OK, 0, UINT64_MAX, false);     /* the whole budget in one page */
    must(&x, ZPT_BUDGET, 1, 1, false);
    assert(t->active_bytes == UINT64_MAX && zpt_unmap(t, 0, 0) == ZPT_OK);
    must(&x, ZPT_OK, 1, UINT64_MAX / 2 + 1, false);
    must(&x, ZPT_OK, 2, UINT64_MAX / 2, false); /* fills to UINT64_MAX without wrapping */
    assert(t->active_bytes == UINT64_MAX);
    return zpt_digest(t);
}

/* ---------- null, aliasing and range guards ---------- */

static void guards(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token token, victim;
    struct zpt_mapping mapping;
    uint64_t before;
    fixture_init(&x, 2, 2, 4096);
    token = must(&x, ZPT_OK, 1, 16, false);
    before = zpt_digest(t);
    assert(zpt_lookup(t, 0, 1, NULL) == ZPT_INVALID);
    assert(zpt_lookup(t, 0, 4, &mapping) == ZPT_INVALID && mapping.state == ZPT_UNMAPPED);
    assert(zpt_lookup(t, 3, 0, &mapping) == ZPT_INVALID && mapping.token.generation == 0);
    /* Outputs inside the table's own storage are refused before any write. */
    assert(zpt_lookup(t, 0, 1, (struct zpt_mapping *)(void *)&x.frames[0]) == ZPT_INVALID);
    assert(zpt_lookup(t, 0, 1, (struct zpt_mapping *)(void *)&x.entries[2]) == ZPT_INVALID);
    assert(zpt_lookup(t, 0, 1, (struct zpt_mapping *)(void *)&x.queue[1]) == ZPT_INVALID);
    assert(zpt_lookup(t, 0, 1, (struct zpt_mapping *)(void *)&t->tick) == ZPT_INVALID);
    assert(zpt_lookup(t, 0, 1, (struct zpt_mapping *)(void *)&x.resources[1]) == ZPT_INVALID);
    assert(zpt_fault(t, 0, 4) == ZPT_INVALID && zpt_fault(t, 3, 0) == ZPT_INVALID);
    assert(zpt_install(t, 0, 2, 16, NULL) == ZPT_INVALID);
    assert(zpt_install(t, 0, 2, 16, (struct zpt_token *)(void *)&x.frames[1]) == ZPT_INVALID);
    assert(zpt_demand(t, 0, 2, 16, (struct zpt_token *)(void *)&t->free_count) == ZPT_INVALID);
    victim.generation = 1;
    assert(zpt_install(t, 0, 2, 0, &victim) == ZPT_INVALID && victim.generation == 0);
    assert(zpt_access(t, token, NULL) == ZPT_INVALID);
    assert(zpt_access(t, token, &x.frames[0].pin_count) == ZPT_INVALID);
    assert(zpt_request_pop(t, NULL) == ZPT_INVALID);
    assert(zpt_request_front(t, (struct zpt_request *)(void *)&t->queue_head) == ZPT_INVALID);
    assert(zpt_evict_begin(t, NULL) == ZPT_INVALID);
    assert(zpt_evict_begin(t, (struct zpt_token *)(void *)&x.entries[0]) == ZPT_INVALID);
    assert(zpt_unmap(t, 0, 4) == ZPT_INVALID && zpt_unmap(t, 3, 0) == ZPT_INVALID);
    assert(zpt_digest(t) == before);           /* none of that changed the table */
}

/* A cleared or null table rejects every call and still clears its outputs. */
static void guards_dead(void)
{
    struct fixture x;
    struct zpt_token token = {0}, victim;
    struct zpt_mapping mapping;
    struct zpt_request request;
    struct zpt_table cleared = {0};
    uint32_t frame;
    fixture_init(&x, 2, 2, 4096);
    assert(zpt_digest(NULL) == 0 && zpt_digest(&cleared) == 0);
    assert(zpt_fault(&cleared, 0, 0) == ZPT_INVALID);
    assert(zpt_request_pop(&cleared, &request) == ZPT_INVALID);
    assert(zpt_unmap(&cleared, 0, 0) == ZPT_INVALID);
    assert(zpt_evict_commit(&cleared, token) == ZPT_INVALID);
    assert(zpt_pin(&cleared, token) == ZPT_INVALID && zpt_unpin(&cleared, token) == ZPT_INVALID);
    assert(zpt_evict_abort(&cleared, token) == ZPT_INVALID);
    assert(zpt_lookup(&cleared, 0, 0, &mapping) == ZPT_INVALID && mapping.state == ZPT_UNMAPPED);
    assert(zpt_init(NULL, &x.config, &x.storage) == ZPT_INVALID);
    frame = 5, victim.generation = 1, request.page_index = 7;   /* seeded to observe clearing */
    assert(zpt_access(&cleared, token, &frame) == ZPT_INVALID && frame == 0);
    assert(zpt_demand(&cleared, 0, 0, 1, &victim) == ZPT_INVALID && victim.generation == 0);
    assert(zpt_request_front(&cleared, &request) == ZPT_INVALID && request.page_index == 0);
    frame = 5, victim.generation = 1, request.page_index = 7;   /* a null table clears them too */
    assert(zpt_access(NULL, token, &frame) == ZPT_INVALID && frame == 0);
    assert(zpt_evict_begin(NULL, &victim) == ZPT_INVALID && victim.generation == 0);
    assert(zpt_request_front(NULL, &request) == ZPT_INVALID && request.page_index == 0);
}

/* ---------- initialization guards ---------- */

static void init_guards(void)
{
    struct fixture x;
    struct zpt_config config;
    struct zpt_storage storage;
    uint32_t counts[RESOURCES] = {4, 2, 3};
    memset(&x, 0, sizeof x);
    config = (struct zpt_config){ counts, RESOURCES, 2, 2, 4096 };
    storage = (struct zpt_storage){ x.resources, x.entries, x.frames, x.queue };
    assert(zpt_entry_count(&config) == 9);
    assert(zpt_init(&x.table, &config, &storage) == ZPT_OK && x.table.entry_count == 9);
    assert(x.resources[0].base == 0 && x.resources[1].base == 4 && x.resources[2].base == 6);
    assert(x.resources[2].count == 3 && x.table.free_count == 2 && x.table.free_hint == 0);
    assert(zpt_init(&x.table, NULL, &storage) == ZPT_INVALID && x.table.entries == NULL);
    assert(zpt_init(&x.table, &config, NULL) == ZPT_INVALID && x.table.entries == NULL);
    counts[1] = 0;
    assert(zpt_entry_count(&config) == SIZE_MAX);
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    counts[0] = counts[1] = counts[2] = UINT32_MAX;   /* beyond what the directory can address */
    assert(zpt_entry_count(&config) > UINT32_MAX);
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    counts[0] = 4, counts[1] = 2, counts[2] = 3;
    assert(zpt_entry_count(NULL) == SIZE_MAX);
    config.page_counts = NULL;
    assert(zpt_entry_count(&config) == SIZE_MAX);
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    config.page_counts = counts, config.resource_count = 0;
    assert(zpt_entry_count(&config) == SIZE_MAX);
    config.resource_count = RESOURCES, config.frame_count = 0;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    config.frame_count = 2, config.queue_capacity = 0;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    config.queue_capacity = 2, storage.frames = NULL;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID && x.table.frames == NULL);
    storage.frames = x.frames, storage.queue = NULL;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    /* Overlapping storage is refused before the managed arrays are cleared. */
    storage.queue = x.queue, storage.entries = (struct zpt_pte *)(void *)x.frames;
    x.frames[0].pin_count = 7;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID && x.frames[0].pin_count == 7);
    storage.entries = x.entries, config.page_counts = (const uint32_t *)(void *)x.entries;
    x.entries[0].bytes = 7;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID && x.entries[0].bytes == 7);
    config.page_counts = counts;
    assert(zpt_init((struct zpt_table *)(void *)x.entries, &config, &storage) == ZPT_INVALID);
    config.page_counts = (const uint32_t *)(void *)&x.table;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_INVALID);
    config.page_counts = counts;
    assert(zpt_init(&x.table, &config, &storage) == ZPT_OK && x.table.free_count == 2);
    check_table(&x.table);
    /* A table placed over the caller's own config object, or over the storage
     * descriptor, still initializes from the values read before the clear. */
    union { struct zpt_table table; struct zpt_config config; } over_config;
    union { struct zpt_table table; struct zpt_storage storage; } over_storage;
    over_config.config = config;
    assert(zpt_init(&over_config.table, &over_config.config, &storage) == ZPT_OK);
    assert(over_config.table.entry_count == 9 && over_config.table.free_count == 2);
    over_storage.storage = storage;
    assert(zpt_init(&over_storage.table, &config, &over_storage.storage) == ZPT_OK);
    assert(over_storage.table.entry_count == 9 && over_storage.table.free_count == 2);
    check_table(&over_storage.table);
}

/* ---------- status text and saturating counters ---------- */

static void status_strings(void)
{
    const char *seen[ZPT_BUDGET + 1];
    for (enum zpt_status s = ZPT_OK; s <= ZPT_BUDGET; ++s) {
        const char *name = zpt_status_string(s);
        assert(name != NULL && name[0] != '\0');
        for (enum zpt_status t = ZPT_OK; t < s; ++t)
            assert(strcmp(seen[t], name) != 0);
        seen[s] = name;
    }
    assert(strcmp(zpt_status_string((enum zpt_status)(ZPT_BUDGET + 1)), "unknown status") == 0);
    assert(strcmp(zpt_status_string((enum zpt_status)-1), "unknown status") == 0);
}

static void saturation(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token token;
    uint32_t frame;
    fixture_init(&x, 2, 2, 4096);
    token = must(&x, ZPT_OK, 0, 16, false);
    x.frames[0].pin_count = UINT32_MAX;         /* the boundary itself */
    assert(zpt_pin(t, token) == ZPT_STATE && x.frames[0].pin_count == UINT32_MAX);
    assert(zpt_unpin(t, token) == ZPT_OK && x.frames[0].pin_count == UINT32_MAX - 1);
    x.frames[0].pin_count = 0;
    assert(zpt_unpin(t, token) == ZPT_STATE && x.frames[0].pin_count == 0);
    t->tick = UINT64_MAX;                       /* the tick saturates instead of wrapping */
    assert(zpt_access(t, token, &frame) == ZPT_OK && t->tick == UINT64_MAX);
    assert(x.frames[0].last_access == UINT64_MAX);
    t->generation = UINT64_MAX - 1;
    token = must(&x, ZPT_OK, 1, 16, false);     /* issues UINT64_MAX, the last generation */
    assert(token.generation == UINT64_MAX);
    must(&x, ZPT_STATE, 2, 16, false);          /* no fresh generation is left */
    must(&x, ZPT_STATE, 2, 16, true);
    assert(fault(t, 2) == ZPT_MISS);            /* faults still work; only installs stop */
    check_table(t);
}

/* ---------- deterministic digest ---------- */

static uint64_t replay(void)
{
    struct fixture x;
    struct zpt_table *t = &x.table;
    struct zpt_token token, victim;
    struct zpt_request request;
    uint32_t frame;
    fixture_init(&x, 3, 3, 4096);
    assert(fault(t, 2) == ZPT_MISS && fault(t, 6) == ZPT_MISS && fault(t, 0) == ZPT_MISS);
    assert(zpt_request_pop(t, &request) == ZPT_OK && request.resource_id == 0);
    token = must(&x, ZPT_OK, 2, 256, false);
    assert(zpt_pin(t, token) == ZPT_OK && zpt_request_pop(t, &request) == ZPT_OK);
    must(&x, ZPT_OK, 6, 512, false);
    must(&x, ZPT_OK, 0, 128, false);            /* pool full: 3 of 3, page 2 pinned */
    token = must(&x, ZPT_OK, 5, 64, true);      /* replaces page 6, the oldest unpinned */
    assert(token.frame == 1 && at(t, 6, ZPT_UNMAPPED, 0));
    assert(zpt_access(t, token, &frame) == ZPT_OK && frame == 1);
    victim = must_evict(&x, ZPT_OK, 0);
    assert(zpt_evict_abort(t, victim) == ZPT_OK);
    victim = must_evict(&x, ZPT_OK, 0);
    assert(zpt_evict_commit(t, victim) == ZPT_OK && zpt_unmap(t, 0, 2) == ZPT_PINNED);
    return zpt_digest(t);
}

static uint64_t digest_determinism(void)
{
    struct fixture x;
    uint64_t first = replay(), fresh;
    assert(first == replay() && first == UINT64_C(0xb1dcbeec600dd5c6));   /* regression value */
    fixture_init(&x, 4, 4, 4096);
    fresh = zpt_digest(&x.table);
    assert(fresh != 0 && fresh != first && zpt_digest(&x.table) == fresh);   /* read-only */
    assert(fault(&x.table, 1) == ZPT_MISS && zpt_digest(&x.table) != fresh);
    /* The page is gone again, but the accepted fault is still part of the state. */
    assert(zpt_unmap(&x.table, 0, 1) == ZPT_OK && zpt_digest(&x.table) != fresh);
    return fresh;
}

#endif

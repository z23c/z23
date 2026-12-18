/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPT_TEST_CHECKS_H
#define ZPT_TEST_CHECKS_H

/* Test support included once by test_zpagetab.c: the fixture, an
 * independent invariant checker over public fields, call shorthands and the
 * randomized stress. Pages are numbered 0..8 across three resources holding
 * 4, 2 and 3 pages. */
enum { RESOURCES = 3, ENTRIES = 9, FRAMES = 4, QUEUE = 4 };
static const uint32_t page_counts[RESOURCES] = {4, 2, 3}, page_bases[RESOURCES] = {0, 4, 6};

struct fixture {
    struct zpt_table table;
    struct zpt_config config;
    struct zpt_storage storage;
    struct zpt_resource resources[RESOURCES];
    struct zpt_pte entries[ENTRIES];
    struct zpt_frame frames[FRAMES];
    struct zpt_request queue[QUEUE];
};

static void fixture_init(struct fixture *x, size_t frames, size_t queue, uint64_t budget)
{
    memset(x, 0, sizeof *x);
    x->config = (struct zpt_config){ page_counts, RESOURCES, frames, queue, budget };
    x->storage = (struct zpt_storage){ x->resources, x->entries, x->frames, x->queue };
    assert(zpt_init(&x->table, &x->config, &x->storage) == ZPT_OK);
}

static void split(uint32_t page, uint32_t *r, uint32_t *p)
{
    *r = page < 4 ? 0 : page < 6 ? 1 : 2;
    *p = page - page_bases[*r];
}

/* ---------- independent invariant checks over public fields ---------- */

static uint64_t check_frames(const struct zpt_table *t, size_t *out_free)
{
    uint64_t bytes = 0;
    for (size_t i = 0; i < t->frame_count; ++i) {
        const struct zpt_frame *f = &t->frames[i];
        if (!f->used) {
            assert(f->resource_id == 0 && f->page_index == 0);
            assert(f->pin_count == 0 && f->last_access == 0);
            ++*out_free;
            continue;
        }
        const struct zpt_pte *e = &t->entries[t->resources[f->resource_id].base + f->page_index];
        assert(e->frame == i && (e->state == ZPT_RESIDENT || e->state == ZPT_EVICTING));
        assert(f->pin_count == 0 || e->state != ZPT_EVICTING);
        bytes += e->bytes;
    }
    return bytes;
}

static void check_entries(const struct zpt_table *t, size_t *requested, size_t *evicting,
                          size_t *resident)
{
    for (uint32_t r = 0; r < t->resource_count; ++r) {
        const struct zpt_resource *resource = &t->resources[r];
        assert(resource->count > 0 && resource->base + resource->count <= t->entry_count);
        for (uint32_t p = 0; p < resource->count; ++p) {
            const struct zpt_pte *e = &t->entries[resource->base + p];
            if (e->state == ZPT_UNMAPPED || e->state == ZPT_REQUESTED) {
                assert(e->frame == 0 && e->generation == 0 && e->bytes == 0);
            } else {
                assert(e->frame < t->frame_count && e->generation != 0);
                assert(e->generation <= t->generation);
                const struct zpt_frame *f = &t->frames[e->frame];
                assert(f->used && f->resource_id == r && f->page_index == p);
            }
            *requested += e->state == ZPT_REQUESTED;
            *evicting += e->state == ZPT_EVICTING;
            *resident += e->state == ZPT_RESIDENT || e->state == ZPT_EVICTING;
        }
    }
}

/* Two entries never share a generation, so a token names one residency. */
static void check_generations(const struct zpt_table *t)
{
    for (size_t i = 0; i < t->entry_count; ++i)
        for (size_t j = i + 1; j < t->entry_count; ++j)
            assert(t->entries[i].generation == 0 ||
                   t->entries[j].generation != t->entries[i].generation);
}

static void check_queue(const struct zpt_table *t)
{
    for (size_t i = 0; i < t->queue_count; ++i) {
        const struct zpt_request *a = &t->queue[(t->queue_head + i) % t->queue_capacity];
        const struct zpt_pte *e = &t->entries[t->resources[a->resource_id].base + a->page_index];
        assert(e->state == ZPT_REQUESTED);
        for (size_t j = i + 1; j < t->queue_count; ++j) {
            const struct zpt_request *b = &t->queue[(t->queue_head + j) % t->queue_capacity];
            assert(a->resource_id != b->resource_id || a->page_index != b->page_index);
        }
    }
}

static void check_table(const struct zpt_table *t)
{
    size_t free_frames = 0, requested = 0, evicting = 0, resident = 0;
    uint64_t bytes = check_frames(t, &free_frames);
    check_entries(t, &requested, &evicting, &resident);
    check_generations(t);
    check_queue(t);
    assert(t->resident_count + t->free_count == t->frame_count);
    assert(free_frames == t->free_count && resident == t->resident_count);
    assert(requested == t->requested_count && evicting == t->evicting_count);
    assert(bytes == t->active_bytes && t->active_bytes <= t->byte_budget);
    assert(t->queue_count <= t->requested_count && t->evicting_count <= t->resident_count);
}

/* ---------- shorthands: every call is followed by the invariant check ---------- */

static struct zpt_mapping look(const struct zpt_table *t, uint32_t page)
{
    struct zpt_mapping mapping;
    uint32_t r, p;
    split(page, &r, &p);
    assert(zpt_lookup(t, r, p, &mapping) == ZPT_OK);
    return mapping;
}

static bool at(const struct zpt_table *t, uint32_t page, enum zpt_state state, uint32_t frame)
{
    struct zpt_mapping mapping = look(t, page);
    return mapping.state == state && mapping.token.frame == frame;
}

static enum zpt_status fault(struct zpt_table *t, uint32_t page)
{
    uint32_t r, p;
    split(page, &r, &p);
    enum zpt_status status = zpt_fault(t, r, p);
    check_table(t);
    return status;
}

/* Installs (or demands) a page and requires the expected status; a rejection
 * must also leave the token cleared. */
static struct zpt_token must(struct fixture *x, enum zpt_status want, uint32_t page,
                             uint64_t bytes, bool demand)
{
    struct zpt_token token;
    uint32_t r, p;
    split(page, &r, &p);
    enum zpt_status status = demand ? zpt_demand(&x->table, r, p, bytes, &token)
                                    : zpt_install(&x->table, r, p, bytes, &token);
    assert(status == want);
    if (want != ZPT_OK) {
        assert(token.generation == 0 && token.frame == 0);
        assert(token.resource_id == 0 && token.page_index == 0);
    }
    check_table(&x->table);
    return token;
}

/* Begins an eviction and requires the expected status and victim page. */
static struct zpt_token must_evict(struct fixture *x, enum zpt_status want, uint32_t want_page)
{
    struct zpt_token victim;
    uint32_t r, p;
    assert(zpt_evict_begin(&x->table, &victim) == want);
    if (want == ZPT_OK) {
        split(want_page, &r, &p);
        assert(victim.resource_id == r && victim.page_index == p && victim.generation != 0);
    }
    check_table(&x->table);
    return victim;
}

/* ---------- randomized stress against the invariants ---------- */

static uint64_t random_state = UINT64_C(0x243f6a8885a308d3);

static uint32_t next_random(void)
{
    random_state ^= random_state >> 12;
    random_state ^= random_state << 25;
    random_state ^= random_state >> 27;
    return (uint32_t)(random_state * UINT64_C(2685821657736338717) >> 24);
}

/* Independent restatement of the victim rule over public fields. */
static uint32_t oracle_victim(const struct zpt_table *t)
{
    uint32_t best = UINT32_MAX;
    for (size_t i = 0; i < t->frame_count; ++i) {
        const struct zpt_frame *f = &t->frames[i];
        if (!f->used || f->pin_count != 0)
            continue;
        const struct zpt_pte *e = &t->entries[t->resources[f->resource_id].base + f->page_index];
        if (e->state != ZPT_RESIDENT)
            continue;
        if (best != UINT32_MAX && f->last_access >= t->frames[best].last_access)
            continue;
        best = (uint32_t)i;
    }
    return best;
}

static bool accepted(enum zpt_status status)
{
    return status == ZPT_OK || status == ZPT_MISS || status == ZPT_HIT ||
           status == ZPT_PENDING || status == ZPT_EMPTY;
}

static enum zpt_status flip_pin(struct zpt_table *t, struct zpt_token token)
{
    return next_random() & 1 ? zpt_pin(t, token) : zpt_unpin(t, token);
}

/* The loader step: take the oldest request and make it resident. A demand
 * the pool cannot serve must leave the table untouched; its request is then
 * dropped, and the step completes either way. */
static enum zpt_status load(struct zpt_table *t, struct zpt_token *tokens)
{
    struct zpt_request request;
    struct zpt_token token;
    uint64_t before;
    enum zpt_status status = zpt_request_pop(t, &request);
    if (status != ZPT_OK)
        return status;
    before = zpt_digest(t);
    status = zpt_demand(t, request.resource_id, request.page_index,
                        1 + next_random() % 900, &token);
    if (status == ZPT_OK) {
        tokens[page_bases[request.resource_id] + request.page_index] = token;
    } else {
        assert(zpt_digest(t) == before);   /* the rejected demand changed nothing */
        assert(zpt_unmap(t, request.resource_id, request.page_index) == ZPT_OK);
    }
    return ZPT_OK;
}

static enum zpt_status evict_random(struct zpt_table *t, uint32_t expected)
{
    struct zpt_token victim;
    enum zpt_status status = zpt_evict_begin(t, &victim);
    assert((status == ZPT_OK) == (expected != UINT32_MAX));   /* the oracle agrees */
    if (status != ZPT_OK)
        return status;
    assert(victim.frame == expected && victim.generation != 0);
    if (next_random() % 4 == 0)
        return zpt_evict_abort(t, victim);
    return zpt_evict_commit(t, victim);
}

static uint64_t stress(void)
{
    struct fixture x;
    struct zpt_token tokens[ENTRIES], token;
    uint32_t frame, expected;
    uint64_t before, rejections = 0;
    fixture_init(&x, FRAMES, QUEUE, 3000);
    memset(tokens, 0, sizeof tokens);
    for (unsigned step = 0; step < 40000; ++step) {
        uint32_t r, p, page = next_random() % ENTRIES;
        bool full = x.table.free_count == 0;
        token = (struct zpt_token){0};
        split(page, &r, &p);
        before = zpt_digest(&x.table);         /* a rejection must leave this unchanged */
        expected = oracle_victim(&x.table);
        enum zpt_status status;
        switch (next_random() % 9) {
        case 0: case 5: status = zpt_fault(&x.table, r, p); break;
        case 1: status = load(&x.table, tokens); break;
        case 2: status = zpt_install(&x.table, r, p, 1 + next_random() % 900, &token); break;
        case 3: status = zpt_demand(&x.table, r, p, 1 + next_random() % 900, &token); break;
        case 4: status = zpt_access(&x.table, tokens[page], &frame); break;
        case 6: status = flip_pin(&x.table, tokens[page]); break;
        case 7: status = evict_random(&x.table, expected); break;
        default: status = zpt_unmap(&x.table, r, p); break;
        }
        if (status == ZPT_OK && token.generation != 0) {
            tokens[page] = token;
            /* A full pool hands over the oracle's victim. */
            assert(!full || token.frame == expected);
        }
        if (!accepted(status)) {
            ++rejections;
            assert(zpt_digest(&x.table) == before);
        }
        check_table(&x.table);
    }
    assert(rejections > 5000);                  /* the rejection paths were exercised heavily */
    return zpt_digest(&x.table);
}

#endif

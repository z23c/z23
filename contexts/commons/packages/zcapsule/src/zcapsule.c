/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcapsule/zcapsule.h"

#include <string.h>

static bool same_contract(const struct zcap_contract *a, const struct zcap_contract *b)
{
    return a->contract_id == b->contract_id && a->abi_major == b->abi_major &&
           a->abi_minor == b->abi_minor && a->max_lines == b->max_lines &&
           a->max_cyclomatic == b->max_cyclomatic &&
           a->require_zero_heap == b->require_zero_heap &&
           a->require_distinct_auditor == b->require_distinct_auditor &&
           a->allowed_caps_mask == b->allowed_caps_mask &&
           a->expected_test_digest == b->expected_test_digest;
}

static bool valid_family(const char *name)
{
    return name[0] && memchr(name, 0, ZCAP_FAMILY_BYTES);
}

static bool valid_root(const uint8_t *root)
{
    static const uint8_t empty[ZCAP_ROOT_BYTES] = {0};
    return memcmp(root, empty, sizeof empty) != 0;
}

static bool within_limits(const struct zcap_contract *c, const struct zcap_candidate *p)
{
    return p->line_count && p->line_count <= c->max_lines && c->max_lines <= 1500 &&
           p->cyclomatic_max && p->cyclomatic_max <= c->max_cyclomatic &&
           c->max_cyclomatic <= 15;
}

static bool conforms(const struct zcap_contract *c, const struct zcap_candidate *p)
{
    if (!valid_family(p->author_family) || !valid_family(p->auditor_family))
        return false;
    if (c->require_distinct_auditor && !strcmp(p->author_family, p->auditor_family))
        return false;
    return within_limits(c, p) && (!c->require_zero_heap || !p->heap_allocs) &&
           !(p->requested_caps & ~c->allowed_caps_mask) &&
           p->observed_digest == c->expected_test_digest && valid_root(p->chunk_root);
}

bool zcap_admit_candidate(const struct zcap_contract *c, const struct zcap_candidate *p,
                          struct zcap_entry *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!c || !p || !conforms(c, p))
        return false;
    *out = (struct zcap_entry){ *c, *p, ZCAP_ADMITTED };
    return true;
}

static bool precedes(const struct zcap_candidate *a, const struct zcap_candidate *b)
{
    if (a->bench_ns != b->bench_ns)
        return a->bench_ns < b->bench_ns;
    if (a->binary_bytes != b->binary_bytes)
        return a->binary_bytes < b->binary_bytes;
    if (a->line_count != b->line_count)
        return a->line_count < b->line_count;
    return memcmp(a->chunk_root, b->chunk_root, ZCAP_ROOT_BYTES) < 0;
}

bool zcap_select_winner(struct zcap_entry entries[], size_t count, size_t *winner)
{
    if (!winner)
        return false;
    *winner = 0;
    if (!entries || !count || count > ZCAP_LIMIT)
        return false;
    size_t best = 0;
    for (size_t i = 0; i < count; ++i) {
        const struct zcap_entry *e = &entries[i];
        if (e->state != ZCAP_ADMITTED || !same_contract(&entries[0].contract, &e->contract) ||
            !conforms(&e->contract, &e->candidate))
            return false;
        if (precedes(&e->candidate, &entries[best].candidate))
            best = i;
    }
    for (size_t i = 0; i < count; ++i)
        entries[i].state = i == best ? ZCAP_WINNER : ZCAP_DISPOSABLE_GC;
    *winner = best;
    return true;
}

static bool begin(struct zcap_ledger *l, struct zcap_generation *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!l)
        return false;
    while (atomic_exchange_explicit(&l->busy, true, memory_order_acquire)) {
        /* All critical sections below are constant work. */
    }
    return true;
}

static bool finish(struct zcap_ledger *l, struct zcap_generation *out, bool ok)
{
    if (ok)
        *out = l->ring[l->head];
    atomic_store_explicit(&l->busy, false, memory_order_release);
    return ok;
}

static bool active_valid(const struct zcap_ledger *l)
{
    return l->count && l->count <= ZCAP_LIMIT && l->head < ZCAP_LIMIT &&
           l->ring[l->head].number && l->ring[l->head].number <= l->serial &&
           valid_root(l->ring[l->head].chunk_root);
}

bool zcap_ledger_active(struct zcap_ledger *l, struct zcap_generation *out)
{
    if (!begin(l, out))
        return false;
    return finish(l, out, active_valid(l));
}

bool zcap_ledger_promote(struct zcap_ledger *l, const struct zcap_entry *e,
                         struct zcap_generation *out)
{
    if (!begin(l, out))
        return false;
    if (!e || e->state != ZCAP_WINNER || !conforms(&e->contract, &e->candidate) ||
        l->serial == UINT64_MAX)
        return finish(l, out, false);
    if (l->count) {
        if (!active_valid(l) || !same_contract(&l->contract, &e->contract))
            return finish(l, out, false);
        l->head = (l->head + 1) % ZCAP_LIMIT;
    } else {
        if (l->serial || l->head)
            return finish(l, out, false);
        l->contract = e->contract;
    }
    if (l->count < ZCAP_LIMIT)
        ++l->count;
    struct zcap_generation *g = &l->ring[l->head];
    g->number = ++l->serial;
    memcpy(g->chunk_root, e->candidate.chunk_root, ZCAP_ROOT_BYTES);
    return finish(l, out, true);
}

bool zcap_ledger_rollback(struct zcap_ledger *l, struct zcap_generation *out)
{
    if (!begin(l, out))
        return false;
    if (!active_valid(l) || l->count < 2)
        return finish(l, out, false);
    size_t prev = (l->head + ZCAP_LIMIT - 1) % ZCAP_LIMIT;
    const struct zcap_generation *g = &l->ring[prev];
    if (!g->number || g->number >= l->ring[l->head].number || !valid_root(g->chunk_root))
        return finish(l, out, false);
    l->head = prev;
    --l->count;
    return finish(l, out, true);
}

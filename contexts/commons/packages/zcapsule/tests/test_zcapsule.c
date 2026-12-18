/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcapsule/zcapsule.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const struct zcap_contract policy = {
    .contract_id = 348, .abi_major = 1, .max_lines = 1500, .max_cyclomatic = 15,
    .require_zero_heap = true, .require_distinct_auditor = true,
    .allowed_caps_mask = 1, .expected_test_digest = UINT64_C(0xa430d84680aabd0b)
};
static const struct zcap_candidate sol = {
    .author_family = "Sol", .auditor_family = "Kimi", .line_count = 1500,
    .cyclomatic_max = 15, .requested_caps = 1, .observed_digest = UINT64_C(0xa430d84680aabd0b),
    .bench_ns = 80, .binary_bytes = 256, .chunk_root = {1}
};

static void reject(struct zcap_contract c, struct zcap_candidate p)
{
    struct zcap_entry e;
    const unsigned char zero[sizeof e] = {0};
    memset(&e, 1, sizeof e);
    assert(!zcap_admit_candidate(&c, &p, &e));
    assert(!memcmp(&e, zero, sizeof e));
}

static void admission(void)
{
    struct zcap_candidate p = sol;
    ++p.line_count;
    reject(policy, p);
    p = sol;
    memcpy(p.auditor_family, p.author_family, sizeof p.author_family);
    reject(policy, p);
    p = sol;
    p.requested_caps |= UINT64_C(1) << 63;
    reject(policy, p);
    p = sol;
    ++p.cyclomatic_max;
    reject(policy, p);
    p = sol;
    ++p.heap_allocs;
    reject(policy, p);
    p = sol;
    ++p.observed_digest;
    reject(policy, p);
    p = sol;
    p.chunk_root[0] = 0;
    reject(policy, p);
    p = sol;
    memset(p.author_family, 'x', sizeof p.author_family);
    reject(policy, p);
    struct zcap_contract c = policy;
    ++c.max_lines;
    reject(c, sol);
    c = policy;
    ++c.max_cyclomatic;
    reject(c, sol);
    c = policy;
    --c.max_lines;
    reject(c, sol);
}

static void tournament(void)
{
    struct zcap_entry e[ZCAP_LIMIT];
    size_t best = 99;
    assert(!zcap_select_winner(e, 0, &best) && best == 0);
    assert(!zcap_select_winner(e, ZCAP_LIMIT + 1, &best));
    for (size_t i = 0; i < ZCAP_LIMIT; ++i) {
        struct zcap_candidate p = sol;
        p.chunk_root[31] = (uint8_t)(ZCAP_LIMIT - i);
        assert(zcap_admit_candidate(&policy, &p, &e[i]));
    }
    ++e[15].contract.abi_minor;
    assert(!zcap_select_winner(e, ZCAP_LIMIT, &best));
    assert(e[0].state == ZCAP_ADMITTED);
    --e[15].contract.abi_minor;
    e[15].candidate.binary_bytes++;
    e[14].candidate.line_count--;
    e[13].candidate.line_count--;
    e[12].candidate.binary_bytes--;
    e[11].candidate.binary_bytes--;
    e[10].candidate.binary_bytes--;
    e[10].candidate.line_count--;
    e[11].candidate.line_count--;
    assert(zcap_select_winner(e, ZCAP_LIMIT, &best) && best == 11);
    for (size_t i = 0; i < ZCAP_LIMIT; ++i)
        assert(e[i].state == (i == best ? ZCAP_WINNER : ZCAP_DISPOSABLE_GC));
    assert(!zcap_select_winner(e, ZCAP_LIMIT, &best));
}

static void history(void)
{
    struct zcap_ledger l = {0};
    struct zcap_generation g;
    struct zcap_entry e;
    size_t best;
    assert(!zcap_ledger_active(&l, &g));
    assert(!zcap_ledger_rollback(&l, &g));
    for (unsigned i = 1; i <= 35; ++i) {
        struct zcap_candidate p = sol;
        p.chunk_root[0] = (uint8_t)i;
        p.bench_ns -= i;
        assert(zcap_admit_candidate(&policy, &p, &e));
        assert(!zcap_ledger_promote(&l, &e, &g));
        assert(zcap_select_winner(&e, 1, &best));
        assert(zcap_ledger_promote(&l, &e, &g) && g.number == i);
    }
    ++e.contract.contract_id;
    assert(!zcap_ledger_promote(&l, &e, &g));
    --e.contract.contract_id;
    for (unsigned i = 34; i >= 20; --i) {
        assert(zcap_ledger_rollback(&l, &g));
        assert(g.number == i && g.chunk_root[0] == i);
    }
    assert(!zcap_ledger_rollback(&l, &g));
    const unsigned char zero[sizeof g] = {0};
    assert(!memcmp(&g, zero, sizeof g));
    assert(zcap_ledger_active(&l, &g) && g.number == 20);
    assert(zcap_ledger_promote(&l, &e, &g) && g.number == 36);
    assert(zcap_ledger_rollback(&l, &g) && g.number == 20);
}

int main(void)
{
    admission();
    tournament();
    history();
    static const char names[][ZCAP_FAMILY_BYTES] = {"Sol", "Kimi", "GLM", "Grok"};
    static const unsigned times[] = {80, 65, 40, 55};
    struct zcap_entry entries[4];
    for (size_t i = 0; i < 4; ++i) {
        struct zcap_candidate p = sol;
        memcpy(p.author_family, names[i], sizeof p.author_family);
        memcpy(p.auditor_family, names[(i + 1) % 4], sizeof p.auditor_family);
        p.bench_ns = times[i];
        p.chunk_root[0] = (uint8_t)(i + 1);
        assert(zcap_admit_candidate(&policy, &p, &entries[i]));
    }
    struct zcap_ledger l = {0};
    struct zcap_generation g;
    struct zcap_entry first = entries[0];
    size_t best;
    assert(zcap_select_winner(&first, 1, &best));
    assert(zcap_ledger_promote(&l, &first, &g) && g.number == 1);
    assert(zcap_select_winner(entries, 4, &best) && best == 2);
    assert(entries[3].state == ZCAP_DISPOSABLE_GC);
    assert(!zcap_ledger_promote(&l, &entries[3], &g));
    assert(zcap_ledger_promote(&l, &entries[best], &g) && g.number == 2);
    assert(g.chunk_root[0] == 3);
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < ZCAP_ROOT_BYTES; ++i)
        hash = (hash ^ g.chunk_root[i]) * UINT64_C(1099511628211);
    assert(zcap_ledger_rollback(&l, &g) && g.number == 1);
    assert(!memcmp(g.chunk_root, sol.chunk_root, ZCAP_ROOT_BYTES));
    assert(!zcap_ledger_rollback(&l, &g));
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}

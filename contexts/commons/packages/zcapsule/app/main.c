/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcapsule/zcapsule.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static const struct zcap_contract contract = {
    .contract_id = 348, .abi_major = 1, .max_lines = 1500, .max_cyclomatic = 15,
    .require_zero_heap = true, .require_distinct_auditor = true,
    .allowed_caps_mask = 1, .expected_test_digest = UINT64_C(0xa430d84680aabd0b)
};

static bool rejected(struct zcap_candidate p)
{
    struct zcap_entry entry;
    p.line_count = 1501;
    if (zcap_admit_candidate(&contract, &p, &entry))
        return false;
    p.line_count = 100;
    p.requested_caps = 2;
    if (zcap_admit_candidate(&contract, &p, &entry))
        return false;
    p.requested_caps = 1;
    memcpy(p.auditor_family, p.author_family, sizeof p.author_family);
    return !zcap_admit_candidate(&contract, &p, &entry);
}

static bool race(struct zcap_ledger *ledger, struct zcap_generation *g)
{
    static const char names[][ZCAP_FAMILY_BYTES] = {"Sol", "Kimi", "GLM", "Grok"};
    static const unsigned times[] = {80, 65, 40, 55};
    struct zcap_entry entries[4];
    struct zcap_candidate p = {
        .auditor_family = "Independent", .line_count = 100, .cyclomatic_max = 5,
        .requested_caps = 1, .observed_digest = contract.expected_test_digest,
        .binary_bytes = 2048
    };
    for (size_t i = 0; i < 4; ++i) {
        memcpy(p.author_family, names[i], sizeof p.author_family);
        p.chunk_root[0] = (uint8_t)(i + 1);
        p.bench_ns = times[i];
        if (!zcap_admit_candidate(&contract, &p, &entries[i]))
            return false;
    }
    size_t best;
    struct zcap_entry first = entries[0];
    if (!rejected(p) || !zcap_select_winner(&first, 1, &best) ||
        !zcap_ledger_promote(ledger, &first, g) || g->number != 1)
        return false;
    if (!zcap_select_winner(entries, 4, &best) || best != 2 ||
        entries[3].state != ZCAP_DISPOSABLE_GC)
        return false;
    return zcap_ledger_promote(ledger, &entries[best], g) && g->number == 2;
}

int main(void)
{
    struct zcap_ledger ledger = {0};
    struct zcap_generation g;
    if (!race(&ledger, &g))
        return 1;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < ZCAP_ROOT_BYTES; ++i)
        hash = (hash ^ g.chunk_root[i]) * UINT64_C(1099511628211);
    if (!zcap_ledger_rollback(&ledger, &g) || g.number != 1 || g.chunk_root[0] != 1 ||
        zcap_ledger_rollback(&ledger, &g))
        return 1;
    printf("GLM won, restored Sol, FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}

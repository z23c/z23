/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCAPSULE_H
#define ZCAPSULE_H

#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

enum { ZCAP_LIMIT = 16, ZCAP_ROOT_BYTES = 32, ZCAP_FAMILY_BYTES = 32 };

struct zcap_contract {
    uint64_t contract_id;
    uint32_t abi_major, abi_minor, max_lines, max_cyclomatic;
    bool require_zero_heap, require_distinct_auditor;
    uint64_t allowed_caps_mask, expected_test_digest;
};

struct zcap_candidate {
    char author_family[ZCAP_FAMILY_BYTES], auditor_family[ZCAP_FAMILY_BYTES];
    uint32_t line_count, cyclomatic_max, heap_allocs;
    uint64_t requested_caps, observed_digest, bench_ns, binary_bytes;
    uint8_t chunk_root[ZCAP_ROOT_BYTES];
};

enum zcap_state { ZCAP_EMPTY, ZCAP_ADMITTED, ZCAP_WINNER, ZCAP_DISPOSABLE_GC };

struct zcap_entry {
    struct zcap_contract contract;
    struct zcap_candidate candidate;
    enum zcap_state state;
};

struct zcap_generation {
    uint64_t number;
    uint8_t chunk_root[ZCAP_ROOT_BYTES];
};

/* Initialize once with = {0}. Access shared state only through the API. */
struct zcap_ledger {
    atomic_bool busy;
    struct zcap_contract contract;
    struct zcap_generation ring[ZCAP_LIMIT];
    size_t head, count;
    uint64_t serial;
};

/* Output storage must be separate from inputs. Failures clear outputs
 * and preserve in/out arrays and ledger contents. */
bool zcap_admit_candidate(const struct zcap_contract *contract,
                          const struct zcap_candidate *candidate, struct zcap_entry *out);
bool zcap_select_winner(struct zcap_entry entries[], size_t count, size_t *winner);
bool zcap_ledger_promote(struct zcap_ledger *ledger, const struct zcap_entry *winner,
                         struct zcap_generation *out);
bool zcap_ledger_rollback(struct zcap_ledger *ledger, struct zcap_generation *out);
bool zcap_ledger_active(struct zcap_ledger *ledger, struct zcap_generation *out);

#endif

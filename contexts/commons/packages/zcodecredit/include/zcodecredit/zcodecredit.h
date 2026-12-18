/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCODECREDIT_H
#define ZCODECREDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Receiver-sovereign contribution ledger.
 *
 * A host chooses which verifiers it trusts and how much storage and
 * bandwidth-ratio credit a verified contribution earns. Every receipt is
 * checked fail-closed. All state lives in a caller-owned struct; the
 * library allocates nothing on the heap.
 */

#define ZCC_ID_BYTES 32u
#define ZCC_MAX_VERIFIERS 8u
#define ZCC_MAX_RECEIPTS 512u

/* Legacy identity helper kept for existing callers. */
unsigned zcodecredit_value(unsigned x);

enum zcc_status {
    ZCC_OK = 0,
    ZCC_ERR_NULL = 1,
    ZCC_ERR_POLICY = 2,
    ZCC_ERR_ZERO_ID = 3,
    ZCC_ERR_KIND = 4,
    ZCC_ERR_UNKNOWN_VERIFIER = 5,
    ZCC_ERR_TESTS_FAILED = 6,
    ZCC_ERR_QUORUM = 7,
    ZCC_ERR_EPOCH = 8,
    ZCC_ERR_DUPLICATE = 9,
    ZCC_ERR_EPOCH_CAP = 10,
    ZCC_ERR_CAPACITY = 11,
    ZCC_ERR_OVERFLOW = 12,
};

enum zcc_kind {
    ZCC_KIND_C23_PACKAGE = 1,  /* earns the per-package grant */
    ZCC_KIND_REPRO_ATTEST = 2, /* earns the per-reproduction grant */
    ZCC_KIND_TEST_FIX = 3,     /* earns the per-reproduction grant */
};

/* Host-local policy. Every field is set by the host; zero values are refused
 * where they would make the policy meaningless. */
struct zcc_policy {
    uint8_t verifier_ids[ZCC_MAX_VERIFIERS][ZCC_ID_BYTES];
    unsigned verifier_count;          /* 1..ZCC_MAX_VERIFIERS */
    uint64_t storage_per_pkg_bytes;   /* must be non-zero */
    uint64_t storage_per_repro_bytes; /* must be non-zero */
    uint64_t bw_per_pkg_bytes;
    uint64_t bw_per_repro_bytes;
    unsigned min_quorum;              /* must be >= 1 */
    unsigned max_grants_per_epoch;    /* per contributor; must be >= 1 */
    uint64_t epoch_credit_cap_bytes;  /* per contributor, storage + bandwidth */
    uint64_t lease_epochs;            /* must be >= 1 */
};

struct zcc_receipt {
    uint8_t contributor_id[ZCC_ID_BYTES];
    uint8_t package_root[ZCC_ID_BYTES];
    uint8_t verifier_id[ZCC_ID_BYTES];
    enum zcc_kind kind;
    unsigned quorum_count;
    bool tests_passed;
    uint64_t epoch;
};

struct zcc_grant {
    struct zcc_receipt receipt;
    uint64_t storage_bytes;
    uint64_t bandwidth_bytes;
};

struct zcc_ledger {
    struct zcc_policy policy;
    uint64_t epoch;
    unsigned count;
    struct zcc_grant grants[ZCC_MAX_RECEIPTS];
};

struct zcc_entitlement {
    uint64_t storage_quota_bytes;
    uint64_t bandwidth_credit_bytes;
    unsigned active_grants;
};

/* Resets the ledger from a policy, clearing the entire ledger on error. */
enum zcc_status zcc_ledger_init(struct zcc_ledger *l, const struct zcc_policy *p);

/* Admits one receipt for the current epoch. On any refusal the ledger is
 * unchanged. Duplicate (package_root, kind, contributor_id) keys are refused
 * forever, even after their lease has expired. */
enum zcc_status zcc_admit_receipt(struct zcc_ledger *l, const struct zcc_receipt *r);

/* Moves the ledger to a strictly later epoch. */
enum zcc_status zcc_advance_epoch(struct zcc_ledger *l, uint64_t epoch);

/* Sums the grants still inside their lease. `out` is zeroed on every path. */
enum zcc_status zcc_query_entitlement(const struct zcc_ledger *l,
                                      const uint8_t contributor_id[ZCC_ID_BYTES],
                                      struct zcc_entitlement *out);

#endif

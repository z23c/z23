/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcodecredit/zcodecredit.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Admits one verified package receipt from a trusted verifier and prints the
 * resulting entitlement. Runs entirely on caller-owned storage. */
static struct zcc_ledger ledger;

int main(void)
{
    struct zcc_policy policy;
    struct zcc_receipt receipt;
    struct zcc_entitlement entitlement;

    memset(&policy, 0, sizeof policy);
    memset(policy.verifier_ids[0], 0xA1, ZCC_ID_BYTES);
    policy.verifier_count = 1u;
    policy.storage_per_pkg_bytes = UINT64_C(1) << 20;
    policy.storage_per_repro_bytes = UINT64_C(1) << 18;
    policy.bw_per_pkg_bytes = UINT64_C(1) << 16;
    policy.bw_per_repro_bytes = UINT64_C(1) << 14;
    policy.min_quorum = 2u;
    policy.max_grants_per_epoch = 4u;
    policy.epoch_credit_cap_bytes = UINT64_C(1) << 24;
    policy.lease_epochs = 8u;

    if (zcc_ledger_init(&ledger, &policy) != ZCC_OK) {
        fprintf(stderr, "policy refused\n");
        return 1;
    }

    memset(&receipt, 0, sizeof receipt);
    memset(receipt.contributor_id, 0x02, ZCC_ID_BYTES);
    memset(receipt.package_root, 0x03, ZCC_ID_BYTES);
    memset(receipt.verifier_id, 0xA1, ZCC_ID_BYTES);
    receipt.kind = ZCC_KIND_C23_PACKAGE;
    receipt.quorum_count = 2u;
    receipt.tests_passed = true;
    receipt.epoch = ledger.epoch;

    enum zcc_status st = zcc_admit_receipt(&ledger, &receipt);
    if (st != ZCC_OK) {
        fprintf(stderr, "receipt refused: %d\n", (int)st);
        return 1;
    }
    st = zcc_query_entitlement(&ledger, receipt.contributor_id, &entitlement);
    if (st != ZCC_OK) {
        fprintf(stderr, "query refused: %d\n", (int)st);
        return 1;
    }
    printf("storage_quota_bytes=%" PRIu64 "\n", entitlement.storage_quota_bytes);
    printf("bandwidth_credit_bytes=%" PRIu64 "\n", entitlement.bandwidth_credit_bytes);
    printf("active_grants=%u\n", entitlement.active_grants);
    printf("%u\n", zcodecredit_value(42u));
    return 0;
}

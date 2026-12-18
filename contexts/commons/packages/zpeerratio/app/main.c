/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpeerratio/zpeerratio.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static struct zpr_ledger ledger;
    static struct zpr_store store;
    static struct zpr_evicted evicted;
    const struct zpr_config cfg = {
        .global_bps_cap = 65536, .peer_bps_cap = 16384,
        .grace_bytes = 32768, .min_ratio_milli = 500, .unchoke_slots = 4};
    const uint8_t seeder[ZPR_ID_BYTES] = {1}, newcomer[ZPR_ID_BYTES] = {2};
    const uint8_t avatar[ZPR_ID_BYTES] = {3};
    struct zpr_round round;
    uint64_t to_seeder = 0, to_newcomer = 0;

    if (!zpr_init(&ledger, &cfg) ||
        !zpr_record_upload(&ledger, seeder, UINT64_C(1) << 20) ||
        !zpr_add_peer(&ledger, newcomer) ||
        !zpr_schedule_round(&ledger, &round) ||
        !zpr_admit_request(&ledger, seeder, UINT64_C(1) << 20, &to_seeder) ||
        !zpr_admit_request(&ledger, newcomer, UINT64_C(1) << 20, &to_newcomer) ||
        !zpr_store_init(&store, UINT64_C(1) << 20) ||
        !zpr_store_admit(&store, avatar, 4096, 0, 1, &evicted) ||
        !zpr_store_pin(&store, avatar, true))
        return 1;
    printf("seeder %" PRIu64 " newcomer %" PRIu64 " pinned %" PRIu64 "\n",
           to_seeder, to_newcomer, store.pinned_bytes);
    return 0;
}

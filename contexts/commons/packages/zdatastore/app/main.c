/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Small demo program for the zdatastore package: write a CAS-versioned
 * player record, read it back, and print its version and FNV digest.
 */
#include "zdatastore/zdatastore.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zds_store store;
    zds_board board;
    zds_board_row top[1];
    uint8_t buf[ZDS_VALUE_MAX];
    uint32_t len = 0u, schema = 0u, n = 0u;
    uint64_t version = 0u;
    int rc;

    rc = zds_store_init(&store, 1u);
    if (rc == ZDS_OK)
        rc = zds_put_cas(&store, "player:42", "coins=100", 9u, 0u, NULL);
    if (rc == ZDS_OK)
        rc = zds_get(&store, "player:42", buf, sizeof buf, &len, &version,
                     &schema);
    if (rc == ZDS_OK) {
        (void)zds_board_init(&board);
        (void)zds_board_upsert(&board, "player:42", 100);
        (void)zds_board_top_k(&board, 1, top, 1u, &n);
    }
    printf("version=%" PRIu64 " schema=%u score=%lld fnv=%016" PRIx64 "\n",
           version, (unsigned)schema,
           (rc == ZDS_OK) ? (long long)top[0].score : 0LL,
           zds_fnv1a64(buf, (rc == ZDS_OK) ? len : 0u));
    return 0;
}

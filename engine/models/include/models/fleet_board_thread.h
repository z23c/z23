/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Checked chronological reads of a board root and direct replies. */
#ifndef ZCL_MODEL_FLEET_BOARD_THREAD_H
#define ZCL_MODEL_FLEET_BOARD_THREAD_H

#include "models/fleet_board_post.h"

enum {
    FLEET_BOARD_THREAD_LIMIT = 32,
    /* Node RPC body ceiling, separate from the command result allowance. */
    FLEET_BOARD_THREAD_RPC_BODY_BUDGET = 131072,
};

/*
 * One checked statement over the root and its direct references, ordered
 * created_at ASC, id ASC. No scope/room exclusions are applied.
 *
 * Every selected row is decoded and signature/id-checked, including rows
 * outside the requested page and expired rows. Stored expiry must equal
 * the checked signed created_at + ttl before strict expiry is applied.
 *
 * FOUND requires an unexpired root. The zero reference sentinel is ABSENT.
 * A corrupt row, failed step/finalize, exceeded store ceiling or false
 * visitor returns ERROR.
 *
 * The visitor borrows one reusable row. All visitor output is provisional
 * until the completed scan returns FOUND.
 */
enum fleet_board_lookup_status db_fleet_board_thread_scan(
    struct node_db *ndb, const uint8_t root[32], int64_t now,
    db_fleet_board_row_visit visit, void *ctx);

#endif

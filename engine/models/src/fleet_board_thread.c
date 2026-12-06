/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Checked chronological direct-thread reads.
 * ar-validate-skip:read-only-scans — never inserts or changes a record. */

#include "models/fleet_board_thread.h"
#include "models/fleet_board_post_internal.h"
#include "base/safe_alloc.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"

#include <stdlib.h>
#include <string.h>

static bool thread_expiry_valid(const struct db_fleet_board_post *row)
{
    uint64_t ttl = row->post.ttl;
    if (row->post.created_at > (uint64_t)INT64_MAX - ttl)
        return false;
    int64_t expires = (int64_t)row->post.created_at + (int64_t)ttl;
    return row->expires_at == expires;
}

static enum fleet_board_lookup_status thread_walk(
    sqlite3_stmt *stmt, const uint8_t root[32], int64_t now,
    struct db_fleet_board_post *row,
    db_fleet_board_row_visit visit, void *ctx)
{
    unsigned scanned = 0;
    bool root_seen = false;
    enum zcl_step step;

    while ((step = ar_step_checked(stmt, "fleet.board.thread", NULL)) ==
           ZCL_STEP_ROW) {
        if (++scanned > FLEET_BOARD_STORE_MAX_POSTS)
            return FLEET_BOARD_LOOKUP_ERROR;
        if (!fleet_board_row_read(stmt, row) || !thread_expiry_valid(row))
            return FLEET_BOARD_LOOKUP_ERROR;
        if (row->expires_at <= now)
            continue;
        if (memcmp(row->post.id, root, 32) == 0)
            root_seen = true;
        if (!visit(row, ctx))
            return FLEET_BOARD_LOOKUP_ERROR;
    }
    if (step == ZCL_STEP_ERROR)
        return FLEET_BOARD_LOOKUP_ERROR;
    return root_seen ? FLEET_BOARD_LOOKUP_FOUND
                     : FLEET_BOARD_LOOKUP_ABSENT;
}

enum fleet_board_lookup_status db_fleet_board_thread_scan(
    struct node_db *ndb, const uint8_t root[32], int64_t now,
    db_fleet_board_row_visit visit, void *ctx)
{
    static const uint8_t zero[32] = {0};
    if (!ndb || !ndb->open || !root || !visit || now < 0)
        return FLEET_BOARD_LOOKUP_ERROR;
    if (memcmp(root, zero, sizeof(zero)) == 0)
        return FLEET_BOARD_LOOKUP_ABSENT;

    struct qb q;
    fleet_board_select_row(&q, ndb);
    qb_group_begin(&q, QB_OR);
    qb_where_blob(&q, QB_C_fleet_board_posts_id, QB_EQ, root, 32);
    qb_where_blob(&q, QB_C_fleet_board_posts_ref, QB_EQ, root, 32);
    qb_group_end(&q);
    qb_order_by(&q, QB_C_fleet_board_posts_created_at, QB_ASC);
    qb_order_by(&q, QB_C_fleet_board_posts_id, QB_ASC);
    qb_limit(&q, FLEET_BOARD_STORE_MAX_POSTS + 1);

    sqlite3_stmt *stmt = NULL;
    if (!QB_PREPARE(ndb, &q, stmt)) {
        LOG_WARN("fleet.board", "Could not open this conversation. Try again; if this continues, share this detail with support: %s", qb_error(&q));
        return FLEET_BOARD_LOOKUP_ERROR;
    }

    struct db_fleet_board_post *row =
        zcl_calloc(1, sizeof(*row), "fleet_board.thread.row");
    enum fleet_board_lookup_status status = FLEET_BOARD_LOOKUP_ERROR;
    if (row)
        status = thread_walk(stmt, root, now, row, visit, ctx);
    if (sqlite3_finalize(stmt) != SQLITE_OK)
        status = FLEET_BOARD_LOOKUP_ERROR;
    free(row);

    if (status == FLEET_BOARD_LOOKUP_ERROR)
        LOG_WARN("fleet.board", "Could not read the complete conversation. Try again; if this continues, share this log with support.");
    return status;
}

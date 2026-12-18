/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded integrity queries over the connected block projection.
 * ar-validate-skip:read-only-projection-query */

#include "models/block.h"

#include "models/database_progress.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/ar_step_readonly.h"
#include <stdio.h>
#include <string.h>

/* The projection heartbeat's stall deadline is 120s. This query used to be
 * an unbounded recursive self-join on the heartbeat thread. Five seconds
 * is long enough for a contiguous mainnet count and short enough that one
 * pass cannot consume a deadline tick. An abort is an incomplete read. */
#define BLOCK_GAP_BUDGET_US 5000000LL

#ifdef ZCL_TESTING
static int g_block_gap_ops = 1000;
void db_block_gap_scan_test_set_ops(int ops)
{
    g_block_gap_ops = ops > 0 ? ops : 1;
}
#endif

struct block_gap_budget {
    int64_t deadline_us;
};

static int block_gap_progress(void *arg)
{
    const struct block_gap_budget *b = arg;
    return b && platform_time_monotonic_us() >= b->deadline_us;
}

static bool block_gap_bounded_step(sqlite3 *db, sqlite3_stmt *stmt, int *rc)
{
    struct block_gap_budget budget;
    budget.deadline_us = platform_time_monotonic_us() + BLOCK_GAP_BUDGET_US;
#ifdef ZCL_TESTING
    int ops = g_block_gap_ops;
#else
    int ops = 1000;
#endif
    if (!db_progress_add(db, ops, block_gap_progress, &budget)) {
        LOG_WARN("block",
                 "saved-block gap scan has no progress budget; skipping this pass");
        return false;
    }
    *rc = sqlite3_step(stmt);  // raw-sql-ok:read-only-introspection
    db_progress_remove(db, block_gap_progress, &budget);
    if (*rc == SQLITE_INTERRUPT)
        LOG_INFO("block",
                 "saved-block gap scan paused after its time budget; it will resume");
    return *rc == SQLITE_ROW || *rc == SQLITE_DONE;
}

/* 1 when [0, max_height] is fully connected, 0 when it is not, -1 when the
 * count itself did not finish. */
static int block_gap_count(struct node_db *ndb, int max_height)
{
    sqlite3_stmt *count = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "SELECT COUNT(*) FROM blocks "
            "WHERE status>=3 AND height BETWEEN 0 AND ?",
            -1, &count, NULL) != SQLITE_OK || !count) {
        sqlite3_finalize(count);
        LOG_ERROR("block",
                  "Could not count saved blocks; check the database error before trying again: %s",
                  sqlite3_errmsg(ndb->db));
        return -1;
    }
    if (sqlite3_bind_int(count, 1, max_height) != SQLITE_OK) {
        sqlite3_finalize(count);
        LOG_ERROR("block",
                  "Could not count saved blocks; check the database error before trying again: %s",
                  sqlite3_errmsg(ndb->db));
        return -1;
    }
    int rc = SQLITE_ERROR;
    bool stepped = block_gap_bounded_step(ndb->db, count, &rc);
    int64_t connected = rc == SQLITE_ROW ? sqlite3_column_int64(count, 0) : -1;
    sqlite3_finalize(count);
    if (!stepped)
        return -1;
    if (rc != SQLITE_ROW) {
        LOG_ERROR("block",
                  "Could not count saved blocks; check the database error before trying again: %s",
                  sqlite3_errmsg(ndb->db));
        return -1;
    }
    return connected == (int64_t)max_height + 1 ? 1 : 0;
}

static bool block_gap_query(struct node_db *ndb, int max_height, int *height_out)
{
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "WITH first_missing(h) AS ("
            "SELECT 0 WHERE NOT EXISTS ("
            "SELECT 1 FROM blocks WHERE height=0 AND status>=3)"
            " UNION ALL "
            "SELECT b.height+1 FROM blocks b "
            "LEFT JOIN blocks n ON n.height=b.height+1 AND n.status>=3 "
            "WHERE b.status>=3 AND b.height>=0 AND b.height < ? "
            "AND n.height IS NULL)"
            "SELECT MIN(h) FROM first_missing WHERE h <= ?",
            -1, &s, NULL) != SQLITE_OK || !s)
        LOG_FAIL("block",
                 "Could not find gaps in saved blocks; check the database error before trying again: %s",
                 sqlite3_errmsg(ndb->db));
    if (sqlite3_bind_int(s, 1, max_height) != SQLITE_OK ||
        sqlite3_bind_int(s, 2, max_height) != SQLITE_OK) {
        sqlite3_finalize(s);
        LOG_FAIL("block",
                 "Could not find gaps in saved blocks; check the database error before trying again: %s",
                 sqlite3_errmsg(ndb->db));
    }
    int rc = SQLITE_ERROR;
    bool stepped = block_gap_bounded_step(ndb->db, s, &rc);
    if (stepped && rc == SQLITE_ROW &&
        sqlite3_column_type(s, 0) != SQLITE_NULL)
        *height_out = (int)sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    if (!stepped)
        return false;
    if (rc != SQLITE_ROW)
        LOG_FAIL("block",
                 "Could not find gaps in saved blocks; check the database error before trying again: %s",
                 sqlite3_errmsg(ndb->db));
    return true;
}

bool db_block_first_missing_connected_height(struct node_db *ndb,
                                             int max_height,
                                             int *height_out)
{
    if (height_out)
        *height_out = -1;
    if (!ndb || !ndb->open || !height_out)
        LOG_FAIL("block", "Cannot check for missing saved blocks; an open database and a place to return the result are required");
    if (max_height < 0)
        return true;

    /* The connected-height index is UNIQUE and partial on status>=3. When it
     * contains exactly max_height+1 entries in [0,max_height], every height in
     * that interval is present and the expensive self-join below is
     * unnecessary. On a full mainnet projection this turns the overwhelmingly
     * common no-hole case from millions of point lookups into one sequential
     * covering-index count. A mismatch is only a suspicion: retain the exact
     * first-hole query so recovery still rewinds to the right height. Both
     * statements carry the time budget above. */
    int counted = block_gap_count(ndb, max_height);
    if (counted < 0)
        return false;
    if (counted > 0)
        return true;
    return block_gap_query(ndb, max_height, height_out);
}

bool db_block_read_connected_hash(const char *datadir, int32_t height,
                                  uint8_t out_hash[32])
{
    char path[576];
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    bool ok = false;
    if (!datadir || height < 0 || !out_hash)
        return false;
    int n = snprintf(path, sizeof(path), "%s/node.db", datadir);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK ||
        !db)
        goto done;
    if (sqlite3_prepare_v2(db,
            "SELECT hash FROM blocks WHERE height=? AND status>=3 AND "
            "length(hash)=32 LIMIT 1", -1, &stmt, NULL) != SQLITE_OK || !stmt)
        goto done;
    if (sqlite3_bind_int(stmt, 1, height) != SQLITE_OK ||
        AR_STEP_ROW_READONLY(stmt) != SQLITE_ROW ||
        sqlite3_column_bytes(stmt, 0) != 32)
        goto done;
    memcpy(out_hash, sqlite3_column_blob(stmt, 0), 32);
    ok = true;
done:
    if (stmt)
        sqlite3_finalize(stmt);
    if (db)
        sqlite3_close(db);
    return ok;
}

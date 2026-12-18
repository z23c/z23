/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ACTIVATE mode atomically installs a complete consensus-state bundle into the
 * live progress store with a physically restorable prior generation. Full
 * contract: config/consensus_state_snapshot_install.h. */

#include "config/consensus_state_snapshot_install.h"
#include "config/flysync_island.h"
#include "services/island_anchor.h"
#include "primitives/block.h"
#include "base/bytes.h"
#include "consensus_state_snapshot_install_internal.h" /* lease + authority resolver */
#include "jobs/reducer_frontier.h"       /* reducer_frontier_compute_hstar,
                                          * REDUCER_TRUSTED_BASE_*_KEY */
#include "jobs/reducer_frontier_schema.h"
#include "jobs/refold_progress.h"
#include "jobs/stage_helpers.h"
#include "jobs/stage_repair_internal.h"  /* stage_repair_force_stage_cursor */
#include "jobs/tip_finalize_stage.h"     /* tip_finalize_stage_seed_anchor */
#include "jobs/utxo_apply_stage.h"
#include "services/consensus_state_publication_cas.h"
#include "services/nullifier_backfill_service.h"
#include "storage/anchor_kv.h"
#include "base/serialize_le.h"
#include "storage/coins_kv.h"
#include "storage/consensus_state_bundle_codec.h"
#include "storage/nullifier_kv.h"
#include "storage/shielded_pool_kv.h"
#include "storage/coins_kv_read_snapshot.h"
#include "storage/progress_store.h"      /* progress_store_tx_lock/unlock,
                                          * progress_meta_set/delete_in_tx */
#include "platform/fd_path.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "consensus_state_snapshot_install_activate_internal.h"
#include "consensus_state_proof_prefix.h"
/* Reuse the content-verify heartbeat primitive for the multi-minute activate
 * phases so a long install is never silent (VALIDATE_SUBSYS aliases here). */
#define VALIDATE_SUBSYS ACTIVATE_SUBSYS
#include "consensus_state_bundle_validate_heartbeat.h"

/* Pair begin/done progress for multi-minute verification phases. */
static int64_t activate_phase_begin(const char *phase, uint64_t count)
{
    LOG_INFO(ACTIVATE_SUBSYS, "activate verify: phase=%s begin count=%llu",
             phase, (unsigned long long)count);
    return GetTimeMicros();
}
static void activate_phase_done(const char *phase, int64_t started_us)
{
    LOG_INFO(ACTIVATE_SUBSYS, "activate verify: phase=%s ok elapsed=%.0fs",
             phase, (double)(GetTimeMicros() - started_us) / 1000000.0);
}
#ifdef ZCL_TESTING
static void (*g_activate_after_stream_hook)(void *) = NULL;
static void *g_activate_after_stream_hook_ctx = NULL;
static void (*g_activate_after_backup_hook)(void *) = NULL;
static void *g_activate_after_backup_hook_ctx = NULL;
static bool g_activate_fail_seed_once = false;
static bool g_activate_fail_after_seed_once = false;

void consensus_state_snapshot_install_activate_test_set_after_stream_hook(
    void (*hook)(void *), void *ctx)
{
    g_activate_after_stream_hook = hook;
    g_activate_after_stream_hook_ctx = ctx;
}
void consensus_state_snapshot_install_activate_test_set_after_backup_hook(
    void (*hook)(void *), void *ctx)
{
    g_activate_after_backup_hook = hook;
    g_activate_after_backup_hook_ctx = ctx;
}
void consensus_state_snapshot_install_activate_test_fail_seed_once(void)
{
    g_activate_fail_seed_once = true;
}
void consensus_state_snapshot_install_activate_test_fail_after_seed_once(void)
{
    g_activate_fail_after_seed_once = true;
}

static void activate_run_after_stream_hook(void)
{
    void (*hook)(void *) = g_activate_after_stream_hook;
    void *ctx = g_activate_after_stream_hook_ctx;
    g_activate_after_stream_hook = NULL;
    g_activate_after_stream_hook_ctx = NULL;
    if (hook)
        hook(ctx);
}
static void activate_run_after_backup_hook(void)
{
    void (*hook)(void *) = g_activate_after_backup_hook;
    void *ctx = g_activate_after_backup_hook_ctx;
    g_activate_after_backup_hook = NULL;
    g_activate_after_backup_hook_ctx = NULL;
    if (hook)
        hook(ctx);
}

static bool activate_consume_fail_seed(void)
{
    bool fail = g_activate_fail_seed_once;
    g_activate_fail_seed_once = false;
    return fail;
}

static bool activate_consume_fail_after_seed(void)
{
    bool fail = g_activate_fail_after_seed_once;
    g_activate_fail_after_seed_once = false;
    return fail;
}
#else
static void activate_run_after_stream_hook(void) { }
static void activate_run_after_backup_hook(void) { }
static bool activate_consume_fail_seed(void) { return false; }
static bool activate_consume_fail_after_seed(void) { return false; }
#endif

/* Reducer-derived tables cleared on cutover — the exact list
 * boot_refold_from_anchor_reset uses (a "no such table" is tolerated). */
static const char *const k_activate_derived_tables[] = {
    "validate_headers_log", "body_fetch_log", "body_persist_log",
    "script_validate_log", "proof_validate_log", "utxo_apply_log",
    "tip_finalize_log", "utxo_apply_delta", "created_outputs"};
static const char *const k_activate_stages[] = {
    "header_admit", "validate_headers", "body_fetch", "body_persist",
    "script_validate", "proof_validate", "utxo_apply", "tip_finalize",
};
static const char *const k_activate_generation_tables[] = {
    "consensus_state_producer_session", "consensus_state_source_receipt"};

#define ACTIVATE_TIPFIN_WITNESS_KEY "tipfin_backfill.progress"

static bool activate_fail(struct consensus_state_activate_result *result,
                          enum consensus_state_install_status status,
                          const char *fmt, ...)
{
    char reason[CONSENSUS_STATE_ACTIVATE_REASON_MAX];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(reason, sizeof(reason), fmt, ap);
    va_end(ap);
    if (result) {
        result->status = status;
        result->activated = false;
        snprintf(result->reason, sizeof(result->reason), "%s", reason);
    }
    LOG_WARN(ACTIVATE_SUBSYS, "%s", reason);
    return false;
}

/* Bind one source column into the destination statement, preserving type.
 * Local copy of the candidate builder's helper (different translation unit).
 *
 * ZERO-COPY BINDING: TEXT and BLOB columns bind with SQLITE_STATIC, so the
 * destination statement keeps RAW POINTERS into the source statement's
 * current row instead of taking a per-row copy across millions of rows.
 * POINTER-LIFETIME INVARIANT: sqlite3_column_blob()/sqlite3_column_text()
 * memory is valid only until the next sqlite3_step() or sqlite3_finalize()
 * of the SOURCE statement.  activate_copy_row() therefore releases every
 * SQLITE_STATIC binding (sqlite3_clear_bindings) and resets the write
 * statement before it returns, on both the success and error paths, so no
 * dangling pointer survives into the caller's next sqlite3_step(read). */
static bool activate_bind_column(sqlite3_stmt *dst, int dst_col,
                                 sqlite3_stmt *src, int src_col)
{
    switch (sqlite3_column_type(src, src_col)) {
    case SQLITE_INTEGER:
        return sqlite3_bind_int64(dst, dst_col,
                                  sqlite3_column_int64(src, src_col)) ==
               SQLITE_OK;
    case SQLITE_TEXT:
        return sqlite3_bind_text(dst, dst_col,
                                 (const char *)sqlite3_column_text(src, src_col),
                                 sqlite3_column_bytes(src, src_col),
                                 SQLITE_STATIC) == SQLITE_OK;
    case SQLITE_BLOB: {
        int bytes = sqlite3_column_bytes(src, src_col);
        /* sqlite3_column_blob() may return NULL for a zero-length BLOB.  Bind
         * an explicit zero BLOB so type and NOT NULL semantics survive the
         * copy instead of accidentally binding SQL NULL. */
        if (bytes == 0)
            return sqlite3_bind_zeroblob(dst, dst_col, 0) == SQLITE_OK;
        const void *blob = sqlite3_column_blob(src, src_col);
        return blob && sqlite3_bind_blob(dst, dst_col, blob, bytes,
                                         SQLITE_STATIC) == SQLITE_OK;
    }
    case SQLITE_NULL:
        return sqlite3_bind_null(dst, dst_col) == SQLITE_OK;
    default:
        return false;
    }
}

/* Reset the insert statement, bind one source row's columns and step it.
 *
 * The unconditional clear+reset below the step is the ZERO-COPY SAFETY
 * INVARIANT's enforcement point (see activate_bind_column above): the row
 * pointers SQLITE_STATIC binds hand out must be released BEFORE this
 * function returns -- on the success AND the error path alike -- because the
 * caller's loop steps the source statement as its very next action, and
 * that step invalidates every sqlite3_column_blob/text pointer still bound
 * to the write statement.  Leaving such a binding across the caller's step
 * would alias freed source memory on the next row's bind. */
static bool activate_copy_row(sqlite3_stmt *write, sqlite3_stmt *read,
                              int columns)
{
    bool ok = sqlite3_reset(write) == SQLITE_OK &&
              sqlite3_clear_bindings(write) == SQLITE_OK;
    for (int i = 0; ok && i < columns; i++)
        ok = activate_bind_column(write, i + 1, read, i);
    if (ok)
        ok = sqlite3_step(write) == SQLITE_DONE; // raw-sql-ok:progress-kv-kernel-store
    /* Release the SQLITE_STATIC row pointers before the caller can step or
     * finalize the source statement (both paths -- see the contract above). */
    (void)sqlite3_clear_bindings(write);
    (void)sqlite3_reset(write);
    return ok;
}

/* Stream every row selected from the immutable bundle into the live progress
 * store. Runs inside the caller's open BEGIN IMMEDIATE, so a failure rolls back
 * with the whole install. Emitted SQL uses named columns so the on-disk column
 * order of either store is irrelevant. */
static bool activate_stream_copy(sqlite3 *src, sqlite3 *dst,
                                 const char *select_sql, const char *insert_sql,
                                 int columns, const char *stage,
                                 uint64_t expected_total, uint64_t *rows_out)
{
    sqlite3_stmt *read = NULL;
    sqlite3_stmt *write = NULL;
    bool ok = sqlite3_prepare_v2(src, select_sql, -1, &read, NULL) == SQLITE_OK &&
              sqlite3_prepare_v2(dst, insert_sql, -1, &write, NULL) == SQLITE_OK;
    uint64_t rows = 0;
    struct validate_heartbeat hb;
    heartbeat_begin(&hb, stage, expected_total);
    int rc = SQLITE_ERROR;
    while (ok && (rc = sqlite3_step(read)) == SQLITE_ROW) { // raw-sql-ok:read-only-introspection
        heartbeat_tick(&hb, rows);
        ok = activate_copy_row(write, read, columns);
        if (ok && rows == UINT64_MAX)
            ok = false;
        if (ok)
            rows++;
    }
    if (ok)
        ok = rc == SQLITE_DONE;
    if (!ok)
        LOG_WARN(ACTIVATE_SUBSYS, "row stream failed: src=%s dst=%s",
                 sqlite3_errmsg(src), sqlite3_errmsg(dst));
    if (read)
        sqlite3_finalize(read);
    if (write)
        sqlite3_finalize(write);
    if (rows_out)
        *rows_out = rows;
    return ok;
}

/* Producer receipts, validation epochs, and one-shot repair witnesses belong
 * to the pre-install state generation.  None may survive a replacement: doing
 * so could make a new chainstate appear locally replay-proven or cause a later
 * repair to skip work already attempted against the old generation.  This
 * runs under the cutover BEGIN IMMEDIATE, so any later failure restores every
 * row/key together with the prior state. */
static bool activate_clear_generation_metadata(
    sqlite3 *progress_db, struct consensus_state_activate_result *result)
{
    char *err = NULL;
    for (size_t i = 0;
         i < sizeof(k_activate_generation_tables) /
                 sizeof(k_activate_generation_tables[0]); i++) {
        char sql[96];
        int n = snprintf(sql, sizeof(sql), "DELETE FROM %s",
                         k_activate_generation_tables[i]);
        if (n <= 0 || (size_t)n >= sizeof(sql))
            return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                                 "generation-table cleanup SQL overflow");
        if (sqlite3_exec(progress_db, sql, NULL, NULL, &err) != SQLITE_OK) {
            bool absent = err && strstr(err, "no such table");
            if (err) {
                sqlite3_free(err);
                err = NULL;
            }
            if (!absent)
                return activate_fail(
                    result, CONSENSUS_INSTALL_STORE_ERROR,
                    "clearing generation table %s failed",
                    k_activate_generation_tables[i]);
        }
    }

    static const char delete_sql[] =
        "DELETE FROM progress_meta WHERE key IN(?1,?2) "
        "OR key GLOB 'reducer_frontier.*_repair.*' "
        "OR key GLOB 'utxo_apply.*_repair.*' "
        "OR key GLOB 'utxo_apply.coin_backfill.outpoint.*' "
        "OR key GLOB 'coin_backfill.scan.*' "
        "OR key GLOB 'coin_backfill.rounds.*' "
        "OR key GLOB 'coin_backfill.refused.*'";
    sqlite3_stmt *stmt = NULL;
    bool ok = sqlite3_prepare_v2(progress_db, delete_sql, -1, &stmt, NULL) ==
                  SQLITE_OK &&
              sqlite3_bind_text(stmt, 1,
                                CONSENSUS_STATE_SOURCE_EPOCH_META_KEY, -1,
                                SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_bind_text(stmt, 2, ACTIVATE_TIPFIN_WITNESS_KEY, -1,
                                SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(stmt) == SQLITE_DONE; // raw-sql-ok:progress-kv-kernel-store
    if (stmt)
        sqlite3_finalize(stmt);
    if (!ok)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "clearing generation-scoped progress metadata "
                             "failed");
    return true;
}

/* Anchor, nullifier and pool-totals history reset to COMPLETE in the open
 * install transaction; the three always move together. */
static bool activate_reset_shielded_history_in_tx(sqlite3 *db)
{
    return anchor_kv_reset_mark_complete_in_tx(db) &&
           nullifier_kv_reset_mark_complete_in_tx(db) &&
           shielded_pool_kv_reset_in_tx(db);
}

/* Clear the reducer-derived logs/deltas and the coins table, and advance the
 * coins authority generation. */
static bool activate_clear_derived_state(
    sqlite3 *progress_db, struct consensus_state_activate_result *result)
{
    char *err = NULL;

    /* 1. Clear the reducer-derived logs/deltas (tolerate absent tables). */
    for (size_t i = 0;
         i < sizeof(k_activate_derived_tables) /
                 sizeof(k_activate_derived_tables[0]); i++) {
        char dsql[96];
        snprintf(dsql, sizeof(dsql), "DELETE FROM %s",
                 k_activate_derived_tables[i]);
        if (sqlite3_exec(progress_db, dsql, NULL, NULL, &err) != SQLITE_OK) {
            bool absent = err && strstr(err, "no such table");
            if (err) { sqlite3_free(err); err = NULL; }
            if (!absent)
                return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                                     "clearing derived table %s failed",
                                     k_activate_derived_tables[i]);
        }
    }

    /* Replace coins in our txn; reset_for_reseed owns a separate BEGIN. */
    if (sqlite3_exec(progress_db, "DELETE FROM coins", NULL, NULL, &err)
        != SQLITE_OK) {
        if (err) { sqlite3_free(err); err = NULL; }
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "clearing coins failed");
    }
    if (!coins_kv_bump_authority_generation_in_tx(progress_db))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR, "advancing coins authority generation failed");
    return true;
}

/* Reset shielded history, drop stale recovery markers and generation
 * metadata, and retain the admitted proof prefix. */
static bool activate_reset_recovery_state(
    sqlite3 *progress_db, sqlite3 *bundle_db,
    const struct consensus_state_bundle_manifest *m,
    struct consensus_state_activate_result *result)
{
    /* 3. Reset both anchor tables + nullifier set to a COMPLETE (activation
     *    cursor 0) history, THEN install the actual rows. This is the exact
     *    difference from the wedge-causing refold: complete history, not an
     *    empty table with a positive cursor. The reset primitives join our
     *    open transaction. */
    if (!activate_reset_shielded_history_in_tx(progress_db))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "shielded history reset to complete failed");
    /* The atomic bundle supersedes every partial shielded recovery session.
     * Leaving any cursor/binding behind can make the next boot resume a stale
     * replay generation over the newly installed complete state. */
    if (!shielded_history_cancel_full_replay_in_tx(progress_db) ||
        !progress_meta_delete_in_tx(progress_db,
                                    NULLIFIER_BACKFILL_RESUME_KEY) ||
        !progress_meta_delete_in_tx(progress_db,
                                    NULLIFIER_BACKFILL_CHAIN_KEY) ||
        !progress_meta_delete_in_tx(progress_db, REFOLD_IN_PROGRESS_KEY) ||
        !progress_meta_delete_in_tx(progress_db, REFOLD_FROM_ANCHOR_KEY) ||
        !progress_meta_delete_in_tx(progress_db,
                                    REFOLD_FROM_ANCHOR_TARGET_KEY))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "clearing stale recovery-generation markers "
                             "failed");
    if (!activate_clear_generation_metadata(progress_db, result))
        return false; // raw-return-ok:logged-by-activate_fail

    /* The installed bundle's producer session/receipt were just purged: they
     * belong to a foreign generation and must never become this node's local
     * authority.  Retain the distinct, already-admitted proof PREFIX before
     * clearing to an anchor, however.  Without it every successful install
     * destroys the only genesis..anchor evidence a later standing exporter
     * needs, making fresh generations impossible by construction.  This write
     * joins the cutover transaction, so prefix and state land or roll back as
     * one generation. */
    if (!consensus_state_proof_prefix_install_in_tx(
            progress_db, bundle_db, m))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "retaining admitted bundle proof prefix failed");
    return true;
}

struct activate_stream_counts {
    uint64_t coins;
    uint64_t sprout;
    uint64_t sapling;
    uint64_t nfs;
};

/* The three secondary height indexes' EXACT canonical DDL (copied from
 * anchor_kv.c / nullifier_kv.c ensure_schema). The bulk stream drops them
 * first and rebuilds them once after the rows land: inserting the ~2.16M
 * anchors/nullifiers with the height indexes present updates a secondary
 * B-tree in random-height order on every insert; dropping and rebuilding
 * turns that into one merge-sorted pass per index. Both halves run inside
 * the caller's open BEGIN IMMEDIATE, so any later failure rolls the state
 * AND the indexes back to the prior generation atomically. */
static const char *const k_activate_height_index_drop[] = {
    "DROP INDEX IF EXISTS idx_sprout_anchors_height;",
    "DROP INDEX IF EXISTS idx_sapling_anchors_height;",
    "DROP INDEX IF EXISTS idx_nullifiers_height;",
};
static const char *const k_activate_height_index_create[] = {
    "CREATE INDEX IF NOT EXISTS idx_sprout_anchors_height "
    "ON sprout_anchors(height);",
    "CREATE INDEX IF NOT EXISTS idx_sapling_anchors_height "
    "ON sapling_anchors(height);",
    "CREATE INDEX IF NOT EXISTS idx_nullifiers_height "
    "ON nullifiers(height);",
};

/* Run one exact-DDL batch inside the caller's open BEGIN IMMEDIATE.  Any
 * failure fails the activation (CONSENSUS_INSTALL_STORE_ERROR) so the
 * cutover ROLLBACK restores the prior state AND the prior indexes. */
static bool activate_exec_ddl(sqlite3 *progress_db,
                              const char *const *ddl, size_t ddl_count,
                              struct consensus_state_activate_result *result)
{
    for (size_t i = 0; i < ddl_count; i++) {
        char *err = NULL;
        if (sqlite3_exec(progress_db, ddl[i], NULL, NULL, &err) != SQLITE_OK) {
            (void)activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                                "cutover DDL failed: %s (%s)", ddl[i],
                                err ? err : sqlite3_errmsg(progress_db));
            if (err) { sqlite3_free(err); err = NULL; }
            return false; // raw-return-ok:logged-by-activate_fail
        }
    }
    return true;
}

static bool activate_stream_bundle_state(
    sqlite3 *progress_db, sqlite3 *bundle_db,
    const struct consensus_state_bundle_manifest *m,
    struct activate_stream_counts *counts,
    struct consensus_state_activate_result *result)
{
    /* 4. Stream coins + anchors (by pool) + nullifiers from the bundle. */
    if (!activate_stream_copy(bundle_db, progress_db,
            "SELECT txid,vout,value,height,is_coinbase,script "
            "FROM coins ORDER BY txid,vout",
            "INSERT INTO coins(txid,vout,value,height,is_coinbase,script) "
            "VALUES(?,?,?,?,?,?)", 6, "activate_stream_coins",
            m->utxo_count, &counts->coins) ||
        counts->coins != m->utxo_count)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "coin stream count mismatch (%llu want %llu)",
                             (unsigned long long)counts->coins,
                             (unsigned long long)m->utxo_count);
    /* 4a. Drop the three secondary height indexes in this transaction before
     * the anchor/nullifier streams (see k_activate_height_index_drop): the
     * bulk inserts then rebuild each index once, merge-sorted, below. The
     * tables were already cleared by the reset phase, so this only sheds
     * secondary-index maintenance, never consensus content. */
    if (!activate_exec_ddl(progress_db, k_activate_height_index_drop,
                           sizeof(k_activate_height_index_drop) /
                               sizeof(k_activate_height_index_drop[0]),
                           result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (!activate_stream_copy(bundle_db, progress_db,
            "SELECT anchor,height,tree FROM anchors WHERE pool=0 ORDER BY anchor",
            "INSERT INTO sprout_anchors(anchor,height,tree) VALUES(?,?,?)",
            3, "activate_stream_sprout_anchors", 0, &counts->sprout) ||
        !activate_stream_copy(bundle_db, progress_db,
            "SELECT anchor,height,tree FROM anchors WHERE pool=1 ORDER BY anchor",
            "INSERT INTO sapling_anchors(anchor,height,tree) VALUES(?,?,?)",
            3, "activate_stream_sapling_anchors", 0, &counts->sapling) ||
        counts->sprout > UINT64_MAX - counts->sapling ||
        counts->sprout + counts->sapling != m->anchor_count)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "anchor stream count mismatch (%llu want %llu)",
                             (unsigned long long)(counts->sprout +
                                                  counts->sapling),
                             (unsigned long long)m->anchor_count);
    if (!activate_stream_copy(bundle_db, progress_db,
            "SELECT nf,pool,height FROM nullifiers ORDER BY pool,nf",
            "INSERT INTO nullifiers(nf,pool,height) VALUES(?,?,?)", 3,
            "activate_stream_nullifiers", m->nullifier_count, &counts->nfs) ||
        counts->nfs != m->nullifier_count)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "nullifier stream count mismatch (%llu want %llu)",
                             (unsigned long long)counts->nfs,
                             (unsigned long long)m->nullifier_count);
    /* 4b. Rebuild the three height indexes with the exact canonical DDL now
     * that every row is in place (counts verified above), still inside this
     * BEGIN IMMEDIATE -- one sorted build per index instead of ~2.16M
     * random-height secondary-index updates, and the rollback contract
     * covers drop and rebuild symmetrically. */
    if (!activate_exec_ddl(progress_db, k_activate_height_index_create,
                           sizeof(k_activate_height_index_create) /
                               sizeof(k_activate_height_index_create[0]),
                           result))
        return false; // raw-return-ok:logged-by-activate_fail
    return true;
}

static bool activate_force_stage_cursors(
    sqlite3 *progress_db, const struct consensus_state_bundle_manifest *m,
    struct consensus_state_activate_result *result)
{
    /* 5. Force the 8 stage cursors to the canonical anchor frontier: the seven
     *    upstream stages "processed through the anchor" (next-height cursor =
     *    height+1) and tip_finalize's next-to-finalize = height. This is the
     *    exact layout the validated candidate generation uses and the one the
     *    tip_finalize anchor seed produces, so the fold resumes AT height+1
     *    against on-disk bodies. */
    for (size_t i = 0;
         i < sizeof(k_activate_stages) / sizeof(k_activate_stages[0]); i++) {
        int cursor = (i == sizeof(k_activate_stages) /
                              sizeof(k_activate_stages[0]) - 1)
                         ? m->height        /* tip_finalize */
                         : m->height + 1;   /* upstream stages */
        if (!stage_repair_force_stage_cursor(progress_db, k_activate_stages[i],
                                             cursor))
            return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                                 "forcing stage cursor %s failed",
                                 k_activate_stages[i]);
    }
    if (!utxo_apply_frontier_set_in_tx(progress_db, m->height + 1))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "setting coins_applied_height failed");
    return true;
}

/* Overwrite the install authority stamp: which resolved authority admitted
 * this install, at the manifest height, block hash and UTXO root. Every
 * install writes it, so it always names the install behind the live state. */
static bool activate_stamp_install_authority(
    sqlite3 *progress_db, const struct consensus_state_bundle_manifest *m,
    enum consensus_state_install_stamp_kind install_kind,
    struct consensus_state_activate_result *result)
{
    struct consensus_state_install_stamp stamp = {
        .kind = install_kind, .height = m->height,
    };
    memcpy(stamp.block_hash, m->block_hash, 32);
    memcpy(stamp.utxo_root, m->utxo_root, 32);
    /* The generation this cutover just bumped: any later coin reset bumps
     * it again, and the stamp stops describing the live coins. */
    if (!coins_kv_get_authority_generation(progress_db,
                                           &stamp.coins_generation))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "reading the coins authority generation failed");
    if (!consensus_state_install_record_authority_stamp(progress_db, &stamp))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "recording the install authority stamp failed");
    return true;
}

/* Stamp the tier provenance markers. *seam_recorded reports an assisted
 * install so the caller can log it. */
static bool activate_stamp_tier_markers(
    sqlite3 *progress_db, const struct consensus_state_bundle_manifest *m,
    enum consensus_state_install_stamp_kind install_kind, bool *seam_recorded,
    struct consensus_state_activate_result *result)
{
    bool assisted_tier = install_kind == CONSENSUS_INSTALL_STAMP_ASSISTED;
    if (!activate_stamp_install_authority(progress_db, m, install_kind, result))
        return false; // raw-return-ok:logged-by-activate_fail
    /* 6. Provenance markers — the tier boundary. MIGRATION_COMPLETE (operational:
     * serve a validated tip + receive) is stamped on BOTH tiers. SELF_FOLDED (the
     * SOVEREIGN bit: mine/spend/export/seed) is stamped ONLY on a sovereign
     * install (!assisted_tier). On an ASSISTED above-checkpoint install the
     * content below the seam is borrowed, so self_folded is WITHHELD and the seam
     * (height + the three manifest commitments) is recorded IN THIS SAME TXN for
     * background promotion to later re-derive and ratify. sync_trust_derive(
     * proven=1, self_folded=0) → RELEASE_ASSISTED_READY. */
    uint8_t one = 1;
    if (!progress_meta_set_in_tx(progress_db, COINS_KV_MIGRATION_COMPLETE_KEY,
                                 &one, 1))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "setting coins migration-complete marker failed");
    if (!assisted_tier) {
        if (!progress_meta_set_in_tx(progress_db, COINS_KV_SELF_FOLDED_KEY,
                                     &one, 1))
            return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                                 "setting coins self-folded marker failed");
    } else {
        if (!consensus_state_install_record_assisted_seam(
                progress_db, m->height, m->utxo_root, m->anchor_digest,
                m->nullifier_digest))
            return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                                 "recording assisted-tier promotion seam failed");
        *seam_recorded = true;
    }
    return true;
}

/* The single atomic install transaction. Assumes the progress-store tx lock is
 * held and BEGIN IMMEDIATE is open on progress_db. Returns false (with the
 * caller rolling back) on any failure. Never partially applies. */
static bool activate_pool_install(sqlite3 *db,
                                  const struct consensus_state_bundle_manifest *m,
                                  struct consensus_state_activate_result *result)
{
    if (m->format_version == CONSENSUS_STATE_BUNDLE_V1)
        return true;
    if (m->format_version != CONSENSUS_STATE_BUNDLE_V2 ||
        m->sprout_pool_total < 0 || m->sapling_pool_total < 0 ||
        !shielded_pool_kv_put(db, m->height, m->sprout_pool_total,
                              m->sapling_pool_total))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "installing authenticated shielded pool totals failed");
    return true;
}

static bool activate_pool_shape(sqlite3 *db, const struct consensus_state_bundle_manifest *m)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT count(*),max(height) FROM shielded_pool_totals",
                           -1, &st, NULL) != SQLITE_OK)
        return false;
    int rc = sqlite3_step(st); // raw-sql-ok:read-only-introspection
    bool ok = rc == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER;
    if (ok && m->format_version == CONSENSUS_STATE_BUNDLE_V1)
        ok = sqlite3_column_int64(st, 0) == 0 && sqlite3_column_type(st, 1) == SQLITE_NULL;
    else if (ok && m->format_version == CONSENSUS_STATE_BUNDLE_V2)
        ok = sqlite3_column_int64(st, 0) == 1 && sqlite3_column_type(st, 1) == SQLITE_INTEGER &&
             sqlite3_column_int64(st, 1) == m->height;
    else
        ok = false;
    if (ok)
        ok = sqlite3_step(st) == SQLITE_DONE; // raw-sql-ok:read-only-introspection
    int final_rc = sqlite3_finalize(st);
    return ok && final_rc == SQLITE_OK;
}

static bool activate_verify_pools(sqlite3 *db,
                                 const struct consensus_state_bundle_manifest *m,
                                 struct consensus_state_activate_result *result)
{
    bool ok = activate_pool_shape(db, m);
    if (ok && m->format_version == CONSENSUS_STATE_BUNDLE_V2) {
        int64_t sprout = 0, sapling = 0;
        bool found = false;
        ok = coins_kv_read_transaction_shielded_pool(db, m->height,
                &sprout, &sapling, &found) && found &&
             sprout == m->sprout_pool_total && sapling == m->sapling_pool_total;
    }
    if (!ok)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "installed shielded pool totals do not match admitted state");
    return true;
}

static bool activate_apply_in_tx(
    sqlite3 *progress_db, sqlite3 *bundle_db,
    const struct consensus_state_bundle_manifest *m,
    enum consensus_state_install_stamp_kind install_kind,
    struct consensus_state_activate_result *result)
{
    if (!activate_clear_derived_state(progress_db, result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (!activate_reset_recovery_state(progress_db, bundle_db, m, result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (!activate_pool_install(progress_db, m, result))
        return false; // raw-return-ok:logged-by-activate_fail

    struct activate_stream_counts counts = {0, 0, 0, 0};
    if (!activate_stream_bundle_state(progress_db, bundle_db, m, &counts,
                                      result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (!activate_force_stage_cursors(progress_db, m, result))
        return false; // raw-return-ok:logged-by-activate_fail

    bool seam_recorded = false;
    if (!activate_stamp_tier_markers(progress_db, m, install_kind,
                                     &seam_recorded, result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (seam_recorded)
        LOG_INFO(ACTIVATE_SUBSYS,
                 "assisted-tier install: migration-complete stamped, self_folded "
                 "WITHHELD, promotion seam recorded at h=%d (RELEASE_ASSISTED "
                 "until background re-derivation ratifies)", m->height);
    if (!progress_meta_delete_in_tx(progress_db,
                                    REDUCER_TRUSTED_BASE_HEIGHT_KEY) ||
        !progress_meta_delete_in_tx(progress_db,
                                    REDUCER_TRUSTED_BASE_HASH_KEY))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "clearing stale trusted-base declaration failed");

    /* 6b. External-seed floor: a bundle install is a genuine external-seed
     * path — the extent at/below m->height was not connected by THIS node,
     * so bg-validation's fresh walk starts above it (no undo data below).
     * Absent-guarded: keep the first declaration — an earlier, lower floor
     * is the conservative start (longer walk, never skips self-derived
     * extent). Advisory: the install must not fail over the marker. */
    if (!reducer_seed_floor_declare_if_absent(progress_db, m->height))
        LOG_WARN(ACTIVATE_SUBSYS,
                 "seed-floor declare failed h=%d (bg-validation will walk "
                 "from genesis — slow, correct)", m->height);

    result->utxo_count = counts.coins;
    result->anchor_count = counts.sprout + counts.sapling;
    result->nullifier_count = counts.nfs;
    return true;
}

/* Recompute every installed state commitment from the destination while the
 * activation transaction is still uncommitted. Source evidence alone is not
 * enough: a retained writer could transiently alter source pages during the
 * stream and restore the source before its final rehash. The destination is
 * the state that will become authoritative, so it must independently reproduce
 * all three manifest commitments and both shielded frontiers. */
static bool activate_verify_destination(
    sqlite3 *progress_db,
    const struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_activate_result *result)
{
    /* Each re-verify phase can be multi-minute on a full bundle; name every one
     * so the phase in flight is never silent (anchors is now tip-Pedersen +
     * byte-floor, no longer a full re-fold). */
    int64_t t = activate_phase_begin("dest_coins", manifest->utxo_count);
    uint8_t got_root[32] = {0};
    int64_t got_count = coins_kv_count(progress_db);
    if (coins_kv_commitment(progress_db, got_root) != 0 ||
        got_count != (int64_t)manifest->utxo_count ||
        memcmp(got_root, manifest->utxo_root, 32) != 0)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "installed destination failed UTXO root/count "
                             "parity (count=%lld want=%llu)",
                             (long long)got_count,
                             (unsigned long long)manifest->utxo_count);
    activate_phase_done("dest_coins", t);

    t = activate_phase_begin("dest_anchors", manifest->anchor_count);
    if (!consensus_state_snapshot_destination_anchors_valid(progress_db,
                                                             manifest))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "installed destination failed anchor digest/"
                             "frontier parity");
    activate_phase_done("dest_anchors", t);

    t = activate_phase_begin("dest_nullifiers", manifest->nullifier_count);
    if (!consensus_state_snapshot_destination_nullifiers_valid(progress_db,
                                                                manifest))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "installed destination failed nullifier digest/"
                             "count parity");
    activate_phase_done("dest_nullifiers", t);
    return true;
}

static bool activate_decision_matches(
    const struct consensus_state_publication_decision_record *decision,
    const struct consensus_state_bundle_manifest *manifest,
    const uint8_t artifact_receipt_digest[32],
    struct consensus_state_activate_result *result)
{
    uint8_t recomputed[32] = {0};
    if (!decision || !manifest ||
        !consensus_state_publication_decision_digest(decision, recomputed) ||
        memcmp(recomputed, decision->decision_digest, 32) != 0 ||
        decision->decision != CONSENSUS_PUBLICATION_ADMIT ||
        decision->refusal != CONSENSUS_PUBLICATION_REFUSAL_NONE ||
        decision->target_lane <= CONSENSUS_STATE_TARGET_LANE_UNKNOWN ||
        decision->target_lane > CONSENSUS_STATE_TARGET_LANE_CANONICAL ||
        decision->bundle_height != manifest->height ||
        memcmp(decision->bundle_hash, manifest->block_hash, 32) != 0 ||
        memcmp(decision->artifact_receipt_digest,
               artifact_receipt_digest, 32) != 0 ||
        decision->validation_profile != manifest->validation_profile)
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "durable publication ADMIT record is missing, "
                             "stale, corrupt, or not bound to this artifact");
    return true;
}

static bool activate_verify_stage_cursors(
    sqlite3 *progress_db,
    const struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_activate_result *result)
{
    for (size_t i = 0;
         i < sizeof(k_activate_stages) / sizeof(k_activate_stages[0]); i++) {
        struct stage_cursor_read_result cursor =
            stage_cursor_read_persisted(progress_db, k_activate_stages[i],
                                        ACTIVATE_SUBSYS);
        uint64_t expected = i + 1 == sizeof(k_activate_stages) /
                                      sizeof(k_activate_stages[0])
                                ? (uint64_t)manifest->height
                                : (uint64_t)manifest->height + 1u;
        if (!cursor.ok || !cursor.found || cursor.cursor != expected) {
            return activate_fail(
                result, CONSENSUS_INSTALL_STORE_ERROR,
                "post-install stage cursor mismatch stage=%s got=%llu want=%llu",
                k_activate_stages[i],
                (unsigned long long)(cursor.found ? cursor.cursor : 0),
                (unsigned long long)expected);
        }
    }
    return true;
}

static bool activate_verify_terminal_in_tx(
    sqlite3 *progress_db,
    const struct consensus_state_bundle_manifest *manifest,
    struct consensus_state_activate_result *result)
{
    int64_t t = activate_phase_begin("terminal_frontier",
                                     (uint64_t)manifest->height);
    int32_t hstar = -1;
    int32_t served = -1;
    int32_t applied = -1;
    int durable_height = -1;
    uint8_t durable_hash[32] = {0};
    bool applied_found = false;
    if (!reducer_frontier_compute_hstar(progress_db, &hstar, &served) ||
        !coins_kv_get_applied_height(progress_db, &applied, &applied_found) ||
        !tip_finalize_stage_resolve_durable_tip(
            progress_db, &durable_height, durable_hash) ||
        !applied_found || hstar != manifest->height ||
        served != manifest->height || applied != manifest->height + 1 ||
        durable_height != manifest->height ||
        memcmp(durable_hash, manifest->block_hash, 32) != 0) {
        return activate_fail(
            result, CONSENSUS_INSTALL_STORE_ERROR,
            "post-install frontier mismatch H*=%d served=%d "
            "coins_applied=%d durable_tip=%d want=%d/%d/%d/%d",
            hstar, served, applied, durable_height, manifest->height,
            manifest->height, manifest->height + 1, manifest->height);
    }
    if (!activate_verify_stage_cursors(progress_db, manifest, result))
        return false; // raw-return-ok:logged-by-activate_fail
    result->hstar = hstar;
    result->coins_applied_height = applied;
    activate_phase_done("terminal_frontier", t);
    return true;
}

/* Terminal checks on the request shape and the singleton progress store. */
static bool activate_check_request(
    sqlite3 *progress_db,
    const struct consensus_state_activate_request *request,
    struct consensus_state_activate_result *result)
{
    if (!progress_db || !request || !request->bundle_path ||
        request->datadir_fd < 0 || !request->datadir_display ||
        !request->datadir_display[0])
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "invalid progress store/request/bundle/datadir "
                             "capability");
    if (progress_store_db() != progress_db ||
        !progress_store_directory_matches_fd(progress_db,
                                             request->datadir_fd))
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "progress store is not the singleton opened "
                             "through the classified datadir capability");
    return true;
}

/* Open the bundle evidence and bind it to the CAS receipt and caller
 * assertion. On failure the evidence (if opened) is already freed. */
static bool activate_admit_bundle(
    const struct consensus_state_activate_request *request,
    struct consensus_state_activate_result *result,
    struct consensus_state_artifact_evidence **evidence_out,
    struct consensus_state_bundle_manifest *manifest,
    uint8_t reopened_file_digest[32],
    uint8_t reopened_receipt_digest[32])
{
    /* 1. Admit + validate the immutable bundle and return the manifest and
     *    digests just verified at open (no redundant immediate rehash). */
    *evidence_out = NULL;
    struct consensus_state_artifact_evidence *evidence = NULL;
    struct zcl_result admitted = consensus_state_artifact_evidence_open_verified(
        request->bundle_path, request->datadir_fd, &evidence, manifest, NULL,
        reopened_file_digest, reopened_receipt_digest);
    if (!admitted.ok)
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "bundle admission failed: %s", admitted.message);

    /* The pathname is only a locator. Authority comes from the exact artifact
     * receipt persisted by the publication CAS (logical digest + whole-file
     * digest + descriptor identity). This closes the ADMIT-to-activate rename
     * window, including replacement by another valid same-height/hash bundle. */
    if (!zcl_bytes_any_set(
            request->expected_artifact_receipt_digest, 32) ||
        memcmp(reopened_receipt_digest,
               request->expected_artifact_receipt_digest, 32) != 0) {
        consensus_state_artifact_evidence_free(evidence);
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "reopened bundle is not the exact CAS-admitted "
                             "artifact receipt");
    }

    /* 2. Caller height/hash assertion (catches selecting the wrong artifact). */
    if (request->expected_height != manifest->height ||
        memcmp(request->expected_block_hash, manifest->block_hash, 32) != 0) {
        consensus_state_artifact_evidence_free(evidence);
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "bundle height/hash does not match caller "
                             "assertion");
    }
    *evidence_out = evidence;
    return true;
}

/* Durable ADMIT record binding plus the complete-history requirement. */
static bool activate_check_decision_history(
    const struct consensus_state_activate_request *request,
    const struct consensus_state_bundle_manifest *manifest,
    const uint8_t reopened_receipt_digest[32],
    struct consensus_state_publication_decision_record *admitted_decision,
    struct consensus_state_activate_result *result)
{
    memset(admitted_decision, 0, sizeof(*admitted_decision));
    if (request->publication_decision)
        *admitted_decision = *request->publication_decision;
    if (!activate_decision_matches(
            request->publication_decision ? admitted_decision : NULL,
            manifest, reopened_receipt_digest, result))
        return false; // raw-return-ok:logged-by-activate_fail

    /* 3. ACTIVATE requires a COMPLETE genesis-derived history — a current-only
     *    (positive activation boundary) bundle would reinstate the very gap this
     *    cure closes. Mixed provenance is forbidden. */
    if (!manifest->history_complete || manifest->activation_boundary != 0 ||
        manifest->sprout_source_cursor != 0 ||
        manifest->sapling_source_cursor != 0 ||
        manifest->nullifier_source_cursor != 0 ||
        manifest->source_fold_cursor != (int64_t)manifest->height + 1)
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "activation requires a complete genesis-derived "
                             "history bundle (no mixed provenance)");
    return true;
}

/* The durable stamp for a resolved, admitted authority. Only the four
 * whitelisted authorities reach the cutover (activate_resolve_tier). */
static enum consensus_state_install_stamp_kind activate_install_stamp_kind(
    enum consensus_state_activate_authority authority)
{
    if (authority == CONSENSUS_STATE_ACTIVATE_AUTHORITY_RECEIPT)
        return CONSENSUS_INSTALL_STAMP_RECEIPT;
    if (authority == CONSENSUS_STATE_ACTIVATE_AUTHORITY_CHECKPOINT_ROM)
        return CONSENSUS_INSTALL_STAMP_CHECKPOINT_ROM;
    if (authority == CONSENSUS_STATE_ACTIVATE_AUTHORITY_CHECKPOINT_CONTENT)
        return CONSENSUS_INSTALL_STAMP_CHECKPOINT_CONTENT;
    return CONSENSUS_INSTALL_STAMP_ASSISTED;
}

static bool activate_resolve_tier(
    struct consensus_state_artifact_evidence *evidence,
    const struct consensus_state_bundle_manifest *manifest,
    const uint8_t reopened_file_digest[32],
    const struct consensus_state_activate_request *request,
    struct consensus_state_activate_result *result,
    enum consensus_state_activate_authority *authority_out)
{
    /* 3b. Fail-closed ignition whitelist (contract: header + authority.c). */
    char contained_reason[192];
    enum consensus_state_activate_authority authority =
        consensus_state_activate_resolve_authority_verified(
            evidence, request->datadir_fd, manifest, reopened_file_digest,
            request, contained_reason, sizeof(contained_reason));
    if (authority != CONSENSUS_STATE_ACTIVATE_AUTHORITY_RECEIPT &&
        authority != CONSENSUS_STATE_ACTIVATE_AUTHORITY_CHECKPOINT_ROM &&
        authority != CONSENSUS_STATE_ACTIVATE_AUTHORITY_CHECKPOINT_CONTENT &&
        authority != CONSENSUS_STATE_ACTIVATE_AUTHORITY_ASSISTED)
        return activate_fail(result, CONSENSUS_INSTALL_VERIFIED_CONTAINED,
                             "%s", contained_reason);
    *authority_out = authority;
    return true;
}

static bool activate_lease_bundle(
    struct consensus_state_artifact_evidence *evidence,
    const uint8_t reopened_receipt_digest[32],
    struct consensus_state_activate_result *result,
    struct consensus_state_bundle_manifest *leased_manifest,
    sqlite3 **bundle_db)
{
    uint8_t receipt_digest[32];
    /* Evidence was just whole-file hashed in activate_admit_bundle(); check
     * descriptor identity here, then re-hash the full file after streaming
     * completes in activate_cutover_body(). */
    if (!consensus_state_artifact_evidence_candidate_lease_begin_verified(
            evidence, leased_manifest, receipt_digest, bundle_db))
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "artifact evidence lease refused (stale)");
    if (memcmp(receipt_digest, reopened_receipt_digest, 32) != 0) {
        consensus_state_artifact_evidence_candidate_lease_end(evidence);
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "leased artifact identity differs from the "
                             "CAS-admitted receipt");
    }
    return true;
}

/* Prior-generation backup, then BEGIN IMMEDIATE, then proof that nothing
 * moved between the two. */
static bool activate_cutover_reserve(
    sqlite3 *progress_db,
    const struct consensus_state_activate_request *request,
    struct consensus_state_activate_result *result)
{
    char *err = NULL;
    sqlite3_int64 backup_data_version = -1;
    sqlite3_int64 backup_changes = -1;
    if (!activate_backup_prior_generation(
            progress_db, request->datadir_fd, request->datadir_display,
            result->prior_generation_path,
            sizeof(result->prior_generation_path), &backup_data_version,
            &backup_changes))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "prior-generation backup failed; refusing to "
                             "install without a rollback point");
    activate_run_after_backup_hook();
    if (sqlite3_exec(progress_db, "BEGIN IMMEDIATE", NULL, NULL, &err)
                  != SQLITE_OK) {
        if (err) { sqlite3_free(err); err = NULL; }
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "install transaction begin failed");
    }
    sqlite3_int64 begin_data_version = -1;
    if (!activate_data_version(progress_db, &begin_data_version) ||
        begin_data_version != backup_data_version ||
        sqlite3_total_changes64(progress_db) != backup_changes ||
        !activate_progress_file_unmoved(progress_db))
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "progress store changed between prior-generation "
                             "backup and cutover reservation");
    return true;
}

static bool activate_generation_matches(sqlite3 *db, const struct consensus_state_activate_request *request)
{
    uint8_t raw[8]; size_t len = 0; bool present = false;
    return progress_meta_get_blob_exact(db, COINS_KV_AUTHORITY_GENERATION_KEY,
        raw, sizeof(raw), &len, &present) && (!present || len == sizeof(raw)) &&
        present == request->old_generation_present &&
        (present ? zcl_read_u64_le(raw) == request->old_generation : request->old_generation == 0);
}

static bool activate_cutover_guard(
    sqlite3 *progress_db,
    const struct consensus_state_activate_request *request,
    const struct consensus_state_publication_decision_record *admitted_decision,
    struct consensus_state_activate_result *result)
{
    if (request->check_old_generation && !activate_generation_matches(progress_db, request))
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "wallet cutover old generation changed");
    /* Check the durable ADMIT's compare-and-swap frontier while the same
     * BEGIN IMMEDIATE + process lock that spans the cutover is held. */
    int32_t current_frontier = -1;
    uint8_t current_frontier_hash[32] = {0};
    if (!consensus_state_publication_cas_capture_frontier_locked(
             progress_db, &current_frontier, current_frontier_hash) ||
        !consensus_state_publication_cas_decision_is_current(
             admitted_decision, current_frontier,
             current_frontier_hash))
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                             "publication ADMIT frontier changed before "
                             "activation (admitted h=%d, live h=%d)",
                             admitted_decision->expected_frontier_height,
                             current_frontier);
    /* Schema creation belongs to the cutover transaction; a failed ensure
     * must leave the pre-install store exactly unchanged. */
    if (!coins_kv_ensure_schema(progress_db) ||
        !anchor_kv_ensure_schema(progress_db) ||
        !nullifier_kv_ensure_schema(progress_db) ||
        !reducer_frontier_ensure_schema(progress_db))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                             "ensuring live coin/shielded/frontier schema failed");
    return true;
}

/* Install, verify the destination, seed the tip and verify the terminal
 * frontier, all still inside the uncommitted cutover transaction. */
static bool activate_cutover_body(
    sqlite3 *progress_db, sqlite3 *bundle_db,
    const struct consensus_state_bundle_manifest *leased_manifest,
    enum consensus_state_install_stamp_kind install_kind,
    struct consensus_state_artifact_evidence *evidence,
    struct consensus_state_activate_result *result)
{
    if (!activate_apply_in_tx(progress_db, bundle_db, leased_manifest,
                              install_kind, result))
        return false; // raw-return-ok:logged-by-activate_fail
    activate_run_after_stream_hook();
    if (!activate_verify_destination(progress_db, leased_manifest, result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (!consensus_state_artifact_evidence_revalidate(evidence)) {
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED,
                           "artifact evidence changed during activation "
                           "stream");
    }
    if (activate_consume_fail_seed())
        return activate_fail(result, CONSENSUS_INSTALL_INJECTED_FAILURE,
                           "injected tip-finalize seed failure");
    if (!tip_finalize_stage_seed_anchor(
                  leased_manifest->height, leased_manifest->block_hash, true))
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                           "tip-finalize anchor seed failed inside cutover "
                           "transaction");
    if (activate_consume_fail_after_seed())
        return activate_fail(result, CONSENSUS_INSTALL_INJECTED_FAILURE,
                           "injected post-seed cutover failure");
    if (!activate_verify_terminal_in_tx(progress_db, leased_manifest, result))
        return false; // raw-return-ok:logged-by-activate_fail
    if (!activate_verify_pools(progress_db, leased_manifest, result))
        return false; // raw-return-ok:logged-by-activate_fail
    /* No reads from bundle_db occurred after the full post-stream revalidation
     * and destination commitment verification above, so a second immediate
     * whole-file SHA3 pass over the bundle is redundant. */
    (void)evidence;
    return true;
}

/* COMMIT the cutover. On failure sets *outcome_unknown when it cannot prove
 * which generation owns the store. */
static bool activate_commit_in_tx(
    sqlite3 *progress_db, struct consensus_state_activate_result *result,
    bool *outcome_unknown)
{
    char *err = NULL;
    if (sqlite3_exec(progress_db, "COMMIT", NULL, NULL, &err) == SQLITE_OK)
        return true;
    char commit_detail[128];
    snprintf(commit_detail, sizeof(commit_detail), "%s",
             err ? err : sqlite3_errmsg(progress_db));
    /* When SQLite leaves the transaction active, an acknowledged
     * ROLLBACK proves the prior generation still owns the store. If
     * autocommit is already on, COMMIT may have committed or auto-rolled
     * back before reporting the I/O error; never guess which. */
    if (sqlite3_get_autocommit(progress_db) == 0) {
        int rrc = sqlite3_exec(progress_db, "ROLLBACK", NULL, NULL, NULL);
        *outcome_unknown = rrc != SQLITE_OK ||
                          sqlite3_get_autocommit(progress_db) == 0;
    } else {
        *outcome_unknown = true;
    }
    if (*outcome_unknown)
        (void)activate_fail(
            result, CONSENSUS_INSTALL_COMMIT_OUTCOME_UNKNOWN,
            "install COMMIT outcome is unknown (%s); stop and inspect "
            "or restore the durable prior generation at %s",
            commit_detail, result->prior_generation_path);
    else
        (void)activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR,
                           "install COMMIT failed and the cutover "
                           "transaction was rolled back (%s)",
                           commit_detail);
    if (err) { sqlite3_free(err); err = NULL; }
    return false;
}

/* Roll back a failed cutover that is still open, unless the outcome is
 * already unknown. */
static void activate_rollback_after_failure(
    sqlite3 *progress_db, struct consensus_state_activate_result *result,
    bool *outcome_unknown)
{
    if (*outcome_unknown || sqlite3_get_autocommit(progress_db) != 0)
        return;
    int rrc = sqlite3_exec(progress_db, "ROLLBACK", NULL, NULL, NULL);
    if (rrc != SQLITE_OK || sqlite3_get_autocommit(progress_db) == 0) {
        *outcome_unknown = true;
        (void)activate_fail(
            result, CONSENSUS_INSTALL_COMMIT_OUTCOME_UNKNOWN,
            "install rollback outcome is unknown; stop and inspect or "
            "restore the durable prior generation at %s",
            result->prior_generation_path);
    }
}

struct activate_island_window {
    bool present;
    struct block_header headers[ISLAND_ANCHOR_WINDOW];
    struct island_anchor anchor;
    struct island_anchor_rows rows;
};

static bool activate_verify_island_window(
    const struct consensus_state_activate_request *request,
    const struct consensus_state_bundle_manifest *manifest,
    struct activate_island_window *window,
    struct consensus_state_activate_result *result)
{
    memset(window, 0, sizeof(*window));
    if (!request->island_window && !request->island_window_count) return true;
    if (!request->island_window || request->island_window_count != ISLAND_ANCHOR_WINDOW)
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED, "invalid island window shape");
    memcpy(window->headers, request->island_window, sizeof(window->headers));
    char why[160];
    if (!flysync_island_verify_window(window->headers, ISLAND_ANCHOR_WINDOW,
                                      manifest->height, &window->anchor, why, sizeof(why)) ||
        memcmp(window->anchor.rung_hash.data, manifest->block_hash, 32) != 0)
        return activate_fail(result, CONSENSUS_INSTALL_REFUSED, "island window does not bind admitted bundle");
    for (int i = 0; i < ISLAND_ANCHOR_WINDOW; i++)
        block_header_get_hash(&window->headers[ISLAND_ANCHOR_WINDOW - 1 - i], &window->rows.hash[i]);
    window->present = true;
    return true;
}

static bool activate_save_island_window(sqlite3 *db,
    const struct activate_island_window *window,
    struct consensus_state_activate_result *result)
{
    if (!window->present) return true;
    struct zcl_result saved = island_anchor_install_window_in_tx(db, &window->anchor,
                                                               &window->rows, window->headers);
    if (!saved.ok)
        return activate_fail(result, CONSENSUS_INSTALL_STORE_ERROR, "island window save failed: %s", saved.message);
    return true;
}

/* The cutover under the progress-store tx lock: reserve, guard, install,
 * COMMIT, and roll back on any failure. */
static bool activate_cutover_locked(
    sqlite3 *progress_db, sqlite3 *bundle_db,
    const struct activate_island_window *window,
    const struct consensus_state_activate_request *request,
    const struct consensus_state_bundle_manifest *leased_manifest,
    const struct consensus_state_publication_decision_record *admitted_decision,
    enum consensus_state_install_stamp_kind install_kind,
    struct consensus_state_artifact_evidence *evidence,
    struct consensus_state_activate_result *result)
{
    bool outcome_unknown = false;
    bool ok = activate_cutover_reserve(progress_db, request, result) &&
              activate_cutover_guard(progress_db, request, admitted_decision, result) &&
              activate_save_island_window(progress_db, window, result) &&
              activate_cutover_body(progress_db, bundle_db, leased_manifest,
                                    install_kind, evidence, result);
    if (ok)
        ok = activate_commit_in_tx(progress_db, result, &outcome_unknown);
    if (!ok)
        activate_rollback_after_failure(progress_db, result,
                                        &outcome_unknown);
    return ok;
}

/* Best-effort PRAGMA temp_store switch around the cutover: the bulk CREATE
 * INDEX merge-sorts in activate_stream_bundle_state() would otherwise spill
 * their sorter runs to temp disk files on a multi-million-row install.
 * Purely a performance hint -- an unsupported or refused pragma logs a
 * warning and NEVER fails the activation. */
static void activate_set_temp_store(sqlite3 *db, const char *mode)
{
    char sql[48];
    int n = snprintf(sql, sizeof(sql), "PRAGMA temp_store=%s", mode);
    if (n <= 0 || (size_t)n >= sizeof(sql)) {
        LOG_WARN(ACTIVATE_SUBSYS, "temp_store=%s pragma SQL overflow", mode);
        return;
    }
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK)
        LOG_WARN(ACTIVATE_SUBSYS, "PRAGMA temp_store=%s refused: %s", mode,
                 err ? err : sqlite3_errmsg(db));
    if (err) { sqlite3_free(err); err = NULL; }
}

bool consensus_state_snapshot_install_activate(
    sqlite3 *progress_db,
    const struct consensus_state_activate_request *request,
    struct consensus_state_activate_result *result)
{
    if (!result) {
        LOG_WARN(ACTIVATE_SUBSYS, "activation requires a result object");
        return false;
    }
    memset(result, 0, sizeof(*result));
    if (!activate_check_request(progress_db, request, result))
        return false; // raw-return-ok:logged-by-activate_fail

    struct consensus_state_artifact_evidence *evidence = NULL;
    struct consensus_state_bundle_manifest manifest;
    uint8_t reopened_file_digest[32];
    uint8_t reopened_receipt_digest[32];
    if (!activate_admit_bundle(request, result, &evidence, &manifest,
                               reopened_file_digest, reopened_receipt_digest))
        return false; // raw-return-ok:logged-by-activate_fail

    struct consensus_state_publication_decision_record admitted_decision;
    if (!activate_check_decision_history(request, &manifest,
                                         reopened_receipt_digest,
                                         &admitted_decision, result)) {
        consensus_state_artifact_evidence_free(evidence);
        return false; // raw-return-ok:logged-by-activate_fail
    }

    result->height = manifest.height;

    enum consensus_state_activate_authority authority =
        CONSENSUS_STATE_ACTIVATE_AUTHORITY_ASSISTED;
    if (!activate_resolve_tier(evidence, &manifest, reopened_file_digest,
                               request, result, &authority)) {
        consensus_state_artifact_evidence_free(evidence);
        return false; // raw-return-ok:logged-by-activate_fail
    }
    /* The tier is the RESOLVED authority, the single source of truth for the
     * provenance stamp: ASSISTED (borrowed above-checkpoint) → withhold
     * self_folded; the three sovereign authorities → stamp it. Deriving from the
     * resolved authority (not the raw request flag) STRUCTURALLY prevents a
     * mis-set request from demoting a sovereign install — a compiled-checkpoint /
     * self-validated bundle resolves to RECEIPT/ROM/CONTENT (higher precedence),
     * never ASSISTED. The same resolved authority is stamped durably. */
    enum consensus_state_install_stamp_kind install_kind =
        activate_install_stamp_kind(authority);

    /* 4. Lease the immutable read transaction (revalidates the pinned file),
     *    then run the one atomic install transaction under the progress-store
     *    tx lock (stage_repair_force_stage_cursor requires both). */
    struct consensus_state_bundle_manifest leased_manifest;
    sqlite3 *bundle_db = NULL;
    if (!activate_lease_bundle(evidence, reopened_receipt_digest, result,
                               &leased_manifest, &bundle_db)) {
        consensus_state_artifact_evidence_free(evidence);
        return false; // raw-return-ok:logged-by-activate_fail
    }

    struct activate_island_window window;
    if (!activate_verify_island_window(request, &leased_manifest, &window, result)) {
        consensus_state_artifact_evidence_candidate_lease_end(evidence);
        consensus_state_artifact_evidence_free(evidence);
        return false;
    }
    progress_store_tx_lock();
    /* Pull SQLite's temp store into RAM for the cutover (best-effort): the
     * bulk index rebuild inside the stream then merge-sorts in memory
     * instead of temp disk files. Restored to the durable DEFAULT below
     * whichever way the cutover ends, still under the tx lock, so no later
     * session on this connection inherits a RAM temp store. */
    activate_set_temp_store(progress_db, "MEMORY");
    bool ok = activate_cutover_locked(progress_db, bundle_db, &window, request,
                                      &leased_manifest, &admitted_decision,
                                      install_kind, evidence, result);
    activate_set_temp_store(progress_db, "DEFAULT");
    progress_store_tx_unlock();

    consensus_state_artifact_evidence_candidate_lease_end(evidence);
    consensus_state_artifact_evidence_free(evidence);

    if (!ok) {
        /* On ordinary refusals the transaction was proven rolled back. The
         * typed OUTCOME_UNKNOWN status deliberately makes no such claim and
         * points at the independently durable prior generation. */
        return false; // raw-return-ok:logged-by-activate_fail
    }

    /* The durable bundle superseded any prior refold generation. Refresh the
     * hot-path atomics after commit so a long-lived caller cannot keep normal
     * sync/self-repair suppressed. The terminal boot adapter exits next; a
     * read error already forces the refresh implementation's safe-false cache. */
    if (!refold_progress_refresh(progress_db))
        LOG_WARN(ACTIVATE_SUBSYS,
                 "activated state committed but refold cache refresh logged "
                 "a read failure; normal boot will refresh it again");

    result->status = CONSENSUS_INSTALL_ACTIVATED;
    result->activated = true;
    snprintf(result->reason, sizeof(result->reason),
             "activated %s h=%d coins=%llu anchors=%llu nullifiers=%llu H*=%d "
             "applied=%d authority=%s; prior generation preserved at %s",
             CONSENSUS_STATE_BUNDLE_SCHEMA, manifest.height,
             (unsigned long long)result->utxo_count,
             (unsigned long long)result->anchor_count,
             (unsigned long long)result->nullifier_count, result->hstar,
             result->coins_applied_height,
             consensus_state_activate_authority_name(authority),
             result->prior_generation_path);
    LOG_INFO(ACTIVATE_SUBSYS, "%s", result->reason);
    return true;
}

#endif

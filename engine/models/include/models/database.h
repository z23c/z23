/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * Purpose: Declare the node database handle and its schema compatibility limits.
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_DB_H
#define ZCL_DB_H

#include "support/log_throttle.h"
#include "util/sync.h"
#include "util/wal_checkpoint_stats.h"
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NODE_DB_SCHEMA_LATEST 101

#define TELEMETRY_DB_APPLICATION_ID 0x5a435454 /* "ZCTT" */
#define TELEMETRY_DB_USER_VERSION   1

enum telemetry_db_state {
    TELEMETRY_DB_DISABLED = 0,
    TELEMETRY_DB_READY,
    TELEMETRY_DB_RECOVERED,
};

struct node_db_status {
    bool open;
    bool tx_open;
    bool turbo_mode;
    int sync_batch_size;
    int sync_pending_blocks;
    int64_t last_activity_time;
    int last_sqlite_rc;
    char last_op[64];
};

struct node_db {
    sqlite3 *db;
    /* Non-owning. NULL selects db, so a shared node.db stays one connection. */
    sqlite3 *wallet_db;
    bool open;
    bool board_pq_storage;
    bool telemetry_recovered;
    bool pairing_write_pending; /* guarded by the SQLite connection mutex */
    sqlite3_stmt *stmt_data_version; /* guarded by the primary connection mutex */
    sqlite3 *pairing_ro_db; /* guarded by the primary SQLite connection mutex */
    char path[1024];

    /* Prepared statements cached for hot paths */
    sqlite3_stmt *stmt_utxo_insert;
    sqlite3_stmt *stmt_snapshot_staging_insert;
    sqlite3_stmt *stmt_utxo_delete;
    sqlite3_stmt *stmt_utxo_find;
    sqlite3_stmt *stmt_block_insert;
    sqlite3_stmt *stmt_block_upsert_keep;
    sqlite3_stmt *stmt_block_by_hash;
    sqlite3_stmt *stmt_block_by_height;
    sqlite3_stmt *stmt_tx_insert;
    sqlite3_stmt *stmt_tx_find;
    sqlite3_stmt *stmt_wallet_utxo_insert;
    sqlite3_stmt *stmt_wallet_utxo_spend;
    sqlite3_stmt *stmt_wallet_balance;
    sqlite3_stmt *stmt_nullifier_insert;
    sqlite3_stmt *stmt_nullifier_exists;
    sqlite3_stmt *stmt_state_set;
    sqlite3_stmt *stmt_state_get;

    /* Peer model — cached for hot P2P paths */
    sqlite3_stmt *stmt_peer_save;
    sqlite3_stmt *stmt_peer_find;
    sqlite3_stmt *stmt_peer_delete;
    sqlite3_stmt *stmt_peer_count;

    /* File service model */
    sqlite3_stmt *stmt_file_service_save;
    sqlite3_stmt *stmt_file_service_find;

    /* Explorer projection model (full per-block indexer) — cached for
     * the per-tx hot path in sync_block_lean. See explorer_index.c. */
    sqlite3_stmt *stmt_txo_insert;
    sqlite3_stmt *stmt_txi_insert;
    sqlite3_stmt *stmt_opret_insert;
    sqlite3_stmt *stmt_sspend_insert;
    sqlite3_stmt *stmt_soutput_insert;
    sqlite3_stmt *stmt_js_insert;
    sqlite3_stmt *stmt_spnf_insert;
    sqlite3_stmt *stmt_vint_insert;

    /* Batch sync: accumulate N blocks before COMMIT for throughput.
     * batch_size=1 is the safe default (per-block COMMIT).
     * During IBD, set batch_size=100+ for 10-50x SQLite throughput. */
    int  sync_batch_size;       /* target blocks per COMMIT (default 1) */
    int  sync_pending_blocks;   /* blocks since last COMMIT */
    bool sync_in_batch;         /* true if a batch transaction is open */

    /* WAL checkpoint refusals (SQLITE_LOCKED) in the current streak, and the
     * refusal count at which the next report is due. */
    atomic_int ckpt_locked_refusals;
    atomic_int ckpt_locked_next_report;

    /* Runtime ownership/health state for SQLite access. */
    zcl_mutex_t state_mutex;
    bool state_mutex_init;
    bool tx_open;
    /* Thread that opened the explicit transaction with node_db_begin*, and
     * when (wall seconds). Valid while tx_owner_set; dropped on COMMIT or
     * ROLLBACK and whenever the handle is seen back in autocommit. */
    bool tx_owner_set;
    pthread_t tx_owner;
    int64_t tx_owner_since;
    bool turbo_mode;
    int64_t last_activity_time;
    int last_sqlite_rc;
    char last_op[64];
    /* Process-wide SQLite backing-file lease.  The canonical boot handle is
     * the only backing owner; runtime helpers own only their connection. */
    uint64_t lifetime_generation;
    bool lifetime_backing_owner;
    char lifetime_owner[80];
    /* Held by every mutable handle. The canonical boot handle creates the
     * cross-process lease; in-process helpers explicitly join it. This keeps
     * a one-shot process from mistaking the same live node.db for an offline
     * database and running open/close lifecycle over its WAL. */
    int lifetime_owner_lease_slot;
    /* Transient: set for a runtime reopen so node_db_migrate() suppresses the
     * boot-only "current schema version" banner. Never mistake a background
     * reopen for a boot. See node_db_open_runtime(). */
    bool suppress_migrate_banner;

    /* op_return_index legacy-state refusal handling — the context both
     * models/op_return_index.c (the ERROR + backoff) and
     * storage/catalog_completeness.c (the WARN) own their corner of, so
     * neither needs file-scope mutable state for a per-connection episode.
     * oprindex_legacy_backoff_secs == 0 means "not currently refusing";
     * op_return_index_get_cursor() resets it the moment the persisted state
     * reads back EMPTY/V2 (e.g. after `z23 app oprindex rebuild`). */
    struct log_throttle oprindex_legacy_log;          /* op_return_index.c ERROR */
    _Atomic int64_t     oprindex_legacy_backoff_secs;  /* 0 = not refusing */
    _Atomic int64_t     oprindex_legacy_retry_at_unix; /* next re-check time */
    struct log_throttle catalog_oprindex_legacy_log;   /* catalog_completeness.c WARN */
};

/* Wallet statements use the bound wallet.db when one is set, otherwise node.db. */
static inline sqlite3 *node_db_wallet_sqlite(const struct node_db *ndb)
{
    if (!ndb) return NULL;
    return ndb->wallet_db ? ndb->wallet_db : ndb->db;
}

/* Open or create the node database at path (e.g. ~/.zclassic-c23/node.db).
 * Runs the BOOT ceremony: PRAGMA quick_check (integrity), schema migration
 * (with the version banner), and crash-recovery staging cleanup. This is the
 * one-time-per-process boot open. Creates all tables/indexes if absent. */
bool node_db_open(struct node_db *ndb, const char *path);

/* Open mesh.db and copy legacy board rows once through a read-only attach. */
bool mesh_db_open(struct node_db *mdb, const char *datadir);
/* Open an existing mesh board writer with no busy wait. */
bool mesh_db_open_writer(struct node_db *mdb, const char *path);
/* Truncate the mesh WAL and close the canonical handle. */
void mesh_db_close(struct node_db *mdb);

/* Open or recover the independent <datadir>/telemetry.db (or ":memory:").
 * Separate SQLite handle (never ATTACHed to node.db or mesh.db); quarantine
 * is restricted strictly to the telemetry-owned path. */
bool telemetry_db_open(struct node_db *tdb, const char *datadir);
/* Truncate the telemetry WAL and close the canonical handle. */
void telemetry_db_close(struct node_db *tdb);
/* True when the handle's most recent SQLite error is SQLITE_CORRUPT or SQLITE_NOTADB. */
bool telemetry_db_last_error_corrupt(const struct node_db *tdb);

/* Run the same boot ceremony with progress on stderr for command output. */
bool node_db_open_command(struct node_db *ndb, const char *path);
/* Stream choice is scoped to the calling thread during the ceremony. */
bool node_db_boot_progress_stderr(void);

/* Open the node database for an IN-PROCESS RUNTIME REOPEN (a background worker
 * or request handler after boot already opened + verified the file once), or
 * for an offline writer that verified the existing file read-only first.
 *
 * Skips the boot-only ceremony — the ~280 ms PRAGMA quick_check, the
 * snapshot-staging crash-recovery DELETEs, and the schema-version banner — none
 * of which are meaningful on a reopen and all of which, emitted every cycle,
 * make a periodic reopen indistinguishable from a boot loop in a filtered log
 * (the exact "silent halt looks like a restart" trap this project forbids).
 * It never quarantines: a schema build that finds the store malformed fails
 * the open and leaves every file where it was.
 *
 * `reason` is MANDATORY and must be a short, non-empty label naming the opener
 * (e.g. "store.payment_scan"); it is logged once per open so no DB open is ever
 * anonymous. A NULL/empty reason is a programming error and is refused. */
bool node_db_open_runtime(struct node_db *ndb, const char *path,
                          const char *reason);

/* Open an EXISTING, already-booted node database for a short-lived runtime
 * task that uses only ad-hoc model statements. Unlike node_db_open_runtime(),
 * this deliberately does not run CREATE TABLE, migrations, or prepare the
 * full cached statement catalog. It refuses a missing database and refuses
 * any schema version older than NODE_DB_MAX_SCHEMA, so callers cannot trade
 * latency for an implicit migration. A schema NEWER than NODE_DB_MAX_SCHEMA
 * opens (read-write, no schema write ever attempted) exactly when the boot
 * open's own read-only node_db_schema_preflight_existing() on the same path
 * returns READ_COMPATIBLE: well-formed single 4-byte schema and floor markers,
 * floor <= NODE_DB_MAX_SCHEMA, and no migration-ledger version above the
 * marker. Any other state (floor above NODE_DB_MAX_SCHEMA, malformed marker,
 * contradictory ledger) is refused, so this open never accepts a database the
 * boot open refuses. A schema equal to NODE_DB_MAX_SCHEMA opens without that
 * preflight.
 *
 * Use this for periodic workers which open their own connection and otherwise
 * make an idle node repeat boot/schema work. Callers needing the cached
 * node_db statements must continue to use node_db_open_runtime(). `reason` is
 * mandatory and is logged exactly like the full runtime reopen. */
bool node_db_open_existing_runtime(struct node_db *ndb, const char *path,
                                   const char *reason);

/* Recommended SQLite mmap window for this process's effective memory budget.
 * The budget is the smaller of measured RAM and cgroup memory.high/max. A
 * strict <=4 GiB lane returns zero; <=8 GiB returns at most 64 MiB; larger
 * lanes retain the historical 256 MiB ceiling. Read-only projection handles
 * should use this instead of hard-coding a window that can force reclaim. */
int64_t node_db_recommended_mmap_bytes(void);

/* SQLite page-cache KiB for bulk modes, sized from the smaller of measured
 * RAM and cgroup limits: 64 MiB at or below 4 GiB or when RAM is unreadable,
 * and 512 MiB above 4 GiB. */
int64_t node_db_turbo_cache_kib(void);
int64_t node_db_turbo_cache_kib_for_ram(int64_t ram);

/* Restore the steady-state page cache (PRAGMA cache_size) on an open handle to
 * the budget for this process's memory lane. Used when leaving bulk-sync
 * modes so a constrained lane never keeps a bulk-sized cache. */
bool node_db_restore_cache_size(struct node_db *ndb);

/* Apply the cgroup-aware mmap recommendation to an already-open read-only
 * SQLite projection handle. This keeps controllers/views out of raw PRAGMA
 * policy and gives every developer-created explorer reader one tuning path. */
bool node_db_apply_readonly_tuning(sqlite3 *db);
void node_db_close(struct node_db *ndb);
/* Close a statement-free handle and report truthfully: true only when
 * sqlite3_close returned SQLITE_OK (handle, state and lease then released).
 * On false the handle stays open; fall back to node_db_close() to force
 * release, but do not claim the teardown settled. */
bool node_db_close_checked(struct node_db *ndb);
#ifdef ZCL_TESTING
/* Make the next node_db_close_checked report SQLITE_BUSY without closing. */
void node_db_test_fail_next_checked_close(void);
#endif

/* Optional quick_check-skip probe (Tier-2 fast restart). When registered,
 * node_db_open() calls it with the db path during the boot ceremony after the
 * sqlite handle is open; a true return means skip the blocking PRAGMA
 * quick_check (verified-clean skip, or unclean/unverified deferral to the
 * background recheck). Default (unset) = quick_check always runs inline.
 * The probe must be a cheap, pure read of on-disk state; it must never mutate
 * the file. Registered by the boot layer (config/boot_shutdown_marker.c) to
 * keep app/models decoupled. */
typedef bool (*node_db_quick_check_skip_probe_fn)(const char *path);
void node_db_set_quick_check_skip_probe(node_db_quick_check_skip_probe_fn fn);

/* The boot open's integrity check on any handle, read-only ones included:
 * PRAGMA quick_check(1), published as a long op on `path`. True only when
 * SQLite answers the single row "ok". A damaged index is reported as a row
 * that names the fault under a success return code, so the code alone does
 * not prove the store intact. */
bool node_db_quick_check_ok(sqlite3 *db, const char *path);

/* ── Long-running maintenance-op visibility ─────────────────────────────
 *
 * PRAGMA quick_check and the staging-cleanup DELETE run for many seconds
 * (minutes on a multi-GB node.db) on the SHARED node.db connection. While one
 * runs, SQLite's serialized per-connection mutex makes every other query on
 * that connection block for the op's full duration — which is exactly why a
 * healthy, tip-ingesting node's status command once went dark for ~11 minutes.
 *
 * db_long_op_start/finish publish the currently-running op into this lock-free
 * registry so responsive surfaces (status/health) can (a) NAME the maintenance
 * op instead of hanging, and (b) route around the busy connection by serving an
 * in-memory snapshot. This is a pure read of in-process atomics — it never
 * touches the DB, so it cannot itself block. Returns true iff a long op is
 * currently executing; when true, `op_out` (if non-NULL) receives the op's
 * static name and `elapsed_ms_out` (if non-NULL) receives its elapsed time. */
bool node_db_long_op_active(const char **op_out, int64_t *elapsed_ms_out);

#ifdef ZCL_TESTING
/* Simulate a busy connection without a real multi-minute maintenance op, so
 * status/health non-blocking paths can be proven in a hermetic fixture. */
void node_db_long_op_test_set(const char *op, int64_t elapsed_ms);
void node_db_long_op_test_clear(void);
#endif

/* Close the secondary read-only pairing handle (and its cached data_version
 * statement if bound to it) under the primary connection mutex. Called before
 * shutdown WAL truncation so the node's own second handle on node.db never
 * holds a WAL read mark that blocks SQLITE_CHECKPOINT_TRUNCATE with
 * SQLITE_BUSY. */
void node_db_close_pairing_reader(struct node_db *ndb);

/* Execute raw SQL (for migrations, debugging). */
bool node_db_exec(struct node_db *ndb, const char *sql);
/* Read the main DB version from a fresh snapshot. The caller holds the
 * SQLite connection mutex on an open handle. */
bool node_db_read_data_version(struct node_db *ndb, int64_t *version);
bool node_db_prepare_readonly_query(struct node_db *ndb, const char *sql,
                                    sqlite3_stmt **stmt_out);

/* The `struct node_db`-free primitive node_db_prepare_readonly_query wraps:
 * prepare `sql` against any already-open handle and reject any statement
 * SQLite itself classifies as writable (sqlite3_stmt_readonly). Exposed so a
 * caller with an ad hoc handle — no `struct node_db` — gets the identical
 * readonly guard without the models layer's raw sqlite3_prepare_v2 call
 * leaking into app/controllers (Gate #20, check_no_raw_sqlite_in_
 * controllers.sh). dbquery_controller.c's dbquery_execute() uses this for
 * both the live node.db handle and an ad hoc SQLITE_OPEN_READONLY handle
 * opened against a copied/stopped datadir (core.storage.query.offline). */
bool node_db_prepare_readonly_stmt(sqlite3 *db, const char *sql,
                                   sqlite3_stmt **stmt_out);

/* Transaction control for batch operations. */
bool node_db_begin(struct node_db *ndb);
/* Acquire the SQLite writer reservation at BEGIN time. Use for a dedicated
 * writer connection whose caller must classify/retry BUSY before mutating any
 * rows; ordinary reducer batching continues to use node_db_begin(). */
bool node_db_begin_immediate(struct node_db *ndb);
/* COMMIT the open transaction. On the poisoned-handle failure class ("SQL
 * statements in progress" — a write VM abandoned mid-step on this shared
 * FULLMUTEX handle) the failure path walks the handle's statement list,
 * logs the offending SQL, and resets the abandoned VM so the handle is
 * usable again after the caller's ROLLBACK (still required — the open
 * transaction is NOT committed). Returns false on any failure. */
bool node_db_commit(struct node_db *ndb);
bool node_db_rollback(struct node_db *ndb);

/* Bind a non-owning wallet.db, or NULL to return wallet statements to node.db.
 * Re-prepares only the three cached wallet_utxos statements. A failed prepare
 * restores the previous handle and those statements. Does not close wallet_db. */
bool node_db_bind_wallet_db(struct node_db *ndb, sqlite3 *wallet_db);
/* When wallet_db is NULL these are node_db_exec / begin / commit / rollback. */
bool node_db_wallet_exec(struct node_db *ndb, const char *sql);
bool node_db_wallet_begin(struct node_db *ndb);
bool node_db_wallet_commit(struct node_db *ndb);
bool node_db_wallet_rollback(struct node_db *ndb);

/* Owner of the handle's explicit transaction, as recorded by node_db_begin*.
 * A raw "BEGIN" through node_db_exec records none. */
struct node_db_tx_owner {
    bool set;
    pthread_t thread;
    int64_t since;      /* wall seconds when the owner opened it */
    int64_t age_secs;
};
/* Fill *out with the recorded owner. Returns true only while one is recorded
 * and the handle is still out of autocommit; a stale record (handle back in
 * autocommit) is dropped here. */
bool node_db_tx_owner_get(struct node_db *ndb, struct node_db_tx_owner *out);

#ifdef ZCL_TESTING
/* See node_db_commit in database.c. */
uint64_t node_db_test_commit_recovery_walks(void);
#endif

/* Set SQLite sync batch size (blocks per COMMIT).
 * 1 = safe default (per-block). 100+ = aggressive IBD mode. */
void node_db_set_sync_batch_size(struct node_db *ndb, int batch_size);

/* Flush any pending batch transaction (call on shutdown or before reorg). */
bool node_db_sync_flush(struct node_db *ndb);

/* Runtime state snapshot for health/diagnostics surfaces. */
void node_db_get_status(struct node_db *ndb, struct node_db_status *out);

/* Key-value state store (replaces misc flags). */
bool node_db_state_set(struct node_db *ndb, const char *key,
                       const void *value, size_t len);
bool node_db_state_set_detached(struct node_db *ndb, const char *key,
                                const void *value, size_t len);
/* True while a detached state writer is mid-attempt or lost the write lock
 * within the last second. A long-running writer on the shared handle polls
 * this to decide whether handing the lock over is worth a pause. */
bool node_db_detached_writer_waiting(void);
#ifdef ZCL_TESTING
void node_db_detached_writer_test_reset(void);
void node_db_detached_writer_test_force_waiting(bool on);
#endif
/* False for an absent key and for a failed read alike. */
bool node_db_state_get(struct node_db *ndb, const char *key,
                       void *value, size_t max_len, size_t *out_len);
/* Read a node_state value, telling an absent key from a failed read. Returns
 * false on a NULL or closed handle, a NULL key or present, or a SQLite prepare
 * or step error, which sqlite3_errmsg(ndb->db) then describes. Returns true
 * otherwise, with *present set when the key holds a non-empty value; that
 * value is copied, truncated to max_len, into value with its length in
 * *out_len. *present and *out_len are cleared on every path. */
bool node_db_state_read(struct node_db *ndb, const char *key, void *value,
                        size_t max_len, size_t *out_len, bool *present);
/* Report row existence including empty values. A failed lookup returns false. */
bool node_db_state_contains(struct node_db *ndb, const char *key, bool *present);
bool node_db_state_set_int(struct node_db *ndb, const char *key, int64_t val);
bool node_db_state_get_int(struct node_db *ndb, const char *key, int64_t *val);
/* Delete a node_state key. Returns true when the key is gone afterwards
 * (including when it was already absent — deleting a missing key is success). */
bool node_db_state_delete(struct node_db *ndb, const char *key);

/* ── UTXO Lifecycle ─────────────────────────────────────────────── */

/* Wipe all UTXOs and related state (coins_best_block, utxo_commitment).
 * Refuses to wipe more than 1,000 rows unless the process is running
 * an explicit offline repair path (ZCL_OFFLINE_REPAIR=1). */
bool node_db_wipe_utxos(struct node_db *ndb);

/* Delete the rows of an import that was refused, and every cursor that would
 * describe them. Has no row cap: the import's own wipe already passed the
 * recovery policy, so the rows here are only what that import wrote. */
bool node_db_clear_rejected_import(struct node_db *ndb);

/* Count UTXOs in the database. */
int64_t node_db_utxo_count(struct node_db *ndb);

/* Count UTXOs, distinguishing an unreadable mirror from an empty one. Returns
 * false on NULL, a closed handle, or a prepare or step error; *out is then
 * left untouched. */
bool node_db_utxo_count_checked(struct node_db *ndb, int64_t *out);

/* UTXO count for periodic gauges: exact, at most 60 s old, so an idle node
 * does not scan the whole table on every poll. Not for consensus or audit.
 * A failed refresh returns the last good count, or 0 when there is none. */
int64_t node_db_utxo_count_gauge(struct node_db *ndb);

/* Same cache as node_db_utxo_count_gauge. True and *out set when the cached
 * count is still fresh or a refresh just succeeded (including a real zero).
 * False and *out = -1 on NULL, a closed handle, a NULL out, or a failed
 * refresh, so a caller can tell "unreadable" from a stale positive count.
 * A failed refresh does not clear the cache the plain gauge still serves. */
bool node_db_utxo_count_gauge_checked(struct node_db *ndb, int64_t *out);
#ifdef ZCL_TESTING
unsigned long node_db_utxo_count_gauge_test_full_counts(void);
void node_db_utxo_count_gauge_test_reset(int64_t (*clock)(void));
#endif

/* ── Performance Modes ─────────────────────────────────────────── */

/* IBD turbo: synchronous=OFF, large cache, drop secondary indexes.
 * Call before bulk block import. ~60x throughput improvement. */
bool node_db_ibd_turbo_mode(struct node_db *ndb);

/* The connection's PRAGMA synchronous level (0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA),
 * -1 when it cannot be read. */
int node_db_synchronous_level(struct node_db *ndb);

/* Normal mode: synchronous=NORMAL, rebuild indexes, truncate WAL.
 * Call after IBD completes. A shutdown request leaves the index rebuild to
 * the next open (see node_db_rebuild_indexes); the pragmas are restored
 * either way. */
bool node_db_normal_mode(struct node_db *ndb);

/* Drop (present=false) or recreate (present=true) ONLY the secondary indexes
 * on `utxos` (keeping the primary key intact). Intended for use inside a
 * single atomic BEGIN IMMEDIATE ... COMMIT bulk-rebuild transaction so
 * rollback restores indexes atomically and concurrent WAL readers never
 * observe missing indexes. */
bool node_db_set_utxo_secondary_indexes(struct node_db *ndb, bool present);

/* WAL checkpoint (TRUNCATE, falling back to PASSIVE when a lock refuses the
 * exclusive moment TRUNCATE needs). Call after large bulk operations.
 *
 * Returns true when the checkpoint COMPLETED — which is not the same as "the
 * WAL shrank". A checkpoint can complete having moved zero frames. Use
 * node_db_wal_checkpoint_result() when you need to tell those apart; the
 * outcome of every call, from either entry point, is also published to
 * util/wal_checkpoint_stats.h for telemetry. */
bool node_db_wal_checkpoint(struct node_db *ndb);

/* As node_db_wal_checkpoint(), and additionally fills `out` with what the
 * checkpoint actually did: the outcome, the sqlite result code, and the WAL
 * frame counts (pnLog / pnCkpt) that separate a drain from a no-op. `out` may
 * be NULL, in which case this is exactly node_db_wal_checkpoint(). */
bool node_db_wal_checkpoint_result(struct node_db *ndb,
                                   struct wal_ckpt_record *out);

/* Shutdown WAL checkpoint and truncation. Closes pairing_ro_db first so the
 * node's own secondary handle cannot pin a WAL read mark, folds frames via
 * PASSIVE, and retries SQLITE_CHECKPOINT_TRUNCATE with a short bounded backoff
 * on SQLITE_BUSY/SQLITE_LOCKED (e.g. an ephemeral read-only CLI query) until
 * the WAL is truncated to 0 frames. Returns true only when truncation
 * completed cleanly; on timeout or error logs a contextual warning/error and
 * returns false so callers never report a non-empty WAL as clean. */
bool node_db_wal_checkpoint_shutdown(struct node_db *ndb);
bool node_db_wal_checkpoint_shutdown_result(struct node_db *ndb,
                                            struct wal_ckpt_record *out);

/* Size-triggered passive checkpoint for bulk/turbo runs.
 *
 * Stats the `<db>-wal` file and, only when it exceeds `wal_max_bytes`,
 * runs node_db_wal_checkpoint() (PASSIVE fold + TRUNCATE file reset).
 * This is the in-turbo half of the WAL bound: the bulk wal_autocheckpoint
 * folds frames rarely and journal_size_limit caps the file after a
 * checkpoint, but neither truncates a runaway file mid-run — the caller
 * (node.db catchup) invokes this at batch-commit boundaries, where no
 * write transaction is open and a checkpoint can actually move frames.
 *
 * `wal_max_bytes <= 0` means "no bound configured": returns false without
 * touching the database. Returns true only when a checkpoint was run AND
 * completed; false when under the ceiling, when no WAL file exists (e.g.
 * :memory:), on a null/closed db, or when the checkpoint itself failed.
 * Best-effort by design: a false return never aborts the caller. */
bool node_db_turbo_maybe_checkpoint(struct node_db *ndb,
                                    int64_t wal_max_bytes);

/* Drop secondary indexes for bulk load throughput. */
bool node_db_drop_indexes(struct node_db *ndb);

/* Rebuild secondary indexes after bulk load. A shutdown request
 * (thread_registry_shutdown_requested) stops the rebuild before the next
 * index and interrupts the one in progress, unless the interrupt would roll
 * back other work on the shared connection (an open transaction or another
 * write statement in progress): that index then finishes first. The open
 * after it recreates the rest. Returns false when an index failed or the
 * rebuild was stopped. */
bool node_db_rebuild_indexes(struct node_db *ndb);
#ifdef ZCL_TESTING
/* Called from the rebuild's progress handler on the rebuilding thread. */
void node_db_index_rebuild_test_set_hook(void (*hook)(void *ctx), void *ctx);
#endif

/* ── Schema ────────────────────────────────────────────────────── */

/* Highest schema_version this binary knows how to read or migrate.
 * Bump in lockstep with the last `if (current_ver < N)` block in
 * node_db_migrate(). A node.db with `schema_version > NODE_DB_MAX_SCHEMA`
 * was written by a newer binary. Whether that is safe to open depends on
 * the database's own schema_compat_floor (see node_db_schema_compat_floor
 * below): within the floor, this binary opens READ-COMPATIBLE (no schema
 * write is attempted); above the floor, node_db_migrate() refuses to
 * proceed (Campaign C3: schema-downgrade detection). */
#define NODE_DB_MAX_SCHEMA NODE_DB_SCHEMA_LATEST

/* Schema version for future migrations. */
int node_db_schema_version(struct node_db *ndb);

/* The lowest schema_version whose binary can still open and run this
 * database correctly — i.e. the newest BREAKING migration ever applied to
 * it. Every migration block in node_db_migrate() / node_db_migrate_features*
 * is either ADDITIVE (a new table/column/index an older binary simply
 * ignores — the floor does not move) or BREAKING (a rename, drop, or a
 * change to what an existing column/row means — the floor becomes that
 * migration's version), and the floor is persisted in the same write as
 * schema_version so a reader never observes one bumped without the other.
 *
 * A database with no schema_compat_floor key at all (any node.db written
 * before this floor existed) is treated as floor == its own schema_version:
 * no downgrade is assumed safe for a database this binary never classified
 * itself, rather than guessing a lower floor for it. */
int node_db_schema_compat_floor(struct node_db *ndb);

/* One of the four rolling-upgrade verdicts a schema report resolves to,
 * comparing an existing database's schema_version/schema_compat_floor
 * against this binary's own NODE_DB_MAX_SCHEMA. See
 * node_db_schema_report_for_path(). */
enum node_db_schema_verdict {
    NODE_DB_SCHEMA_VERDICT_UPGRADE = 0,   /* version < MAX: a migration would run */
    NODE_DB_SCHEMA_VERDICT_SAME,          /* version == MAX: nothing to do */
    NODE_DB_SCHEMA_VERDICT_DOWNGRADE_OK,  /* version > MAX, floor <= MAX: opens read-compatible */
    NODE_DB_SCHEMA_VERDICT_DOWNGRADE_REFUSED, /* version > MAX, floor > MAX: refused */
};

/* Read-only classification of the node.db at `path` — schema_version,
 * schema_compat_floor, and the rolling-upgrade verdict this binary's
 * NODE_DB_MAX_SCHEMA resolves to — with NO create, migrate, or write of any
 * kind: it is the read-only preflight (node_db_schema_preflight_existing)
 * wrapped in a public, model-boundary-respecting shape so command leaves
 * never need the internal preflight header. `fresh` is true for a missing
 * or genuinely empty database (no schema_version to report); `unknown` is
 * true when the existing file could not be classified at all (`detail`
 * names why) — neither case has a meaningful verdict. Returns false only
 * when `path` or `out` is NULL. */
struct node_db_schema_report {
    bool fresh;
    bool unknown;
    int32_t schema_version;
    int32_t schema_compat_floor;
    enum node_db_schema_verdict verdict;
    const char *detail;
};
bool node_db_schema_report_for_path(const char *path,
                                    struct node_db_schema_report *out);

/* Rails-style migration runner.
 * Runs all pending migrations from db/migrate/ directory.
 * Tracks applied migrations in schema_migrations table.
 * Returns number of migrations applied, or -1 on error.
 * Returns 0 (no blocks applied, no schema write attempted) when the on-disk
 * schema_version exceeds NODE_DB_MAX_SCHEMA but the database's own
 * schema_compat_floor is at or below it — this binary opens READ-COMPATIBLE.
 * Returns -2 when schema_version exceeds NODE_DB_MAX_SCHEMA and the floor
 * does too (downgrade attempted below the database's own floor — fatal). */
int node_db_migrate(struct node_db *ndb, const char *datadir);

#endif

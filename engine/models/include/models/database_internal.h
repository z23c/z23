/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * Internal helper contract shared between the node_db connection-handle
 * source files (database.c, database_migrate.c, database_migrate_features.c,
 * database_modes.c). NOT part of the public model API — callers must
 * include models/database.h.
 *
 * This header keeps shared connection-handle helpers visible only to the
 * database model siblings that own migrations, runtime modes, and health
 * activity stamping. */

#ifndef ZCL_DB_MODEL_DATABASE_INTERNAL_H
#define ZCL_DB_MODEL_DATABASE_INTERNAL_H

#include "models/database.h"
#include "util/log_macros.h"
#include <sqlite3.h>

/* Finalize and re-prepare the three cached wallet_utxos statements on
 * node_db_wallet_sqlite(ndb). Open calls this before ndb->open is set.
 * The SQL bytes live in database.c, which already owns the statement cache. */
extern const char node_db_wallet_utxo_insert_sql[];
extern const char node_db_wallet_utxo_spend_sql[];
extern const char node_db_wallet_balance_sql[];
bool node_db_prepare_wallet_statements(struct node_db *ndb);

/* Drop the lazy runtime statement and return the SQLite close result. */
int node_db_close_runtime_handle(struct node_db *ndb, bool close_reader_first);

struct node_db_file_stat {
    bool is_regular;
    int64_t size;
    uint64_t dev;
    uint64_t ino;
};

/* Read file metadata through a UTF-8 path. Returns 0 or -1 with errno set. */
int node_db_stat_path(const char *path, struct node_db_file_stat *out);

/* ── WAL bounds ────────────────────────────────────────────────────────
 *
 * Two settings, and they do DIFFERENT jobs. Getting one without the other is
 * how a node ends up with a write-ahead log many times the size of the
 * database it journals.
 *
 *   wal_autocheckpoint   how many WAL pages may accumulate before a writer
 *                        folds them back into the database. It bounds how far
 *                        BEHIND the WAL runs — not the size of the file.
 *   journal_size_limit   the size the .wal FILE is truncated back to after a
 *                        checkpoint. Without it a checkpointed WAL keeps its
 *                        high-water mark for the life of the connection, so
 *                        one burst leaves a permanently large file that
 *                        nothing reclaims.
 *
 * Both are per-connection: neither survives into the next process, which is
 * exactly why the bound has to be established when the connection is OPENED
 * rather than restored at the end of a phase. A process killed mid-sync never
 * reaches an end-of-phase restore, and the run after it opens a fresh
 * connection carrying whatever the open path set.
 *
 * Bulk-sync mode gets looser bounds, not absent ones. Its whole point is to
 * checkpoint rarely, and 256 MiB of WAL is rare enough on any disk; unbounded
 * is not a faster setting, it is an unbounded one. */
/* Spelled as bare decimal literals: they are pasted into PRAGMA text by
 * ZCL_NODE_DB_PRAGMA_NUM below, and an arithmetic expression would stringify
 * into SQL sqlite cannot parse. */
#define ZCL_NODE_DB_WAL_AUTOCKPT_PAGES        1000       /* ~4 MiB   */
#define ZCL_NODE_DB_WAL_AUTOCKPT_PAGES_BULK   65536      /* ~256 MiB */
#define ZCL_NODE_DB_JOURNAL_SIZE_LIMIT        67108864   /* 64 MiB   */
#define ZCL_NODE_DB_JOURNAL_SIZE_LIMIT_BULK   268435456  /* 256 MiB  */

/* How long a node.db connection waits on another connection by default. */
#define ZCL_NODE_DB_BUSY_TIMEOUT_MS 10000

/* Paste one of the constants above into a PRAGMA string at compile time, so
 * the number in the SQL and the number a test asserts are the same token. */
#define ZCL_NODE_DB_PRAGMA_NUM_(x_) #x_
#define ZCL_NODE_DB_PRAGMA_NUM(x_) ZCL_NODE_DB_PRAGMA_NUM_(x_)

/* Persist schema_version AND schema_compat_floor together, in the same
 * write, so a reader can never observe one bumped without the other; halt
 * migration on failure so we don't silently re-apply the same migration on
 * next boot. `floor_ver` is the RUNNING floor value the caller is
 * threading through its migration chain: pass it unchanged for an ADDITIVE
 * step (a new table/column/index an older binary simply ignores) and set it
 * to `ver` itself, before this call, for a BREAKING step (a rename, drop, or
 * a change to what an existing column/row means). Used by every versioned
 * migration block in database_migrate.c and database_migrate_features*.c. */
bool db_migrate_persist_version_floor(struct node_db *ndb, int32_t version, int32_t floor);
#define DB_MIGRATE_PERSIST_VERSION_FLOOR(ndb, ver, floor_ver) do { \
    if (!db_migrate_persist_version_floor((ndb), (ver), (floor_ver))) return -1; \
} while (0)

/* Log the Campaign-C3 newer-schema refusal banner: schema_version exceeds
 * NODE_DB_MAX_SCHEMA AND the database's own schema_compat_floor is also
 * above it, so no binary at this level can safely open it. Defined in
 * database_migrate.c; called by the open-time preflight in database.c
 * (before anything writes to the datadir) and by node_db_migrate()'s
 * own recheck. */
void node_db_log_newer_schema_refusal(int current_ver, int floor);
/* Log the read-compatible open banner: schema_version exceeds
 * NODE_DB_MAX_SCHEMA but the database's own schema_compat_floor is at or
 * below it, so this binary opens normally without attempting any schema
 * write. Defined in database_migrate.c; called only from node_db_migrate()
 * (the preflight in database.c already let the open proceed). */
void node_db_log_read_compatible_open(int current_ver, int floor);
void node_db_log_unknown_schema_refusal(const char *detail);

/* node_db_migrate()'s error code when a required pre-migration backup could
 * not be written (see node_db_backup_before_breaking_migration below) — kept
 * distinct from the generic -1 "not open" so a caller can tell WHY the
 * migration stopped instead of only that it did. */
#define NODE_DB_MIGRATE_ERR_BACKUP_FAILED (-3)

/* Migration groups return an applied count or a negative refusal. Preserve
 * the refusal through each caller until node_db_migrate maps its public code. */
#define DB_MIGRATE_BACKUP_FAILED_PROPAGATE (-1000000)
#define DB_MIGRATE_SCHEMA_FAILED_PROPAGATE (-2000000)

static inline int db_migrate_accumulate(int applied, int downstream)
{
    return downstream < 0 ? downstream : applied + downstream;
}

/* Opt-in pre-migration safety net for -db-backup-before-migrate
 * (ZCL_DB_BACKUP_BEFORE_MIGRATE; see engine/composition/src/args.c). When the
 * flag is unset this is a no-op that returns true immediately — it never
 * gates a migration nobody asked it to protect. When set, it copies ndb's
 * live database to node.db.schema<old_schema_version>.bak beside it, via
 * SQLite's own online backup API, before a BREAKING migration step (one that
 * renames, drops, or repurposes existing rows/columns — see the versions
 * marked BREAKING in database_migrate_features_v49_up.c and
 * database_migrate_features_v67_up.c) is allowed to touch the live file.
 * Refuses (returns false, writing nothing partial) rather than racing a full
 * disk when free space is short. Defined in database_backup.c. */
bool node_db_backup_before_breaking_migration(struct node_db *ndb,
                                              int old_schema_version);

/* Unit-test seam: override the free-space figure
 * node_db_backup_before_breaking_migration() compares against the database
 * file size + margin, without touching the real filesystem. A negative value
 * (the default) restores the real platform_disk_space_available() query.
 * Process-local; mirrors disk_monitor_set_free_bytes_for_test(). */
void node_db_backup_set_free_bytes_override_for_test(int64_t bytes);

/* Read the runtime marker and current-version ledger in one snapshot. */
bool node_db_read_runtime_schema(sqlite3 *db, int32_t *version,
                                 const char **detail);

/* Existing-file schema preflight. This runs before database.c opens a
 * write-capable handle or applies journal_mode=WAL. FRESH includes a missing
 * path and a genuinely empty SQLite store; SUPPORTED means an exact, readable
 * 4-byte schema marker in this binary's supported range; READ_COMPATIBLE
 * means the marker is above this binary's NODE_DB_MAX_SCHEMA but the
 * database's own schema_compat_floor is not — the open proceeds exactly like
 * SUPPORTED, and node_db_migrate()'s own recheck (which independently
 * derives the same floor) logs the WARN and skips every schema write. */
enum node_db_schema_preflight_state {
    NODE_DB_SCHEMA_PREFLIGHT_FRESH = 0,
    NODE_DB_SCHEMA_PREFLIGHT_SUPPORTED,
    NODE_DB_SCHEMA_PREFLIGHT_READ_COMPATIBLE,
    NODE_DB_SCHEMA_PREFLIGHT_NEWER,
    NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN,
};

struct node_db_schema_preflight {
    enum node_db_schema_preflight_state state;
    int32_t version;
    /* schema_compat_floor as read from this database, or `version` itself
     * when no floor key is recorded (pre-unit database: no downgrade is
     * assumed safe). Populated for SUPPORTED, READ_COMPATIBLE and NEWER;
     * 0 for FRESH/UNKNOWN, where no version was established. */
    int32_t floor;
    const char *detail;
};

struct node_db_schema_preflight node_db_schema_preflight_existing(
    const char *path);

/* Apply the app-feature migration blocks (schema v14+): store products
 * and orders, ZCL Market file offers, ZNAM name registry, ZMSG
 * messaging, ZSWP atomic-swap contracts, HODL wave history, and the
 * content-addressed blob store. `*version` is the current schema
 * version on entry and the post-migration version on return; `*floor` is
 * likewise the running schema_compat_floor. Returns
 * the number of migration blocks applied. (Defined in
 * database_migrate_features.c; called only by node_db_migrate().) */
int node_db_migrate_features(struct node_db *ndb, int *version, int *floor);

/* Continuation of node_db_migrate_features() for schema v30+ (E1 file-size
 * split — database_migrate_features_v30_up.c). Same contract; called only by
 * node_db_migrate_features() at the v30 handoff. */
int node_db_migrate_features_v30_up(struct node_db *ndb, int *version,
                                    int *floor);

/* Continuation of node_db_migrate_features_v30_up() for schema v49+ (same
 * E1 file-size split — database_migrate_features_v49_up.c). Same contract;
 * called only by node_db_migrate_features_v30_up() at the v49 handoff. */
int node_db_migrate_features_v49_up(struct node_db *ndb, int *version,
                                    int *floor);
int node_db_migrate_features_v67_up(struct node_db *ndb, int *version,
                                    int *floor);
/* Continuation of node_db_migrate_features_v67_up() for schema v79+ (same
 * E1 file-size split — database_migrate_features_v79_up.c). Same contract;
 * called only by node_db_migrate_features_v67_up() at the v79 handoff. */
int node_db_migrate_features_v79_up(struct node_db *ndb, int *version,
                                    int *floor);

/* SQLite page-cache size in KiB for the memory budget read at call time
 * (measured RAM, capped by cgroup limits). Lanes with 4 GiB or less get
 * 16 MiB; an unreadable RAM size also yields the 16 MiB floor. */
int64_t node_db_budget_cache_kib(void);

/* Page-cache KiB for bulk (turbo) catch-up and import: 512 MiB, or the
 * measured constrained-lane size when the budget is 4 GiB or less. */
int64_t node_db_turbo_cache_kib(void);

/* Pure form of node_db_turbo_cache_kib() for a given RAM size in bytes;
 * ram <= 0 (unreadable RAM) yields the constrained size. */
int64_t node_db_turbo_cache_kib_for_ram(int64_t ram);

/* Test seam: force the host physical RAM (bytes) that the cache and mmap
 * sizing on database open reads, instead of the host's measurement. The
 * cgroup cap (os_proc_mem, see os_proc_mem_set_override) still applies on
 * top. ram <= 0 simulates unreadable RAM. Tests must call
 * node_db_test_clear_host_ram() afterwards. */
void node_db_test_set_host_ram(int64_t ram);
void node_db_test_clear_host_ram(void);

/* Execute `sql`, logging any error with `where` context. Returns the
 * sqlite3 rc so callers can make tolerance decisions. (Defined in
 * database.c; used by migrations and performance-mode helpers.) */
int db_exec_checked(sqlite3 *db, const char *sql, const char *where);

/* Apply the idempotent baseline schema DDL (SCHEMA[]). Defined in
 * database_schema.c; called once from node_db_open(). Returns false on a
 * real schema regression (boot must halt). */
bool create_schema(struct node_db *ndb);
bool mesh_db_configure(struct node_db *mdb, bool memory);
bool create_mesh_schema(struct node_db *mdb);
bool mesh_db_backfill_from_node_db(struct node_db *mdb, const char *datadir);

/* Telemetry database schema, identity, and legacy node.db cleanup helpers. */
enum db_quickcheck_outcome {
    DB_QUICKCHECK_CLEAN,
    DB_QUICKCHECK_CORRUPT,
    DB_QUICKCHECK_INCOMPLETE,
};
enum db_quickcheck_outcome db_quickcheck_run(sqlite3 *db, const char *path);
bool db_error_is_corruption(sqlite3 *db);
bool node_db_open_abort(struct node_db *ndb);
bool db_open_store_identity(struct node_db *ndb, const char *path);
void node_db_state_init(struct node_db *ndb);
bool db_open_join_owner_lease(struct node_db *ndb, bool boot_ceremony,
                              const char *reason);

enum telemetry_id_check {
    TELEMETRY_ID_MATCH = 0,
    TELEMETRY_ID_WRONG,
    TELEMETRY_ID_CORRUPT,
    TELEMETRY_ID_ERROR,
};

bool db_aux_private_family(const char *path, bool create);
bool db_aux_open_handle(struct node_db *adb, const char *path, bool create,
                        const char *owner, bool board_pq_storage);
bool db_quarantine_telemetry_files(const char *path);
bool telemetry_db_configure(struct node_db *tdb, bool memory);
bool create_telemetry_schema(struct node_db *tdb, bool fresh);
enum telemetry_id_check telemetry_db_check_identity(sqlite3 *db,
                                                    const char *path);
bool node_db_legacy_telemetry_gate(struct node_db *ndb);

/* Like db_exec_checked but tolerates a known-benign error substring
 * (e.g. "duplicate column name" when re-applying idempotent ALTERs).
 * (Defined in database.c; used by the migration runner.) */
int db_exec_tolerant(sqlite3 *db, const char *sql, const char *where,
                     const char *tolerable_substr);

/* Record turbo-mode transition in the runtime health snapshot.
 * (Defined in database.c; used by performance-mode helpers.) */
void node_db_note_turbo_mode(struct node_db *ndb, bool turbo_mode,
                             const char *op, int rc);

/* Stamp last-activity time + sqlite rc + op label into the runtime
 * health snapshot. (Defined in database.c; used by the KV state store
 * in database_migrate.c.) */
void node_db_note_activity(struct node_db *ndb, const char *op, int rc);

/* Describe what keeps `db` inside a transaction: autocommit state plus the
 * SQL text (truncated, never bound values) of every statement that has been
 * stepped and not reset. Writes a single line to `out`; returns the number of
 * busy statements. */
int node_db_describe_open_statements(sqlite3 *db, char *out, size_t cap);

/* Atomically stamp transaction-open state with the same health activity
 * fields. Defined by the connection lifecycle unit and used by the runtime
 * transaction operations sibling. */
void node_db_note_tx_state(struct node_db *ndb, bool tx_open,
                           const char *op, int rc);

/* Record the calling thread as owner of the transaction it is opening. When
 * prev is non-NULL it receives the record this replaced, so a failed BEGIN
 * can put it back with node_db_tx_owner_settle. */
void node_db_tx_owner_claim(struct node_db *ndb, struct node_db_tx_owner *prev);
/* Drop the owner record once the handle is back in autocommit. Otherwise,
 * when keep is non-NULL, restore that record (a failed BEGIN inside a
 * transaction someone else opened). */
void node_db_tx_owner_settle(struct node_db *ndb,
                             const struct node_db_tx_owner *keep);

/* ── Long-running maintenance-op machinery (database_long_op.c) ─────────
 *
 * The progress-handler wrappers and the lock-free busy-op registry that backs
 * the public node_db_long_op_active() live in database_long_op.c so database.c
 * stays focused on the connection open/migration lifecycle.
 * node_db_quick_check_ok() and node_db_open() (in database.c) call
 * db_long_op_start/finish and db_exec_checked_progress; the progress callback
 * raises the deadline blocker via note_deadline. See database.h for the
 * public reader and database_long_op.c for the rationale. */
#define ZCL_DB_LONG_OP_DEADLINE_MS  (15 * 60 * 1000)

struct db_long_op_progress {
    const char *op;
    const char *path;
    int64_t start_ms;
    int64_t last_log_ms;
    uint64_t callbacks;
    bool log_enabled;
};

/* Install/remove the SQLite progress handler and publish/clear the busy op. */
void db_long_op_start(sqlite3 *db, struct db_long_op_progress *progress,
                      const char *op, const char *path);
void db_long_op_finish(sqlite3 *db, struct db_long_op_progress *progress,
                       bool ok, int rc);
/* db_exec_checked wrapped in the long-op progress lifecycle. */
int db_exec_checked_progress(sqlite3 *db, const char *sql,
                             const char *where, const char *path);

/* Registry hooks shared with the progress callback. */
void db_long_op_publish(const char *op, int64_t start_ms);
void db_long_op_unpublish(void);
void db_long_op_note_deadline(const char *op, int64_t elapsed_ms);

/* ── Lock order ────────────────────────────────────────────────────────
 *
 * Two locks guard node.db access and they nest in one order only: the sqlite
 * connection mutex (sqlite3_db_mutex(ndb->db), recursive, held inside every
 * sqlite3_* call) comes BEFORE ndb->state_mutex. state_mutex alone never
 * wraps a sqlite call. A site that steps a cached statement and stamps
 * last_op/last_sqlite_rc under state_mutex takes both through the pair
 * below; a leaf site that only reads or writes the state fields (and may
 * itself be reached from inside a sqlite call, as node_db_note_activity is)
 * takes state_mutex alone. Taking state_mutex first and then entering sqlite
 * lets a thread that holds the connection mutex and wants state_mutex wedge
 * against it. Returns true when the pair was taken; pass that value back to
 * the unlock, which releases in reverse order. */
bool node_db_lock_connection_and_state(struct node_db *ndb);
void node_db_unlock_state_and_connection(struct node_db *ndb, bool locked);

#ifdef ZCL_TESTING
/* Test-only: fn runs inside the region node_db_lock_connection_and_state
 * opens, after both locks are held. NULL removes it. */
typedef void (*node_db_locked_test_hook_fn)(void *ctx);
void node_db_set_locked_test_hook(node_db_locked_test_hook_fn fn, void *ctx);
/* Test-only: fn runs on entry to node_db_tx_owner_settle, before it takes
 * state_mutex, so a test can open a transaction inside a settle that is
 * already under way. NULL removes it. */
void node_db_set_tx_owner_settle_test_hook(node_db_locked_test_hook_fn fn,
                                           void *ctx);
#endif

#endif

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * ar-validate-skip:connection-handle-not-a-row
 *   struct node_db wraps the SQLite connection plus a registry of
 *   cached prepared statements. It is not a row record, so the
 *   validates_* / AR_BEGIN_SAVE lifecycle does not apply. Row-level
 *   validation lives on the models that *use* this handle.
 *
 *   models/database_validators.{c,h} holds the shared field validators
 *   (range checks, address syntax, …) that row models invoke from
 *   their own validates_* paths. */

#include "platform/time_compat.h"
#include "base/utc_tm.h"
#include "platform/os_proc.h"
#include "platform/path_compat.h"
#include "util/log_macros.h"
#include "util/db_txn_trace.h"
#include "util/hw_profile.h"
#include "models/database.h"
#include "storage/memory_profile.h"
#include "models/database_lifetime.h"
#include "models/database_owner_lease.h"
#include "models/database_internal.h"
#include "models/database_validators.h"
#include "models/mesh_pairing.h"
#include "models/model_fields.h"
/* The transactions-table column order lives with the model that binds it, so
 * the cached INSERT below and tx_index.c's binder cannot disagree. */
#include "models/def/tx_index_fields.def"
#include <errno.h>
#include <fcntl.h>
#ifdef _WIN32
#include <io.h>
#endif
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Real typed objects avoid aliasing opaque bytes in the public model header.
 * Slot lock -> registry lock -> connection lock; callbacks never take the
 * slot lock. A context remains reserved until unregister drains callbacks. */
enum { NODE_DB_MEMORY_PROFILE_MAX_CLIENTS = 64 };
static pthread_mutex_t db_profile_slots_lock = PTHREAD_MUTEX_INITIALIZER;
static struct storage_memory_profile_client db_profile_slots[NODE_DB_MEMORY_PROFILE_MAX_CLIENTS];

static bool db_unregister_memory_profile(struct node_db *ndb, bool release)
{
    pthread_mutex_lock(&db_profile_slots_lock);
    bool found = false;
    for (size_t i = 0; i < NODE_DB_MEMORY_PROFILE_MAX_CLIENTS; i++) {
        struct storage_memory_profile_client *client = &db_profile_slots[i];
        if (client->context != ndb) continue;
        found = storage_memory_profile_unregister(client);
        if (release) *client = (struct storage_memory_profile_client){0};
        break;
    }
    pthread_mutex_unlock(&db_profile_slots_lock);
    return found;
}

static int64_t db_now_seconds(void)
{
    return (int64_t)platform_time_wall_time_t();
}

static int64_t db_now_ms(void)
{
    struct timespec ts;
    platform_time_monotonic_timespec(&ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static _Thread_local bool db_command_boot_progress;

bool node_db_boot_progress_stderr(void)
{
    return db_command_boot_progress;
}

/* These are boundary timings, not a claim that SQLite performed WAL replay
 * in a particular call. Keep them boot-only and do not install a progress
 * handler: observation must not change SQL deadlines or interrupt behavior. */
static void db_boot_timing(bool boot, const char *phase, int64_t started,
                            const char *attempt, const char *result)
{
    if (boot)
        fprintf(node_db_boot_progress_stderr() ? stderr : stdout,
               "[boot]   %-28s %lldms (attempt=%s result=%s)\n", phase,
               (long long)(db_now_ms() - started), attempt, result);
}

static struct node_db_schema_preflight db_boot_schema_preflight(
    const char *path, bool boot_ceremony, const char *phase)
{
    int64_t started = boot_ceremony ? db_now_ms() : 0;
    struct node_db_schema_preflight preflight =
        node_db_schema_preflight_existing(path);
    db_boot_timing(boot_ceremony, phase, started, "initial",
                   preflight.state == NODE_DB_SCHEMA_PREFLIGHT_NEWER ||
                   preflight.state == NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN
                       ? "refused" : "ok");
    return preflight;
}

static void node_db_state_init(struct node_db *ndb)
{
    if (!ndb)
        return;
    /* All open paths zero the connection before initializing its state. */
    zcl_mutex_init(&ndb->state_mutex);
    ndb->state_mutex_init = true;
    ndb->last_activity_time = db_now_seconds();
    ndb->last_sqlite_rc = SQLITE_OK;
    snprintf(ndb->last_op, sizeof(ndb->last_op), "%s", "open");
}

static void node_db_state_destroy(struct node_db *ndb)
{
    if (!ndb || !ndb->state_mutex_init)
        return;
    zcl_mutex_destroy(&ndb->state_mutex);
    ndb->state_mutex_init = false;
}

#ifdef ZCL_TESTING
static node_db_locked_test_hook_fn g_locked_test_hook;
static void *g_locked_test_hook_ctx;

void node_db_set_locked_test_hook(node_db_locked_test_hook_fn fn, void *ctx)
{
    g_locked_test_hook_ctx = ctx;
    g_locked_test_hook = fn;
}

/* Read by the db worker on every node_db_exec, written by the test thread:
 * atomic so a thread-sanitizer build sees no race. ctx is stored before fn
 * and read after it. */
static _Atomic(node_db_locked_test_hook_fn) g_settle_test_hook;
static _Atomic(void *) g_settle_test_hook_ctx;

void node_db_set_tx_owner_settle_test_hook(node_db_locked_test_hook_fn fn,
                                           void *ctx)
{
    atomic_store(&g_settle_test_hook_ctx, ctx);
    atomic_store(&g_settle_test_hook, fn);
}
#endif

bool node_db_lock_connection_and_state(struct node_db *ndb)
{
    if (!ndb || !ndb->state_mutex_init)
        return false;
    sqlite3_mutex_enter(sqlite3_db_mutex(ndb->db));
    zcl_mutex_lock(&ndb->state_mutex);
#ifdef ZCL_TESTING
    if (g_locked_test_hook)
        g_locked_test_hook(g_locked_test_hook_ctx);
#endif
    return true;
}

void node_db_unlock_state_and_connection(struct node_db *ndb, bool locked)
{
    if (!locked)
        return;
    zcl_mutex_unlock(&ndb->state_mutex);
    sqlite3_mutex_leave(sqlite3_db_mutex(ndb->db));
}

/* Execute `sql`, logging any error with `where` context.  Returns the
 * sqlite3 rc so callers can make tolerance decisions.  Wrapping
 * sqlite3_exec ensures the rc is never silently discarded — a dropped
 * rc hides schema-migration and turbo-mode failures. */
int db_exec_checked(sqlite3 *db, const char *sql, const char *where)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "[db] %s failed: %s (sql=%s)", where, err ? err : "(no errmsg)", sql);
    }
    sqlite3_free(err);
    return rc;
}

/* Like db_exec_checked but tolerates a known-benign error substring
 * (e.g. "duplicate column name" when re-applying idempotent ALTERs).
 * Returns SQLITE_OK on tolerated failure so callers can treat it as
 * success; returns the original rc otherwise. */
int db_exec_tolerant(sqlite3 *db, const char *sql, const char *where,
                     const char *tolerable_substr)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        if (tolerable_substr && err && strstr(err, tolerable_substr)) {
            sqlite3_free(err);
            return SQLITE_OK;
        }
        LOG_WARN("db", "[db] %s failed: %s (sql=%s)", where, err ? err : "(no errmsg)", sql);
    }
    sqlite3_free(err);
    return rc;
}

/*
 * Stamp the activity/rc/op snapshot fields under state_mutex. When
 * flag_field is non-NULL it is assigned flag_value inside the same lock
 * acquisition so the mode change and the activity stamp stay atomic.
 */
static void node_db_stamp_activity(struct node_db *ndb, bool *flag_field,
                                   bool flag_value, const char *op, int rc)
{
    if (!ndb || !ndb->state_mutex_init)
        return;
    zcl_mutex_lock(&ndb->state_mutex);
    if (flag_field)
        *flag_field = flag_value;
    ndb->last_activity_time = db_now_seconds();
    ndb->last_sqlite_rc = rc;
    if (op && op[0]) {
        snprintf(ndb->last_op, sizeof(ndb->last_op), "%s", op);
    }
    zcl_mutex_unlock(&ndb->state_mutex);
}

void node_db_note_activity(struct node_db *ndb, const char *op, int rc)
{
    node_db_stamp_activity(ndb, NULL, false, op, rc);
}

void node_db_note_tx_state(struct node_db *ndb, bool tx_open,
                           const char *op, int rc)
{
    node_db_stamp_activity(ndb, ndb ? &ndb->tx_open : NULL, tx_open, op, rc);
}

static void node_db_state_lock(struct node_db *ndb)
{
    if (ndb->state_mutex_init)
        zcl_mutex_lock(&ndb->state_mutex);
}

static void node_db_state_unlock(struct node_db *ndb)
{
    if (ndb->state_mutex_init)
        zcl_mutex_unlock(&ndb->state_mutex);
}

void node_db_tx_owner_claim(struct node_db *ndb, struct node_db_tx_owner *prev)
{
    if (prev)
        *prev = (struct node_db_tx_owner){0};
    if (!ndb)
        return;
    node_db_state_lock(ndb);
    if (prev) {
        prev->set = ndb->tx_owner_set;
        prev->thread = ndb->tx_owner;
        prev->since = ndb->tx_owner_since;
    }
    ndb->tx_owner_set = true;
    ndb->tx_owner = pthread_self();
    ndb->tx_owner_since = db_now_seconds();
    node_db_state_unlock(ndb);
}

void node_db_tx_owner_settle(struct node_db *ndb,
                             const struct node_db_tx_owner *keep)
{
    if (!ndb)
        return;
#ifdef ZCL_TESTING
    node_db_locked_test_hook_fn settle_hook = atomic_load(&g_settle_test_hook);
    if (settle_hook)
        settle_hook(atomic_load(&g_settle_test_hook_ctx));
#endif
    /* Read autocommit under state_mutex, never before it: a stale "idle" read
     * taken before another thread's claim, BEGIN and re-claim would wipe that
     * live transaction's owner after its re-claim. Under the lock the re-claim
     * (which follows its BEGIN) is either later than this clear or visible to
     * this read. sqlite3_get_autocommit reads a field and takes no connection
     * mutex, so the lock order is unchanged. */
    node_db_state_lock(ndb);
    bool idle = !ndb->db || sqlite3_get_autocommit(ndb->db) != 0;
    if (idle) {
        ndb->tx_owner_set = false;
    } else if (keep) {
        ndb->tx_owner_set = keep->set;
        ndb->tx_owner = keep->thread;
        ndb->tx_owner_since = keep->since;
    }
    node_db_state_unlock(ndb);
}

bool node_db_tx_owner_get(struct node_db *ndb, struct node_db_tx_owner *out)
{
    if (!out)
        return false;
    *out = (struct node_db_tx_owner){0};
    if (!ndb)
        return false;
    node_db_tx_owner_settle(ndb, NULL);
    node_db_state_lock(ndb);
    if (ndb->tx_owner_set) {
        out->set = true;
        out->thread = ndb->tx_owner;
        out->since = ndb->tx_owner_since;
        out->age_secs = db_now_seconds() - ndb->tx_owner_since;
    }
    node_db_state_unlock(ndb);
    return out->set;
}

void node_db_note_turbo_mode(struct node_db *ndb, bool turbo_mode,
                             const char *op, int rc)
{
    node_db_stamp_activity(ndb, ndb ? &ndb->turbo_mode : NULL, turbo_mode,
                           op, rc);
}

/* Same bytes as the historical PREP fragments: no space except where a
 * fragment itself began with one. */
const char node_db_wallet_utxo_insert_sql[] =
    "INSERT OR REPLACE INTO wallet_utxos(txid,vout,value,address_hash,"
    "script,height,is_coinbase) VALUES(?,?,?,?,?,?,?)";
const char node_db_wallet_utxo_spend_sql[] =
    "UPDATE wallet_utxos SET spent_txid=?,spent_vin=? WHERE txid=? AND vout=?";
const char node_db_wallet_balance_sql[] =
    "SELECT COALESCE(SUM(value),0) FROM wallet_utxos WHERE spent_txid IS NULL";

static bool prepare_statements(struct node_db *ndb)
{
    sqlite3 *db = ndb->db;
    int rc;

#define PREP(field, sql) do { \
    rc = sqlite3_prepare_v2(db, sql, -1, &ndb->field, NULL); \
    if (rc != SQLITE_OK) { \
        LOG_FAIL("db", "db: prepare %s: %s", #field, \
                sqlite3_errmsg(db)); \
    } \
} while (0)

    PREP(stmt_utxo_insert,
         "INSERT OR REPLACE INTO utxos"
         "(txid,vout,value,script,script_type,"
         "address_hash,height,is_coinbase)"
         " VALUES(?,?,?,?,?,?,?,?)");

    PREP(stmt_snapshot_staging_insert,
         "INSERT OR REPLACE INTO snapshot_staging_utxos"
         "(txid,vout,value,script,script_type,"
         "address_hash,height,is_coinbase)"
         " VALUES(?,?,?,?,?,?,?,?)");

    PREP(stmt_utxo_delete,
         "DELETE FROM utxos WHERE txid=? AND vout=?");

    PREP(stmt_utxo_find,
         "SELECT value,script,script_type,"
         "address_hash,height,is_coinbase"
         " FROM utxos WHERE txid=? AND vout=?");

    PREP(stmt_block_insert,
         "INSERT OR REPLACE INTO blocks"
         "(hash,height,prev_hash,version,merkle_root,"
         "time,bits,nonce,solution,chain_work,status,"
         "file_num,data_pos,undo_pos,num_tx,"
         "sapling_root,sprout_root,"
         "sapling_value,sprout_value)"
         " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");

    /* Projection replay write (db_block_save_canonical): same row as above,
     * but a lean replay must never turn a populated column into a lean zero.
     * Imported rows carry real sapling/sprout roots and an undo position the
     * body-only catchup path cannot rebuild; keep the stored value when the
     * incoming one is NULL/zero. Values derived from the body, and every
     * header field, still overwrite. */
    PREP(stmt_block_upsert_keep,
         "INSERT OR REPLACE INTO blocks"
         "(hash,height,prev_hash,version,merkle_root,"
         "time,bits,nonce,solution,chain_work,status,"
         "file_num,data_pos,undo_pos,num_tx,"
         "sapling_root,sprout_root,"
         "sapling_value,sprout_value)"
         " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
         " ON CONFLICT(hash) DO UPDATE SET"
         " height=excluded.height,prev_hash=excluded.prev_hash,"
         "version=excluded.version,merkle_root=excluded.merkle_root,"
         "time=excluded.time,bits=excluded.bits,nonce=excluded.nonce,"
         "solution=excluded.solution,chain_work=excluded.chain_work,"
         "status=excluded.status,file_num=excluded.file_num,"
         "data_pos=excluded.data_pos,num_tx=excluded.num_tx,"
         "undo_pos=CASE WHEN COALESCE(excluded.undo_pos,0)=0"
         " AND COALESCE(blocks.undo_pos,0)<>0"
         " THEN blocks.undo_pos ELSE excluded.undo_pos END,"
         "sapling_root=CASE WHEN (excluded.sapling_root IS NULL"
         " OR excluded.sapling_root=zeroblob(32))"
         " AND blocks.sapling_root IS NOT NULL"
         " AND blocks.sapling_root<>zeroblob(32)"
         " THEN blocks.sapling_root ELSE excluded.sapling_root END,"
         "sprout_root=CASE WHEN (excluded.sprout_root IS NULL"
         " OR excluded.sprout_root=zeroblob(32))"
         " AND blocks.sprout_root IS NOT NULL"
         " AND blocks.sprout_root<>zeroblob(32)"
         " THEN blocks.sprout_root ELSE excluded.sprout_root END,"
         "sapling_value=excluded.sapling_value,"
         "sprout_value=excluded.sprout_value");

    PREP(stmt_block_by_hash,
         "SELECT height,prev_hash,version,merkle_root,"
         "time,bits,nonce,solution,chain_work,status,"
         "file_num,data_pos,undo_pos,num_tx,"
         "sapling_root,sprout_root,"
         "sapling_value,sprout_value"
         " FROM blocks WHERE hash=?");

    PREP(stmt_block_by_height,
         "SELECT hash,prev_hash,version,merkle_root,"
         "time,bits,nonce,solution,chain_work,status,"
         "file_num,data_pos,undo_pos,num_tx,"
         "sapling_root,sprout_root,"
         "sapling_value,sprout_value"
         " FROM blocks WHERE height=?"
         " AND status>=3 LIMIT 1");

    PREP(stmt_tx_insert,
         "INSERT OR REPLACE INTO transactions"
         "(" ZCL_MODEL_COLUMNS(TX_INDEX_FIELDS) ")"
         " VALUES(" ZCL_MODEL_PLACEHOLDERS(TX_INDEX_FIELDS) ")");

    PREP(stmt_tx_find,
         "SELECT " ZCL_MODEL_COLUMNS(TX_INDEX_BY_TXID_FIELDS)
         " FROM transactions WHERE txid=?");

    if (!node_db_prepare_wallet_statements(ndb))
        return false; /* raw-return-ok:prepare logs the sqlite error */

    PREP(stmt_nullifier_insert,
         "INSERT OR IGNORE INTO"
         " sapling_nullifiers(nullifier)"
         " VALUES(?)");

    PREP(stmt_nullifier_exists,
         "SELECT 1 FROM sapling_nullifiers"
         " WHERE nullifier=?");

    PREP(stmt_state_set,
         "INSERT OR REPLACE INTO"
         " node_state(key,value) VALUES(?,?)");

    PREP(stmt_state_get,
         "SELECT value FROM node_state"
         " WHERE key=?");

    /* Peer model */
    PREP(stmt_peer_save,
         "INSERT OR REPLACE INTO peers"
         "(ip,port,services,last_seen,last_try,attempts,source,"
         "bandwidth_score,is_zcl23)"
         " VALUES(?,?,?,?,?,?,?,?,?)");

    PREP(stmt_peer_find,
         "SELECT id,ip,port,services,last_seen,last_try,attempts,"
         "source,bandwidth_score,is_zcl23"
         " FROM peers WHERE ip=? AND port=?");

    PREP(stmt_peer_delete,
         "DELETE FROM peers WHERE ip=? AND port=?");

    PREP(stmt_peer_count,
         "SELECT COUNT(*) FROM peers");

    /* File service model */
    PREP(stmt_file_service_save,
         "INSERT OR REPLACE INTO file_services"
         " (ip, port, p2p_port, last_seen, is_zcl23)"
         " VALUES(?, ?, ?, ?, ?)");

    PREP(stmt_file_service_find,
         "SELECT ip, port, p2p_port, last_seen, is_zcl23"
         " FROM file_services WHERE ip=? AND port=?");

    /* Explorer projection inserts (full per-block indexer). All
     * INSERT OR REPLACE keyed on their natural PK so a reindex / restart
     * re-walk overwrites the row, never double-inserts. node.db only —
     * none of these touch coins_kv / progress.kv / consensus. */
    PREP(stmt_txo_insert,
         "INSERT OR REPLACE INTO tx_outputs"
         "(txid,vout,value,script_type,address_hash,block_height)"
         " VALUES(?,?,?,?,?,?)");

    PREP(stmt_txi_insert,
         "INSERT OR REPLACE INTO tx_inputs"
         "(txid,vin_index,prev_txid,prev_vout,block_height)"
         " VALUES(?,?,?,?,?)");

    PREP(stmt_opret_insert,
         "INSERT OR REPLACE INTO op_returns"
         "(txid,block_height,script,is_slp) VALUES(?,?,?,?)");

    PREP(stmt_sspend_insert,
         "INSERT OR REPLACE INTO sapling_spends"
         "(txid,spend_index,cv,anchor,nullifier,rk,block_height)"
         " VALUES(?,?,?,?,?,?,?)");

    PREP(stmt_soutput_insert,
         "INSERT OR REPLACE INTO sapling_outputs"
         "(txid,output_index,cv,cm,ephemeral_key,block_height)"
         " VALUES(?,?,?,?,?,?)");

    PREP(stmt_js_insert,
         "INSERT OR REPLACE INTO joinsplits"
         "(txid,js_index,vpub_old,vpub_new,anchor,block_height)"
         " VALUES(?,?,?,?,?,?)");

    PREP(stmt_spnf_insert,
         "INSERT OR REPLACE INTO sprout_nullifiers"
         "(nullifier,txid,block_height) VALUES(?,?,?)");

    PREP(stmt_vint_insert,
         "INSERT OR REPLACE INTO view_integrity"
         "(height,sha3_hash) VALUES(?,?)");

#undef PREP
    return true;
}

/* node.db cache_size/mmap_size derive from measured RAM (util/hw_profile.h),
 * clamped to this file's ceilings (64 MiB / 256 MiB) — same fixed
 * values on any >=2 GiB-RAM box, scaling DOWN on constrained ones per
 * test_db_pragma_tuning. Do NOT raise the mmap ceiling without rereading the
 * boot_index.c:306 landmine (stale mmap pages can SIGSEGV above 256 MB). */
#define ZCL_NODE_DB_CACHE_CEIL_KIB     (64 * 1024)            /* 64 MiB */
#define ZCL_NODE_DB_MMAP_CEILING_BYTES (256LL * 1024 * 1024)  /* 256 MiB */
#define ZCL_NODE_DB_CONSTRAINED_BYTES  (4LL * 1024 * 1024 * 1024)
#define ZCL_NODE_DB_TURBO_CACHE_KIB    (512LL * 1024)         /* 512 MiB */
/* Bulk catch-up on 300k blocks: 16-512 MiB showed no throughput difference
 * outside host noise; process maxrss on a loaded r1 fixture run grew
 * 193/211/251/328/473 MiB for 16/32/64/128/512 MiB. 64 MiB matches the
 * steady-state ceiling. */
#define ZCL_NODE_DB_TURBO_CONSTRAINED_KIB (64LL * 1024)
#define ZCL_NODE_DB_MIDRANGE_BYTES     (8LL * 1024 * 1024 * 1024)
#define ZCL_NODE_DB_MIDRANGE_MMAP      (64LL * 1024 * 1024)

/* Test seam: when set, replaces only the host-measured physical RAM. The
 * cgroup cap below still runs, so tests keep the cgroup half of the
 * contract. Single-threaded test use only. */
static bool g_host_ram_override_set;
static int64_t g_host_ram_override;

void node_db_test_set_host_ram(int64_t ram)
{
    g_host_ram_override = ram;
    g_host_ram_override_set = true;
}

void node_db_test_clear_host_ram(void)
{
    g_host_ram_override_set = false;
    g_host_ram_override = 0;
}

static int64_t db_effective_ram_bytes(void)
{
    int64_t ram;
    if (g_host_ram_override_set) {
        ram = g_host_ram_override;
    } else {
        hw_profile_init(NULL);
        ram = hw_profile_ram_bytes();
    }
    struct os_proc_mem mem;
    if (!os_proc_mem_read(&mem))
        return ram;
    if (mem.cgroup_high > 0 && (ram <= 0 || mem.cgroup_high < ram))
        ram = mem.cgroup_high;
    if (mem.cgroup_max > 0 && (ram <= 0 || mem.cgroup_max < ram))
        ram = mem.cgroup_max;
    return ram;
}

int64_t node_db_recommended_mmap_bytes(void)
{
    int64_t ram = db_effective_ram_bytes();
    if (ram > 0 && ram <= ZCL_NODE_DB_CONSTRAINED_BYTES)
        return 0;
    int64_t ceiling = ram > 0 && ram <= ZCL_NODE_DB_MIDRANGE_BYTES
        ? ZCL_NODE_DB_MIDRANGE_MMAP : ZCL_NODE_DB_MMAP_CEILING_BYTES;
    return hw_profile_sqlite_mmap_bytes(ram, 0, ceiling);
}

bool node_db_apply_readonly_tuning(sqlite3 *db)
{
    if (!db)
        LOG_FAIL("db", "readonly tuning requires an open SQLite handle");
    char pragma[64];
    (void)snprintf(pragma, sizeof(pragma), "PRAGMA cache_size=-512;PRAGMA mmap_size=%lld",
                   (long long)node_db_recommended_mmap_bytes());
    return db_exec_checked(db, pragma, "readonly_mmap_tuning") == SQLITE_OK;
}

int64_t node_db_budget_cache_kib(void)
{
    int64_t ram = db_effective_ram_bytes();
    int64_t cache_ceiling = ram > 0 && ram <= ZCL_NODE_DB_CONSTRAINED_BYTES
        ? 16 * 1024 : ZCL_NODE_DB_CACHE_CEIL_KIB;
    return hw_profile_sqlite_cache_kib(ram, 16 * 1024, cache_ceiling);
}

int64_t node_db_turbo_cache_kib_for_ram(int64_t ram)
{
    /* ram <= 0 is unreadable RAM: take the constrained size, as the budget
     * cache takes its floor. */
    if (ram <= ZCL_NODE_DB_CONSTRAINED_BYTES)
        return ZCL_NODE_DB_TURBO_CONSTRAINED_KIB;
    return ZCL_NODE_DB_TURBO_CACHE_KIB;
}

int64_t node_db_turbo_cache_kib(void)
{
    return node_db_turbo_cache_kib_for_ram(db_effective_ram_bytes());
}

static void db_set_pragmas(sqlite3 *db)
{
    int64_t cache_kib = node_db_budget_cache_kib();
    /* The live WAL-backed node.db is concurrently read and checkpointed by
     * multiple supervised services. A mapped database page can become
     * invalid underneath sqlite3_step when the mutable file is truncated,
     * which the kernel reports as SIGBUS rather than an SQLite error. Keep
     * mmap for explicitly read-only copied/stopped handles, but never map the
     * live mutable authority ledger. */
    int64_t mmap_bytes = 0;

    /* One exec call to keep the PRAGMA batch atomic with respect to
     * other threads that might latch onto the connection immediately
     * after open_raw returns. */
    /* The WAL bound belongs HERE, on the open, not only in the end-of-phase
     * restore node_db_normal_mode() performs: both settings are
     * per-connection, and a run killed mid-sync never reaches a restore. An
     * autocheckpoint with NO file-size cap leaves the .wal file at its
     * high-water mark for the life of the connection.
     * See models/database_internal.h for what each setting bounds. */
    char sql[512];
    snprintf(sql, sizeof(sql),
        "PRAGMA journal_mode=WAL;"
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA cache_size=-%lld;"      /* negative → KiB units */
        "PRAGMA mmap_size=%lld;"
        "PRAGMA wal_autocheckpoint=%d;"
        "PRAGMA journal_size_limit=%lld;"
        "PRAGMA temp_store=MEMORY;"
        "PRAGMA foreign_keys=ON",
        (long long)cache_kib,
        (long long)mmap_bytes,
        (int)ZCL_NODE_DB_WAL_AUTOCKPT_PAGES,
        (long long)ZCL_NODE_DB_JOURNAL_SIZE_LIMIT);
    sqlite3_exec(db, sql, NULL, NULL, NULL);
    sqlite3_busy_timeout(db, ZCL_NODE_DB_BUSY_TIMEOUT_MS);
}

static bool db_apply_memory_profile(void *context, bool steady)
{
    struct node_db *ndb = context;
    bool locked = node_db_lock_connection_and_state(ndb);
    bool ok = true;
    if (!ndb->turbo_mode) {
        int64_t cache = node_db_budget_cache_kib();
        if (steady) cache = storage_memory_profile_steady_cache_kib(cache);
        char sql[128];
        /* Mutable node.db must retain its SIGBUS-prevention mmap=0 policy. */
        snprintf(sql, sizeof(sql), "PRAGMA cache_size=-%lld;PRAGMA mmap_size=0;%s",
                 (long long)cache, steady ? "PRAGMA shrink_memory" : "");
        ok = db_exec_checked(ndb->db, sql, "memory_profile") == SQLITE_OK;
    }
    node_db_unlock_state_and_connection(ndb, locked);
    return ok;
}

static bool db_register_memory_profile(struct node_db *ndb)
{
    pthread_mutex_lock(&db_profile_slots_lock);
    bool ok = false;
    /* Checked-close refusal keeps its slot reserved for re-registration. */
    for (size_t i = 0; i < NODE_DB_MEMORY_PROFILE_MAX_CLIENTS; i++) {
        if (db_profile_slots[i].context != ndb) continue;
        ok = storage_memory_profile_register(&db_profile_slots[i]);
        pthread_mutex_unlock(&db_profile_slots_lock);
        return ok;
    }
    for (size_t i = 0; i < NODE_DB_MEMORY_PROFILE_MAX_CLIENTS; i++) {
        struct storage_memory_profile_client *client = &db_profile_slots[i];
        if (client->context) continue;
        client->apply = db_apply_memory_profile;
        client->context = ndb;
        ok = storage_memory_profile_register(client);
        pthread_mutex_unlock(&db_profile_slots_lock);
        return ok;
    }
    pthread_mutex_unlock(&db_profile_slots_lock);
    LOG_ERROR("db", "memory profile client slots exhausted (limit=%d)",
              NODE_DB_MEMORY_PROFILE_MAX_CLIENTS);
    return false;
}

/* The db_long_op_progress struct + the maintenance-op progress/registry
 * machinery (db_long_op_start/finish, db_exec_checked_progress, and the
 * busy-op publication that backs node_db_long_op_active) live in
 * database_long_op.c; the shared declarations are in database_internal.h. */

/* Tier-2 fast restart: optional quick_check-skip probe (see database.h). */
static node_db_quick_check_skip_probe_fn g_quick_check_skip_probe;

void node_db_set_quick_check_skip_probe(node_db_quick_check_skip_probe_fn fn)
{
    g_quick_check_skip_probe = fn;
}

enum db_quickcheck_outcome {
    DB_QUICKCHECK_CLEAN,
    DB_QUICKCHECK_CORRUPT,
    DB_QUICKCHECK_INCOMPLETE,
};

static enum db_quickcheck_outcome db_quickcheck_error(int rc)
{
    int primary = rc & 0xff;
    return primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB
        ? DB_QUICKCHECK_CORRUPT : DB_QUICKCHECK_INCOMPLETE;
}

static enum db_quickcheck_outcome db_quickcheck_row(sqlite3_stmt *stmt)
{
    if (sqlite3_column_type(stmt, 0) != SQLITE_TEXT)
        return DB_QUICKCHECK_INCOMPLETE;
    const unsigned char *text = sqlite3_column_text(stmt, 0);
    if (!text) return DB_QUICKCHECK_INCOMPLETE;
    int bytes = sqlite3_column_bytes(stmt, 0);
    if (bytes <= 0) return DB_QUICKCHECK_INCOMPLETE;
    if (bytes == 2 && memcmp(text, "ok", 2) == 0) return DB_QUICKCHECK_CLEAN;
    LOG_WARN("db", "db: quick_check found corruption: %s", text);
    return DB_QUICKCHECK_CORRUPT;
}

static enum db_quickcheck_outcome db_quickcheck_run(sqlite3 *db, const char *path)
{
    sqlite3_stmt *stmt = NULL;
    struct db_long_op_progress progress;
    db_long_op_start(db, &progress, "quick_check", path);
    int rc = sqlite3_prepare_v2(db, "PRAGMA quick_check(1)", -1, &stmt, NULL);
    enum db_quickcheck_outcome result = db_quickcheck_error(rc);
    if (rc == SQLITE_OK && stmt) {
        rc = sqlite3_step(stmt);  // raw-sql-ok:read-only-introspection
        result = rc == SQLITE_ROW ? db_quickcheck_row(stmt) : db_quickcheck_error(rc);
    }
    int final_rc = stmt ? sqlite3_finalize(stmt) : SQLITE_OK;
    if (final_rc != SQLITE_OK) { rc = final_rc; result = db_quickcheck_error(final_rc); }
    if (result == DB_QUICKCHECK_INCOMPLETE)
        LOG_WARN("db", "db: quick_check incomplete (rc=%d): %s", rc, sqlite3_errmsg(db));
    db_long_op_finish(db, &progress, result == DB_QUICKCHECK_CLEAN, rc);
    return result;
}

bool node_db_quick_check_ok(sqlite3 *db, const char *path)
{
    return db_quickcheck_run(db, path) == DB_QUICKCHECK_CLEAN;
}

static bool db_quarantine_one(const char *path, const char *suffix, bool no_replace)
{
    char dst[1400];
    if (access(path, F_OK) != 0) return false;
    int n = snprintf(dst, sizeof(dst), "%s.%s", path, suffix);
    if (n < 0 || (size_t)n >= sizeof(dst)) return false;
    int rc = no_replace
        ? db_lifetime_rename_noreplace(path, dst, "node_db.quarantine",
                                       DB_LIFETIME_BACKING_OWNER, 0)
        : db_lifetime_rename(path, dst, "node_db.quarantine",
                             DB_LIFETIME_BACKING_OWNER, 0);
    if (rc == 0) {
        LOG_INFO("db", "db: quarantined %s -> %s", path, dst);
        return true;
    }
    LOG_WARN("db", "db: failed to quarantine %s: %s", path, strerror(errno));
    return false;
}

static bool db_quarantine_files(const char *path)
{
    char wal[1200];
    char shm[1200];
    char suffix[64];
    time_t now = platform_time_wall_time_t();
    struct tm tmv;
    snprintf(suffix, sizeof(suffix), "corrupt-%lld", (long long)now);
    if (zcl_utc_tm(now, &tmv))
        strftime(suffix, sizeof(suffix), "corrupt-%Y%m%dT%H%M%SZ", &tmv);

    snprintf(wal, sizeof(wal), "%s-wal", path);
    snprintf(shm, sizeof(shm), "%s-shm", path);

    if (!db_quarantine_one(path, suffix, true)) return false;
    (void)db_quarantine_one(wal, suffix, false);
    (void)db_quarantine_one(shm, suffix, false);
    return true;
}

static bool db_open_raw(sqlite3 **db_out, const char *path,
                         bool boot_ceremony, const char *attempt)
{
    int64_t started = boot_ceremony ? db_now_ms() : 0;
    int rc = sqlite3_open_v2(path, db_out,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
        NULL);
    db_boot_timing(boot_ceremony, "sqlite.raw_open", started, attempt,
                   rc == SQLITE_OK ? "ok" : "failed");
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "db: cannot open %s: %s", path, sqlite3_errmsg(*db_out));
        sqlite3_close(*db_out);
        *db_out = NULL;
        return false;
    }
    started = boot_ceremony ? db_now_ms() : 0;
    db_set_pragmas(*db_out);
    /* db_set_pragmas has no result contract; do not invent success here. */
    db_boot_timing(boot_ceremony, "sqlite.pragmas", started, attempt, "returned");
    return true;
}

static void finalize_statements(struct node_db *ndb)
{
    sqlite3_finalize(ndb->stmt_utxo_insert);
    sqlite3_finalize(ndb->stmt_snapshot_staging_insert);
    sqlite3_finalize(ndb->stmt_utxo_delete);
    sqlite3_finalize(ndb->stmt_utxo_find);
    sqlite3_finalize(ndb->stmt_block_insert);
    sqlite3_finalize(ndb->stmt_block_upsert_keep);
    sqlite3_finalize(ndb->stmt_block_by_hash);
    sqlite3_finalize(ndb->stmt_block_by_height);
    sqlite3_finalize(ndb->stmt_tx_insert);
    sqlite3_finalize(ndb->stmt_tx_find);
    sqlite3_finalize(ndb->stmt_wallet_utxo_insert);
    sqlite3_finalize(ndb->stmt_wallet_utxo_spend);
    sqlite3_finalize(ndb->stmt_wallet_balance);
    sqlite3_finalize(ndb->stmt_nullifier_insert);
    sqlite3_finalize(ndb->stmt_nullifier_exists);
    sqlite3_finalize(ndb->stmt_state_set);
    sqlite3_finalize(ndb->stmt_state_get);
    sqlite3_finalize(ndb->stmt_peer_save);
    sqlite3_finalize(ndb->stmt_peer_find);
    sqlite3_finalize(ndb->stmt_peer_delete);
    sqlite3_finalize(ndb->stmt_peer_count);
    sqlite3_finalize(ndb->stmt_file_service_save);
    sqlite3_finalize(ndb->stmt_file_service_find);
    sqlite3_finalize(ndb->stmt_txo_insert);
    sqlite3_finalize(ndb->stmt_txi_insert);
    sqlite3_finalize(ndb->stmt_opret_insert);
    sqlite3_finalize(ndb->stmt_sspend_insert);
    sqlite3_finalize(ndb->stmt_soutput_insert);
    sqlite3_finalize(ndb->stmt_js_insert);
    sqlite3_finalize(ndb->stmt_spnf_insert);
    sqlite3_finalize(ndb->stmt_vint_insert);
}

/* Close the half-open handle and return false (uniform open-failure exit).
 * Leaves the struct harmless to node_db_close(): db NULLed, open false, and
 * the state mutex destroyed — a caller may close unconditionally on any open
 * failure, and a repeated close is then a guarded no-op. */
static bool node_db_open_abort(struct node_db *ndb)
{
    if (ndb->db) {
        struct db_lifetime_scope scope;
        db_lifetime_scope_enter(
            &scope,
            ndb->lifetime_owner[0] ? ndb->lifetime_owner : "node_db.abort",
            ndb->lifetime_backing_owner ? DB_LIFETIME_BACKING_OWNER
                                        : DB_LIFETIME_HANDLE_OWNER,
            ndb->lifetime_generation);
        node_db_close_runtime_handle(ndb);
        db_lifetime_scope_leave(&scope);
        ndb->db = NULL;
    }
    ndb->open = false;
    node_db_state_destroy(ndb);
    node_db_owner_lease_release(ndb);
    return false;
}

/* ── The malformed-store repair, and the two verdicts that reach it ──
 *
 * A boot open that finds node.db malformed does not fail the node: it
 * renames the whole SQLite family aside (node.db / -wal / -shm, each to
 * `<name>.corrupt-<UTC>` — copy-first, nothing is deleted) and rebuilds
 * fresh state at the same path. That repair already existed; what was
 * missing is the second way SQLite delivers the same verdict.
 *
 * `PRAGMA quick_check` is only ONE of them, and it is the one the fast
 * restart path SKIPS (boot_shutdown_marker_quick_check_probe defers it to
 * the background on an unverified shutdown marker). When it is skipped the
 * corruption instead surfaces from the first baseline DDL statement that
 * has to read a damaged page ("database disk image is malformed"). Same
 * fault, same repair, one attempt: the retry runs the schema build once more on the fresh
 * store and any second failure aborts the open for real. */
static bool db_error_is_corruption(sqlite3 *db)
{
    if (!db)
        return false;
    /* Mask the extended result code: SQLITE_CORRUPT_VTAB / _SEQUENCE /
     * _INDEX all carry SQLITE_CORRUPT in the low byte. */
    int rc = sqlite3_errcode(db) & 0xff;
    return rc == SQLITE_CORRUPT || rc == SQLITE_NOTADB;
}

/* Close the damaged handle, rename the family aside, and open a fresh
 * store at the same path. False when the main file cannot be moved without replacing an existing
 * archive, the pathname lease cannot be rebound, or the fresh open fails. */
static bool db_quarantine_and_reopen(struct node_db *ndb, const char *path,
                                     bool boot_ceremony)
{
    struct db_lifetime_scope scope;
    if (ndb->db) {
        node_db_close_runtime_handle(ndb);
        ndb->db = NULL;
    }
    if (!db_quarantine_files(path)) return false;
    if (!node_db_owner_lease_rebind(ndb)) {
        LOG_FAIL("db", "db: quarantine could not rebind the pathname lease "
                 "for %s; the fresh store was not reopened", path);
        return false;
    }
    db_lifetime_scope_enter(&scope, ndb->lifetime_owner,
                            boot_ceremony ? DB_LIFETIME_BACKING_OWNER
                                          : DB_LIFETIME_HANDLE_OWNER,
                            ndb->lifetime_generation);
    bool opened = db_open_raw(&ndb->db, path, boot_ceremony, "recovery");
    ndb->lifetime_generation = db_lifetime_scope_generation();
    db_lifetime_scope_leave(&scope);
    return opened;
}

/* Baseline DDL + versioned migration as one step. `*corrupt_out` says the
 * failure was SQLite naming the STORE malformed rather than a schema
 * regression — only that verdict earns the repair above. */
static bool db_build_schema(struct node_db *ndb, bool boot_ceremony,
                            bool *corrupt_out, const char *attempt)
{
    *corrupt_out = false;
    int64_t started = boot_ceremony ? db_now_ms() : 0;
    bool schema_ok = create_schema(ndb);
    db_boot_timing(boot_ceremony, "sqlite.create_schema", started, attempt,
                   schema_ok ? "ok" : "failed");
    if (!schema_ok) {
        *corrupt_out = db_error_is_corruption(ndb->db);
        return false;
    }
    ndb->open = true; /* node_db_migrate uses node_db_state_* helpers. */
    /* Runtime reopen is already at current schema — suppress the banner. */
    ndb->suppress_migrate_banner = !boot_ceremony;
    started = boot_ceremony ? db_now_ms() : 0;
    int migrated = node_db_migrate(ndb, NULL);
    db_boot_timing(boot_ceremony, "sqlite.migrate", started, attempt,
                   migrated >= 0 ? "ok" : "failed");
    ndb->suppress_migrate_banner = false;
    ndb->open = false;
    if (migrated < 0) {
        *corrupt_out = db_error_is_corruption(ndb->db);
        return false;
    }
    return true;
}

/* The schema build plus the boot ceremony's ONE bounded repair.
 *
 * A build failure that is not SQLite's corruption verdict is a real schema
 * regression and still fails the open; so is any failure on a runtime reopen,
 * which must never rename the canonical store behind the boot owner's back.
 * The repair is attempted exactly once — the rebuilt store is empty, so a
 * second failure means the fault was never the old file. */
static bool db_build_schema_with_repair(struct node_db *ndb, const char *path,
                                        bool boot_ceremony, const char *attempt)
{
    bool corrupt = false;
    if (db_build_schema(ndb, boot_ceremony, &corrupt, attempt))
        return true;
    if (!corrupt || !boot_ceremony)
        return false;
    LOG_WARN("db", "db: %s is malformed (schema build); quarantining the "
             "family and rebuilding fresh SQLite state", path);
    return db_quarantine_and_reopen(ndb, path, boot_ceremony) &&
           db_build_schema(ndb, boot_ceremony, &corrupt, "recovery");
}

/* Canonicalise the caller's path into ndb->path; a NULL path is left alone. */
static bool db_open_store_identity(struct node_db *ndb, const char *path)
{
    return !path || platform_path_identity(ndb->path, sizeof(ndb->path), path);
}

/* Install the lifetime hooks, name the owner and join the pathname lease. */
static bool db_open_join_owner_lease(struct node_db *ndb, bool boot_ceremony,
                                     const char *reason)
{
    if (!db_lifetime_install())
        return false; // raw-return-ok:db_lifetime_install failure aborts the open in node_db_open_impl
    ndb->lifetime_backing_owner = boot_ceremony;
    (void)snprintf(ndb->lifetime_owner, sizeof(ndb->lifetime_owner), "%s",
                   boot_ceremony ? "node_db.canonical" : reason);
    /* Every mutable handle explicitly joins the pathname lease.  In-process
     * runtime helpers share the canonical owner's lease; a one-shot process
     * cannot open the live node database behind that owner's back. */
    return node_db_owner_lease_acquire(ndb, true);
}

/* True (after logging the refusal) when the preflight found a newer or
 * unreadable schema marker that this open must not touch. */
static bool db_schema_preflight_refused(
    const struct node_db_schema_preflight *pf)
{
    if (pf->state == NODE_DB_SCHEMA_PREFLIGHT_NEWER) {
        node_db_log_newer_schema_refusal((int)pf->version, (int)pf->floor);
        return true;
    }
    if (pf->state == NODE_DB_SCHEMA_PREFLIGHT_UNKNOWN) {
        node_db_log_unknown_schema_refusal(pf->detail);
        return true;
    }
    return false;
}

/* The first raw open under its lifetime scope; records the generation. */
static bool db_open_raw_initial(struct node_db *ndb, const char *path,
                                bool boot_ceremony)
{
    struct db_lifetime_scope open_scope;
    db_lifetime_scope_enter(
        &open_scope, ndb->lifetime_owner,
        boot_ceremony ? DB_LIFETIME_BACKING_OWNER
                      : DB_LIFETIME_HANDLE_OWNER,
        0);
    bool raw_opened = db_open_raw(&ndb->db, path, boot_ceremony, "initial");
    ndb->lifetime_generation = db_lifetime_scope_generation();
    db_lifetime_scope_leave(&open_scope);
    return raw_opened;
}

/* Distinguish an integrity finding from a check that could not complete. */
static enum db_quickcheck_outcome db_boot_quick_check(struct node_db *ndb, const char *path)
{
    /* Skip-probe: true = verified-clean skip or unclean/unverified
     * deferral (probe logs which). False = run blocking PRAGMA. */
    bool skip_quick_check = g_quick_check_skip_probe && path &&
                            g_quick_check_skip_probe(path);
    if (skip_quick_check)
        return DB_QUICKCHECK_CLEAN;
    int64_t t_qc = db_now_ms();
    enum db_quickcheck_outcome qc = db_quickcheck_run(ndb->db, path);
    fprintf(node_db_boot_progress_stderr() ? stderr : stdout,
           "[boot]   %-28s %lldms\n", "sqlite.quick_check",
           (long long)(db_now_ms() - t_qc));
    return qc;
}

/* Rebuild only when the completed integrity check establishes corruption. */
static bool db_boot_quick_check_repair(struct node_db *ndb, const char *path,
                                       const char **schema_attempt)
{
    enum db_quickcheck_outcome qc = db_boot_quick_check(ndb, path);
    if (qc == DB_QUICKCHECK_INCOMPLETE) return false;
    if (qc == DB_QUICKCHECK_CORRUPT) {
        LOG_INFO("db", "db: %s is malformed; rebuilding fresh SQLite state", path);
        if (!db_quarantine_and_reopen(ndb, path, true)) return false;
        *schema_attempt = "recovery";
    }
    return true;
}


/* Both staging deletes of the boot crash recovery; true when both succeed or
 * when this is a runtime reopen, which skips them. */
static bool db_boot_staging_cleanup(struct node_db *ndb, const char *path,
                                    bool boot_ceremony)
{
    if (!boot_ceremony)
        return true;
    return db_exec_checked_progress(ndb->db,
               "DELETE FROM snapshot_staging_utxos",
               "snapshot_staging_boot_cleanup", path) == SQLITE_OK &&
           db_exec_checked_progress(ndb->db,
               "DELETE FROM node_state WHERE key GLOB 'snapshot_staging_*'",
               "snapshot_staging_state_boot_cleanup", path) == SQLITE_OK;
}

static bool db_finish_open(struct node_db *ndb, const char *path, bool boot_ceremony)
{
    /* Staging recovery belongs to boot, never a runtime reopen. */
    if (!db_boot_staging_cleanup(ndb, path, boot_ceremony))
        return node_db_open_abort(ndb);
    if (!prepare_statements(ndb))
        return node_db_open_abort(ndb);
    ndb->open = true;
    db_register_all_validators();
    zcl_db_txn_trace_register(ndb->db, "node_db");
    if (boot_ceremony)
        db_mesh_pairing_bind_reader(ndb);
    mesh_pairing_bump_mutation_epoch();
    node_db_note_activity(ndb, "open", SQLITE_OK);
    if (db_register_memory_profile(ndb)) return true;
    node_db_close(ndb);
    return false;
}

/* Shared open path. boot_ceremony=true is the one-time boot open (quick_check +
 * migration banner + staging cleanup); false is a runtime reopen that skips all
 * three and names itself (see node_db_open_runtime). */
static bool node_db_open_impl(struct node_db *ndb, const char *path,
                              bool boot_ceremony, const char *reason)
{
    memset(ndb, 0, sizeof(*ndb));
    ndb->lifetime_owner_lease_slot = -1;
    if (!db_open_store_identity(ndb, path))
        return false; /* raw-return-ok:path identity failure, nothing opened yet */
    path = ndb->path;

    /* Darwin's mutable pathname lease is a sibling file.  Refuse an
     * unsupported existing database before acquiring that lease, otherwise
     * a read-only schema rejection still changes the database family and its
     * parent directory.  The identical check below remains after lease
     * acquisition to close the inspect-to-open race. */
    struct node_db_schema_preflight prelease_preflight =
        db_boot_schema_preflight(path, boot_ceremony, "sqlite.preflight_prelease");
    if (db_schema_preflight_refused(&prelease_preflight))
        return false;

    node_db_state_init(ndb);
    if (!db_open_join_owner_lease(ndb, boot_ceremony, reason))
        return node_db_open_abort(ndb);

    /* No anonymous DB open: a reopen names who/why so it cannot look like a
     * silent boot loop in a filtered log. */
    if (!boot_ceremony)
        LOG_INFO("db", "db: runtime reopen (reason=%s) path=%s",
                 reason ? reason : "(unnamed)", path ? path : "(null)");

    /* Existing-file preflight happens before db_open_raw's
     * READWRITE|CREATE open and journal_mode=WAL pragma.  UNKNOWN is distinct
     * from fresh: a malformed/missing/contradictory marker on an existing
     * store must never be interpreted as schema 0 and migrated in place. */
    struct node_db_schema_preflight preflight =
        db_boot_schema_preflight(path, boot_ceremony, "sqlite.preflight_postlease");
    if (db_schema_preflight_refused(&preflight))
        return node_db_open_abort(ndb);

    if (!db_open_raw_initial(ndb, path, boot_ceremony))
        return node_db_open_abort(ndb);
    const char *schema_attempt = "initial";
    if (boot_ceremony && !db_boot_quick_check_repair(ndb, path, &schema_attempt))
        return node_db_open_abort(ndb);

    if (!db_build_schema_with_repair(ndb, path, boot_ceremony, schema_attempt))
        return node_db_open_abort(ndb);
    return db_finish_open(ndb, path, boot_ceremony);
}

bool node_db_open(struct node_db *ndb, const char *path)
{
    return node_db_open_impl(ndb, path, /*boot_ceremony=*/true, "boot");
}

bool node_db_open_command(struct node_db *ndb, const char *path)
{
    bool previous = db_command_boot_progress;
    db_command_boot_progress = true;
    bool opened = node_db_open(ndb, path);
    db_command_boot_progress = previous;
    return opened;
}
bool node_db_open_runtime(struct node_db *ndb, const char *path,
                          const char *reason)
{
    /* Mandatory reason (LOG_FAIL returns false; LOG_ERR would return -1). */
    if (!reason || reason[0] == '\0') {
        memset(ndb, 0, sizeof(*ndb));
        LOG_FAIL("db", "node_db_open_runtime: reason is mandatory (path=%s)",
                 path ? path : "(null)");
    }
    return node_db_open_impl(ndb, path, /*boot_ceremony=*/false, reason);
}

/* Schema gate for the lightweight runtime reopen. The exact current schema
 * (schema == NODE_DB_MAX_SCHEMA) opens with no further check (latency-
 * sensitive path). A NEWER schema (schema > NODE_DB_MAX_SCHEMA) is decided by
 * the very same read-only node_db_schema_preflight_existing() the boot open
 * runs, on the same path: it opens only when that returns READ_COMPATIBLE
 * (well-formed single 4-byte schema and floor markers, floor <=
 * NODE_DB_MAX_SCHEMA, and no migration-ledger version above the marker). Every
 * other state (NEWER, UNKNOWN, ...) is refused with the preflight's own
 * detail, so the reopen never accepts a database the boot open refuses. The
 * connection stays read-write like the boot connection and this path never
 * writes schema. An older schema is refused (boot migrates it before any
 * runtime reopen). The multi-line banners are logged once per process because
 * request handlers call this reopen. */
static _Atomic bool g_reopen_compat_banner_logged;
static _Atomic bool g_reopen_refusal_banner_logged;

static bool node_db_runtime_reopen_schema_ok(struct node_db *ndb,
                                             const char *reason)
{
    int32_t schema = 0;
    const char *detail = NULL;
    bool valid = node_db_read_runtime_schema(ndb->db, &schema, &detail);
    if (valid && schema == NODE_DB_MAX_SCHEMA)
        return true;
    if (valid && schema > NODE_DB_MAX_SCHEMA) {
        struct node_db_schema_preflight pf =
            node_db_schema_preflight_existing(ndb->path);
        if (pf.state == NODE_DB_SCHEMA_PREFLIGHT_READ_COMPATIBLE) {
            if (!atomic_exchange(&g_reopen_compat_banner_logged, true))
                node_db_log_read_compatible_open((int)pf.version,
                                                 (int)pf.floor);
            return true;
        }
        if (!atomic_exchange(&g_reopen_refusal_banner_logged, true)) {
            if (pf.state == NODE_DB_SCHEMA_PREFLIGHT_NEWER)
                node_db_log_newer_schema_refusal((int)pf.version,
                                                 (int)pf.floor);
            else
                node_db_log_unknown_schema_refusal(pf.detail);
        }
    }
    LOG_WARN("db", "lightweight runtime reopen refused schema=%d "
             "expected=%d reason=%s detail=%s", schema, NODE_DB_MAX_SCHEMA,
             reason, detail ? detail : "none");
    return false;
}

bool node_db_open_existing_runtime(struct node_db *ndb, const char *path,
                                   const char *reason)
{
    if (!ndb)
        LOG_FAIL("db", "node_db_open_existing_runtime: output is required");
    memset(ndb, 0, sizeof(*ndb));
    ndb->lifetime_owner_lease_slot = -1;
    if (!path || !path[0] || !reason || !reason[0])
        LOG_FAIL("db", "node_db_open_existing_runtime: path and reason are "
                 "mandatory");

    if (!platform_path_identity(ndb->path, sizeof(ndb->path), path))
        LOG_FAIL("db", "node_db_open_existing_runtime: path is invalid");
    path = ndb->path;
    node_db_state_init(ndb);
    if (!db_lifetime_install())
        return node_db_open_abort(ndb);
    (void)snprintf(ndb->lifetime_owner, sizeof(ndb->lifetime_owner), "%s",
                   reason);
    ndb->lifetime_backing_owner = false;
    if (!node_db_owner_lease_acquire(ndb, false))
        return node_db_open_abort(ndb);
    LOG_INFO("db", "db: lightweight runtime reopen (reason=%s) path=%s",
             reason, path);

    struct db_lifetime_scope open_scope;
    db_lifetime_scope_enter(&open_scope, ndb->lifetime_owner,
                            DB_LIFETIME_HANDLE_OWNER, 0);
    int rc = sqlite3_open_v2(path, &ndb->db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, NULL);
    ndb->lifetime_generation = db_lifetime_scope_generation();
    if (rc != SQLITE_OK || !ndb->db) {
        LOG_WARN("db", "lightweight runtime reopen failed: %s",
                 ndb->db ? sqlite3_errmsg(ndb->db) : "no sqlite handle");
        db_lifetime_scope_leave(&open_scope);
        return node_db_open_abort(ndb);
    }
    /* The boot connection already selected WAL for the database. These are
     * connection-local settings only: no journal-mode transition, mapped live
     * pages, schema DDL, migration, or full cached-statement preparation on a
     * periodic open. A small cache prevents a short-lived poller from competing
     * with the canonical connection for the lane's memory ceiling. */
    (void)sqlite3_exec(ndb->db,
        "PRAGMA synchronous=NORMAL;"
        "PRAGMA cache_size=-2048;"
        "PRAGMA mmap_size=0;"
        "PRAGMA temp_store=MEMORY;"
        "PRAGMA foreign_keys=ON",
        NULL, NULL, NULL);
    (void)sqlite3_busy_timeout(ndb->db, ZCL_NODE_DB_BUSY_TIMEOUT_MS);
    ndb->open = true;

    if (!node_db_runtime_reopen_schema_ok(ndb, reason)) {
        ndb->open = false;
        db_lifetime_scope_leave(&open_scope);
        return node_db_open_abort(ndb);
    }
    db_register_all_validators();
    zcl_db_txn_trace_register(ndb->db, reason);
    mesh_pairing_bump_mutation_epoch();
    node_db_note_activity(ndb, "open_existing_runtime", SQLITE_OK);
    db_lifetime_scope_leave(&open_scope);
    return true;
}
void node_db_close(struct node_db *ndb)
{
    if (!ndb)
        return;
    db_unregister_memory_profile(ndb, true);
    if (!ndb->open) {
        ndb->wallet_db = NULL;
        node_db_state_destroy(ndb);
        return;
    }
    node_db_note_activity(ndb, "close", SQLITE_OK);
    zcl_db_txn_trace_unregister(ndb->db);
    finalize_statements(ndb);
    ndb->wallet_db = NULL;
    struct db_lifetime_scope close_scope;
    db_lifetime_scope_enter(
        &close_scope,
        ndb->lifetime_owner[0] ? ndb->lifetime_owner : "node_db.close",
        ndb->lifetime_backing_owner ? DB_LIFETIME_BACKING_OWNER
                                    : DB_LIFETIME_HANDLE_OWNER,
        ndb->lifetime_generation);
    /* Release the reader first so SQLite can checkpoint WAL on ordinary close. */
    sqlite3_close_v2(ndb->pairing_ro_db);
    ndb->pairing_ro_db = NULL;
    int close_rc = node_db_close_runtime_handle(ndb);
    /* Finalize leaked statements and retry before giving up ownership. */
    if (close_rc == SQLITE_BUSY) {
        int leaked = 0;
        sqlite3_stmt *s;
        while ((s = sqlite3_next_stmt(ndb->db, NULL)) != NULL) {
            const char *sql = sqlite3_sql(s);
            LOG_WARN("db",
                "node_db_close: leaked prepared statement blocked close: %s",
                sql ? sql : "(null)");
            sqlite3_finalize(s);
            leaked++;
        }
        close_rc = node_db_close_runtime_handle(ndb);
        LOG_WARN("db",
            "node_db_close: SQLITE_BUSY on close (%d leaked stmt(s) finalized); "
            "retry rc=%d", leaked, close_rc);
    }
    db_lifetime_scope_leave(&close_scope);
    ndb->open = false;
    node_db_state_destroy(ndb);
    node_db_owner_lease_release(ndb);
}

#ifdef ZCL_TESTING
static _Atomic bool g_checked_close_busy_once;
void node_db_test_fail_next_checked_close(void)
{
    atomic_store(&g_checked_close_busy_once, true);
}
#endif

/* Checked teardown for a handle that owns no cached write statements (a
 * node_db_open_existing_runtime writer whose caller finalized its own). The
 * handle, state and lease are released ONLY when sqlite3_close returned
 * SQLITE_OK; otherwise the handle stays live and the caller must treat the
 * outcome as unsettled (node_db_close remains the best-effort fallback). */
bool node_db_close_checked(struct node_db *ndb)
{
    if (!ndb)
        LOG_FAIL("db", "node_db_close_checked: handle is required");
    bool profiled = db_unregister_memory_profile(ndb, false);
    if (!ndb->open || !ndb->db) {
        db_unregister_memory_profile(ndb, true);
        node_db_state_destroy(ndb);
        return true;
    }
    node_db_note_activity(ndb, "close_checked", SQLITE_OK);
    struct db_lifetime_scope close_scope;
    db_lifetime_scope_enter(
        &close_scope,
        ndb->lifetime_owner[0] ? ndb->lifetime_owner : "node_db.close",
        ndb->lifetime_backing_owner ? DB_LIFETIME_BACKING_OWNER
                                    : DB_LIFETIME_HANDLE_OWNER,
        ndb->lifetime_generation);
    zcl_db_txn_trace_unregister(ndb->db);
    int close_rc;
#ifdef ZCL_TESTING
    if (atomic_exchange(&g_checked_close_busy_once, false))
        close_rc = SQLITE_BUSY;
    else
#endif
        close_rc = node_db_close_runtime_handle(ndb);
    db_lifetime_scope_leave(&close_scope);
    if (close_rc != SQLITE_OK) {
        if (profiled) (void)db_register_memory_profile(ndb);
        LOG_FAIL("db", "node_db_close_checked: sqlite3_close rc=%d; handle "
                 "and lease retained", close_rc);
    }
    db_unregister_memory_profile(ndb, true);
    ndb->db = NULL;
    ndb->open = false;
    node_db_state_destroy(ndb);
    node_db_owner_lease_release(ndb);
    return true;
}

/* node_db_state_*, node_db_schema_version, and node_db_migrate live
 * in database_migrate.c (the KV store + migration runner). */
#ifndef _WIN32
static bool mesh_private_file(const char *path, bool create)
{
    int flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    int fd = open(path, create ? flags | O_CREAT : flags, 0600);
    if (fd < 0)
        return !create && errno == ENOENT;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
              st.st_nlink == 1 && fchmod(fd, 0600) == 0;
    return close(fd) == 0 && ok;
}
#else
static bool mesh_private_file(const char *path, bool create)
{
    int flags = _O_RDWR | _O_BINARY | _O_NOINHERIT;
    int fd = _open(path, create ? flags | _O_CREAT : flags, _S_IREAD | _S_IWRITE);
    if (fd < 0)
        return !create && errno == ENOENT;
    return _close(fd) == 0;
}
#endif
static bool mesh_private_family(const char *path)
{
    char sidecar[sizeof(((struct node_db *)0)->path) + 4];
    snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
    if (!mesh_private_file(sidecar, false))
        return false; // raw-return-ok:mesh_open_handle logs the failed permission check
    snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
    return mesh_private_file(sidecar, false) && mesh_private_file(path, true);
}
static bool mesh_open_handle(struct node_db *mdb, const char *path, bool create)
{
    *mdb = (struct node_db){.lifetime_owner_lease_slot = -1, .board_pq_storage = true};
    if (!db_open_store_identity(mdb, path))
        LOG_FAIL("db", "mesh database: invalid path");
    node_db_state_init(mdb);
    if (!db_open_join_owner_lease(mdb, false, create ? "mesh_db.canonical" : "mesh_db.writer"))
        return node_db_open_abort(mdb);
    if (create && strcmp(path, ":memory:") != 0 && !mesh_private_family(path)) {
        LOG_WARN("db", "mesh database: cannot secure database family at %s", mdb->path);
        return node_db_open_abort(mdb);
    }
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW;
    if (create)
        flags |= SQLITE_OPEN_CREATE | SQLITE_OPEN_URI;
    struct db_lifetime_scope scope;
    db_lifetime_scope_enter(&scope, mdb->lifetime_owner, DB_LIFETIME_HANDLE_OWNER, 0);
    int rc = sqlite3_open_v2(mdb->path, &mdb->db, flags, NULL);
    mdb->lifetime_generation = db_lifetime_scope_generation();
    db_lifetime_scope_leave(&scope);
    if (rc != SQLITE_OK) {
        LOG_WARN("db", "mesh database: open failed (%d) at %s", rc, mdb->path);
        return node_db_open_abort(mdb);
    }
    mdb->open = true;
    mesh_pairing_bump_mutation_epoch();
    return true;
}
bool mesh_db_open_writer(struct node_db *mdb, const char *path)
{
    if (!mesh_open_handle(mdb, path, false))
        return false; // raw-return-ok:mesh_open_handle logs the open failure
    if (sqlite3_busy_timeout(mdb->db, 0) != SQLITE_OK ||
        !node_db_exec(mdb, "PRAGMA mmap_size=0")) {
        node_db_close(mdb);
        return false;
    }
    zcl_db_txn_trace_register(mdb->db, "mesh_db.writer");
    return true;
}
bool mesh_db_open(struct node_db *mdb, const char *datadir)
{
    if (!datadir || !datadir[0]) LOG_FAIL("db", "mesh database: missing datadir");
    bool memory = strcmp(datadir, ":memory:") == 0;
    char path[sizeof(mdb->path)];
    int len = snprintf(path, sizeof(path), "%s%s", datadir, memory ? "" : "/mesh.db");
    if (len < 0 || (size_t)len >= sizeof(path))
        LOG_FAIL("db", "mesh database: path too long");
    if (!mesh_open_handle(mdb, path, true))
        return false; // raw-return-ok:mesh_open_handle logs the open failure
    if (!mesh_db_configure(mdb, memory) || !create_mesh_schema(mdb) ||
        (!memory && !mesh_db_backfill_from_node_db(mdb, datadir))) {
        node_db_close(mdb);
        return false;
    }
    db_register_all_validators();
    zcl_db_txn_trace_register(mdb->db, "mesh_db");
    return true;
}

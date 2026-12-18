/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * block_index_projection — SQLite-backed projection over EV_BLOCK_HEADER
 * events. See storage/block_index_projection.h for the contract.
 *
 * Implementation notes
 * --------------------
 * - The projection owns its own sqlite3 handle (one file per
 *   projection, mirroring how progress_store owns progress.kv). This
 *   keeps cursor/catch-up commits off node.db's WAL hot path.
 *
 * - Raw sqlite3_step is used throughout because, like progress_store
 *   and event_log, the projection is a kernel storage primitive that
 *   sits below the AR (ActiveRecord) lifecycle. The `raw-sql-ok:
 *   kernel-primitive` markers carry the same justification.
 *
 * - INSERT OR REPLACE per header: the last EV_BLOCK_HEADER for a given
 *   hash wins. Reorgs that re-emit a header with new nStatus are
 *   naturally handled. The diff tool only checks the *fields* in the
 *   commitment digest, so a status-only update doesn't false-positive.
 *
 * - last_consumed_offset advances after each batch of events. Crash
 *   mid-batch re-consumes the un-committed events on next boot
 *   (idempotent thanks to INSERT OR REPLACE). */

#include "platform/time_compat.h"
#include "storage/block_index_projection.h"
#include "block_index_projection_internal.h"
#include "storage/event_log_payloads.h"
#include "event/event.h"
#include "json/json.h"
#include "util/ar_step_readonly.h"
#include "util/boot_scan.h"
#include "util/boot_progress.h"
#include "util/boot_status.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/mem_pressure.h"
#include "crypto/sha3.h"
#include "platform/file_metadata.h"
#if !defined(_WIN32)
#include "platform/fd_path.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define BIP_SCHEMA_VERSION  1

/* struct block_index_projection / struct catch_up_ctx / BIP_BATCH_EVENTS
 * live in block_index_projection_internal.h — shared with
 * block_index_projection_status.c's catch_up_apply_status(). */

/* ── singleton glue (boot wires this; native diagnostics read it) ──── */

static _Atomic(block_index_projection_t *) g_singleton = NULL;

/* The registry retains the static sink forever. Slots pin live handles while
 * shrinking; close detaches before touching db or mu. Lock order is slots ->
 * mu, with both acquired only by trylock on the health sweeper path. */
static pthread_mutex_t g_bip_pressure_mu = PTHREAD_MUTEX_INITIALIZER;
static block_index_projection_t *g_bip_pressure_slots[4];

static void bip_pressure_shrink(enum mem_pressure_level level, void *ctx)
{
    (void)ctx;
    if (level < MEM_HIGH || pthread_mutex_trylock(&g_bip_pressure_mu) != 0)
        return;
    for (size_t i = 0; i < 4; i++) {
        if (g_bip_pressure_slots[i])
            (void)block_index_projection_release_cache(g_bip_pressure_slots[i]);
    }
    pthread_mutex_unlock(&g_bip_pressure_mu);
}

static struct mem_pressure_sink g_bip_pressure_sink = {
    .name = "block_index_projection",
    .shrink = bip_pressure_shrink,
};

static bool bip_pressure_attach(block_index_projection_t *p)
{
    bool attached = false;
    pthread_mutex_lock(&g_bip_pressure_mu);
    for (size_t i = 0; i < 4; i++) {
        if (g_bip_pressure_slots[i]) continue;
        if (mem_pressure_register_sink(&g_bip_pressure_sink)) {
            g_bip_pressure_slots[i] = p;
            attached = true;
        }
        break;
    }
    pthread_mutex_unlock(&g_bip_pressure_mu);
    if (!attached)
        LOG_WARN("block_index_projection", "pressure sink registration or slots unavailable");
    return attached;
}

static void bip_pressure_detach(block_index_projection_t *p)
{
    pthread_mutex_lock(&g_bip_pressure_mu);
    for (size_t i = 0; i < 4; i++) {
        if (g_bip_pressure_slots[i] == p) g_bip_pressure_slots[i] = NULL;
    }
    pthread_mutex_unlock(&g_bip_pressure_mu);
}

block_index_projection_t *block_index_projection_singleton(void)
{
    return atomic_load_explicit(&g_singleton, memory_order_acquire);
}

void block_index_projection_set_singleton(block_index_projection_t *p)
{
    atomic_store_explicit(&g_singleton, p, memory_order_release);
}

/* ── helpers ───────────────────────────────────────────────────────── */

static int64_t wall_now_s(void)
{
    struct timespec ts;
    platform_time_realtime_timespec(&ts);
    return (int64_t)ts.tv_sec;
}

static int64_t mono_now_ms(void)
{
    struct timespec ts;
    platform_time_monotonic_timespec(&ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)ts.tv_nsec / 1000000;
}

static void checkpoint_wal(sqlite3 *db, const char *when)
{
    char *err = NULL;
    if (sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)",
                     NULL, NULL, &err) != SQLITE_OK)
        fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                "[block_index_projection] checkpoint %s: %s\n",
                when, err ? err : "(no message)");
    if (err) sqlite3_free(err);
}

long bip_page_cache_kib(void)
{
    const char *e = getenv("ZCL_BIP_PAGE_CACHE_KIB");
    if (!e || e[0] < '0' || e[0] > '9')
        return (long)BIP_PAGE_CACHE_KIB;
    char *end = NULL;
    errno = 0;
    long n = strtol(e, &end, 10);
    if (errno != ERANGE && end && *end == '\0' && n >= 2048 && n <= 4194304)
        return n;
    LOG_WARN("block_index_projection",
             "ignoring ZCL_BIP_PAGE_CACHE_KIB=%s "
             "(want decimal in [2048, 4194304])",
             e);
    return (long)BIP_PAGE_CACHE_KIB;
}

static bool apply_pragmas(sqlite3 *db)
{
    char cache_pragma[64];
    snprintf(cache_pragma, sizeof(cache_pragma), "PRAGMA cache_size=-%ld",
             bip_page_cache_kib());
#if BIP_MMAP_BYTES != 0
    char mmap_pragma[64];
    snprintf(mmap_pragma, sizeof(mmap_pragma), "PRAGMA mmap_size=%lld",
             (long long)BIP_MMAP_BYTES);
#endif
    const char *const pragmas[] = {
        "PRAGMA journal_mode=WAL",
        "PRAGMA synchronous=NORMAL",
        "PRAGMA foreign_keys=ON",
        "PRAGMA busy_timeout=5000",
        "PRAGMA temp_store=MEMORY",
        cache_pragma,
#if BIP_MMAP_BYTES != 0
        mmap_pragma,
#endif
        NULL,
    };
    for (size_t i = 0; pragmas[i]; i++) {
        char *err = NULL;
        if (sqlite3_exec(db, pragmas[i], NULL, NULL, &err) != SQLITE_OK) {
            fprintf(stderr,  // obs-ok:block-index-projection-open-failure
                    "[block_index_projection] pragma failed (%s): %s\n",
                    pragmas[i], err ? err : "(no message)");
            if (err) sqlite3_free(err);
            return false;
        }
    }
    return true;
}

static uint64_t meta_get_u64(sqlite3 *db, const char *k, uint64_t def);

/* Read-only check so warm opens skip all DDL and INSERT OR IGNORE writes. */
static bool schema_already_current(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM sqlite_master WHERE "
            "(type='table' AND name IN ('block_index','block_index_dirty','projection_meta')) OR "
            "(type='index' AND name='block_index_height_idx')",
            -1, &stmt, NULL) != SQLITE_OK)
        return false;
    int64_t objects = 0;
    enum zcl_step step = ar_step_checked(stmt, "bip: schema probe", NULL);
    if (step == ZCL_STEP_ROW) objects = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return step == ZCL_STEP_ROW && objects == 4 &&
           meta_get_u64(db, "schema_version", 0) == (uint64_t)BIP_SCHEMA_VERSION;
}

static bool create_schema(sqlite3 *db)
{
    if (schema_already_current(db))
        return true;
    static const char *const ddls[] = {
        "CREATE TABLE IF NOT EXISTS block_index ("
        "  hash       BLOB PRIMARY KEY,"
        "  height     INTEGER NOT NULL,"
        "  n_status   INTEGER NOT NULL,"
        "  n_file     INTEGER NOT NULL,"
        "  n_data_pos INTEGER NOT NULL,"
        "  n_undo_pos INTEGER NOT NULL,"
        "  n_time     INTEGER NOT NULL,"
        "  n_bits     INTEGER NOT NULL,"
        "  n_version  INTEGER NOT NULL,"
        "  n_tx       INTEGER NOT NULL,"
        "  blob       BLOB NOT NULL"
        ") WITHOUT ROWID",
        "CREATE INDEX IF NOT EXISTS block_index_height_idx "
        "  ON block_index(height)",
        "CREATE TABLE IF NOT EXISTS block_index_dirty (hash BLOB PRIMARY KEY) "
        "WITHOUT ROWID",
        "CREATE TABLE IF NOT EXISTS projection_meta ("
        "  k TEXT PRIMARY KEY,"
        "  v TEXT NOT NULL"
        ")",
        NULL,
    };
    for (size_t i = 0; ddls[i]; i++) {
        char *err = NULL;
        if (sqlite3_exec(db, ddls[i], NULL, NULL, &err) != SQLITE_OK) {
            event_emitf(EV_DB_ERROR, 0,
                "block_index_projection_create_schema ddl_index=%zu errmsg=%s",
                i, err ? err : "(no message)");
            fprintf(stderr,  // obs-ok:block-index-projection-open-failure
                    "[block_index_projection] schema ddl[%zu] failed: %s\n",
                    i, err ? err : "(no message)");
            if (err) sqlite3_free(err);
            return false;
        }
    }
    /* Schema-version sentinel — INSERT OR IGNORE so first open writes,
     * subsequent opens leave the value alone. Future projection schema
     * changes bump this value. */
    char *err = NULL;
    char buf[128];
    snprintf(buf, sizeof(buf),
             "INSERT OR IGNORE INTO projection_meta(k, v) "
             "VALUES('schema_version', '%d')", BIP_SCHEMA_VERSION);
    if (sqlite3_exec(db, buf, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-open-failure
                "[block_index_projection] schema_version insert failed: %s\n",
                err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

static bool meta_parse_u64(const unsigned char *s, int len, uint64_t *value)
{
    if (!s || len <= 0 || s[0] < '0' || s[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    unsigned long long x = strtoull((const char *)s, &end, 10);
    if (errno == ERANGE || x > UINT64_MAX ||
        end != (const char *)s + len) return false;
    *value = (uint64_t)x;
    return true;
}

/* Read a u64 from projection_meta or return `def`. */
static uint64_t meta_get_u64(sqlite3 *db, const char *k, uint64_t def)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT v FROM projection_meta WHERE k = ?",
            -1, &stmt, NULL) != SQLITE_OK)
        return def;
    sqlite3_bind_text(stmt, 1, k, -1, SQLITE_TRANSIENT);
    uint64_t v = def;
    if (sqlite3_step(stmt) == SQLITE_ROW) {  // raw-sql-ok:kernel-primitive
        const unsigned char *s = sqlite3_column_text(stmt, 0);
        int len = sqlite3_column_bytes(stmt, 0);
        if (!meta_parse_u64(s, len, &v)) {
            LOG_WARN("block_index_projection", "invalid metadata number: %s", k);
        }
    }
    sqlite3_finalize(stmt);
    return v;
}

static bool meta_set_u64(sqlite3 *db, const char *k, uint64_t v)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT OR REPLACE INTO projection_meta(k, v) VALUES(?, ?)",
            -1, &stmt, NULL) != SQLITE_OK)
        return false;
    char buf[32];
    snprintf(buf, sizeof(buf), "%" PRIu64, v);
    sqlite3_bind_text(stmt, 1, k,   -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, buf, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);  // raw-sql-ok:kernel-primitive
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

/* ── open / close ──────────────────────────────────────────────────── */

block_index_projection_t *block_index_projection_open(const char *path,
                                                      event_log_t *log)
{
    if (!path || !path[0]) {
        LOG_NULL("block_index_projection", "open: empty path");
    }

    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-open-failure
                "[block_index_projection] sqlite3_open_v2(%s) failed: %s\n",
                path, db ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        if (db) sqlite3_close(db);
        return NULL;
    }
    if (!apply_pragmas(db) || !create_schema(db)) {
        sqlite3_close(db);
        return NULL;
    }

    block_index_projection_t *p = (block_index_projection_t *)
        zcl_malloc(sizeof(*p), "block_index_projection/handle");
    if (!p) {
        sqlite3_close(db);
        return NULL;
    }
    memset(p, 0, sizeof(*p));
    p->db  = db;
    p->log = log;
    pthread_mutex_init(&p->mu, NULL);
    snprintf(p->path, sizeof(p->path), "%s", path);
    p->opened_at = wall_now_s();
    p->wal_budget_bytes = BIP_WAL_BUDGET_BYTES;
    p->replay_wal_budget_bytes = BIP_REPLAY_WAL_BUDGET_BYTES;
    p->commit_events = BIP_COMMIT_EVENTS;
    p->commit_bytes = BIP_COMMIT_LOG_BYTES;
    p->commit_ms = BIP_COMMIT_MS;
    p->progress_ms = BIP_PROGRESS_MS;
    p->progress_pct = BIP_PROGRESS_PCT;

    /* Restore cursor + counters from prior session. */
    p->last_consumed_offset    = meta_get_u64(db, "last_consumed_offset", 0);
    p->events_consumed_total   = meta_get_u64(db, "events_consumed_total", 0);
    p->replace_collisions_total= meta_get_u64(db, "replace_collisions_total", 0);
    p->last_catch_up_ms        = (int64_t)meta_get_u64(db, "last_catch_up_ms", 0);

    /* Run rotational sequential DB prefetch only when >= 4 MiB replay is pending. */
    uint64_t log_end = log ? event_log_size(log) : 0;
    bool need_prefetch = !log ||
        (log_end > p->last_consumed_offset && log_end - p->last_consumed_offset >= (4u << 20));
    if (need_prefetch && !getenv("ZCL_BIP_PAGE_CACHE_KIB"))
        block_index_projection_cache_prepare(db);

    if (!bip_pressure_attach(p)) {
        block_index_projection_close(p);
        return NULL;
    }

    fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
            "[block_index_projection] opened %s (WAL, "
            "last_consumed_offset=%" PRIu64 ", events_total=%" PRIu64 ")\n",
            path, p->last_consumed_offset, p->events_consumed_total);
    return p;
}

void block_index_projection_close(block_index_projection_t *p)
{
    if (!p) return;
    bip_pressure_detach(p);
    pthread_mutex_lock(&p->mu);
    if (p->db) {
        checkpoint_wal(p->db, "on close");
        int rc = sqlite3_close(p->db);
        if (rc != SQLITE_OK) {
            fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                    "[block_index_projection] sqlite3_close: rc=%d (%s)\n",
                    rc, sqlite3_errstr(rc));
        } else {
            fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                    "[block_index_projection] closed %s\n", p->path);
        }
        p->db = NULL;
    }
    pthread_mutex_unlock(&p->mu);
    pthread_mutex_destroy(&p->mu);
    free(p);
}

/* PASSIVE checkpoint on the open handle: copies the WAL frames no reader still
 * needs into the main db. It never blocks writers and never resets or
 * truncates the WAL, so the TRUNCATE in close still has the final say.
 * SQLITE_BUSY (a reader or writer holds the WAL) is benign and only logged. */
int block_index_projection_checkpoint_passive(block_index_projection_t *p)
{
    if (!p) return SQLITE_MISUSE;
    pthread_mutex_lock(&p->mu);
    int rc = SQLITE_MISUSE;
    if (p->db) {
        int log_frames = 0;
        int ckpt_frames = 0;
        rc = sqlite3_wal_checkpoint_v2(  // raw-sql-ok:kernel-primitive
            p->db, NULL, SQLITE_CHECKPOINT_PASSIVE,
            &log_frames, &ckpt_frames);
        if (rc != SQLITE_OK)
            fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                    "[block_index_projection] passive checkpoint rc=%d (%s) "
                    "log_frames=%d ckpt_frames=%d\n",
                    rc, sqlite3_errstr(rc), log_frames, ckpt_frames);
    }
    pthread_mutex_unlock(&p->mu);
    return rc;
}

/* ── catch_up ──────────────────────────────────────────────────────── */

bool batch_begin(struct catch_up_ctx *c)
{
    char *err = NULL;
    if (sqlite3_exec(c->p->db, "BEGIN IMMEDIATE",
                     NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                "[block_index_projection] BEGIN failed: %s\n",
                err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

static uint64_t wal_file_bytes(const char *db_path)
{
    char wal_path[sizeof(((block_index_projection_t *)0)->path) + 8];
    int n = snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    if (n <= 0 || (size_t)n >= sizeof(wal_path))
        return 0;
    struct platform_file_metadata metadata;
    if (platform_file_metadata_read(wal_path, &metadata) !=
            PLATFORM_FILE_METADATA_OK)
        return 0;
    return metadata.size;
}

/* PASSIVE never waits. BUSY or a partial drain is logged and the already-
 * committed batch stands; the next batch boundary (or the final TRUNCATE)
 * tries again. */
static void maybe_checkpoint_wal_budget(struct catch_up_ctx *c)
{
    if (c->ins_stmt) sqlite3_reset(c->ins_stmt);
    if (c->status_stmt) sqlite3_reset(c->status_stmt);
    if (c->exists_stmt) sqlite3_reset(c->exists_stmt);
    if (c->blob_stmt) sqlite3_reset(c->blob_stmt);
    if (c->dirty_stmt) sqlite3_reset(c->dirty_stmt);

    c->p->last_wal_frames = -1;
    uint64_t wal_bytes = wal_file_bytes(c->p->path);
    if (wal_bytes > c->p->max_wal_bytes_seen)
        c->p->max_wal_bytes_seen = wal_bytes;
    uint64_t limit = c->p->wal_budget_bytes;
    if (c->wal_amp > 0.0 && c->p->replay_wal_budget_bytes < limit)
        limit = c->p->replay_wal_budget_bytes;   /* replay: never above its own */
    if (wal_bytes <= limit)
        return;

    int log_frames = 0;
    int ckpt_frames = 0;
    int rc = sqlite3_wal_checkpoint_v2(  // raw-sql-ok:kernel-primitive
        c->p->db, NULL, SQLITE_CHECKPOINT_PASSIVE,
        &log_frames, &ckpt_frames);
    c->p->wal_passive_checkpoints++;
    c->p->last_wal_frames = log_frames;
    if (rc == SQLITE_BUSY ||
        (rc == SQLITE_OK && log_frames > 0 && ckpt_frames < log_frames)) {
        fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                "[block_index_projection] mid-catch-up PASSIVE checkpoint "
                "partial rc=%d log_frames=%d ckpt_frames=%d wal_bytes=%"
                PRIu64 "\n",
                rc, log_frames, ckpt_frames, wal_bytes);
    } else if (rc != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                "[block_index_projection] mid-catch-up PASSIVE checkpoint "
                "rc=%d (%s)\n", rc, sqlite3_errstr(rc));
    }
}

bool batch_commit(struct catch_up_ctx *c)
{
    /* Persist the cursor + counters inside the same txn. */
    if (!meta_set_u64(c->p->db, "last_consumed_offset",
                      c->last_offset_after) ||
        !meta_set_u64(c->p->db, "events_consumed_total",
                      c->p->events_consumed_total + c->batch_count) ||
        !meta_set_u64(c->p->db, "replace_collisions_total",
                      c->p->replace_collisions_total + c->collisions)) {
        char *err = NULL;
        sqlite3_exec(c->p->db, "ROLLBACK", NULL, NULL, &err);
        if (err) sqlite3_free(err);
        return false;
    }
    char *err = NULL;
    if (sqlite3_exec(c->p->db, "COMMIT", NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                "[block_index_projection] COMMIT failed: %s\n",
                err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    /* On commit, update the in-memory counters. */
    c->p->last_consumed_offset       = c->last_offset_after;
    c->p->events_consumed_total     += c->batch_count;
    c->p->replace_collisions_total  += c->collisions;
    c->total_consumed               += c->batch_count;
    c->batch_count                   = 0;
    c->collisions                    = 0;
    maybe_checkpoint_wal_budget(c);
    return true;
}

static void pragma_exec(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {  // raw-sql-ok:kernel-primitive
        fprintf(stderr,  // obs-ok:block-index-projection-lifecycle
                "[block_index_projection] %s: %s\n", sql,
                err ? err : "(no message)");
        if (err) sqlite3_free(err);
    }
}

/* journal_size_limit lets the -wal FILE shrink after a reset, so the replay
 * poll's stat of it reads the live size and not a past peak. */
static void replay_wal_limit(const block_index_projection_t *p, long long v)
{
    char sql[64];
    snprintf(sql, sizeof(sql), "PRAGMA journal_size_limit=%lld", v);
    pragma_exec(p->db, sql);
}

/* ── replay cadence + progress ─────────────────────────────────────── */

void bip_replay_begin(struct catch_up_ctx *c)
{
    uint64_t limit = c->p->wal_budget_bytes < c->p->replay_wal_budget_bytes
        ? c->p->wal_budget_bytes : c->p->replay_wal_budget_bytes;
    replay_wal_limit(c->p, (long long)limit);
    c->wal_amp = BIP_REPLAY_WAL_AMP_PRIOR;
    int64_t now = mono_now_ms();
    c->total_bytes = event_log_size(c->p->log);
    c->start_offset = c->p->last_consumed_offset;
    c->batch_start_offset = c->start_offset;
    c->t_start_ms = now;
    c->last_commit_ms = now;
    c->last_report_ms = now;
    c->last_report_pct = c->total_bytes
        ? c->start_offset * 100u / c->total_bytes : 0;
}

void bip_replay_before_event(struct catch_up_ctx *c)
{
    c->events_seen++;
    if (c->p->event_hook)
        c->p->event_hook(c->events_seen);
}

/* The status-file fields always move (the writer caps itself to 1/s); the
 * stderr line only when BOTH the time and the percent gap have passed. */
static void replay_report(struct catch_up_ctx *c, int64_t now, bool final)
{
    uint64_t total = c->total_bytes;
    uint64_t done = c->last_offset_after < total ? c->last_offset_after : total;
    boot_progress_tick("block_index.replay");
    boot_status_set_progress("block_index.replay", (int64_t)done,
                             (int64_t)total);
    if (total == 0)
        return;
    uint64_t pct = done * 100u / total;
    bool due = final ? (c->p->progress_lines > 0 && c->last_report_pct < 100)
                     : (now - c->last_report_ms >= c->p->progress_ms &&
                        pct >= c->last_report_pct + c->p->progress_pct);
    if (!due)
        return;
    int64_t el_ms = now > c->t_start_ms ? now - c->t_start_ms : 1;
    double bps = (double)(done - c->start_offset) * 1000.0 / (double)el_ms;
    uint64_t eta = bps > 0.0 ? (uint64_t)((double)(total - done) / bps) : 0;
    fprintf(stderr,  // obs-ok:boot-phase-trace-marker
            "[boot-phase] PROGRESS block_index.replay %" PRIu64 "/%" PRIu64
            " (%" PRIu64 "%%) rate=%.1fMB/s eta=%" PRIu64 "s\n",
            done, total, pct, bps / 1048576.0, eta);
    fflush(stderr);
    c->p->progress_lines++;
    c->last_report_ms = now;
    c->last_report_pct = pct;
}

/* Commit the open batch (opening one if only skipped events advanced the
 * cursor). Rows and cursor share one transaction (batch_commit). */
/* Learn WAL bytes per log byte from the commit just made. The frame count is
 * only known when the commit crossed the checkpoint threshold (otherwise the
 * WAL is under both budgets and the prior or last measure stands). */
static void replay_learn_wal_amp(struct catch_up_ctx *c, uint64_t log_bytes)
{
    if (c->p->last_wal_frames > 0 && log_bytes > 0)
        c->wal_amp = (double)c->p->last_wal_frames * BIP_WAL_PAGE_BYTES /
                     (double)log_bytes;
}

bool bip_replay_commit(struct catch_up_ctx *c)
{
    uint64_t log_bytes = c->last_offset_after - c->batch_start_offset;
    if ((c->batch_count == 0 && !batch_begin(c)) || !batch_commit(c)) {
        c->error = true;
        return false;
    }
    replay_learn_wal_amp(c, log_bytes);
    int64_t now = mono_now_ms();
    c->batch_start_offset = c->last_offset_after;
    c->last_commit_ms = now;
    c->p->batches_committed++;
    replay_report(c, now, false);
    return true;
}

bool bip_replay_after_event(struct catch_up_ctx *c)
{
    block_index_projection_t *p = c->p;
    bool poll = (c->events_seen & 0xFFu) == 0;
    int64_t now = poll ? mono_now_ms() : 0;
    bool wal_due = false;
    if (poll) {
        replay_report(c, now, false);
        uint64_t wal = wal_file_bytes(p->path);   /* one stat per poll */
        if (wal > p->max_wal_bytes_seen)
            p->max_wal_bytes_seen = wal;
        /* the file size sees spilled frames; the projection sees the dirty
         * pages still in cache that the commit will write */
        double projected = c->wal_amp *
            (double)(c->last_offset_after - c->batch_start_offset);
        wal_due = wal > p->replay_wal_budget_bytes ||
                  projected >= (double)p->replay_wal_budget_bytes;
    }
    bool due = c->batch_count >= p->commit_events ||
               c->last_offset_after - c->batch_start_offset >= p->commit_bytes ||
               wal_due || (poll && now - c->last_commit_ms >= p->commit_ms);
    return !due || bip_replay_commit(c);
}

void bip_replay_finish(struct catch_up_ctx *c)
{
    replay_wal_limit(c->p, -1);
    if (!c->error && !c->stopped)
        replay_report(c, mono_now_ms(), true);
    boot_status_set_progress("", 0, 0);
}

/* catch_up_apply_status() (the EV_BLOCK_STATUS consumer) lives in
 * block_index_projection_status.c — split out to keep this file under the
 * file-size ceiling. It shares struct catch_up_ctx + batch_begin/commit via
 * block_index_projection_internal.h. */

static bool bip_header_exists(struct catch_up_ctx *c, const uint8_t hash[32], bool *present)
{
    *present = false;
    /* Did this hash exist before? (Used for replace_collisions metric.)
     * Statement is prepared once for the whole catch_up (see
     * block_index_projection_catch_up()) and reset+rebound here, mirroring
     * the ins_stmt lifecycle below. */
    sqlite3_reset(c->exists_stmt);
    sqlite3_clear_bindings(c->exists_stmt);
    sqlite3_bind_blob(c->exists_stmt, 1, hash, 32, SQLITE_TRANSIENT);
    int exists_rc = sqlite3_step(c->exists_stmt); // raw-sql-ok:kernel-primitive
    if (exists_rc == SQLITE_ROW) *present = true;
    else if (exists_rc != SQLITE_DONE) {
        fprintf(stderr, "[block_index_projection] header exists SELECT rc=%d (%s)\n",
                exists_rc, sqlite3_errstr(exists_rc));
        sqlite3_exec(c->p->db, "ROLLBACK", NULL, NULL, NULL);
        c->batch_count = 0;
        c->collisions = 0;
        c->error = true;
        return false;
    }
    return true;
}

static bool bip_parse_header(struct catch_up_ctx *c, uint64_t offset,
                             const void *payload, size_t len, struct ev_block_header *header)
{
    const uint8_t *solution = NULL;
    if (ev_block_header_parse(payload, len, header, &solution)) return true;
    fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
            "[block_index_projection] parse failed at offset=%" PRIu64
            " (len=%zu)\n", offset, len);
    c->error = true;
    return false;
}

static bool bip_apply_header(struct catch_up_ctx *c, uint64_t offset,
                             const void *payload, size_t len)
{
    struct ev_block_header h;
    if (!bip_parse_header(c, offset, payload, len, &h)) return false;

    /* First event in the batch — open a transaction. */
    if (c->batch_count == 0) {
        if (!batch_begin(c)) {
            c->error = true;
            return false;
        }
    }

    bool was_present = false;
    if (!bip_header_exists(c, h.hash, &was_present)) return false;

    /* INSERT OR REPLACE. */
    sqlite3_reset(c->ins_stmt);
    sqlite3_clear_bindings(c->ins_stmt);
    sqlite3_bind_blob (c->ins_stmt, 1, h.hash, 32, SQLITE_TRANSIENT);
    sqlite3_bind_int64(c->ins_stmt, 2, (sqlite3_int64)h.height);
    sqlite3_bind_int64(c->ins_stmt, 3, (sqlite3_int64)h.nStatus);
    sqlite3_bind_int64(c->ins_stmt, 4, (sqlite3_int64)h.nFile);
    sqlite3_bind_int64(c->ins_stmt, 5, (sqlite3_int64)h.nDataPos);
    sqlite3_bind_int64(c->ins_stmt, 6, (sqlite3_int64)h.nUndoPos);
    sqlite3_bind_int64(c->ins_stmt, 7, (sqlite3_int64)h.nTime);
    sqlite3_bind_int64(c->ins_stmt, 8, (sqlite3_int64)h.nBits);
    sqlite3_bind_int64(c->ins_stmt, 9, (sqlite3_int64)h.nVersion);
    sqlite3_bind_int64(c->ins_stmt,10, (sqlite3_int64)h.nTx);
    sqlite3_bind_blob (c->ins_stmt,11, payload, (int)len, SQLITE_TRANSIENT);

    int rc = sqlite3_step(c->ins_stmt);  // raw-sql-ok:kernel-primitive
    bool dirty_ok = rc == SQLITE_DONE &&
                    block_index_projection_mark_dirty(c, h.hash);
    if (rc != SQLITE_DONE || !dirty_ok) {
        if (rc != SQLITE_DONE)
            fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                    "[block_index_projection] INSERT step rc=%d (%s)\n",
                    rc, sqlite3_errstr(rc));
        else
            fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                    "[block_index_projection] dirty mark failed for header "
                    "height=%d offset=%" PRIu64 ": %s\n", h.height, offset,
                    sqlite3_errmsg(c->p->db));
        char *err = NULL;
        sqlite3_exec(c->p->db, "ROLLBACK", NULL, NULL, &err);
        if (err) sqlite3_free(err);
        c->batch_count = 0;
        c->collisions = 0;
        c->error = true;
        return false;
    }
    c->batch_count++;
    if (was_present) c->collisions++;
    /* O(delta) witness: one header event folded into the projection. On a warm
     * boot this streams only events past the persisted last_consumed_offset —
     * the delta — so this counter tracks new headers, not chain length. A
     * regression that replays from offset 0 on a warm boot balloons it. */
    boot_scan_bump(c->scan_ctr);
    return true;
}

/* The event_log_stream callback. Returns false to stop on any error. */
static bool catch_up_cb(uint64_t offset, enum event_log_type type,
                        const void *payload, size_t len, void *user)
{
    struct catch_up_ctx *c = (struct catch_up_ctx *)user;

    if (c->stop && c->stop(c->stop_ctx)) {
        c->stopped = true;
        return false;
    }

    /* Always advance the cursor past this event, regardless of type —
     * irrelevant types are simply skipped. */
    uint64_t event_end = offset + EVENT_LOG_FRAME_OVERHEAD + (uint64_t)len;  /* hdr + payload + sentinel */
    c->last_offset_after = event_end;
    bip_replay_before_event(c);

    if (type == EV_BLOCK_STATUS && !catch_up_apply_status(c, payload, len)) return false;
    if (type == EV_BLOCK_HEADER && !bip_apply_header(c, offset, payload, len)) return false;

    /* Commit on the replay cadence (events / log bytes / wall time). */
    return bip_replay_after_event(c);
}

/* Flush trailing batch (if any) — must run even on stream error
 * to checkpoint partial progress, but ONLY if no per-event error
 * occurred (otherwise we rolled back already). */
static void catch_up_flush_trailing(struct catch_up_ctx *c)
{
    if (!c->error && c->last_offset_after > c->batch_start_offset)
        (void)bip_replay_commit(c);   /* sets c.error on failure */
}

/* Persist the duration of the last catch-up that processed events. */
static void catch_up_persist_elapsed(struct catch_up_ctx *c, int64_t t0)
{
    if (c->status_orphans > 0)
        fprintf(stderr,  // obs-ok:block-index-projection-status-orphans
                "[block_index_projection] %" PRIu64 " EV_BLOCK_STATUS "
                "event(s) had no prior row (durable-log ordering defect; "
                "skipped, cursor still advanced)\n", c->status_orphans);
    if (c->events_seen == 0) return;
    int64_t elapsed = mono_now_ms() - t0;
    c->p->last_catch_up_ms = elapsed;
    char *err = NULL;
    if (sqlite3_exec(c->p->db, "BEGIN IMMEDIATE",
                     NULL, NULL, &err) == SQLITE_OK) {
        meta_set_u64(c->p->db, "last_catch_up_ms", (uint64_t)elapsed);
        sqlite3_exec(c->p->db, "COMMIT", NULL, NULL, &err);
    }
    if (err) sqlite3_free(err);
}

/* A multi-million-header first catch-up can otherwise leave a WAL as
 * large as the projection itself, making the next boot replay it before
 * RPC can open. No projection statements or transaction remain here. */
static void catch_up_checkpoint_wal(struct catch_up_ctx *c, int rc)
{
    if (rc >= 0 && !c->error && c->total_consumed > 0)
        checkpoint_wal(c->p->db, "after catch-up");
}

static bool bip_prepare_status(struct catch_up_ctx *c)
{
    static const char sql[] =
        "INSERT INTO block_index(hash,height,n_status,n_file,n_data_pos,n_undo_pos,"
        "n_time,n_bits,n_version,n_tx,blob) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(hash) DO UPDATE SET height=excluded.height,n_status=excluded.n_status,"
        "n_file=excluded.n_file,n_data_pos=excluded.n_data_pos,n_undo_pos=excluded.n_undo_pos,"
        "n_time=excluded.n_time,n_bits=excluded.n_bits,n_version=excluded.n_version,"
        "n_tx=excluded.n_tx,blob=excluded.blob";
    if (sqlite3_prepare_v2(c->p->db, sql, -1, &c->status_stmt, NULL) == SQLITE_OK) return true;
    fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
            "[block_index_projection] prepare status UPSERT failed: %s\n", sqlite3_errmsg(c->p->db));
    return false;
}

static bool bip_prepare_statements(struct catch_up_ctx *c)
{
    /* Prepare the INSERT statement once for the whole catch_up. */
    if (sqlite3_prepare_v2(c->p->db,
            "INSERT OR REPLACE INTO block_index"
            "(hash, height, n_status, n_file, n_data_pos, n_undo_pos,"
            " n_time, n_bits, n_version, n_tx, blob) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            -1, &c->ins_stmt, NULL) != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                "[block_index_projection] prepare INSERT failed: %s\n",
                sqlite3_errmsg(c->p->db));
        return false;
    }

    if (!bip_prepare_status(c)) {
        sqlite3_finalize(c->ins_stmt);
        return false;
    }

    /* Prepare the exists-check SELECT once for the whole catch_up, same
     * lifecycle as ins_stmt above (reset+rebound per event in
     * catch_up_cb(), finalized once below). */
    if (sqlite3_prepare_v2(c->p->db,
            "SELECT 1 FROM block_index WHERE hash = ? LIMIT 1",
            -1, &c->exists_stmt, NULL) != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                "[block_index_projection] prepare SELECT failed: %s\n",
                sqlite3_errmsg(c->p->db));
        sqlite3_finalize(c->ins_stmt);
        sqlite3_finalize(c->status_stmt);
        return false;
    }

    /* Prepare the blob-fetch SELECT once for the whole catch_up — used only
     * by EV_BLOCK_STATUS application (catch_up_apply_status) to read back
     * the prior EV_BLOCK_HEADER row it patches. Same reset+rebound lifecycle,
     * finalized once below. */
    if (sqlite3_prepare_v2(c->p->db,
            "SELECT blob FROM block_index WHERE hash = ?",
            -1, &c->blob_stmt, NULL) != SQLITE_OK) {
        fprintf(stderr,  // obs-ok:block-index-projection-catch-up-failure
                "[block_index_projection] prepare blob SELECT failed: %s\n",
                sqlite3_errmsg(c->p->db));
        sqlite3_finalize(c->ins_stmt);
        sqlite3_finalize(c->status_stmt);
        sqlite3_finalize(c->exists_stmt);
        return false;
    }

    if (!block_index_projection_prepare_dirty(c)) {
        sqlite3_finalize(c->ins_stmt);
        sqlite3_finalize(c->status_stmt);
        sqlite3_finalize(c->exists_stmt);
        sqlite3_finalize(c->blob_stmt);
        return false;
    }
    return true;
}

static bool bip_catch_up_idle(block_index_projection_t *p, bool (*stop)(void *),
                              void *stop_ctx, bool *stopped, uint64_t *offset_out)
{
    if (p->last_consumed_offset != event_log_size(p->log) || !sqlite3_get_autocommit(p->db))
        return false;
    *offset_out = p->last_consumed_offset;
    if (stopped) *stopped = stop && stop(stop_ctx);
    else if (stop) (void)stop(stop_ctx);
    return true;
}

static uint64_t bip_catch_up(block_index_projection_t *p, bool (*stop)(void *),
                             void *stop_ctx, bool *stopped)
{
    if (!p || !p->db || !p->log) {
        return (uint64_t)-1;
    }
    pthread_mutex_lock(&p->mu);
    uint64_t idle_offset = 0;
    if (bip_catch_up_idle(p, stop, stop_ctx, stopped, &idle_offset)) {
        pthread_mutex_unlock(&p->mu);
        return idle_offset;
    }
    int64_t t0 = mono_now_ms();

    struct catch_up_ctx c = {0};
    c.p = p;
    c.stop = stop;
    c.stop_ctx = stop_ctx;
    c.last_offset_after = p->last_consumed_offset;
    c.scan_ctr = boot_scan_counter("block_index_projection.catch_up_events");
    bip_replay_begin(&c);

    if (!bip_prepare_statements(&c)) {
        pthread_mutex_unlock(&p->mu);
        return (uint64_t)-1;
    }

    int rc = event_log_stream(p->log, p->last_consumed_offset,
                              catch_up_cb, &c);
    if (rc >= 0 && !c.error && !c.stopped && c.stop && c.stop(c.stop_ctx))
        c.stopped = true;
    catch_up_flush_trailing(&c);
    bip_replay_finish(&c);
    sqlite3_finalize(c.ins_stmt);
    sqlite3_finalize(c.status_stmt);
    sqlite3_finalize(c.exists_stmt);
    sqlite3_finalize(c.blob_stmt);
    sqlite3_finalize(c.dirty_stmt);

    catch_up_persist_elapsed(&c, t0);
    catch_up_checkpoint_wal(&c, rc);

    pthread_mutex_unlock(&p->mu);

    if (rc < 0 || c.error)
        return (uint64_t)-1;
    if (stopped) *stopped = c.stopped;
    return p->last_consumed_offset;
}

enum bip_catch_up_status block_index_projection_catch_up_until(
    block_index_projection_t *p, bool (*stop)(void *), void *ctx, uint64_t *offset)
{
    bool stopped = false;
    uint64_t result = bip_catch_up(p, stop, ctx, &stopped);
    if (result == UINT64_MAX) return BIP_CATCH_UP_ERROR;
    if (offset) *offset = result;
    return stopped ? BIP_CATCH_UP_STOPPED : BIP_CATCH_UP_COMPLETE;
}

uint64_t block_index_projection_catch_up(block_index_projection_t *p)
{
    return bip_catch_up(p, NULL, NULL, NULL);
}

uint64_t block_index_projection_consumed_offset(block_index_projection_t *p)
{
    if (!p)
        return UINT64_MAX;
    pthread_mutex_lock(&p->mu);
    uint64_t offset = p->db ? p->last_consumed_offset : UINT64_MAX;
    pthread_mutex_unlock(&p->mu);
    return offset;
}

/* ── readers ───────────────────────────────────────────────────────── */

/* Parse a `blob` column back into a disk_block_index. */
static bool blob_to_disk_block_index(const uint8_t *blob, size_t blob_len,
                                     struct disk_block_index *out)
{
    struct ev_block_header h;
    const uint8_t *solution = NULL;
    if (!ev_block_header_parse(blob, blob_len, &h, &solution))
        return false;

    disk_block_index_init(out);
    memcpy(out->hashPrev.data, h.hashPrev, 32);
    out->nHeight    = h.height;
    out->nStatus    = h.nStatus;
    out->nTx        = h.nTx;
    out->nFile      = h.nFile;
    out->nDataPos   = h.nDataPos;
    out->nUndoPos   = h.nUndoPos;
    out->nVersion   = h.nVersion;
    memcpy(out->hashMerkleRoot.data, h.hashMerkleRoot, 32);
    memcpy(out->hashFinalSaplingRoot.data, h.hashFinalSaplingRoot, 32);
    out->nTime      = h.nTime;
    out->nBits      = h.nBits;
    memcpy(out->nNonce.data, h.nNonce, 32);
    out->nSolutionSize = h.nSolutionSize;
    if (h.nSolutionSize > 0 && solution) {
        size_t copy = h.nSolutionSize <= sizeof(out->nSolution)
                      ? h.nSolutionSize : sizeof(out->nSolution);
        memcpy(out->nSolution, solution, copy);
    }
    return true;
}

bool block_index_projection_get(block_index_projection_t *p,
                                const uint8_t hash[32],
                                struct disk_block_index *out)
{
    if (!p || !p->db || !hash || !out) return false;
    pthread_mutex_lock(&p->mu);
    sqlite3_stmt *stmt = NULL;
    bool found = false;
    if (sqlite3_prepare_v2(p->db,
            "SELECT blob FROM block_index WHERE hash = ?",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(stmt, 1, hash, 32, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {  // raw-sql-ok:kernel-primitive
            const void *blob = sqlite3_column_blob(stmt, 0);
            int blob_len = sqlite3_column_bytes(stmt, 0);
            if (blob && blob_len > 0 &&
                blob_to_disk_block_index((const uint8_t *)blob,
                                         (size_t)blob_len, out)) {
                found = true;
            }
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&p->mu);
    return found;
}

static bool bip_strict_column(sqlite3_stmt *s, const uint8_t hash[32],
                              struct disk_block_index *out)
{
    const uint8_t *blob = sqlite3_column_blob(s, 0);
    int len = sqlite3_column_bytes(s, 0);
    struct ev_block_header header;
    const uint8_t *solution = NULL;
    return blob && len > 0 && ev_block_header_parse(blob, (size_t)len, &header, &solution) &&
        (size_t)len == ev_block_header_wire_size(header.nSolutionSize) &&
        header.reserved[0] == 0 && header.reserved[1] == 0 &&
        memcmp(header.hash, hash, 32) == 0 && blob_to_disk_block_index(blob, (size_t)len, out);
}

enum bip_lookup_result block_index_projection_lookup_strict(block_index_projection_t *p,
    const uint8_t hash[32], struct disk_block_index *out)
{
    if (!p || !p->db || !hash || !out) return BIP_LOOKUP_ERROR;
    pthread_mutex_lock(&p->mu);
    sqlite3_stmt *s = NULL;
    enum bip_lookup_result result = BIP_LOOKUP_ERROR;
    if (sqlite3_prepare_v2(p->db, "SELECT blob FROM block_index WHERE hash = ?", -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, hash, 32, SQLITE_TRANSIENT) == SQLITE_OK) {
        int rc = sqlite3_step(s); // raw-sql-ok:kernel-primitive
        if (rc == SQLITE_DONE) result = BIP_LOOKUP_ABSENT;
        else if (rc == SQLITE_ROW) {
            bool ok = bip_strict_column(s, hash, out) &&
                sqlite3_step(s) == SQLITE_DONE; // raw-sql-ok:kernel-primitive
            if (ok) result = BIP_LOOKUP_PRESENT;
        }
    }
    if (s && sqlite3_finalize(s) != SQLITE_OK) result = BIP_LOOKUP_ERROR;
    pthread_mutex_unlock(&p->mu);
    return result;
}

bool block_index_projection_get_strict(block_index_projection_t *p,
    const uint8_t hash[32], struct disk_block_index *out)
{
    return block_index_projection_lookup_strict(p, hash, out) == BIP_LOOKUP_PRESENT;
}

#if !defined(_WIN32)
static int bip_existing_leaf(int dirfd, const char *name, struct stat *out)
{
    if (fstatat(dirfd, name, out, AT_SYMLINK_NOFOLLOW) == 0)
        return S_ISREG(out->st_mode) && out->st_nlink == 1 ? 1 : -1;
    return errno == ENOENT ? 0 : -1;
}

static bool bip_existing_layout(int dirfd, struct stat *main_file, int *wal_present)
{
    struct stat wal, shm, journal;
    if (bip_existing_leaf(dirfd, "block_index_projection.db", main_file) != 1) return false;
    int w = bip_existing_leaf(dirfd, "block_index_projection.db-wal", &wal);
    int s = bip_existing_leaf(dirfd, "block_index_projection.db-shm", &shm);
    if (w < 0 || s < 0 || bip_existing_leaf(dirfd, "block_index_projection.db-journal", &journal) != 0 ||
        (w == 1 && s != 1)) return false;
    *wal_present = w;
    return true;
}

static sqlite3 *bip_existing_reader(int dirfd)
{
    struct stat main_file, after;
    int w;
    if (!bip_existing_layout(dirfd, &main_file, &w)) return NULL;
    char path[4096], uri[4128];
    if (!platform_dirfd_child_path(path, sizeof(path), dirfd, "block_index_projection.db")) return NULL;
    int n = snprintf(uri, sizeof(uri), "file:%s%s", path, w == 0 ? "?immutable=1" : "");
    if (n <= 0 || (size_t)n >= sizeof(uri)) return NULL;
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI, NULL);
    int moved = 1;
    bool ok = rc == SQLITE_OK && db &&
        sqlite3_file_control(db, "main", SQLITE_FCNTL_HAS_MOVED, &moved) == SQLITE_OK && !moved &&
        bip_existing_leaf(dirfd, "block_index_projection.db", &after) == 1 &&
        main_file.st_dev == after.st_dev && main_file.st_ino == after.st_ino;
    if (!ok) { if (db) sqlite3_close(db); return NULL; }
    return db;
}
#endif

#if !defined(_WIN32)
struct bip_existing_snapshot {
    sqlite3 *db;
    sqlite3_stmt *lookup;
    int dirfd;
    struct stat files[3];
    int present[3];
    bool (*stop)(void *);
    void *ctx;
};
static const char *const bip_snapshot_names[] = {
    "block_index_projection.db", "block_index_projection.db-wal",
    "block_index_projection.db-shm"
};
static_assert(EV_BLOCK_HEADER_MAX_SOLUTION <= sizeof(((struct disk_block_index *)0)->nSolution), "projection solution fits disk index");
static bool bip_snapshot_identity(struct bip_existing_snapshot *r, bool capture)
{
    for (size_t i = 0; i < 3; ++i) {
        struct stat s;
        int present = bip_existing_leaf(r->dirfd, bip_snapshot_names[i], &s);
        if (present < 0 || (i == 0 && present != 1)) return false;
        if (capture) { r->present[i] = present; if (present) r->files[i] = s; }
        else if (present != r->present[i] ||
                 (present && (s.st_dev != r->files[i].st_dev || s.st_ino != r->files[i].st_ino))) return false;
    }
    return !r->present[1] || r->present[2];
}
static bool bip_snapshot_begin(struct bip_existing_snapshot *r)
{
    if (r->dirfd < 0 || !bip_snapshot_identity(r, true)) return false;
    r->db = bip_existing_reader(r->dirfd);
    return r->db && bip_snapshot_identity(r, false) &&
        sqlite3_exec(r->db, "BEGIN; SELECT 1 FROM block_index LIMIT 1;", NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(r->db, "SELECT blob FROM block_index WHERE hash = ?", -1, &r->lookup, NULL) == SQLITE_OK;
}
static enum bip_snapshot_lookup bip_snapshot_read(struct bip_existing_snapshot *r,
    const uint8_t hash[32], struct disk_block_index *item)
{
    enum bip_snapshot_lookup result = BIP_SNAPSHOT_LOOKUP_ERROR;
    if (sqlite3_bind_blob(r->lookup, 1, hash, 32, SQLITE_TRANSIENT) == SQLITE_OK) {
        int rc = sqlite3_step(r->lookup); // raw-sql-ok:kernel-primitive
        if (rc == SQLITE_DONE) result = BIP_SNAPSHOT_ABSENT;
        else if (rc == SQLITE_ROW && bip_strict_column(r->lookup, hash, item) &&
                 sqlite3_step(r->lookup) == SQLITE_DONE) // raw-sql-ok:kernel-primitive
            result = BIP_SNAPSHOT_PRESENT;
    }
    int reset_rc = sqlite3_reset(r->lookup);
    int clear_rc = sqlite3_clear_bindings(r->lookup);
    if (reset_rc != SQLITE_OK || clear_rc != SQLITE_OK || !bip_snapshot_identity(r, false))
        return BIP_SNAPSHOT_LOOKUP_ERROR;
    return result;
}
#endif

enum bip_snapshot_result block_index_projection_snapshot_open(
    int dirfd, bool (*stop)(void *), void *ctx, bip_existing_snapshot_t **out)
{
    if (!out) return BIP_SNAPSHOT_ERROR;
    *out = NULL;
#if defined(_WIN32)
    (void)dirfd; (void)stop; (void)ctx;
    return BIP_SNAPSHOT_UNSUPPORTED;
#else
    if (dirfd < 0) return BIP_SNAPSHOT_ERROR;
    if (stop && stop(ctx)) return BIP_SNAPSHOT_STOPPED;
    struct bip_existing_snapshot *r = zcl_calloc(1, sizeof(*r), "bip snapshot");
    if (!r) return BIP_SNAPSHOT_ERROR;
    r->dirfd = fcntl(dirfd, F_DUPFD_CLOEXEC, 0);
    r->stop = stop; r->ctx = ctx;
    bool ok = bip_snapshot_begin(r);
    if (ok && stop && stop(ctx)) {
        if (!block_index_projection_snapshot_close(r)) return BIP_SNAPSHOT_ERROR;
        return BIP_SNAPSHOT_STOPPED;
    }
    if (!ok) { (void)block_index_projection_snapshot_close(r); return BIP_SNAPSHOT_ERROR; }
    *out = r;
    return BIP_SNAPSHOT_OK;
#endif
}

enum bip_snapshot_lookup block_index_projection_snapshot_lookup(
    bip_existing_snapshot_t *r, const uint8_t hash[32], struct disk_block_index *out)
{
#if defined(_WIN32)
    (void)r; (void)hash; (void)out;
    return BIP_SNAPSHOT_LOOKUP_ERROR;
#else
    if (!r || !hash || !out || !bip_snapshot_identity(r, false)) return BIP_SNAPSHOT_LOOKUP_ERROR;
    if (r->stop && r->stop(r->ctx)) return BIP_SNAPSHOT_LOOKUP_STOPPED;
    struct disk_block_index item;
    enum bip_snapshot_lookup result = bip_snapshot_read(r, hash, &item);
    if (result != BIP_SNAPSHOT_LOOKUP_ERROR && r->stop && r->stop(r->ctx)) return BIP_SNAPSHOT_LOOKUP_STOPPED;
    if (result == BIP_SNAPSHOT_PRESENT) *out = item;
    return result;
#endif
}

bool block_index_projection_snapshot_close(bip_existing_snapshot_t *r)
{
#if defined(_WIN32)
    (void)r; return false;
#else
    if (!r) return false;
    bool ok = r->dirfd >= 0 && bip_snapshot_identity(r, false);
    if (r->lookup && sqlite3_finalize(r->lookup) != SQLITE_OK) ok = false;
    if (r->db && sqlite3_exec(r->db, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK) ok = false;
    if (r->db && sqlite3_close(r->db) != SQLITE_OK) ok = false;
    if (r->dirfd >= 0 && !bip_snapshot_identity(r, false)) ok = false;
    if (r->dirfd >= 0 && close(r->dirfd) != 0) ok = false;
    free(r);
    return ok;
#endif
}

bool block_index_projection_read_window_existing(int dirfd,
    const uint8_t (*hashes)[32], size_t count, struct disk_block_index *out)
{
#if defined(_WIN32)
    (void)dirfd; (void)hashes; (void)count; (void)out;
    return false;
#else
    if (dirfd < 0 || !hashes || !out || count == 0 || count > 28) return false;
    sqlite3 *db = bip_existing_reader(dirfd);
    if (!db) return false;
    struct block_index_projection p = {0}; p.db = db;
    if (pthread_mutex_init(&p.mu, NULL) != 0) { sqlite3_close(db); return false; }
    bool begun = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK;
    bool ok = begun;
    for (size_t i = 0; ok && i < count; ++i)
        ok = block_index_projection_get_strict(&p, hashes[i], &out[i]);
    if (begun && sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK) ok = false;
    pthread_mutex_destroy(&p.mu);
    if (sqlite3_close(db) != SQLITE_OK) ok = false;
    return ok;
#endif
}

bool block_index_projection_get_by_height(block_index_projection_t *p,
                                          int height,
                                          struct disk_block_index *out)
{
    if (!p || !p->db || !out) return false;
    pthread_mutex_lock(&p->mu);
    sqlite3_stmt *stmt = NULL;
    bool found = false;
    if (sqlite3_prepare_v2(p->db,
            "SELECT blob FROM block_index WHERE height = ? "
            "ORDER BY hash ASC LIMIT 1",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)height);
        if (sqlite3_step(stmt) == SQLITE_ROW) {  // raw-sql-ok:kernel-primitive
            const void *blob = sqlite3_column_blob(stmt, 0);
            int blob_len = sqlite3_column_bytes(stmt, 0);
            if (blob && blob_len > 0 &&
                blob_to_disk_block_index((const uint8_t *)blob,
                                         (size_t)blob_len, out)) {
                found = true;
            }
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&p->mu);
    return found;
}

static int iterate_query(block_index_projection_t *p,
                         block_index_projection_cb cb, void *user,
                         const char *sql)
{
    if (!p || !p->db || !cb || !sql) return -1;
    pthread_mutex_lock(&p->mu);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(p->db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        pthread_mutex_unlock(&p->mu);
        return -1;
    }
    int result = 0;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:kernel-primitive
        const void *hashb = sqlite3_column_blob(stmt, 0);
        int hashlen = sqlite3_column_bytes(stmt, 0);
        const void *blob = sqlite3_column_blob(stmt, 1);
        int bloblen = sqlite3_column_bytes(stmt, 1);
        if (!hashb || hashlen != 32 || !blob || bloblen <= 0)
            continue;
        struct disk_block_index dbi;
        if (!blob_to_disk_block_index((const uint8_t *)blob,
                                       (size_t)bloblen, &dbi))
            continue;
        uint8_t hash32[32];
        memcpy(hash32, hashb, 32);
        if (!cb(hash32, &dbi, user))
            break;
    }
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW)
        result = -1;
    pthread_mutex_unlock(&p->mu);
    return result;
}

int block_index_projection_iterate(block_index_projection_t *p,
                                   block_index_projection_cb cb,
                                   void *user)
{
    return iterate_query(p, cb, user,
        "SELECT hash, blob FROM block_index "
        "ORDER BY height ASC, hash ASC");
}

int block_index_projection_iterate_storage_order(
    block_index_projection_t *p, block_index_projection_cb cb, void *user)
{
    return iterate_query(p, cb, user, "SELECT hash, blob FROM block_index");
}

/* Store one u32 field little-endian into the commitment absorb buffer. */
static void store_le32(uint8_t *q, uint32_t v)
{
    for (int i = 0; i < 4; i++) q[i] = (uint8_t)((v >> (i*8)) & 0xFF);
}

/* SHA3-256 over (height, hash) canonical order, absorbing for each
 * entry the same load-bearing fields the diff tool checks. */
int block_index_projection_commitment(block_index_projection_t *p,
                                      uint8_t out[32])
{
    if (!p || !p->db || !out) return -1;
    pthread_mutex_lock(&p->mu);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(p->db,
            "SELECT hash, height, n_status, n_file, n_data_pos, "
            "       n_undo_pos, n_time, n_bits "
            "FROM block_index "
            "ORDER BY height ASC, hash ASC",
            -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        pthread_mutex_unlock(&p->mu);
        return -1;
    }
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:kernel-primitive
        const void *hashb = sqlite3_column_blob(stmt, 0);
        int hashlen = sqlite3_column_bytes(stmt, 0);
        if (!hashb || hashlen != 32) continue;

        int32_t  height   = (int32_t)sqlite3_column_int64(stmt, 1);
        uint32_t n_status = (uint32_t)sqlite3_column_int64(stmt, 2);
        int32_t  n_file   = (int32_t)sqlite3_column_int64(stmt, 3);
        uint32_t ndatapos = (uint32_t)sqlite3_column_int64(stmt, 4);
        uint32_t nundopos = (uint32_t)sqlite3_column_int64(stmt, 5);
        uint32_t ntime    = (uint32_t)sqlite3_column_int64(stmt, 6);
        uint32_t nbits    = (uint32_t)sqlite3_column_int64(stmt, 7);

        uint8_t buf[32 + 4*7];
        memcpy(buf, hashb, 32);
        uint8_t *q = buf + 32;
        uint32_t h32 = (uint32_t)height;
        store_le32(q, h32);
        q += 4;
        store_le32(q, n_status);
        q += 4;
        uint32_t f32 = (uint32_t)n_file;
        store_le32(q, f32);
        q += 4;
        store_le32(q, ndatapos);
        q += 4;
        store_le32(q, nundopos);
        q += 4;
        store_le32(q, ntime);
        q += 4;
        store_le32(q, nbits);

        sha3_256_write(&h, buf, sizeof(buf));
    }
    sqlite3_finalize(stmt);
    sha3_256_finalize(&h, out);
    pthread_mutex_unlock(&p->mu);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

/* ── diagnostics ───────────────────────────────────────────────────── */

bool block_index_projection_dump_state_json(struct json_value *out,
                                            const char *key)
{
    (void)key;
    if (!out) return false;
    json_set_object(out);

    block_index_projection_t *p = block_index_projection_singleton();
    if (!p) {
        json_push_kv_bool(out, "open", false);
        json_push_kv_int (out, "last_consumed_offset", 0);
        json_push_kv_int (out, "entry_count", 0);
        json_push_kv_int (out, "events_consumed_total", 0);
        json_push_kv_int (out, "replace_collisions_total", 0);
        json_push_kv_int (out, "last_catch_up_ms", 0);
        /* Reserved `_health` key — see the non-NULL branch below for the
         * rationale; maps the same "open" signal. */
        diag_push_health(out, false, "block_index_projection not open");
        return true;
    }

    /* Snapshot counters under the lock. */
    pthread_mutex_lock(&p->mu);
    bool is_open                 = (p->db != NULL);
    uint64_t last_offset         = p->last_consumed_offset;
    uint64_t events_consumed     = p->events_consumed_total;
    uint64_t replace_collisions  = p->replace_collisions_total;
    int64_t  last_catch_up_ms    = p->last_catch_up_ms;
    char     path_snap[1024];
    snprintf(path_snap, sizeof(path_snap), "%s", p->path);
    pthread_mutex_unlock(&p->mu);

    /* count() takes the lock itself — call outside. */
    uint64_t cnt = block_index_projection_count(p);

    json_push_kv_bool(out, "open", is_open);
    json_push_kv_str (out, "path", path_snap);
    json_push_kv_int (out, "last_consumed_offset", (int64_t)last_offset);
    json_push_kv_int (out, "entry_count", (int64_t)cnt);
    json_push_kv_int (out, "events_consumed_total", (int64_t)events_consumed);
    json_push_kv_int (out, "replace_collisions_total", (int64_t)replace_collisions);
    json_push_kv_int (out, "last_catch_up_ms", last_catch_up_ms);
    json_push_kv_int (out, "opened_at", p->opened_at);

    /* Reserved `_health` key (see docs/work "Adding state introspection" +
     * engine/controllers/src/diagnostics_health_rollup.c): { ok, reason }.
     * Maps the already-computed is_open signal above — no new health
     * logic. */
    diag_push_health(out, is_open,
                     is_open ? "" : "block_index_projection not open");
    return true;
}

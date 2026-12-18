// one-result-type-ok:projection-guard - helpers share bound SQL and report
// outcomes to the service that owns the projection transaction.

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Shared coverage guards and branch checkpoints for the address and
 * transaction projection services. The caller owns the projection lock
 * and groups every rewind with the cursor update in one transaction. */

#include "services/index_fold_guard.h"

#include "jobs/reducer_frontier.h"          /* REDUCER_TRUSTED_BASE_HEIGHT_KEY */
#include "services/disk_monitor.h"
#include "primitives/block.h"
#include "storage/body_history.h"
#include "validation/chainstate.h"
#include <sqlite3.h>
#include <limits.h>
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "util/blocker.h"
#include "util/log_macros.h"
#include "support/log_throttle.h"
#include "platform/time_compat.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* Test-overridable free-space floor. <0 means "use the compiled default". */
static _Atomic int64_t g_min_free_override = -1;

void index_fold_set_min_free_for_test(int64_t bytes)
{
    atomic_store(&g_min_free_override, bytes);
}

static int64_t min_free_bytes(void)
{
    int64_t o = atomic_load(&g_min_free_override);
    return o >= 0 ? o : INDEX_FOLD_MIN_FREE_BYTES;
}

/* Build "<index_id>.<suffix>" into out (bounded). */
static void mk_blocker_id(char *out, size_t cap, const char *index_id,
                          const char *suffix)
{
    snprintf(out, cap, "%s.%s", index_id, suffix);
}

/* ── Keep-alive, not a horn ───────────────────────────────────────────
 * The seed floor is structural: every backfill tick re-observes it, so the
 * blocker's fire_count climbs without bound while nothing changes. Logging
 * every tick storms; logging nothing leaves a standing condition invisible.
 * log_throttle gives the established middle: emit
 * on first observation and on any CHANGE of (index, absent height, seed
 * floor), then one keep-alive per hour carrying the suppressed-repeat count.
 * The line therefore never reads as new, and the alarm is never silent.
 *
 * One throttle per index: the guard is shared by address_index, txindex and
 * op_return_index, and a single throttle would see the key flip every pass
 * and emit for all three every tick — worse than no throttle at all. The
 * slot is chosen by a hash of the index id and the KEY also carries that
 * hash, so a slot collision costs one extra emit, never a wrong claim. */
#define INDEX_FOLD_SEED_KEEPALIVE_SECS 3600
#define INDEX_FOLD_THROTTLE_SLOTS      4

static struct log_throttle g_seed_throttle[INDEX_FOLD_THROTTLE_SLOTS] = {
    LOG_THROTTLE_INIT, LOG_THROTTLE_INIT, LOG_THROTTLE_INIT, LOG_THROTTLE_INIT
};

static uint64_t fnv1a(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    for (; s && *s; s++) {
        h ^= (uint64_t)(unsigned char)*s;
        h *= 1099511628211ULL;
    }
    return h;
}

#define INDEX_FOLD_ABSENT_RETRY_US (60LL * 1000 * 1000)
#define INDEX_FOLD_ABSENT_SLOTS    16

struct absent_retry_slot {
    uint64_t id;
    int64_t height;
    int64_t retry_us;
    bool has_hash;
    uint8_t block_hash[32];
};

static pthread_mutex_t g_absent_mu = PTHREAD_MUTEX_INITIALIZER;
static struct absent_retry_slot g_absent_retry[INDEX_FOLD_ABSENT_SLOTS];

static struct absent_retry_slot *absent_retry_find_locked(uint64_t id,
                                                          bool create)
{
    struct absent_retry_slot *free_slot = NULL;
    for (size_t i = 0; i < INDEX_FOLD_ABSENT_SLOTS; i++) {
        if (g_absent_retry[i].id == id)
            return &g_absent_retry[i];
        if (!free_slot && g_absent_retry[i].id == 0)
            free_slot = &g_absent_retry[i];
    }
    return create ? free_slot : NULL;
}

static void absent_retry_clear(const char *index_id)
{
    uint64_t id = fnv1a(index_id);
    pthread_mutex_lock(&g_absent_mu);
    struct absent_retry_slot *s = absent_retry_find_locked(id, false);
    if (s)
        memset(s, 0, sizeof(*s));
    pthread_mutex_unlock(&g_absent_mu);
}

static void absent_retry_note(const char *index_id, int64_t height)
{
    if (strcmp(body_history_backfill_policy(), "off") != 0) {
        absent_retry_clear(index_id);
        return;
    }
    uint64_t id = fnv1a(index_id);
    int64_t until = platform_time_monotonic_us() + INDEX_FOLD_ABSENT_RETRY_US;
    pthread_mutex_lock(&g_absent_mu);
    struct absent_retry_slot *s = absent_retry_find_locked(id, true);
    if (s) {
        s->id = id;
        s->height = height;
        s->retry_us = until;
        s->has_hash = false;
        memset(s->block_hash, 0, sizeof(s->block_hash));
    }
    pthread_mutex_unlock(&g_absent_mu);
}

void index_fold_note_absent_body_hash(const char *index_id, int64_t height,
                                      const uint8_t block_hash[32])
{
    if (!index_id || !block_hash ||
        strcmp(body_history_backfill_policy(), "off") != 0)
        return;
    uint64_t id = fnv1a(index_id);
    pthread_mutex_lock(&g_absent_mu);
    struct absent_retry_slot *s = absent_retry_find_locked(id, false);
    if (s && s->height == height) {
        memcpy(s->block_hash, block_hash, 32);
        s->has_hash = true;
    }
    pthread_mutex_unlock(&g_absent_mu);
}

bool index_fold_body_retry_blocked(const char *index_id, int64_t height,
                                   const uint8_t block_hash[32])
{
    if (!index_id || strcmp(body_history_backfill_policy(), "off") != 0)
        return false;
    uint64_t id = fnv1a(index_id);
    int64_t now = platform_time_monotonic_us();
    bool blocked = false;
    pthread_mutex_lock(&g_absent_mu);
    struct absent_retry_slot *s = absent_retry_find_locked(id, false);
    if (s) {
        bool hash_ok = !s->has_hash ||
            (block_hash && memcmp(s->block_hash, block_hash, 32) == 0);
        if (s->height == height && hash_ok && now < s->retry_us)
            blocked = true;
        else
            memset(s, 0, sizeof(*s));
    }
    pthread_mutex_unlock(&g_absent_mu);
    return blocked;
}

bool index_fold_disk_ok(const char *index_id, const char *subsys,
                            const char *datadir)
{
    if (!index_id || !subsys || !datadir || !datadir[0])
        return true;                         /* nothing to measure — fail open */

    char id[BLOCKER_ID_MAX];
    /* blocker-id: *.disk_low */
    mk_blocker_id(id, sizeof(id), index_id, "disk_low");

    /* The running disk_monitor already owns the hard CRITICAL refuse; a backfill
     * must not add bytes while it is tripped. */
    bool critical = disk_monitor_is_critical();

    /* Conservative backfill-specific floor: a fresh statvfs of the datadir FS.
     * A statvfs error returns <0 and we fail OPEN (the monitor is the authority
     * on a genuinely full disk; we don't want a transient stat error to wedge
     * the catalog). */
    int64_t free_bytes = disk_monitor_free_bytes(datadir);
    int64_t floor = min_free_bytes();
    bool low = free_bytes >= 0 && free_bytes < floor;

    if (critical || low) {
        struct blocker_record r;
        char reason[BLOCKER_REASON_MAX];
        snprintf(reason, sizeof(reason),
                 "%.32s backfill held: free=%lld floor=%lld critical=%d "
                 "path=%.80s; free space or disable with -%.32s=0",
                 index_id, (long long)free_bytes, (long long)floor,
                 (int)critical, datadir, index_id);
        if (blocker_init(&r, id, subsys, BLOCKER_RESOURCE, reason))
            (void)blocker_set(&r);
        return false;
    }

    blocker_clear(id);                       /* healthy — no-op if never set */
    return true;
}

/* Ticks that yielded rather than block behind the reducer drive.
 * Non-zero is the yield WORKING, not a fault. */
static _Atomic uint64_t g_seed_floor_yields = 0;

uint64_t index_fold_seed_floor_yields(void)
{
    return atomic_load(&g_seed_floor_yields);
}

/* Read REDUCER_TRUSTED_BASE_HEIGHT_KEY (8-byte LE) from progress_meta.
 * Returns true on a clean read; *found=false when the key is absent (a
 * from-genesis datadir with no snapshot seed).
 *
 * LOCK-ORDER LAW — this MUST NOT take a blocking progress-store lock.
 * Callers run on the supervisor tick-runner thread, which dispatches every
 * child synchronously and stamps its heartbeat only BETWEEN rounds.
 * progress_meta_get_blob_exact() acquires progress_store_tx_lock(), a plain
 * blocking pthread mutex the reducer drive holds across a fold commit —
 * routinely 120-330 s at tip. Blocking here freezes the runner heartbeat for
 * that whole window, boot_sd_watchdog withholds the systemd keepalive, and
 * systemd SIGABRTs the node at the 120 s WatchdogSec limit.
 *
 * So: TRY, and yield the tick if the reducer owns the lock. The mutex is
 * recursive, so holding it here composes with the inner acquire. Yielding is
 * free — the caller leaves the blocker exactly as it found it and the next
 * tick is 2 s away. Same discipline as reducer_drive_watchdog.c:442
 * ("NEVER a blocking coins/progress lock"). Tested in
 * test_address_index.c. */
static bool read_seed_floor(sqlite3 *db, int64_t *floor_out, bool *found)
{
    *floor_out = -1;
    *found = false;
    if (!db)
        return false;
    if (!progress_store_tx_trylock()) {
        atomic_fetch_add(&g_seed_floor_yields, 1);
        return false;                        /* reducer owns it — leave as-is */
    }
    uint8_t blob[8] = {0};
    size_t n = 0;
    bool present = false;
    if (!progress_meta_get_blob_exact(db, REDUCER_TRUSTED_BASE_HEIGHT_KEY,
                                      blob, sizeof(blob), &n, &present)) {
        progress_store_tx_unlock();
        LOG_WARN("index_backfill",
                 "trusted_base_height read failed — leaving seed blocker as-is");
        return false;
    }
    progress_store_tx_unlock();              /* nothing below touches `db` */
    if (!present)
        return true;                         /* clean read, no seed floor */
    if (n != sizeof(blob)) {
        LOG_WARN("index_backfill",
                 "trusted_base blob malformed (len=%zu) — treating as no floor",
                 n);
        return true;
    }
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | blob[i];              /* little-endian */
    /* A floor at genesis is the from-genesis anchor tip_finalize declares on a
     * fresh datadir, not a snapshot seed: nothing lies below it. Reading it as
     * a seed told every fresh install that it "was seeded from a UTXO
     * snapshot" and parked two indexes on an operator decision at h=0. */
    if (v == 0)
        return true;
    *floor_out = (int64_t)v;
    *found = true;
    return true;
}

void index_fold_note_absent_body(const char *index_id, const char *subsys,
                                     sqlite3 *db, int64_t absent_height)
{
    if (!index_id || !subsys)
        return;
    absent_retry_note(index_id, absent_height);

    char id[BLOCKER_ID_MAX];
    /* blocker-id: *.below_snapshot_seed */
    mk_blocker_id(id, sizeof(id), index_id, "below_snapshot_seed");

    /* A4: the snapshot-seed floor (REDUCER_TRUSTED_BASE_HEIGHT_KEY) is a KERNEL
     * fact written by the reducer to consensus.db. Read it from the kernel
     * authority, NOT the projection fold handle `db` the caller passes
     * (progress.kv holds only address_index/txindex and has no progress_meta). */
    (void)db;
    int64_t seed_floor = -1;
    bool have_seed = false;
    if (!read_seed_floor(progress_store_db(), &seed_floor, &have_seed))
        return;                              /* DB read error — leave as-is */

    if (!have_seed || absent_height > seed_floor) {
        /* No snapshot seed, or the hole is ABOVE the seed floor: this is a
         * transient/genuine gap the service's own coverage_blocked flag already
         * surfaces. Not a structural below-seed floor. */
        blocker_clear(id);
        log_throttle_reset(
            &g_seed_throttle[fnv1a(index_id) % INDEX_FOLD_THROTTLE_SLOTS]);
        return;
    }

    /* absent_height <= seed_floor: bodies below the snapshot seed are
     * structurally absent; the forward-only fold can never cross the floor.
     * Name it so the operator sees a DEPENDENCY on the historical body backfill
     * rather than a silent spin. */
    struct blocker_record r;
    char reason[BLOCKER_REASON_MAX];
    snprintf(reason, sizeof(reason),
             "%.32s missing body at height %lld, seed floor=%lld; backfill "
             "pre-seed bodies or accept partial coverage (-%.32s=0); see "
             "operator_decision in dumpstate blocker",
             index_id, (long long)absent_height, (long long)seed_floor,
             index_id);
    /* No escape action and no retry budget, deliberately and explicitly: there
     * is nothing safe for the node to attempt. The hand-off is the remedy —
     * `*.below_snapshot_seed` is bound OWNER in blocker_remedy_bindings.def and
     * carries its decision text in blocker_operator_decisions.def, both of
     * which `dumpstate blocker` now renders per blocker. */
    if (blocker_init(&r, id, subsys, BLOCKER_DEPENDENCY, reason)) {
        r.escape_deadline_secs = 0;
        r.retry_budget = 0;
        (void)blocker_set(&r);
    }

    uint64_t idh = fnv1a(index_id);
    struct log_throttle *t = &g_seed_throttle[idh % INDEX_FOLD_THROTTLE_SLOTS];
    uint64_t key = idh ^ ((uint64_t)absent_height * 1099511628211ULL) ^
                   ((uint64_t)seed_floor << 1);
    uint64_t reps = 0;
    if (log_throttle_should_emit(t, key, platform_time_wall_unix(),
                                 INDEX_FOLD_SEED_KEEPALIVE_SECS, &reps)) {
        LOG_INFO("index_backfill",
                 "[%s] standing coverage floor: body absent at h=%lld, "
                 "seed_floor=%lld — awaiting an operator decision (backfill "
                 "pre-seed bodies, or accept partial coverage). %llu identical "
                 "observation(s) suppressed since the last line.",
                 index_id, (long long)absent_height, (long long)seed_floor,
                 (unsigned long long)reps);
    }
}

#ifdef ZCL_TESTING
static _Atomic uint64_t g_body_read_probes;
uint64_t index_fold_body_read_probes_for_test(void)
{
    return atomic_load(&g_body_read_probes);
}
void index_fold_absent_retry_reset_for_test(void)
{
    pthread_mutex_lock(&g_absent_mu);
    memset(g_absent_retry, 0, sizeof(g_absent_retry));
    pthread_mutex_unlock(&g_absent_mu);
    atomic_store(&g_body_read_probes, 0);
}
#endif

bool index_fold_read_body(struct block *blk, const struct block_index *bi,
                          int64_t h, const char *datadir)
{
#ifdef ZCL_TESTING
    atomic_fetch_add(&g_body_read_probes, 1);
#endif
    block_init(blk);                  /* callers pass an empty block */
    if (bi && read_block_from_disk_index_pread(blk, bi, datadir))
        return true;
    block_free(blk);
    block_init(blk);                  /* genesis folds zero rows */
    return bi && h == 0;
}

bool index_fold_snapshot_seed_floor(int64_t *floor_out)
{
    int64_t floor = -1;
    bool found = false;
    bool ok = read_seed_floor(progress_store_db(), &floor, &found);
    if (floor_out) *floor_out = (ok && found) ? floor : -1;
    return ok && found;
}

void index_fold_declare_partial_coverage(const char *index_id,
                                         const char *subsys,
                                         int64_t base_height,
                                         int64_t seed_floor)
{
    if (!index_id || !subsys)
        return;

    char id[BLOCKER_ID_MAX];
    /* blocker-id: *.partial_coverage */
    mk_blocker_id(id, sizeof(id), index_id, "partial_coverage");

    struct blocker_record r;
    char reason[BLOCKER_REASON_MAX];
    snprintf(reason, sizeof(reason),
             "%.32s partial coverage from height %lld, seed floor=%lld; "
             "pre-seed bodies are absent, the index is not stalled; see "
             "operator_decision in dumpstate blocker",
             index_id, (long long)base_height, (long long)seed_floor);
    /* No escape action and no retry budget, deliberately: the node cannot
     * conjure bodies it never downloaded, and fabricating rows for them would
     * be inventing data. The hand-off IS the remedy (OWNER-bound). */
    if (blocker_init(&r, id, subsys, BLOCKER_DEPENDENCY, reason)) {
        r.escape_deadline_secs = 0;
        r.retry_budget = 0;
        (void)blocker_set(&r);
    }

    /* The declaration supersedes the spin: one fact, one name. */
    index_fold_clear_seed_blocker(index_id);

    LOG_INFO("index_backfill",
             "[%s] declared partial coverage: base_height=%lld "
             "(snapshot seed floor %lld) — folding forward from the base; "
             "pre-seed history is out of range by declaration.",
             index_id, (long long)base_height, (long long)seed_floor);
}

void index_fold_clear_partial_coverage(const char *index_id)
{
    if (!index_id)
        return;
    char id[BLOCKER_ID_MAX];
    mk_blocker_id(id, sizeof(id), index_id, "partial_coverage");
    blocker_clear(id);
}

void index_fold_note_unreadable_body(const char *index_id, const char *subsys,
                                     int64_t height, uint64_t attempts)
{
    if (!index_id || !subsys)
        return;

    char id[BLOCKER_ID_MAX];
    /* blocker-id: *.body_unreadable */
    mk_blocker_id(id, sizeof(id), index_id, "body_unreadable");

    struct blocker_record r;
    char reason[BLOCKER_REASON_MAX];
    snprintf(reason, sizeof(reason),
             "%.32s body unreadable at height %lld after %llu attempts; "
             "repair its position, clear HAVE_DATA to refetch, or accept "
             "partial coverage; see operator_decision in dumpstate blocker",
             index_id, (long long)height, (unsigned long long)attempts);
    /* No escape action and no retry budget, deliberately: the node cannot
     * re-derive bytes that are not on disk, and the ONE thing it could try
     * (a hash-targeted rescan) belongs to the have_data_unreadable Condition,
     * not to a projection backfill. The hand-off IS the remedy (OWNER-bound). */
    if (blocker_init(&r, id, subsys, BLOCKER_DEPENDENCY, reason)) {
        r.escape_deadline_secs = 0;
        r.retry_budget = 0;
        (void)blocker_set(&r);
    }
}

void index_fold_clear_unreadable_body(const char *index_id)
{
    if (!index_id)
        return;
    char id[BLOCKER_ID_MAX];
    mk_blocker_id(id, sizeof(id), index_id, "body_unreadable");
    blocker_clear(id);
}

void index_fold_clear_seed_blocker(const char *index_id)
{
    if (!index_id)
        return;
    absent_retry_clear(index_id);
    char id[BLOCKER_ID_MAX];
    mk_blocker_id(id, sizeof(id), index_id, "below_snapshot_seed");
    blocker_clear(id);
    /* The condition ENDED — re-arm so a later recurrence emits at once with a
     * zeroed suppressed count instead of waiting out the keep-alive window. */
    log_throttle_reset(
        &g_seed_throttle[fnv1a(index_id) % INDEX_FOLD_THROTTLE_SLOTS]);
}

#define INDEX_FOLD_REWIND_DEPTH 128

static const char *fold_table(bool addresses)
{
    return addresses ? "address_index" : "txindex";
}

static sqlite3_stmt *fold_prepare(sqlite3 *db, const char *sql,
                                  bool addresses)
{
    char query[512];
    int n = snprintf(query, sizeof(query), sql, fold_table(addresses),
                     fold_table(addresses));
    if (n < 0 || (size_t)n >= sizeof(query))
        return NULL;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, query, -1, &st, NULL) != SQLITE_OK)
        LOG_WARN("index_fold", "prepare %s: %s", query, sqlite3_errmsg(db));
    return st;
}

static bool fold_write(sqlite3_stmt *st)
{
    if (!st)
        return false;
    int rc = sqlite3_step(st); // raw-sql-ok:progress-kv-kernel-store
    if (rc != SQLITE_DONE)
        LOG_WARN("index_fold", "%s: %s", sqlite3_sql(st),
                 sqlite3_errmsg(sqlite3_db_handle(st)));
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

static bool fold_write_height(sqlite3 *db, const char *sql, bool addresses,
                              int64_t height)
{
    sqlite3_stmt *st = fold_prepare(db, sql, addresses);
    if (st)
        sqlite3_bind_int64(st, 1, height);
    return fold_write(st);
}

bool index_fold_ckpt_writer_init(struct index_fold_ckpt_writer *w,
                                 sqlite3 *db, bool addresses)
{
    if (w)
        w->save = NULL;
    if (!w || !db) {
        LOG_WARN("index_fold", "ckpt_writer_init: NULL w/db");
        return false;
    }
    w->save = fold_prepare(db,
        "INSERT INTO %s_checkpoints(height,hash,digest) VALUES(?,?,?)",
        addresses);
    return w->save != NULL;
}

bool index_fold_ckpt_writer_save(struct index_fold_ckpt_writer *w,
                                 const struct block_index *bi,
                                 const uint8_t digest[32])
{
    if (!w || !w->save || !bi || !bi->phashBlock || !digest) {
        LOG_WARN("index_fold", "ckpt_writer_save: invalid argument");
        return false;
    }
    sqlite3_reset(w->save);
    sqlite3_bind_int(w->save, 1, bi->nHeight);
    sqlite3_bind_blob(w->save, 2, bi->phashBlock->data, 32, SQLITE_STATIC);
    sqlite3_bind_blob(w->save, 3, digest, 32, SQLITE_STATIC);
    int rc = sqlite3_step(w->save); // raw-sql-ok:progress-kv-kernel-store
    if (rc != SQLITE_DONE)
        LOG_WARN("index_fold", "%s: %s", sqlite3_sql(w->save),
                 sqlite3_errmsg(sqlite3_db_handle(w->save)));
    sqlite3_reset(w->save);
    return rc == SQLITE_DONE;
}

void index_fold_ckpt_writer_close(struct index_fold_ckpt_writer *w)
{
    if (!w)
        return;
    sqlite3_finalize(w->save);
    w->save = NULL;
}

void index_fold_collect_batch(struct block_index *tip, int64_t start_h,
                              int64_t end_h, struct block_index **out)
{
    if (!out || start_h > end_h)
        return;
    size_t count = (size_t)(end_h - start_h + 1);
    memset(out, 0, count * sizeof(*out));
    if (!tip || start_h < 0 || tip->nHeight < start_h)
        return;
    int64_t hi = (int64_t)tip->nHeight < end_h ? (int64_t)tip->nHeight : end_h;
    if (hi > INT_MAX)
        hi = INT_MAX;
    struct block_index *cur = block_index_get_ancestor(tip, (int)hi);
    for (int64_t h = hi; cur && h >= start_h; h--, cur = cur->pprev) {
        if (cur->nHeight != h)
            break;
        out[h - start_h] = cur;
    }
}

bool index_fold_save_block(sqlite3 *db, bool addresses,
                            const struct block_index *bi,
                            const uint8_t digest[32])
{
    struct index_fold_ckpt_writer w;
    bool ok = index_fold_ckpt_writer_init(&w, db, addresses) &&
              index_fold_ckpt_writer_save(&w, bi, digest);
    index_fold_ckpt_writer_close(&w);
    return ok;
}

bool index_fold_trim(sqlite3 *db, bool addresses, int64_t cursor)
{
    int64_t floor = cursor - INDEX_FOLD_REWIND_DEPTH;
    if (floor < 0)
        return true;
    return fold_write_height(db, "DELETE FROM %s_checkpoints WHERE height<?",
                             addresses, floor) &&
           (!addresses || fold_write_height(db,
               "DELETE FROM address_index_spend_undo WHERE height<=?",
               true, floor));
}

static int index_fold_limit(int64_t cursor, int64_t hstar, int batch)
{
    int64_t limit = hstar < INT_MAX ? hstar : INT_MAX;
    if (cursor >= -1 && cursor < limit && limit - cursor > batch)
        limit = cursor + batch;
    return (int)limit;
}

struct block_index *index_fold_tip(struct active_chain *chain, int64_t cursor,
                                   int64_t hstar, int batch)
{
    int height = index_fold_limit(cursor, hstar, batch);
    int64_t minimum = cursor < hstar ? cursor : hstar;
    if (cursor > INT_MAX)
        minimum = -1;
    int cached = active_chain_cached_height(chain);
    int at = cached < height ? cached : height;
    if (at < minimum)
        return NULL;
    /* One slot gives us a single immutable branch for the entire batch. */
    return active_chain_at(chain, at);
}

static bool fold_checkpoint_valid(sqlite3_stmt *st, int64_t height)
{
    return height >= 0 && height <= INT_MAX &&
           sqlite3_column_int64(st, 0) == height &&
           sqlite3_column_type(st, 1) == SQLITE_BLOB &&
           sqlite3_column_bytes(st, 1) == 32 &&
           sqlite3_column_type(st, 2) == SQLITE_BLOB &&
           sqlite3_column_bytes(st, 2) == 32;
}

static bool fold_checkpoint_matches(sqlite3_stmt *st, struct block_index *bi,
                                    int64_t height)
{
    return bi && bi->nHeight == height && bi->phashBlock &&
           memcmp(bi->phashBlock->data, sqlite3_column_blob(st, 1), 32) == 0;
}

/* Walk one immutable branch and the contiguous committed checkpoints. */
static enum index_fold_reorg fold_find_ancestor(
    sqlite3_stmt *st, struct block_index *tip, int64_t cursor,
    struct index_fold_anchor *anchor)
{
    if (!fold_checkpoint_valid(st, cursor) ||
        !sqlite3_column_int(st, 3))
        return INDEX_FOLD_RESET;
    if (!tip)
        return INDEX_FOLD_RETRY;
    struct block_index *bi = block_index_get_ancestor(
        tip, tip->nHeight < cursor ? tip->nHeight : (int)cursor);
    for (int64_t h = cursor; h >= 0 && cursor - h <= INDEX_FOLD_REWIND_DEPTH; h--) {
        if (!fold_checkpoint_valid(st, h))
            return INDEX_FOLD_RESET;
        if (fold_checkpoint_matches(st, bi, h)) {
            anchor->height = h;
            memcpy(anchor->digest, sqlite3_column_blob(st, 2), 32);
            return h == cursor ? INDEX_FOLD_CURRENT : INDEX_FOLD_REWIND;
        }
        if (bi && bi->nHeight == h)
            bi = bi->pprev;
        int rc = sqlite3_step(st); // raw-sql-ok:progress-kv-kernel-store
        if (rc != SQLITE_ROW)
            return rc == SQLITE_DONE ? INDEX_FOLD_RESET : INDEX_FOLD_RETRY;
    }
    return INDEX_FOLD_RESET;
}

/* Legacy projections recorded a digest but no cursor hash. Adopt their
 * finalized cursor as the earliest available rewind checkpoint. */
static enum index_fold_reorg fold_adopt_legacy(sqlite3 *db, bool addresses,
                                               struct block_index *tip,
                                               int64_t cursor)
{
    if (cursor > tip->nHeight)
        return INDEX_FOLD_RESET;

    sqlite3_stmt *st = fold_prepare(db,
        "SELECT d.v FROM %s_state AS d JOIN %s_state AS c ON c.k='cursor' "
        "WHERE d.k='digest' AND typeof(d.v)='blob' AND length(d.v)=32 "
        "AND typeof(c.v)='blob' AND length(c.v)=8", addresses);
    if (!st)
        return INDEX_FOLD_RETRY;
    uint8_t digest[32];
    int rc = sqlite3_step(st); // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW)
        memcpy(digest, sqlite3_column_blob(st, 0), sizeof(digest));
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW)
        return rc == SQLITE_DONE ? INDEX_FOLD_RESET : INDEX_FOLD_RETRY;

    struct block_index *bi = block_index_get_ancestor(tip, (int)cursor);
    if (!bi || bi->nHeight != cursor || !bi->phashBlock)
        return INDEX_FOLD_RETRY;
    return index_fold_save_block(db, addresses, bi, digest)
        ? INDEX_FOLD_CURRENT : INDEX_FOLD_RETRY;
}

static enum index_fold_reorg fold_without_checkpoints(sqlite3 *db,
                                                      bool addresses)
{
    /* A metadata wipe must not leave old rows active during genesis replay.
     * Address census may carry imported rows below genesis. */
    const char *sql = addresses
        ? "SELECT 1 FROM %s WHERE height>=0 UNION ALL SELECT 1 FROM %s_state "
          "WHERE k IN ('cursor','digest') LIMIT 1"
        : "SELECT 1 FROM %s UNION ALL SELECT 1 FROM %s_state "
          "WHERE k IN ('cursor','digest') LIMIT 1";
    sqlite3_stmt *st = fold_prepare(db, sql, addresses);
    if (!st)
        return INDEX_FOLD_RETRY;
    int rc = sqlite3_step(st); // raw-sql-ok:progress-kv-kernel-store
    sqlite3_finalize(st);
    if (rc == SQLITE_ROW)
        return INDEX_FOLD_RESET;
    return rc == SQLITE_DONE ? INDEX_FOLD_CURRENT : INDEX_FOLD_RETRY;
}

enum index_fold_reorg index_fold_check(sqlite3 *db, bool addresses,
                                      struct block_index *tip, int64_t cursor,
                                      struct index_fold_anchor *anchor)
{
    sqlite3_stmt *st = fold_prepare(db,
        "SELECT height,hash,digest,digest=(SELECT v FROM %s_state "
        "WHERE k='digest') FROM %s_checkpoints ORDER BY height DESC",
        addresses);
    if (!st)
        return INDEX_FOLD_RETRY;
    int rc = sqlite3_step(st); // raw-sql-ok:progress-kv-kernel-store
    enum index_fold_reorg result = INDEX_FOLD_RETRY;
    if (rc == SQLITE_ROW)
        result = fold_find_ancestor(st, tip, cursor, anchor);
    sqlite3_finalize(st);
    if (rc == SQLITE_DONE && tip)
        return cursor >= 0 ? fold_adopt_legacy(db, addresses, tip, cursor)
                           : fold_without_checkpoints(db, addresses);
    return result;
}

/* Restore overwritten spend markers as well as first spends. At most one
 * disconnected overwrite per outpoint can have an old height <= the fork. */
static bool fold_restore_spends(sqlite3 *db, int64_t height)
{
    return fold_write_height(db,
        "UPDATE address_index SET spent_height=NULL,spent_by_txid=NULL "
        "WHERE spent_height>?", true, height) &&
        fold_write_height(db,
        "UPDATE address_index AS a SET spent_height=u.old_height,"
        "spent_by_txid=u.old_txid FROM address_index_spend_undo AS u "
        "WHERE u.height>?1 AND u.old_height<=?1 AND "
        "(a.scripthash,a.txid,a.vout)=(u.scripthash,u.txid,u.vout)",
        true, height) &&
        fold_write_height(db, "DELETE FROM address_index_spend_undo "
                          "WHERE height>?", true, height);
}

bool index_fold_delete_tail(sqlite3 *db, bool addresses, int64_t cursor,
                            int64_t height, int64_t *removed)
{
    if (!fold_write_height(db, "DELETE FROM %s WHERE height>?", addresses,
                           cursor) ||
        !fold_write_height(db, "DELETE FROM %s WHERE height>?", addresses,
                           height))
        return false;
    *removed = sqlite3_changes(db);
    return (!addresses || fold_restore_spends(db, height)) &&
           fold_write_height(db, "DELETE FROM %s_checkpoints WHERE height>?",
                             addresses, height);
}

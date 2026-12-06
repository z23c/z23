/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_storage_memory_profile — the steady (tip-following) SQLite memory
 * profile on the consensus.db and projection connections.  On temp-dir
 * fixture stores: PRAGMA mmap_size / cache_size read back the folding values
 * at open, the steady 64 MiB mmap / 32 MiB per-connection cache caps after
 * the switch (64 MiB combined), the folding values again after switching back,
 * and a write/read round trip returns the
 * same rows in every profile (PRAGMA-only: no byte read or written changes). */

#include "test/test_core.h"

#include "storage/memory_profile.h"
#include "storage/progress_store.h"
#include "storage/projection_store.h"
#include "util/hw_profile.h"
#include "platform/clock.h"
#include "supervisors/staged_sync_supervisor.h"
#include "models/database.h"
#include "models/database_internal.h"

#include <sqlite3.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MP_CHECK(name, expr) do {                                      \
    if (expr) { printf("  memory_profile: %s... OK\n", (name)); }       \
    else { printf("  memory_profile: %s... FAIL\n", (name)); failures++; } \
} while (0)

/* progress_store.c's pure per-RAM-class folding selector (non-static so the
 * harness can recompute the applied sizing per class; prototypes live here,
 * like test.c's inline externs). */
extern void progress_store_folding_cache_clamps(enum hw_profile_ram_class cls,
                                                int64_t *floor_kib,
                                                int64_t *ceil_kib);
extern void progress_store_folding_mmap_clamps(enum hw_profile_ram_class cls,
                                               int64_t *floor_bytes,
                                               int64_t *ceil_bytes);

static int64_t mp_pragma(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    int64_t v = INT64_MIN;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return v;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

/* Fresh value per profile so a stale read cannot satisfy the check. */
static bool mp_roundtrip(sqlite3 *pdb, sqlite3 *jdb, int gen)
{
    char key[32], val[32], got[32];
    snprintf(key, sizeof(key), "mp_key_%d", gen);
    snprintf(val, sizeof(val), "mp_val_%d", gen);
    size_t len = 0;
    bool found = false;
    if (!progress_meta_set(pdb, key, val, strlen(val))) return false;
    if (!progress_meta_get(pdb, key, got, sizeof(got), &len, &found) ||
        !found || len != strlen(val) || memcmp(got, val, len) != 0)
        return false;
    projection_store_tx_lock();
    char sql[128];
    snprintf(sql, sizeof(sql), "INSERT INTO mp_rt(g) VALUES(%d)", gen);
    bool ok = sqlite3_exec(jdb, sql, NULL, NULL, NULL) == SQLITE_OK;
    snprintf(sql, sizeof(sql), "SELECT count(*) FROM mp_rt WHERE g=%d", gen);
    ok = ok && mp_pragma(jdb, sql) == 1;
    ok = ok && mp_pragma(jdb, "SELECT count(*) FROM mp_rt") == gen + 1;
    projection_store_tx_unlock();
    return ok;
}

static int mp_check_cache(sqlite3 *pdb, sqlite3 *jdb)
{
    int failures = 0;
    int p_used = -1, j_used = -1, high = 0;
    progress_store_tx_lock();
    int p_rc = sqlite3_db_status(pdb, SQLITE_DBSTATUS_CACHE_USED, &p_used, &high, 0);
    progress_store_tx_unlock();
    projection_store_tx_lock();
    int j_rc = sqlite3_db_status(jdb, SQLITE_DBSTATUS_CACHE_USED, &j_used, &high, 0);
    projection_store_tx_unlock();
    struct storage_cache_usage usage;
    MP_CHECK("cache snapshots accept valid output", storage_memory_profile_read_cache(&usage));
    MP_CHECK("actual progress cache equals SQLite measurement", p_rc == SQLITE_OK && p_used > 0 &&
             usage.progress.state == STORAGE_CACHE_READY && usage.progress.bytes == p_used);
    MP_CHECK("actual projection cache equals SQLite measurement", j_rc == SQLITE_OK && j_used > 0 &&
             usage.projection.state == STORAGE_CACHE_READY && usage.projection.bytes == j_used);
    storage_memory_profile_test_reset();
    storage_memory_profile_log_cache();
    struct storage_cache_snapshot published = {0};
    MP_CHECK("actual post-trim logger publishes its samples", storage_memory_profile_cached(&published) == STORAGE_CACHE_SNAPSHOT_READY &&
        published.usage.progress.state == STORAGE_CACHE_READY && published.usage.progress.bytes == p_used &&
        published.usage.projection.state == STORAGE_CACHE_READY && published.usage.projection.bytes == j_used &&
        published.started_unix > 0 && published.finished_unix >= published.started_unix);
    MP_CHECK("invalid output is an error", !storage_memory_profile_read_cache(NULL));
    return failures;
}

/* Keep the fixture below the steady cap: lowering cache_size must not be
 * enough to satisfy this test. Writes populate pages even with mmap enabled. */
static int mp_warm_cache(sqlite3 *db)
{
    const char *sql = "CREATE TABLE mp_pages(payload BLOB);"
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<256) "
        "INSERT INTO mp_pages SELECT zeroblob(4096) FROM n;";
    if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) return -1;
    int used = -1, high = 0;
    if (sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_USED, &used, &high, 0) != SQLITE_OK)
        return -1;
    return used;
}

static int mp_check_release(sqlite3 *pdb, sqlite3 *jdb)
{
    int failures = 0;
    progress_store_tx_lock();
    int p_before = mp_warm_cache(pdb);
    progress_store_tx_unlock();
    projection_store_tx_lock();
    int j_before = mp_warm_cache(jdb);
    projection_store_tx_unlock();
    MP_CHECK("progress folding cache populated", p_before > 1024 * 1024);
    MP_CHECK("projection folding cache populated", j_before > 1024 * 1024);
    MP_CHECK("switch to steady", storage_memory_profile_set(true));
    struct storage_cache_usage usage;
    MP_CHECK("post-transition cache snapshot", storage_memory_profile_read_cache(&usage));
    MP_CHECK("steady releases progress cached pages", usage.progress.state == STORAGE_CACHE_READY &&
        usage.progress.bytes < p_before);
    MP_CHECK("steady releases projection cached pages", usage.projection.state == STORAGE_CACHE_READY &&
        usage.projection.bytes < j_before);
    MP_CHECK("progress fixture survives release", mp_pragma(pdb,
        "SELECT count(*) FROM mp_pages WHERE length(payload)=4096") == 256);
    MP_CHECK("projection fixture survives release", mp_pragma(jdb,
        "SELECT count(*) FROM mp_pages WHERE length(payload)=4096") == 256);
    return failures;
}

struct mp_lock_sync { pthread_mutex_t mutex; pthread_cond_t cond; bool held, release; };
static void *mp_hold_db_locks(void *context)
{
    struct mp_lock_sync *s = context;
    progress_store_tx_lock(); projection_store_tx_lock();
    pthread_mutex_lock(&s->mutex); s->held = true; pthread_cond_signal(&s->cond);
    while (!s->release) pthread_cond_wait(&s->cond, &s->mutex);
    pthread_mutex_unlock(&s->mutex);
    projection_store_tx_unlock(); progress_store_tx_unlock();
    return NULL;
}
static bool mp_read_while_db_locks_held(struct storage_cache_snapshot *got)
{
    struct mp_lock_sync s = {.mutex = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};
    pthread_t thread;
    if (pthread_create(&thread, NULL, mp_hold_db_locks, &s) != 0) return false;
    pthread_mutex_lock(&s.mutex);
    while (!s.held) pthread_cond_wait(&s.cond, &s.mutex);
    pthread_mutex_unlock(&s.mutex);
    enum storage_cache_snapshot_status status = storage_memory_profile_cached(got);
    pthread_mutex_lock(&s.mutex); s.release = true; pthread_cond_signal(&s.cond); pthread_mutex_unlock(&s.mutex);
    bool joined = pthread_join(thread, NULL) == 0;
    pthread_cond_destroy(&s.cond); pthread_mutex_destroy(&s.mutex);
    return joined && status == STORAGE_CACHE_SNAPSHOT_READY;
}
static int mp_check_publication(void)
{
    int failures = 0;
    struct storage_cache_snapshot value = {.usage = {{STORAGE_CACHE_READY, 123}, {STORAGE_CACHE_ERROR, 0}},
        .started_unix = 100, .finished_unix = 102};
    struct storage_cache_snapshot got = {0};
    storage_memory_profile_test_reset();
    MP_CHECK("never sampled is unavailable", storage_memory_profile_cached(&got) == STORAGE_CACHE_SNAPSHOT_UNAVAILABLE);
    MP_CHECK("sample published", storage_memory_profile_test_publish(&value));
    /* A distinct thread owns both locks until the try-only reader returns. */
    MP_CHECK("cached read does not take DB locks", mp_read_while_db_locks_held(&got) &&
        got.usage.progress.bytes == 123 && got.usage.projection.state == STORAGE_CACHE_ERROR &&
        got.started_unix == 100 && got.finished_unix == 102);
    MP_CHECK("hold snapshot guard", storage_memory_profile_test_guard(true));
    MP_CHECK("contended read is busy", storage_memory_profile_cached(&got) == STORAGE_CACHE_SNAPSHOT_BUSY);
    value.usage.progress.bytes = 999;
    MP_CHECK("contended publisher does not overwrite", !storage_memory_profile_test_publish(&value));
    MP_CHECK("release snapshot guard", storage_memory_profile_test_guard(false));
    MP_CHECK("previous sample and timestamp retained", storage_memory_profile_cached(&got) == STORAGE_CACHE_SNAPSHOT_READY &&
        got.usage.progress.bytes == 123 && got.started_unix == 100);
    storage_memory_profile_test_reset();
    return failures;
}

static int64_t mp_retry_now;
static int mp_retry_calls;
static bool mp_retry_ok, mp_retry_last;

static int64_t mp_retry_clock(void *ctx)
{
    return *(int64_t *)ctx;
}

static bool mp_retry_set(bool steady)
{
    mp_retry_calls++;
    mp_retry_last = steady;
    return mp_retry_ok;
}

static void mp_retry_begin(void)
{
    static const clock_iface_t clock = {
        .now_monotonic_ns = mp_retry_clock, .self = &mp_retry_now
    };
    mp_retry_now = INT64_C(1000000000);
    mp_retry_calls = 0;
    mp_retry_ok = false;
    staged_sync_supervisor_test_memory_profile_reset();
    clock_set_default(&clock);
}

static int mp_check_retry_deadline(void)
{
    int failures = 0;
    mp_retry_begin();
    MP_CHECK("failed steady attempt does not latch",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == -1 &&
        mp_retry_calls == 1 && mp_retry_last);
    MP_CHECK("next tick does not retry",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == -1 &&
        mp_retry_calls == 1);
    mp_retry_ok = true;
    mp_retry_now += INT64_C(59999999999);
    MP_CHECK("no retry just before 60 seconds",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == -1 &&
        mp_retry_calls == 1);
    mp_retry_now++;
    MP_CHECK("retry at 60 seconds latches success",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == 1 &&
        mp_retry_calls == 2 && mp_retry_last);
    mp_retry_now += INT64_C(60000000000);
    MP_CHECK("successful profile stays a no-op",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == 1 &&
        mp_retry_calls == 2);
    clock_reset_default();
    staged_sync_supervisor_test_memory_profile_reset();
    return failures;
}

static int mp_check_retry_transition(void)
{
    int failures = 0;
    mp_retry_begin();
    MP_CHECK("steady failure starts backoff",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == -1);
    mp_retry_ok = true;
    MP_CHECK("folding request bypasses steady backoff immediately",
        staged_sync_supervisor_test_memory_profile(0, mp_retry_set) == 0 &&
        mp_retry_calls == 2 && !mp_retry_last);
    mp_retry_ok = false;
    MP_CHECK("failed return to steady invalidates possibly partial profile",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == -1 &&
        mp_retry_calls == 3);
    mp_retry_ok = true;
    MP_CHECK("return to folding reapplies after partial failure immediately",
        staged_sync_supervisor_test_memory_profile(0, mp_retry_set) == 0 &&
        mp_retry_calls == 4 && !mp_retry_last);
    MP_CHECK("new steady transition bypasses the older steady deadline",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == 1 &&
        mp_retry_calls == 5 && mp_retry_last);
    MP_CHECK("next successful steady tick is a no-op",
        staged_sync_supervisor_test_memory_profile(1, mp_retry_set) == 1 &&
        mp_retry_calls == 5);
    clock_reset_default();
    staged_sync_supervisor_test_memory_profile_reset();
    return failures;
}

static int mp_node_switches(struct node_db *ndb)
{
    int failures = 0;
    int64_t folding = mp_pragma(ndb->db, "PRAGMA cache_size");
    int64_t schema = mp_pragma(ndb->db, "PRAGMA schema_version");
    MP_CHECK("node folding budget", folding == -node_db_budget_cache_kib());
    MP_CHECK("node steady switch", storage_memory_profile_set(true));
    MP_CHECK("node steady cache", mp_pragma(ndb->db, "PRAGMA cache_size") ==
        -storage_memory_profile_steady_cache_kib(-folding));
    MP_CHECK("node mutable mmap stays disabled", mp_pragma(ndb->db, "PRAGMA mmap_size") == 0);
    MP_CHECK("node schema unchanged", mp_pragma(ndb->db, "PRAGMA schema_version") == schema);
    MP_CHECK("node folding switch", storage_memory_profile_set(false));
    MP_CHECK("node folding restored", mp_pragma(ndb->db, "PRAGMA cache_size") == folding);
    return failures;
}

static int mp_node_turbo(struct node_db *ndb)
{
    int failures = 0;
    MP_CHECK("node enters turbo", node_db_ibd_turbo_mode(ndb));
    int64_t cache = mp_pragma(ndb->db, "PRAGMA cache_size");
    int64_t sync = mp_pragma(ndb->db, "PRAGMA synchronous");
    int64_t wal = mp_pragma(ndb->db, "PRAGMA wal_autocheckpoint");
    MP_CHECK("node turbo budget", cache == -node_db_turbo_cache_kib());
    MP_CHECK("node steady requested during turbo", storage_memory_profile_set(true));
    MP_CHECK("node turbo PRAGMAs untouched", mp_pragma(ndb->db, "PRAGMA cache_size") == cache &&
        mp_pragma(ndb->db, "PRAGMA synchronous") == sync &&
        mp_pragma(ndb->db, "PRAGMA wal_autocheckpoint") == wal);
    MP_CHECK("node returns to normal", node_db_normal_mode(ndb));
    MP_CHECK("node normal honors pending steady", mp_pragma(ndb->db, "PRAGMA cache_size") ==
        -storage_memory_profile_steady_cache_kib(node_db_budget_cache_kib()));
    MP_CHECK("node normal mmap still disabled", mp_pragma(ndb->db, "PRAGMA mmap_size") == 0);
    return failures;
}

struct mp_node_toggle_sync { atomic_bool stop; atomic_int iterations; };
static void *mp_node_toggle(void *context)
{
    struct mp_node_toggle_sync *sync = context;
    do {
        storage_memory_profile_set(true);
        storage_memory_profile_set(false);
        atomic_fetch_add(&sync->iterations, 1);
    } while (!atomic_load(&sync->stop));
    /* Always exercise the registry after the main thread closed the handle. */
    storage_memory_profile_set(true);
    return NULL;
}

static int mp_node_checked_close(struct node_db *ndb)
{
    int failures = 0;
    node_db_test_fail_next_checked_close();
    MP_CHECK("node checked close refusal retains handle", !node_db_close_checked(ndb) && ndb->open);
    MP_CHECK("node retained handle still registered", storage_memory_profile_set(false));
    MP_CHECK("node retained handle folding restored", mp_pragma(ndb->db, "PRAGMA cache_size") ==
        -node_db_budget_cache_kib());
    return failures;
}

static int mp_node_lifecycle(const char *path, struct node_db *ndb)
{
    int failures = 0;
    node_db_close(ndb);
    MP_CHECK("node closed profile safe", storage_memory_profile_set(true));
    MP_CHECK("node reopen inherits steady", node_db_open(ndb, path));
    if (!ndb->open) return failures;
    MP_CHECK("node reopened cache capped", mp_pragma(ndb->db, "PRAGMA cache_size") ==
        -storage_memory_profile_steady_cache_kib(node_db_budget_cache_kib()));
    failures += mp_node_checked_close(ndb);
    struct mp_node_toggle_sync sync = {0};
    pthread_t thread;
    int rc = pthread_create(&thread, NULL, mp_node_toggle, &sync);
    MP_CHECK("node concurrent profile thread", rc == 0);
    if (rc == 0) while (atomic_load(&sync.iterations) < 2) sched_yield();
    node_db_close(ndb);
    atomic_store(&sync.stop, true);
    if (rc == 0) pthread_join(thread, NULL);
    MP_CHECK("node close unregisters before stack reuse", storage_memory_profile_set(false));
    return failures;
}

static int mp_check_node(void)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "storage_memory_profile", "node");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    struct node_db ndb;
    MP_CHECK("node fixture opens", node_db_open(&ndb, path));
    if (ndb.open) {
        failures += mp_node_switches(&ndb);
        failures += mp_node_turbo(&ndb);
        failures += mp_node_lifecycle(path, &ndb);
    }
    storage_memory_profile_set(false);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* Pure tiny-RAM sizing: known RAM <= 4 GiB drops the steady mmap window and
 * halves the steady cache; unknown and larger hosts keep the old caps. */
static int mp_check_tiny(void)
{
    int failures = 0;
    const int64_t gib = 1024LL * 1024 * 1024;
    const int64_t big_mmap = 512LL * 1024 * 1024;
    const int64_t big_cache = 256LL * 1024;
    MP_CHECK("2 GiB steady mmap is off",
             storage_memory_profile_steady_mmap_for_ram(big_mmap, 2 * gib) == 0);
    MP_CHECK("4 GiB steady mmap is off",
             storage_memory_profile_steady_mmap_for_ram(big_mmap, 4 * gib) == 0);
    MP_CHECK("8 GiB steady mmap keeps 64 MiB",
             storage_memory_profile_steady_mmap_for_ram(big_mmap, 8 * gib) ==
             STORAGE_STEADY_MMAP_BYTES);
    MP_CHECK("unknown RAM keeps 64 MiB mmap",
             storage_memory_profile_steady_mmap_for_ram(big_mmap, 0) ==
             STORAGE_STEADY_MMAP_BYTES);
    MP_CHECK("2 GiB steady cache is 16 MiB",
             storage_memory_profile_steady_cache_kib_for_ram(big_cache, 2 * gib) ==
             STORAGE_TINY_STEADY_CACHE_KIB);
    MP_CHECK("tiny cache never exceeds folding value",
             storage_memory_profile_steady_cache_kib_for_ram(1024, 2 * gib) == 1024);
    MP_CHECK("8 GiB steady cache keeps 32 MiB",
             storage_memory_profile_steady_cache_kib_for_ram(big_cache, 8 * gib) ==
             STORAGE_STEADY_CACHE_KIB);
    MP_CHECK("unknown RAM keeps 32 MiB cache",
             storage_memory_profile_steady_cache_kib_for_ram(big_cache, -1) ==
             STORAGE_STEADY_CACHE_KIB);
    return failures;
}

int test_storage_memory_profile(void);
int test_storage_memory_profile(void)
{
    printf("\n=== storage memory profile tests ===\n");
    int failures = 0;
    failures += mp_check_retry_deadline();
    failures += mp_check_retry_transition();
    failures += mp_check_node();
    failures += mp_check_publication();
    failures += mp_check_tiny();
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "storage_memory_profile", "main");

    MP_CHECK("stores open", progress_store_open(dir) &&
                            projection_store_open(dir));
    sqlite3 *pdb = progress_store_db();
    sqlite3 *jdb = projection_store_db();
    if (!pdb || !jdb) {
        MP_CHECK("handles present", false);
        return failures;
    }
    projection_store_tx_lock();
    MP_CHECK("fixture table", sqlite3_exec(jdb,
             "CREATE TABLE IF NOT EXISTS mp_rt(g INTEGER)", NULL, NULL,
             NULL) == SQLITE_OK);
    projection_store_tx_unlock();

    int64_t p_mmap0 = mp_pragma(pdb, "PRAGMA mmap_size");
    int64_t p_cache0 = mp_pragma(pdb, "PRAGMA cache_size");
    int64_t j_mmap0 = mp_pragma(jdb, "PRAGMA mmap_size");
    int64_t j_cache0 = mp_pragma(jdb, "PRAGMA cache_size");
    MP_CHECK("open is folding-sized (kernel mmap > steady cap)",
             p_mmap0 > STORAGE_STEADY_MMAP_BYTES && p_cache0 < 0);
    MP_CHECK("open is folding-sized (projection 256 MiB / 64 MiB)",
             j_mmap0 == 256LL * 1024 * 1024 &&
             j_cache0 == -(64LL * 1024));
    /* Wiring pin: the open's folding sizing must equal this host's class
     * selector pair run through the unchanged hw_profile clamps — so the
     * per-class table is what the store actually applies, not just what the
     * selector returns. The projection pair pinned above is deliberately
     * flat: the projection store sizes from its own BIP constants, not the
     * folding class table. */
    hw_profile_init(NULL);
    const int64_t ram = hw_profile_ram_bytes();
    const enum hw_profile_ram_class host_class = hw_profile_ram_class_of(ram);
    int64_t host_cache_floor, host_cache_ceil, host_mmap_floor, host_mmap_ceil;
    progress_store_folding_cache_clamps(host_class, &host_cache_floor,
                                        &host_cache_ceil);
    progress_store_folding_mmap_clamps(host_class, &host_mmap_floor,
                                       &host_mmap_ceil);
    MP_CHECK("open readback equals this host's class-selected clamps",
             p_cache0 == -hw_profile_sqlite_cache_kib(ram, host_cache_floor,
                                                      host_cache_ceil) &&
             p_mmap0 == hw_profile_sqlite_mmap_bytes(ram, host_mmap_floor,
                                                     host_mmap_ceil));
    MP_CHECK("starts folding", !storage_memory_profile_is_steady());
    MP_CHECK("round trip at open", mp_roundtrip(pdb, jdb, 0));

    failures += mp_check_cache(pdb, jdb);

    failures += mp_check_release(pdb, jdb);
    MP_CHECK("is steady", storage_memory_profile_is_steady());
    MP_CHECK("kernel steady mmap == 64 MiB",
             mp_pragma(pdb, "PRAGMA mmap_size") == storage_memory_profile_steady_mmap(2 * STORAGE_STEADY_MMAP_BYTES));
    MP_CHECK("kernel steady cache == min(open, 32 MiB)",
             mp_pragma(pdb, "PRAGMA cache_size") ==
             -storage_memory_profile_steady_cache_kib(-p_cache0));
    MP_CHECK("kernel steady cache <= 32 MiB",
             -mp_pragma(pdb, "PRAGMA cache_size") <= 32LL * 1024);
    MP_CHECK("projection steady mmap == 64 MiB",
             mp_pragma(jdb, "PRAGMA mmap_size") == storage_memory_profile_steady_mmap(2 * STORAGE_STEADY_MMAP_BYTES));
    MP_CHECK("projection steady cache == min(open, 32 MiB)",
             mp_pragma(jdb, "PRAGMA cache_size") ==
             -storage_memory_profile_steady_cache_kib(-j_cache0));
    MP_CHECK("combined steady cache budget is 64 MiB",
             -mp_pragma(pdb, "PRAGMA cache_size") -
             mp_pragma(jdb, "PRAGMA cache_size") == 2 * storage_memory_profile_steady_cache_kib(2 * STORAGE_STEADY_CACHE_KIB));
    MP_CHECK("round trip steady", mp_roundtrip(pdb, jdb, 1));
    MP_CHECK("steady release succeeds on every open handle", storage_memory_profile_release());
    MP_CHECK("steady release keeps the steady cap",
             -mp_pragma(pdb, "PRAGMA cache_size") <= STORAGE_STEADY_CACHE_KIB);

    MP_CHECK("switch back to folding", storage_memory_profile_set(false));
    MP_CHECK("is folding", !storage_memory_profile_is_steady());
    MP_CHECK("release is refused while folding", !storage_memory_profile_release());
    MP_CHECK("kernel folding restored",
             mp_pragma(pdb, "PRAGMA mmap_size") == p_mmap0 &&
             mp_pragma(pdb, "PRAGMA cache_size") == p_cache0);
    MP_CHECK("projection folding restored",
             mp_pragma(jdb, "PRAGMA mmap_size") == j_mmap0 &&
             mp_pragma(jdb, "PRAGMA cache_size") == j_cache0);
    MP_CHECK("round trip folding again", mp_roundtrip(pdb, jdb, 2));

    projection_store_close();
    struct storage_cache_usage usage;
    storage_memory_profile_read_cache(&usage);
    MP_CHECK("one closed store does not hide the open store", usage.progress.state == STORAGE_CACHE_READY &&
             usage.projection.state == STORAGE_CACHE_CLOSED);
    progress_store_close();
    storage_memory_profile_read_cache(&usage);
    MP_CHECK("closed stores are distinct from zero cache", usage.progress.state == STORAGE_CACHE_CLOSED &&
             usage.projection.state == STORAGE_CACHE_CLOSED);
    MP_CHECK("set with stores closed is a no-op success",
             storage_memory_profile_set(true));
    storage_memory_profile_set(false);
    test_cleanup_tmpdir(dir);
    return failures;
}

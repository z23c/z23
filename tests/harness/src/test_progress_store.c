/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for the progress_store singleton (engine/modules/storage/src/progress_store.c).
 *
 * Coverage:
 *   - open creates <datadir>/consensus.db with WAL + stage_cursor table
 *   - second open on the same datadir is idempotent (no error, same handle)
 *   - second open on a *different* datadir is rejected (one process, one store)
 *   - close releases the singleton; reopen on a fresh path succeeds
 *   - data persisted via the F-2 stage primitive survives close + reopen
 *   - dump_state_json reports open status, path, and stage_cursor row count */

#include "test/test_core.h"
#include "event/event.h"
#include "platform/positioned_file.h"
#include "crypto/sha3.h"
#include "base/hex.h"
#include "base/serialize_le.h"

#include "config/boot_fast_restart.h"
#include "json/json.h"
#include "storage/consensus_db.h"
#include "storage/progress_store.h"
#include "storage/projection_store.h"
#include "util/blocker.h"
#include "util/stage.h"
#include "util/thread_registry.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PS_CHECK(name, expr) do { \
    printf("progress_store: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)


/* Keep the genuine digest but align timestamps with the corrupted fixture.
 * This removes filesystem timestamp resolution from the acceptance witness. */
static int ps_receipt_line(FILE *fp, const char *line, unsigned version,
                           const struct platform_positioned_file_snapshot *snap)
{
    const char *keys[] = {"mtime_sec=", "mtime_nsec=", "ctime_sec=", "ctime_nsec="};
    const long long values[] = {snap->modified_seconds, snap->modified_nanoseconds,
                                snap->changed_seconds, snap->changed_nanoseconds};
    for (size_t i = 0; i < 4; i++)
        if (strncmp(line, keys[i], strlen(keys[i])) == 0)
            return fprintf(fp, "%s%lld\n", keys[i], values[i]);
    if (strncmp(line, "version=", 8) == 0)
        return fprintf(fp, "version=%u\n", version);
    if (version == 1 && strncmp(line, "content_sha3=", 13) == 0) return 0;
    return fprintf(fp, "%s\n", line);
}

static bool ps_align_receipt_metadata(const char *path, const char *receipt,
                                      unsigned version)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot snap;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path)) return false;
    bool ok = platform_positioned_file_snapshot(&file, &snap);
    platform_positioned_file_close(&file);
    if (!ok) return false;
    char text[768] = {0};
    FILE *fp = fopen(receipt, "rb");
    if (!fp) return false;
    size_t got = fread(text, 1, sizeof(text) - 1, fp);
    ok = !ferror(fp) && feof(fp);
    fclose(fp);
    if (!ok || got == 0) return false;
    fp = fopen(receipt, "wb");
    if (!fp) return false;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        int wrote = ps_receipt_line(fp, line, version, &snap);
        if (wrote < 0) ok = false;
    }
    return fclose(fp) == 0 && ok;
}

/* Independent reference for the v3 receipt digest of a fixture smaller than
 * one 64 MiB chunk: the chunk digest is the plain SHA3-256 of the file and the
 * receipt value hashes the domain tag, both sizes and that single digest. */
static bool ps_receipt_digest_matches(const char *path, const char *receipt)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    unsigned char chunk[777], chunk_digest[32], digest[32], wire[8];
    size_t got, total = 0;
    while ((got = fread(chunk, 1, sizeof(chunk), fp)) != 0) {
        sha3_256_write(&hash, chunk, got);
        total += got;
    }
    bool ok = !ferror(fp) && total > 4096 && total < (64u << 20);
    fclose(fp);
    sha3_256_finalize(&hash, chunk_digest);
    sha3_256_init(&hash);
    sha3_256_write(&hash, (const unsigned char *)"z23.projection.clean_receipt.v3", 32);
    zcl_write_u64_le(wire, total);
    sha3_256_write(&hash, wire, sizeof(wire));
    zcl_write_u64_le(wire, 64ull << 20);
    sha3_256_write(&hash, wire, sizeof(wire));
    sha3_256_write(&hash, chunk_digest, sizeof(chunk_digest));
    sha3_256_finalize(&hash, digest);
    char expected[80] = "content_sha3=";
    zcl_hex_encode(digest, sizeof(digest), expected + 13);
    char text[768] = {0};
    fp = fopen(receipt, "rb");
    if (!fp) return false;
    got = fread(text, 1, sizeof(text) - 1, fp);
    ok = ok && !ferror(fp) && got > 0 && strstr(text, expected) &&
         strstr(text, "version=3\n");
    fclose(fp);
    return ok;
}

/* Tiny stage step that advances the cursor by one each time. */
static job_result_t step_advance_by_one(struct stage_step_ctx *c)
{
    c->cursor_out = c->cursor_in + 1;
    return JOB_ADVANCED;
}

/* ── lock-order concurrency fixture ─────────────────────────────────────
 * Two threads, one per store handle, each holding its OWN tx lock + BEGIN
 * IMMEDIATE for a beat. They must not deadlock (different mutex domains, WAL
 * single-writer resolved by busy_timeout) and both must commit. */
struct lo_thread_arg {
    _Atomic bool committed;
    int hold_ms;
};

static void lo_sleep_ms(int ms)
{
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static void *lo_kernel_writer(void *p)
{
    struct lo_thread_arg *a = p;
    progress_store_tx_lock();
    sqlite3 *db = progress_store_db();
    bool ok = db != NULL &&
              sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
    if (ok) {
        const int32_t v = 0x1111;
        ok = progress_meta_set_in_tx(db, "lock_order.kernel", &v, sizeof(v));
        lo_sleep_ms(a->hold_ms);               /* hold the writer for a beat */
        ok = sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL) ==
                 SQLITE_OK && ok;
    }
    progress_store_tx_unlock();
    atomic_store(&a->committed, ok);
    return NULL;
}

static void *lo_projection_writer(void *p)
{
    struct lo_thread_arg *a = p;
    projection_store_tx_lock();
    sqlite3 *db = projection_store_db();
    bool ok = db != NULL &&
              sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
    if (ok) {
        ok = sqlite3_exec(db,
                          "INSERT OR REPLACE INTO lo_projection_scratch"
                          "(k,v) VALUES(1, 0x2222)", NULL, NULL, NULL) ==
             SQLITE_OK;
        lo_sleep_ms(a->hold_ms);
        ok = sqlite3_exec(db, ok ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL) ==
                 SQLITE_OK && ok;
    }
    projection_store_tx_unlock();
    atomic_store(&a->committed, ok);
    return NULL;
}

/* ── compaction-vs-held-lock fixture ─────────────────────────────────
 * A background thread takes the projection tx lock, marks itself "started",
 * sleeps to simulate a slow writer, marks itself "released" and unlocks. The
 * main thread's compact_if_needed() must not observe the lock as free (or
 * start its VACUUM) until `released` is true. */
struct pc_lock_holder_arg {
    _Atomic bool started;
    _Atomic bool released;
    int hold_ms;
};

static void *pc_lock_holder(void *p)
{
    struct pc_lock_holder_arg *a = p;
    projection_store_tx_lock();
    atomic_store(&a->started, true);
    lo_sleep_ms(a->hold_ms);
    atomic_store(&a->released, true);
    projection_store_tx_unlock();
    return NULL;
}

/* Count quarantine sidecar files (consensus.db*.corrupt.*) in dir, to assert
 * the quick_check quarantine fired exactly when expected. */
static int ps_count_corrupt(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "consensus.db", 12) == 0 &&
            strstr(e->d_name, ".corrupt.") != NULL)
            n++;
    }
    closedir(d);
    return n;
}

/* Same as ps_count_corrupt but for projection_store's progress.kv*.corrupt.*
 * sidecars. */
static int ps_count_corrupt_projection(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "progress.kv", 11) == 0 &&
            strstr(e->d_name, ".corrupt.") != NULL)
            n++;
    }
    closedir(d);
    return n;
}
/* ── the projection integrity scan, off the boot thread ───────────────
 * An unpaced PRAGMA quick_check on a multi-GB progress.kv with no clean-close
 * receipt must not park the boot thread. These fixtures pin that the scan is
 * deferred but never skipped, shortened, or recorded as a clean close while
 * unfinished. */

/* The boot ceremony's answer, stubbed: this file exists, so defer. */
static bool ps_defer_probe_yes(const char *path)
{
    return path != NULL;
}

/* Seed a healthy projection store carrying one recognisable row, close it
 * cleanly, then delete the receipt the close wrote: the on-disk state a kill
 * or restart before projection_store_close leaves, which arms the full scan. */
static bool ps_seed_projection_without_receipt(const char *dir,
                                               const char *fpath)
{
    char receipt[544];
    snprintf(receipt, sizeof(receipt), "%s.clean", fpath);
    if (!projection_store_open(dir))
        return false;
    sqlite3 *pdb = projection_store_db();
    bool ok = pdb &&
        sqlite3_exec(pdb, "CREATE TABLE IF NOT EXISTS proj_marker"
                          "(k INTEGER PRIMARY KEY, v TEXT NOT NULL)",
                     NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_exec(pdb, "INSERT OR REPLACE INTO proj_marker(k,v) "
                          "VALUES (1,'MARKER-DEFERRED')",
                     NULL, NULL, NULL) == SQLITE_OK;
    projection_store_close();
    (void)unlink(receipt);
    return ok && access(fpath, F_OK) == 0;
}

/* Is the seeded marker row readable through the live handle? */
static bool ps_projection_marker_present(void)
{
    sqlite3 *pdb = projection_store_db();
    if (!pdb)
        return false;
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(pdb, "SELECT v FROM proj_marker WHERE k=1", -1,
                           &q, NULL) != SQLITE_OK)
        return false;
    bool found = sqlite3_step(q) == SQLITE_ROW;
    sqlite3_finalize(q);
    return found;
}

/* Garble one interior page of a SQLite file, leaving the header intact so
 * quick_check walks far enough to find the damage. */
static bool ps_corrupt_projection_page(const char *fpath)
{
    struct stat st;
    if (stat(fpath, &st) != 0 || st.st_size <= 4096)
        return false;
    FILE *f = fopen(fpath, "r+b");
    if (!f)
        return false;
    uint8_t garbage[4096];
    memset(garbage, 0xEE, sizeof(garbage));
    long span = (long)st.st_size - 4096;
    size_t want = span > 4096 ? sizeof(garbage) : (size_t)span;
    bool ok = fseek(f, 4096, SEEK_SET) == 0 &&
              fwrite(garbage, 1, want, f) == want;
    fclose(f);
    return ok;
}


/* A TRUNCATE checkpoint that a live reader blocked (the background integrity
 * scan's read-only handle) is not a dirty close: treating that BUSY as "dirty"
 * would discard the receipt and cost the next boot a full scan. The opposite
 * error, a receipt that does not match the bytes on disk, must never happen.
 * Both halves are pinned here. */
static int ps_test_projection_receipt_reader_blocked(void)
{
    int failures = 0;
    char dir[256];
    char fpath[512];
    char receipt[544];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "proj_busy_ckpt");
    snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
    snprintf(receipt, sizeof(receipt), "%s.clean", fpath);

    PS_CHECK("proj busy ckpt: seed a store with WAL frames to drain",
             ps_seed_projection_without_receipt(dir, fpath) &&
             projection_store_open(dir));
    projection_store_force_checkpoint_busy_for_test();
    projection_store_close();

    PS_CHECK("proj busy ckpt: a reader-blocked TRUNCATE still earns the "
             "fast-open receipt", access(receipt, F_OK) == 0);
    PS_CHECK("proj busy ckpt: and that receipt matches the bytes on disk",
             ps_receipt_digest_matches(fpath, receipt));
    PS_CHECK("proj busy ckpt: the next open takes the fast path",
             projection_store_open(dir));
    PS_CHECK("proj busy ckpt: the receipt is still single-use",
             access(receipt, F_OK) != 0);
    PS_CHECK("proj busy ckpt: the PASSIVE drain kept every row",
             ps_projection_marker_present());
    projection_store_close();
    test_cleanup_tmpdir(dir);
    return failures;
}

/* A healthy store with no receipt: the open returns with the store LIVE and
 * the scan owed, not run. Consumers work meanwhile; the verdict re-enables the
 * fast-open receipt. */
static int ps_test_projection_scan_deferred(void)
{
    int failures = 0;
    char dir[256];
    char fpath[512];
    char pending[1024];
    char receipt[544];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "proj_defer");
    snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
    snprintf(receipt, sizeof(receipt), "%s.clean", fpath);

    PS_CHECK("proj defer: seed store without a receipt",
             ps_seed_projection_without_receipt(dir, fpath));

    projection_store_set_quick_check_defer_probe(ps_defer_probe_yes);
    PS_CHECK("proj defer: open returns (boot thread not held by the scan)",
             projection_store_open(dir));
    PS_CHECK("proj defer: handle is live while the scan is owed",
             projection_store_db() != NULL);
    PS_CHECK("proj defer: scan is armed, not skipped",
             projection_store_integrity_pending(pending, sizeof(pending)));
    PS_CHECK("proj defer: scanner is pointed at progress.kv",
             strstr(pending, "progress.kv") != NULL);
    PS_CHECK("proj defer: projections still read while the scan is owed",
             ps_projection_marker_present());
    PS_CHECK("proj defer: nothing was quarantined on the boot thread",
             ps_count_corrupt_projection(dir) == 0);

    /* The real paced scanner on the real file, through the production
     * progress handler (the call the post-READY thread makes). */
    struct boot_bg_quick_check_pace pace;
    memset(&pace, 0, sizeof(pace));
    bool scan_ok = boot_fast_restart_bg_quick_check_scan_for_test(pending,
                                                                  &pace);
    PS_CHECK("proj defer: background scan answers ok on a healthy file",
             scan_ok);
    projection_store_integrity_scan_result(scan_ok);
    PS_CHECK("proj defer: a reported verdict closes the pending scan",
             !projection_store_integrity_pending(pending, sizeof(pending)));

    projection_store_close();
    PS_CHECK("proj defer: a completed clean scan earns the fast-open receipt",
             access(receipt, F_OK) == 0);

    projection_store_set_quick_check_defer_probe(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* An unfinished scan is never cashed in as a clean close; otherwise deferring
 * the scan would DELETE it on the next boot instead of moving it. */
static int ps_test_projection_scan_unfinished(void)
{
    int failures = 0;
    char dir[256];
    char fpath[512];
    char receipt[544];
    char pending[1024];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "proj_unfinished");
    snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
    snprintf(receipt, sizeof(receipt), "%s.clean", fpath);

    PS_CHECK("proj unfinished: seed store without a receipt",
             ps_seed_projection_without_receipt(dir, fpath));
    projection_store_set_quick_check_defer_probe(ps_defer_probe_yes);
    PS_CHECK("proj unfinished: open defers the scan",
             projection_store_open(dir) &&
             projection_store_integrity_pending(pending, sizeof(pending)));

    /* Shut down before the scanner reports (a kill, or a shutdown that
     * cancelled the scan cooperatively). */
    projection_store_close();
    PS_CHECK("proj unfinished: no receipt is written for a scan that never "
             "answered", access(receipt, F_OK) != 0);
    PS_CHECK("proj unfinished: the next open re-arms the same scan",
             projection_store_open(dir) &&
             projection_store_integrity_pending(pending, sizeof(pending)));
    projection_store_close();

    projection_store_set_quick_check_defer_probe(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

/* A verdict arriving from the background scanner AFTER the store has closed
 * must write nothing. close() and the scanner's report race for the
 * single-use pending flag; if the scanner wins, then close() blanks g_path,
 * the condemn path would snapshot an EMPTY path and arm the quarantine at ""
 * + ".quarantine", a stray file in the CWD the next open would never see. */
static int ps_test_projection_scan_after_close(void)
{
    int failures = 0;
    char dir[256];
    char fpath[512];
    char armed[544];
    char pending[1024];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "proj_after_close");
    snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
    snprintf(armed, sizeof(armed), "%s.quarantine", fpath);
    (void)unlink(".quarantine");

    PS_CHECK("proj after close: seed store without a receipt",
             ps_seed_projection_without_receipt(dir, fpath));

    projection_store_set_quick_check_defer_probe(ps_defer_probe_yes);
    PS_CHECK("proj after close: open defers the scan",
             projection_store_open(dir) &&
             projection_store_integrity_pending(pending, sizeof(pending)));

    /* Close before the scanner reports: the store, and g_path with it, are
     * gone by the time the verdict shows up. */
    projection_store_close();
    projection_store_integrity_scan_result(false);

    PS_CHECK("proj after close: a FAILED verdict delivered post-close arms "
             "no quarantine beside the path",
             access(armed, F_OK) != 0);
    PS_CHECK("proj after close: nor a stray quarantine in the process CWD",
             access(".quarantine", F_OK) != 0);

    /* The store itself was never corrupted (only the report arrived late), so
     * a plain synchronous reopen must succeed with nothing owed. */
    projection_store_set_quick_check_defer_probe(NULL);
    PS_CHECK("proj after close: the store reopens through the normal "
             "blocking gate",
             projection_store_open(dir));
    PS_CHECK("proj after close: reopen owes no deferred scan",
             !projection_store_integrity_pending(pending, sizeof(pending)));
    projection_store_close();

    (void)unlink(".quarantine");
    test_cleanup_tmpdir(dir);
    return failures;
}

/* The restart after a background finding: the armed verdict is honoured
 * where nothing holds the file, and the node comes back on a fresh store. */
static int ps_test_projection_scan_rebuild(const char *dir, const char *armed)
{
    int failures = 0;
    PS_CHECK("proj bg quarantine: next open honours the armed verdict",
             projection_store_open(dir));
    PS_CHECK("proj bg quarantine: the corrupt file was renamed aside",
             ps_count_corrupt_projection(dir) >= 1);
    PS_CHECK("proj bg quarantine: the armed sidecar is consumed",
             access(armed, F_OK) != 0);
    PS_CHECK("proj bg quarantine: the store accepts writes again",
             projection_store_db() != NULL);
    PS_CHECK("proj bg quarantine: the fresh store re-derives (row is gone)",
             !ps_projection_marker_present());
    int before = ps_count_corrupt_projection(dir);
    projection_store_close();
    PS_CHECK("proj bg quarantine: a further open does not quarantine again",
             projection_store_open(dir) &&
             ps_count_corrupt_projection(dir) == before);
    projection_store_close();
    return failures;
}

/* A corrupt store found by the BACKGROUND scan must reach the same end state
 * as the synchronous gate: writes refused at once, the file renamed aside, a
 * fresh empty store in its place, projections re-derived. */
static int ps_test_projection_scan_quarantine(void)
{
    int failures = 0;
    char dir[256];
    char fpath[512];
    char armed[544];
    char pending[1024];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "proj_bg_quar");
    snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
    snprintf(armed, sizeof(armed), "%s.quarantine", fpath);

    PS_CHECK("proj bg quarantine: seed store without a receipt",
             ps_seed_projection_without_receipt(dir, fpath));
    PS_CHECK("proj bg quarantine: corrupt an interior page",
             ps_corrupt_projection_page(fpath));

    projection_store_set_quick_check_defer_probe(ps_defer_probe_yes);
    PS_CHECK("proj bg quarantine: corrupt file still opens (scan deferred)",
             projection_store_open(dir) &&
             projection_store_integrity_pending(pending, sizeof(pending)));
    PS_CHECK("proj bg quarantine: boot thread quarantined nothing",
             ps_count_corrupt_projection(dir) == 0);

    struct boot_bg_quick_check_pace pace;
    memset(&pace, 0, sizeof(pace));
    bool scan_ok = boot_fast_restart_bg_quick_check_scan_for_test(pending,
                                                                  &pace);
    PS_CHECK("proj bg quarantine: background scan DETECTS the corruption",
             !scan_ok);
    projection_store_integrity_scan_result(scan_ok);
    PS_CHECK("proj bg quarantine: writes are refused the moment it is found",
             projection_store_db() == NULL);
    PS_CHECK("proj bg quarantine: the verdict is armed on disk for the next "
             "start", access(armed, F_OK) == 0);
    projection_store_close();

    failures += ps_test_projection_scan_rebuild(dir, armed);
    projection_store_set_quick_check_defer_probe(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool ps_legacy_marker_unchanged(const char *legacy, const char *created,
                                     const struct stat *before)
{
    struct stat after, missing;
    return stat(legacy, &after) == 0 && before->st_ino == after.st_ino &&
           before->st_size == after.st_size &&
           lstat(created, &missing) != 0 && errno == ENOENT;
}

/* Busy close must retain cleanup ownership and prevent a new singleton. */
static int ps_test_checked_busy_close(void)
{
    int failures = 0;
    char dir[256], other[256];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "checked_busy");
    test_make_tmpdir(other, sizeof(other), "progress_store", "checked_other");
    char legacy[512], created[512]; struct stat legacy_before;
    snprintf(legacy, sizeof(legacy), "%s/progress.kv", other);
    snprintf(created, sizeof(created), "%s/consensus.db", other);
    FILE *marker = fopen(legacy, "wb");
    bool marker_ok = marker && fwrite("sentinel", 1, 8, marker) == 8;
    if (marker && fclose(marker) != 0) marker_ok = false;
    marker_ok = marker_ok && stat(legacy, &legacy_before) == 0;
    PS_CHECK("checked close: legacy sentinel created", marker_ok);
    bool opened = progress_store_open(dir);
    PS_CHECK("checked close: fixture opens", opened);
    sqlite3_stmt *pending = NULL;
    int rc = opened ? sqlite3_prepare_v2(progress_store_db(), "SELECT 1", -1, &pending, NULL) : SQLITE_ERROR;
    PS_CHECK("checked close: live statement prepared", rc == SQLITE_OK && pending != NULL);
    if (opened && pending) {
        PS_CHECK("checked close: busy reported", progress_store_close_checked() == PROGRESS_STORE_CLOSE_BUSY);
        PS_CHECK("checked close: no active singleton exposed", progress_store_db() == NULL);
        char hidden[512];
        PS_CHECK("checked close: path unavailable", !progress_store_path(hidden, sizeof(hidden)));
        sqlite3 *unexpected_reader = progress_store_open_reader();
        PS_CHECK("checked close: reader unavailable", unexpected_reader == NULL);
        if (unexpected_reader)
            PS_CHECK("checked close: unexpected reader released",
                     sqlite3_close(unexpected_reader) == SQLITE_OK);
        PS_CHECK("checked close: same path cannot reopen", !progress_store_open(dir));
        PS_CHECK("checked close: different path cannot reopen", !progress_store_open(other));
        PS_CHECK("checked close: no migration side effect", marker_ok &&
                 ps_legacy_marker_unchanged(legacy, created, &legacy_before));
        PS_CHECK("checked close: statement releases", sqlite3_finalize(pending) == SQLITE_OK);
        pending = NULL;
        PS_CHECK("checked close: retry completes", progress_store_close_checked() == PROGRESS_STORE_CLOSE_OK);
        PS_CHECK("checked close: fresh open after cleanup", progress_store_open(dir));
        PS_CHECK("checked close: final close succeeds", progress_store_close_checked() == PROGRESS_STORE_CLOSE_OK);
    } else {
        if (pending) sqlite3_finalize(pending);
        if (opened) progress_store_close();
    }
    test_cleanup_tmpdir(dir);
    test_cleanup_tmpdir(other);
    return failures;
}

static int ps_test_checkpoint_busy_close(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "checkpoint_busy");
    bool opened = progress_store_open(dir);
    PS_CHECK("checkpoint busy: open", opened);
    sqlite3 *reader = opened ? progress_store_open_reader() : NULL;
    sqlite3_stmt *pin = NULL;
    bool pinned = reader && sqlite3_exec(reader, "BEGIN", NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_prepare_v2(reader, "SELECT count(*) FROM stage_cursor", -1, &pin, NULL) == SQLITE_OK &&
        sqlite3_step(pin) == SQLITE_ROW;
    PS_CHECK("checkpoint busy: reader pins WAL", pinned);
    bool wrote = opened && sqlite3_exec(progress_store_db(),
        "INSERT OR REPLACE INTO stage_cursor(name,cursor,updated_at) VALUES('checkpoint_fixture',7,0)",
        NULL, NULL, NULL) == SQLITE_OK;
    PS_CHECK("checkpoint busy: write after snapshot", wrote);
    if (pinned && wrote)
        PS_CHECK("checkpoint busy: error returned", progress_store_close_checked() == PROGRESS_STORE_CLOSE_CHECKPOINT_ERROR);
    else if (opened)
        progress_store_close();
    if (pin) sqlite3_finalize(pin);
    if (reader) { (void)sqlite3_exec(reader, "ROLLBACK", NULL, NULL, NULL); sqlite3_close(reader); }
    test_cleanup_tmpdir(dir);
    return failures;
}

static int ps_test_open_creates_store(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "open");

        PS_CHECK("first open succeeds", progress_store_open(dir));
        PS_CHECK("handle is non-NULL", progress_store_db() != NULL);

        char fpath[512];
        /* The kernel store file is consensus.db (a legacy progress.kv is
         * migrated in place first). */
        snprintf(fpath, sizeof(fpath), "%s/consensus.db", dir);
        struct stat st;
        PS_CHECK("consensus.db file exists",
                 stat(fpath, &st) == 0 && S_ISREG(st.st_mode));

        sqlite3 *db1 = progress_store_db();
        PS_CHECK("second open same dir is idempotent",
                 progress_store_open(dir));
        PS_CHECK("handle unchanged after idempotent open",
                 progress_store_db() == db1);

        progress_store_tx_lock();
        bool recursive_trylock = progress_store_tx_trylock();
        PS_CHECK("trylock succeeds recursively for current owner",
                 recursive_trylock);
        if (recursive_trylock)
            progress_store_tx_unlock();
        progress_store_tx_unlock();

        /* Verify the stage_cursor schema is queryable. */
        sqlite3_stmt *st_check = NULL;
        int rc = sqlite3_prepare_v2(progress_store_db(),
            "SELECT COUNT(*) FROM stage_cursor",
            -1, &st_check, NULL);
        PS_CHECK("stage_cursor table query prepares",
                 rc == SQLITE_OK);
        sqlite3_finalize(st_check);

        /* Observational status readers use their own WAL connection rather
         * than queueing behind the reducer's shared-handle transaction lock. */
        sqlite3 *reader = progress_store_open_reader();
        PS_CHECK("independent read-only connection opens",
                 reader != NULL && reader != progress_store_db());
        st_check = NULL;
        rc = reader ? sqlite3_prepare_v2(
            reader, "SELECT COUNT(*) FROM stage_cursor", -1, &st_check, NULL)
                    : SQLITE_CANTOPEN;
        PS_CHECK("independent reader sees stage_cursor", rc == SQLITE_OK);
        if (st_check)
            sqlite3_finalize(st_check);
        if (reader)
            sqlite3_close(reader);

        /* Different dir is rejected (one process, one store). */
        char dir2[256];
        test_make_tmpdir(dir2, sizeof(dir2), "progress_store", "open_other");
        PS_CHECK("second open with different dir is rejected",
                 !progress_store_open(dir2));

        progress_store_close();
        PS_CHECK("handle NULL after close",
                 progress_store_db() == NULL);

        test_cleanup_tmpdir(dir);
        test_cleanup_tmpdir(dir2);
    }
    return failures;
}

static int ps_test_cursor_persist(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "persist");

        PS_CHECK("open #1 OK", progress_store_open(dir));
        stage_t *s1 = stage_create("test-advance",
                                    step_advance_by_one, NULL);
        PS_CHECK("stage create OK", s1 != NULL);

        sqlite3 *db = progress_store_db();
        for (int i = 0; i < 5; i++) {
            PS_CHECK("advance step OK",
                     stage_run_once(s1, db) == JOB_ADVANCED);
        }
        PS_CHECK("cursor == 5 after 5 advances",
                 stage_cursor(s1) == 5);

        stage_destroy(s1);
        progress_store_close();

        /* Reopen and verify the cursor is still 5. */
        PS_CHECK("open #2 OK (reopen)", progress_store_open(dir));
        stage_t *s2 = stage_create("test-advance",
                                    step_advance_by_one, NULL);
        /* stage_run_once will restore cursor from DB on first invocation. */
        PS_CHECK("first step after reopen advances from 5 to 6",
                 stage_run_once(s2, progress_store_db()) == JOB_ADVANCED);
        PS_CHECK("cursor == 6 after reopen + 1 step",
                 stage_cursor(s2) == 6);

        stage_destroy(s2);
        progress_store_close();
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_dump_state_shape(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "dump");

        char buf[1024];

        /* Closed state. */
        struct json_value v_closed;
        json_init(&v_closed);
        PS_CHECK("dump_state_json works when closed",
                 progress_store_dump_state_json(&v_closed, NULL));
        size_t n = json_write(&v_closed, buf, sizeof(buf));
        PS_CHECK("closed dump serializes", n > 0 && n < sizeof(buf));
        PS_CHECK("closed dump has open=false",
                 strstr(buf, "\"open\":false") != NULL);
        json_free(&v_closed);

        /* Open state. */
        PS_CHECK("open for dump", progress_store_open(dir));
        struct json_value v_open;
        json_init(&v_open);
        PS_CHECK("dump_state_json works when open",
                 progress_store_dump_state_json(&v_open, NULL));
        n = json_write(&v_open, buf, sizeof(buf));
        PS_CHECK("open dump serializes", n > 0 && n < sizeof(buf));
        PS_CHECK("open dump has open=true",
                 strstr(buf, "\"open\":true") != NULL);
        PS_CHECK("open dump reports stage_cursor_rows",
                 strstr(buf, "\"stage_cursor_rows\"") != NULL);
        PS_CHECK("open dump reports path",
                 strstr(buf, "consensus.db") != NULL);
        json_free(&v_open);

        progress_store_close();
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_input_validation(void)
{
    int failures = 0;
    {
        PS_CHECK("open(NULL) rejected", !progress_store_open(NULL));
        PS_CHECK("open(\"\") rejected", !progress_store_open(""));
        PS_CHECK("reader unavailable while closed",
                 progress_store_open_reader() == NULL);
        PS_CHECK("dump(NULL) rejected",
                 !progress_store_dump_state_json(NULL, NULL));
    }
    return failures;
}

static int ps_test_meta_missing_and_blob(sqlite3 *db)
{
    int failures = 0;
    {
        /* Missing key returns found=false, len=0, function returns true. */
        bool found = true;
        size_t got = 99;
        uint8_t out[64] = {0};
        PS_CHECK("get missing returns true",
                 progress_meta_get(db, "no-such", out, sizeof(out),
                                   &got, &found));
        PS_CHECK("get missing reports not-found", !found && got == 0);

        /* Round-trip a blob value. */
        const char *payload = "the-quick-brown-fox";
        size_t payload_len = strlen(payload);
        PS_CHECK("set blob OK",
                 progress_meta_set(db, "k.blob", payload, payload_len));

        memset(out, 0, sizeof(out));
        got = 0; found = false;
        PS_CHECK("get blob OK",
                 progress_meta_get(db, "k.blob", out, sizeof(out),
                                   &got, &found));
        PS_CHECK("get blob reports found", found);
        PS_CHECK("get blob length matches", got == payload_len);
        PS_CHECK("get blob bytes match",
                 memcmp(out, payload, payload_len) == 0);
    }
    return failures;
}

static int ps_test_meta_exact_blob(sqlite3 *db, uint8_t *out, size_t out_len,
                                   size_t *got, bool *found)
{
    int failures = 0;
    {
        const char *payload = "the-quick-brown-fox";
        size_t payload_len = strlen(payload);
        memset(out, 0, out_len);
        *got = 0; *found = false;
        PS_CHECK("exact-BLOB get accepts BLOB storage",
                 progress_meta_get_blob_exact(
                     db, "k.blob", out, out_len, got, found) &&
                 *found && *got == payload_len &&
                 memcmp(out, payload, payload_len) == 0);
        PS_CHECK("exact-BLOB get reports missing without error",
                 progress_meta_get_blob_exact(
                     db, "k.exact-missing", out, out_len, got,
                     found) && !*found && *got == 0);

        PS_CHECK("exact-BLOB TEXT fixture writes",
                 sqlite3_exec(db,
                     "INSERT OR REPLACE INTO progress_meta(key,value) "
                     "VALUES('k.exact-text',CAST('123x' AS TEXT))",
                     NULL, NULL, NULL) == SQLITE_OK);
        *got = 99; *found = false;
        PS_CHECK("exact-BLOB get rejects numeric-prefix TEXT authority",
                 !progress_meta_get_blob_exact(
                     db, "k.exact-text", out, out_len, got, found) &&
                 *found && *got == 0);
        PS_CHECK("exact-BLOB REAL fixture writes",
                 sqlite3_exec(db,
                     "INSERT OR REPLACE INTO progress_meta(key,value) "
                     "VALUES('k.exact-real',1.25)",
                     NULL, NULL, NULL) == SQLITE_OK);
        *got = 99; *found = false;
        PS_CHECK("exact-BLOB get rejects REAL authority",
                 !progress_meta_get_blob_exact(
                     db, "k.exact-real", out, out_len, got, found) &&
                 *found && *got == 0);
        PS_CHECK("exact-BLOB oversized fixture writes",
                 progress_meta_set(db, "k.exact-long", out, out_len));
        *got = 99; *found = false;
        PS_CHECK("exact-BLOB get never truncates authority",
                 !progress_meta_get_blob_exact(
                     db, "k.exact-long", out, 4, got, found) && *found &&
                 *got == 0);

        /* Out-of-band: get with NULL buffer reports length only. */
        *got = 0;
        PS_CHECK("get blob with NULL buf reports length",
                 progress_meta_get(db, "k.blob", NULL, 0, got, found) &&
                 *got == payload_len && *found);
    }
    return failures;
}

static int ps_test_meta_overwrite_and_delete(sqlite3 *db, uint8_t *out,
                                             size_t out_len, size_t *got,
                                             bool *found)
{
    int failures = 0;
    {
        /* INSERT OR REPLACE semantics — second set overwrites. */
        const char *payload2 = "OVERWRITTEN";
        PS_CHECK("set overwrite OK",
                 progress_meta_set(db, "k.blob",
                                   payload2, strlen(payload2)));
        *got = 0;
        PS_CHECK("overwritten get OK",
                 progress_meta_get(db, "k.blob", out, out_len,
                                   got, found));
        PS_CHECK("overwritten length matches",
                 *got == strlen(payload2));
        PS_CHECK("overwritten bytes match",
                 memcmp(out, payload2, strlen(payload2)) == 0);

        /* int32 round-trip — typical sentinel/height storage. */
        int32_t height_in = 3120921;
        int32_t height_out = 0;
        PS_CHECK("set int32",
                 progress_meta_set(db, "k.height",
                                   &height_in, sizeof(height_in)));
        PS_CHECK("get int32",
                 progress_meta_get(db, "k.height", &height_out,
                                   sizeof(height_out), got, found));
        PS_CHECK("int32 round-trips",
                 *found && *got == sizeof(int32_t) &&
                 height_out == height_in);

        /* delete removes the row. */
        PS_CHECK("delete OK", progress_meta_delete(db, "k.blob"));
        *found = true; *got = 99;
        PS_CHECK("delete is observable",
                 progress_meta_get(db, "k.blob", out, out_len,
                                   got, found) && !*found && *got == 0);
        /* deleting a missing key is allowed (no-op). */
        PS_CHECK("delete missing is no-op success",
                 progress_meta_delete(db, "never-existed"));

        /* in_tx variants compose with an outer BEGIN IMMEDIATE. */
        PS_CHECK("BEGIN for compose",
                 sqlite3_exec(db, "BEGIN IMMEDIATE",
                              NULL, NULL, NULL) == SQLITE_OK);
        const uint8_t one = 1;
        PS_CHECK("set_in_tx",
                 progress_meta_set_in_tx(db, "sentinel", &one, 1));
        PS_CHECK("delete_in_tx (sentinel) ok",
                 progress_meta_delete_in_tx(db, "sentinel"));
        PS_CHECK("COMMIT compose OK",
                 sqlite3_exec(db, "COMMIT",
                              NULL, NULL, NULL) == SQLITE_OK);
        PS_CHECK("sentinel not present after delete in compose",
                 progress_meta_get(db, "sentinel", out, out_len,
                                   got, found) && !*found);
    }
    return failures;
}

static int ps_test_meta_nested_txn(sqlite3 *db)
{
    int failures = 0;
    {
        uint8_t out[64] = {0};
        size_t got = 0;
        bool found = false;
        /* Batch-aware nesting: progress_meta_set / progress_meta_delete detect
         * an open txn (sqlite3_get_autocommit()==0) and nest as a SAVEPOINT
         * instead of a rejected BEGIN IMMEDIATE, so a bare call inside an
         * outer BEGIN commits atomically with that transaction. */
        PS_CHECK("BEGIN for nested set",
                 sqlite3_exec(db, "BEGIN IMMEDIATE",
                              NULL, NULL, NULL) == SQLITE_OK);
        const uint8_t nested_val = 0x5a;
        PS_CHECK("progress_meta_set inside open BEGIN now succeeds",
                 progress_meta_set(db, "j3.nested", &nested_val, 1));
        memset(out, 0, sizeof(out));
        got = 0; found = false;
        PS_CHECK("nested set visible within outer txn",
                 progress_meta_get(db, "j3.nested", out, sizeof(out),
                                   &got, &found) &&
                 found && got == 1 && out[0] == 0x5a);
        PS_CHECK("progress_meta_delete inside open BEGIN also succeeds",
                 progress_meta_delete(db, "j3.nested"));
        PS_CHECK("nested delete visible within outer txn",
                 progress_meta_get(db, "j3.nested", out, sizeof(out),
                                   &got, &found) && !found);
        PS_CHECK("re-set nested for commit proof",
                 progress_meta_set(db, "j3.nested", &nested_val, 1));
        PS_CHECK("COMMIT outer txn OK (nested savepoints released into it)",
                 sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK);
        memset(out, 0, sizeof(out));
        got = 0; found = false;
        PS_CHECK("nested set committed durably with the outer txn",
                 progress_meta_get(db, "j3.nested", out, sizeof(out),
                                   &got, &found) &&
                 found && got == 1 && out[0] == 0x5a);
        /* clean the key so later persistence assertions are unaffected. */
        PS_CHECK("cleanup nested key",
                 progress_meta_delete(db, "j3.nested"));

        /* Bad input → false. */
        PS_CHECK("set NULL db rejected",
                 !progress_meta_set(NULL, "k", "v", 1));
        PS_CHECK("set NULL key rejected",
                 !progress_meta_set(db, NULL, "v", 1));
        PS_CHECK("set empty key rejected",
                 !progress_meta_set(db, "", "v", 1));
        PS_CHECK("get NULL db rejected",
                 !progress_meta_get(NULL, "k", out, sizeof(out),
                                    &got, &found));
    }
    return failures;
}

static int ps_test_meta_persist(sqlite3 *db, const char *dir)
{
    int failures = 0;
    {
        uint8_t out[64] = {0};
        size_t got = 0;
        bool found = false;
        /* Persistence across close + reopen. */
        const char *persist_payload = "PERSISTED-1";
        PS_CHECK("set for persistence",
                 progress_meta_set(db, "k.persist",
                                   persist_payload,
                                   strlen(persist_payload)));
        progress_store_close();
        PS_CHECK("reopen for persistence", progress_store_open(dir));
        memset(out, 0, sizeof(out));
        got = 0; found = false;
        PS_CHECK("persisted blob survives close+reopen",
                 progress_meta_get(progress_store_db(), "k.persist",
                                   out, sizeof(out), &got, &found) &&
                 found && got == strlen(persist_payload) &&
                 memcmp(out, persist_payload, got) == 0);
        progress_store_close();
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_progress_meta(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "meta");
        PS_CHECK("open for meta", progress_store_open(dir));
        sqlite3 *db = progress_store_db();

    failures += ps_test_meta_missing_and_blob(db);
    uint8_t out[64] = {0};
    size_t got = 0;
    bool found = false;
    failures += ps_test_meta_exact_blob(db, out, sizeof(out), &got, &found);
    failures += ps_test_meta_overwrite_and_delete(db, out, sizeof(out),
                                                  &got, &found);
    failures += ps_test_meta_nested_txn(db);
    failures += ps_test_meta_persist(db, dir);
    }
    return failures;
}

static int ps_test_consensus_quarantine(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "quarantine");
        char fpath[512];
        snprintf(fpath, sizeof(fpath), "%s/consensus.db", dir);

        /* Seed a healthy store with a recognizable marker, then close so the
         * WAL is checkpointed back into the main file (close TRUNCATEs WAL). */
        PS_CHECK("quarantine: seed open", progress_store_open(dir));
        const char *marker = "MARKER-PRE-CORRUPT";
        PS_CHECK("quarantine: seed marker",
                 progress_meta_set(progress_store_db(), "k.marker",
                                   marker, strlen(marker)));
        progress_store_close();

        /* (a) Reopen the HEALTHY file — must NOT quarantine, marker survives. */
        PS_CHECK("quarantine: healthy reopen OK", progress_store_open(dir));
        {
            uint8_t out[64] = {0};
            size_t got = 0; bool found = false;
            PS_CHECK("quarantine: healthy marker survives",
                     progress_meta_get(progress_store_db(), "k.marker",
                                       out, sizeof(out), &got, &found) &&
                     found && got == strlen(marker) &&
                     memcmp(out, marker, got) == 0);
        }
        PS_CHECK("quarantine: no false-positive .corrupt file",
                 ps_count_corrupt(dir) == 0);
        progress_store_close();

        /* Deliberately corrupt a middle page of the main DB file. SQLite's
         * default page size is 4096; page 1 is the header (offset 0). We
         * scribble garbage well inside the file (offset 4096 onward) so the
         * header still parses far enough for quick_check to walk the b-tree
         * and report malformation rather than a bare "file is not a
         * database". */
        {
            struct stat st;
            PS_CHECK("quarantine: file exists pre-corrupt",
                     stat(fpath, &st) == 0 && st.st_size > 4096);
            FILE *f = fopen(fpath, "r+b");
            PS_CHECK("quarantine: open file for corruption", f != NULL);
            if (f) {
                /* Overwrite from offset 4096 with 0xEE garbage across the
                 * second page region so a b-tree page is clobbered. */
                long start = 4096;
                long span = st.st_size - start;
                if (span > 4096) span = 4096;  /* one page is plenty */
                if (span < 0) span = 0;
                int seek_ok = (fseek(f, start, SEEK_SET) == 0);
                PS_CHECK("quarantine: seek into file body", seek_ok);
                uint8_t garbage[4096];
                memset(garbage, 0xEE, sizeof(garbage));
                size_t to_write = (size_t)span;
                size_t wrote = fwrite(garbage, 1, to_write, f);
                PS_CHECK("quarantine: wrote garbage page", wrote > 0);
                fclose(f);
            }
        }

        /* (b) Reopen the CORRUPT file — quick_check must fire the quarantine
         *     and reopen a fresh store. open() returns true (self-healed). */
        PS_CHECK("quarantine: corrupt reopen self-heals (returns true)",
                 progress_store_open(dir));
        PS_CHECK("quarantine: handle non-NULL after self-heal",
                 progress_store_db() != NULL);
        PS_CHECK("quarantine: .corrupt sidecar was created",
                 ps_count_corrupt(dir) >= 1);
        /* Fresh store is queryable (schema re-created) ... */
        {
            sqlite3_stmt *q = NULL;
            int rc = sqlite3_prepare_v2(progress_store_db(),
                "SELECT COUNT(*) FROM stage_cursor", -1, &q, NULL);
            PS_CHECK("quarantine: fresh store stage_cursor queryable",
                     rc == SQLITE_OK);
            sqlite3_finalize(q);
        }
        /* ... and EMPTY: the pre-corrupt marker is GONE (state was derived,
         * the snapshot/anchor is the real source of truth). */
        {
            uint8_t out[64] = {0};
            size_t got = 99; bool found = true;
            PS_CHECK("quarantine: fresh store dropped stale marker",
                     progress_meta_get(progress_store_db(), "k.marker",
                                       out, sizeof(out), &got, &found) &&
                     !found && got == 0);
        }
        progress_store_close();

        /* (c) A second reopen of the now-healthy fresh store does NOT create a
         *     further .corrupt file (auto-terminating; one quarantine). */
        {
            int before = ps_count_corrupt(dir);
            PS_CHECK("quarantine: post-heal reopen OK",
                     progress_store_open(dir));
            PS_CHECK("quarantine: no second quarantine (idempotent)",
                     ps_count_corrupt(dir) == before);
            progress_store_close();
        }

        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_future_schema_refusal(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "downgrade");

        PS_CHECK("downgrade: seed open", progress_store_open(dir));
        PS_CHECK("downgrade: current-version marker writes",
                 consensus_db_write_schema_marker(progress_store_db(),
                                                  NULL, 0));
        progress_store_close();

        /* Bump the marker to a future version via a separate raw connection
         * (simulating what a newer binary would have left behind). */
        char cpath[512];
        snprintf(cpath, sizeof(cpath), "%s/consensus.db", dir);
        {
            sqlite3 *raw = NULL;
            PS_CHECK("downgrade: raw open for marker bump",
                     sqlite3_open_v2(cpath, &raw, SQLITE_OPEN_READWRITE,
                                     NULL) == SQLITE_OK);
            uint32_t future_v = (uint32_t)CONSENSUS_DB_SCHEMA_VERSION + 1;
            uint8_t le[4] = {
                (uint8_t)(future_v & 0xff), (uint8_t)((future_v >> 8) & 0xff),
                (uint8_t)((future_v >> 16) & 0xff),
                (uint8_t)((future_v >> 24) & 0xff)};
            PS_CHECK("downgrade: future marker writes",
                     raw && progress_meta_set(raw, CONSENSUS_DB_SCHEMA_VERSION_KEY,
                                              le, sizeof(le)));
            if (raw) sqlite3_close(raw);
        }

        /* (2) The next open must REFUSE — no handle, not self-healed. */
        PS_CHECK("downgrade: open refuses (returns false)",
                 !progress_store_open(dir));
        PS_CHECK("downgrade: handle stays NULL after refused open",
                 progress_store_db() == NULL);

        /* (3) Untouched, not quarantined: no .corrupt sidecar, and the
         * future marker is still exactly what we wrote (a refusal, not a
         * silent re-flip/overwrite). */
        PS_CHECK("downgrade: no .corrupt sidecar (refusal, not quarantine)",
                 ps_count_corrupt(dir) == 0);
        {
            sqlite3 *raw = NULL;
            bool opened = sqlite3_open_v2(cpath, &raw, SQLITE_OPEN_READONLY,
                                          NULL) == SQLITE_OK;
            PS_CHECK("downgrade: file still opens read-only", opened);
            uint8_t got[8]; size_t glen = 0; bool found = false;
            uint32_t future_v = (uint32_t)CONSENSUS_DB_SCHEMA_VERSION + 1;
            uint8_t want[4] = {
                (uint8_t)(future_v & 0xff), (uint8_t)((future_v >> 8) & 0xff),
                (uint8_t)((future_v >> 16) & 0xff),
                (uint8_t)((future_v >> 24) & 0xff)};
            PS_CHECK("downgrade: marker on disk still reads as the FUTURE "
                     "version (untouched)",
                     raw && progress_meta_get(raw, CONSENSUS_DB_SCHEMA_VERSION_KEY,
                                              got, sizeof(got), &glen, &found) &&
                     found && glen == sizeof(want) &&
                     memcmp(got, want, sizeof(want)) == 0);
            if (raw) sqlite3_close(raw);
        }

        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_projection_quarantine(unsigned receipt_version)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "proj_quarantine");
        char fpath[512];
        snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
        char receipt_path[544];
        snprintf(receipt_path, sizeof(receipt_path), "%s.clean", fpath);

        /* Seed a healthy store with a recognizable marker row, then close so
         * the WAL is checkpointed back into the main file. */
        PS_CHECK("proj quarantine: seed open", projection_store_open(dir));
        {
            sqlite3 *pdb = projection_store_db();
            PS_CHECK("proj quarantine: seed schema",
                     pdb && sqlite3_exec(pdb,
                         "CREATE TABLE IF NOT EXISTS proj_marker"
                         "(k INTEGER PRIMARY KEY, v TEXT NOT NULL)",
                         NULL, NULL, NULL) == SQLITE_OK);
            PS_CHECK("proj quarantine: seed marker row",
                     pdb && sqlite3_exec(pdb,
                         "INSERT INTO proj_marker(k,v) "
                         "VALUES (1,'MARKER-PRE-CORRUPT')",
                         NULL, NULL, NULL) == SQLITE_OK);
        }
        projection_store_close();
        PS_CHECK("proj quarantine: clean close writes fast-open receipt",
                 access(receipt_path, F_OK) == 0);
        PS_CHECK("proj quarantine: recorded digest covers full fixture",
                 ps_receipt_digest_matches(fpath, receipt_path));

        /* (a) Reopen the HEALTHY file — must NOT quarantine, marker survives. */
        PS_CHECK("proj quarantine: healthy reopen OK",
                 projection_store_open(dir));
        PS_CHECK("proj quarantine: healthy reopen consumes receipt",
                 access(receipt_path, F_OK) != 0);
        {
            sqlite3_stmt *q = NULL;
            bool row_ok = false;
            if (sqlite3_prepare_v2(projection_store_db(),
                    "SELECT v FROM proj_marker WHERE k=1", -1, &q, NULL) ==
                SQLITE_OK) {
                row_ok = sqlite3_step(q) == SQLITE_ROW &&
                         strcmp((const char *)sqlite3_column_text(q, 0),
                                "MARKER-PRE-CORRUPT") == 0;
            }
            sqlite3_finalize(q);
            PS_CHECK("proj quarantine: healthy marker survives", row_ok);
        }
        PS_CHECK("proj quarantine: no false-positive .corrupt file",
                 ps_count_corrupt_projection(dir) == 0);
        projection_store_close();
        PS_CHECK("proj quarantine: second clean close rewrites receipt",
                 access(receipt_path, F_OK) == 0);

        /* Deliberately corrupt a middle page of the main DB file (same
         * technique as the consensus.db quarantine test above). */
        {
            struct stat st;
            PS_CHECK("proj quarantine: file exists pre-corrupt",
                     stat(fpath, &st) == 0 && st.st_size > 4096);
            FILE *f = fopen(fpath, "r+b");
            PS_CHECK("proj quarantine: open file for corruption", f != NULL);
            if (f) {
                long start = 4096;
                long span = st.st_size - start;
                if (span > 4096) span = 4096;
                if (span < 0) span = 0;
                int seek_ok = (fseek(f, start, SEEK_SET) == 0);
                PS_CHECK("proj quarantine: seek into file body", seek_ok);
                uint8_t garbage[4096];
                memset(garbage, 0xEE, sizeof(garbage));
                size_t to_write = (size_t)span;
                size_t wrote = fwrite(garbage, 1,
                                      to_write < sizeof(garbage)
                                          ? to_write : sizeof(garbage), f);
                PS_CHECK("proj quarantine: wrote garbage page", wrote > 0);
                fclose(f);
            }
        }

        PS_CHECK("proj quarantine: align receipt metadata, preserve old digest",
                 ps_align_receipt_metadata(fpath, receipt_path, receipt_version));

        /* (b) Reopen the CORRUPT file — quick_check must fire the quarantine
         *     and reopen a fresh store. open() returns true (self-healed). */
        PS_CHECK("proj quarantine: corrupt reopen self-heals (returns true)",
                 projection_store_open(dir));
        PS_CHECK("proj quarantine: corrupt reopen consumes/refuses receipt",
                 access(receipt_path, F_OK) != 0);
        PS_CHECK("proj quarantine: handle non-NULL after self-heal",
                 projection_store_db() != NULL);
        PS_CHECK("proj quarantine: .corrupt sidecar was created",
                 ps_count_corrupt_projection(dir) >= 1);
        /* Fresh store is queryable — schema-ensure (CREATE TABLE IF NOT
         * EXISTS, exactly what every projection job runs at boot) succeeds
         * on it just like a brand-new node. */
        {
            sqlite3 *pdb = projection_store_db();
            PS_CHECK("proj quarantine: fresh store schema-ensure works",
                     pdb && sqlite3_exec(pdb,
                         "CREATE TABLE IF NOT EXISTS proj_marker"
                         "(k INTEGER PRIMARY KEY, v TEXT NOT NULL)",
                         NULL, NULL, NULL) == SQLITE_OK);
        }
        /* ... and EMPTY: the pre-corrupt marker row is GONE (state was
         * derived, the kernel/anchor is the real source of truth). */
        {
            sqlite3_stmt *q = NULL;
            bool found = false;
            if (sqlite3_prepare_v2(projection_store_db(),
                    "SELECT v FROM proj_marker WHERE k=1", -1, &q, NULL) ==
                SQLITE_OK) {
                found = sqlite3_step(q) == SQLITE_ROW;
            }
            sqlite3_finalize(q);
            PS_CHECK("proj quarantine: fresh store dropped stale marker row",
                     !found);
        }
        projection_store_close();

        /* (c) A second reopen of the now-healthy fresh store does NOT create
         *     a further .corrupt file (auto-terminating; one quarantine). */
        {
            int before = ps_count_corrupt_projection(dir);
            PS_CHECK("proj quarantine: post-heal reopen OK",
                     projection_store_open(dir));
            PS_CHECK("proj quarantine: no second quarantine (idempotent)",
                     ps_count_corrupt_projection(dir) == before);
            projection_store_close();
        }

        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_projection_split(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "projsplit");

        PS_CHECK("split: progress_store opens", progress_store_open(dir));
        PS_CHECK("split: projection_store opens", projection_store_open(dir));

        /* Independent connections: same file, distinct sqlite3 handles. */
        sqlite3 *kdb = progress_store_db();
        sqlite3 *pdb = projection_store_db();
        PS_CHECK("split: both handles non-NULL", kdb != NULL && pdb != NULL);
        PS_CHECK("split: projection handle is a DISTINCT connection",
                 kdb != NULL && pdb != NULL && kdb != pdb);

        /* projection_store dumper proves the split observably. */
        {
            struct json_value v; json_init(&v);
            char buf[1024];
            PS_CHECK("split: projection dump works",
                     projection_store_dump_state_json(&v, NULL));
            size_t n = json_write(&v, buf, sizeof(buf));
            PS_CHECK("split: projection dump serializes",
                     n > 0 && n < sizeof(buf));
            PS_CHECK("split: projection dump reports open=true",
                     strstr(buf, "\"open\":true") != NULL);
            PS_CHECK("split: projection dump reports independent_of_kernel=true",
                     strstr(buf, "\"independent_of_kernel\":true") != NULL);
            json_free(&v);
        }

        /* A scratch projection table only the projection handle writes. */
        PS_CHECK("split: projection scratch schema",
                 sqlite3_exec(pdb,
                     "CREATE TABLE IF NOT EXISTS lo_projection_scratch"
                     "(k INTEGER PRIMARY KEY, v INTEGER NOT NULL)",
                     NULL, NULL, NULL) == SQLITE_OK);

        struct lo_thread_arg ka = { false, 40 };
        struct lo_thread_arg pa = { false, 40 };
        pthread_t kt, pt;
        int krc = pthread_create(&kt, NULL, lo_kernel_writer, &ka);
        int prc = pthread_create(&pt, NULL, lo_projection_writer, &pa);
        PS_CHECK("split: both writer threads launch", krc == 0 && prc == 0);
        if (krc == 0) pthread_join(kt, NULL);   /* completes ⇒ no deadlock */
        if (prc == 0) pthread_join(pt, NULL);

        PS_CHECK("split: kernel tx committed (no deadlock)",
                 atomic_load(&ka.committed));
        PS_CHECK("split: projection tx committed (no deadlock)",
                 atomic_load(&pa.committed));

        /* Both rows landed on the shared file, each written through its own
         * connection: the kernel key via progress_meta, the projection row via
         * the scratch table. */
        {
            uint8_t out[8] = {0}; size_t got = 0; bool found = false;
            PS_CHECK("split: kernel row present via progress_meta",
                     progress_meta_get(kdb, "lock_order.kernel", out,
                                       sizeof(out), &got, &found) && found &&
                     got == sizeof(int32_t));
            sqlite3_stmt *q = NULL;
            int rc = sqlite3_prepare_v2(pdb,
                "SELECT v FROM lo_projection_scratch WHERE k=1",
                -1, &q, NULL);
            bool proj_row = rc == SQLITE_OK &&
                            sqlite3_step(q) == SQLITE_ROW &&
                            sqlite3_column_int(q, 0) == 0x2222;
            sqlite3_finalize(q);
            PS_CHECK("split: projection row present via projection handle",
                     proj_row);
        }

        projection_store_close();
        PS_CHECK("split: projection handle NULL after close",
                 projection_store_db() == NULL);
        progress_store_close();
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_compact_grow_and_drop(sqlite3 *pdb)
{
    int failures = 0;
    {
        struct projection_store_usage empty;
        PS_CHECK("compact: a fresh store measures itself",
                 projection_store_usage(&empty) && empty.file_bytes > 0 &&
                 empty.live_bytes >= 0);

        if (pdb) {
            projection_store_tx_lock();
            (void)sqlite3_exec(pdb,
                "CREATE TABLE IF NOT EXISTS compact_churn("
                "k INTEGER PRIMARY KEY, v BLOB)",
                NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            (void)sqlite3_exec(pdb, "BEGIN", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            sqlite3_stmt *ins = NULL;
            if (sqlite3_prepare_v2(pdb,
                    "INSERT INTO compact_churn(k, v) VALUES(?, ?)", -1, &ins,
                    NULL) == SQLITE_OK) {
                static uint8_t payload[2048];
                memset(payload, 0x5a, sizeof(payload));
                for (int i = 0; i < 4000; i++) {
                    sqlite3_reset(ins);
                    sqlite3_bind_int(ins, 1, i);
                    sqlite3_bind_blob(ins, 2, payload, sizeof(payload),
                                      SQLITE_STATIC);
                    (void)sqlite3_step(ins);  // raw-sql-ok:test-fixture-seeding
                }
                sqlite3_finalize(ins);
            }
            (void)sqlite3_exec(pdb, "COMMIT", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            projection_store_tx_unlock();
        }

        struct projection_store_usage grown;
        PS_CHECK("compact: the store grew", projection_store_usage(&grown) &&
                 grown.file_bytes > 4 * 1024 * 1024);

        /* Delete nearly everything. The freed pages stay in the file's
         * FREELIST; the file does not shrink by itself. */
        if (pdb) {
            projection_store_tx_lock();
            (void)sqlite3_exec(pdb, "DELETE FROM compact_churn WHERE k >= 40",
                               NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            projection_store_tx_unlock();
        }

        struct projection_store_usage wasted;
        bool measured_waste = projection_store_usage(&wasted);
        PS_CHECK("compact: deleting rows does NOT shrink the file",
                 measured_waste && wasted.file_bytes >= grown.file_bytes * 9 / 10);
        PS_CHECK("compact: the freed space is visible as free bytes",
                 measured_waste && wasted.free_bytes > wasted.live_bytes);
    }
    return failures;
}

static int64_t ps_pragma_int(sqlite3 *pdb, const char *sql)
{
    int64_t v = INT64_MIN;
    sqlite3_stmt *q = NULL;
    projection_store_tx_lock();
    if (pdb && sqlite3_prepare_v2(pdb, sql, -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW)  // raw-sql-ok:test-fixture-seeding
        v = sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    projection_store_tx_unlock();
    return v;
}

/* progress.kv WAL bound: a 16 MiB autocheckpoint window instead of the
 * per-batch 4 MiB default, and a 32 MiB cap on the -wal file. */
static int ps_test_projection_wal_bound(sqlite3 *pdb)
{
    int failures = 0;
    PS_CHECK("wal bound: wal_autocheckpoint is 4096 pages",
             ps_pragma_int(pdb, "PRAGMA wal_autocheckpoint") == 4096);
    PS_CHECK("wal bound: journal_size_limit is 32 MiB",
             ps_pragma_int(pdb, "PRAGMA journal_size_limit") == 33554432);
    return failures;
}

/* Shutdown raises the thread-registry flag long before release-resources
 * runs projection_store_close(); an over-bound store must refuse to start
 * (or continue) its VACUUM from that moment, with the store still open. */
static int ps_test_compact_shutdown_cancel(sqlite3 *pdb)
{
    int failures = 0;
    struct projection_store_usage before, after, now;
    thread_registry_request_shutdown();
    bool compacted = projection_store_compact_if_needed(
        1024 * 1024, 250, &before, &after);
    PS_CHECK("shutdown cancel: the store is still open",
             projection_store_db() == pdb && pdb != NULL);
    PS_CHECK("shutdown cancel: the store was over its bound",
             projection_store_over_bound(&before, 1024 * 1024, 250));
    PS_CHECK("shutdown cancel: requested shutdown aborts the VACUUM",
             !compacted);
    PS_CHECK("shutdown cancel: the file was not rewritten",
             projection_store_usage(&now) &&
             now.file_bytes == before.file_bytes);
    thread_registry_reset_for_test();
    PS_CHECK("shutdown cancel: flag cleared for the remaining cases",
             !thread_registry_shutdown_requested());
    return failures;
}

static int ps_test_compact_bounds(sqlite3 *pdb, const char *dir)
{
    int failures = 0;
    {
        /* A bound the store is inside must not trigger a rewrite. */
        PS_CHECK("compact: an in-bound store is left alone",
                 !projection_store_compact_if_needed(1024LL * 1024 * 1024, 250,
                                                     NULL, NULL));

        /* The real bound: 1 MB floor, 250% ratio. The store is now several
         * megabytes of file over a few tens of kilobytes of live data. */
        struct projection_store_usage before, after;
        bool compacted = projection_store_compact_if_needed(
            1024 * 1024, 250, &before, &after);
        PS_CHECK("compact: an over-bound store is compacted", compacted);
        PS_CHECK("compact: the FILE shrank, not just the row count",
                 compacted && after.file_bytes < before.file_bytes);
        PS_CHECK("compact: the file is now within the bound",
                 compacted &&
                 !projection_store_over_bound(&after, 1024 * 1024, 250));
        PS_CHECK("compact: almost no free space is left",
                 compacted && after.free_bytes <= after.file_bytes / 10);

        /* The surviving rows must still be there — a bound that loses data
         * is not a bound. */
        if (pdb) {
            projection_store_tx_lock();
            sqlite3_stmt *q = NULL;
            int64_t rows = -1;
            if (sqlite3_prepare_v2(pdb, "SELECT COUNT(*) FROM compact_churn",
                                   -1, &q, NULL) == SQLITE_OK &&
                sqlite3_step(q) == SQLITE_ROW)  // raw-sql-ok:test-fixture-seeding
                rows = sqlite3_column_int64(q, 0);
            sqlite3_finalize(q);
            projection_store_tx_unlock();
            PS_CHECK("compact: the surviving rows survived", rows == 40);
        }

        /* Running it again is a no-op: the store is dense, so the bound must
         * not cause a rewrite loop. */
        PS_CHECK("compact: a compacted store is not compacted again",
                 !projection_store_compact_if_needed(1024 * 1024, 250, NULL,
                                                     NULL));

        projection_store_close();
        progress_store_close();
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

static int ps_test_progress_compact(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "compact");
        PS_CHECK("compact: kernel open", progress_store_open(dir));
        PS_CHECK("compact: projection open", projection_store_open(dir));

        sqlite3 *pdb = projection_store_db();
        PS_CHECK("compact: projection handle live", pdb != NULL);

        failures += ps_test_projection_wal_bound(pdb);
        failures += ps_test_compact_grow_and_drop(pdb);
        failures += ps_test_compact_shutdown_cancel(pdb);
        failures += ps_test_compact_bounds(pdb, dir);
    }
    return failures;
}

static int ps_test_compact_under_lock(void)
{
    int failures = 0;
    {
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "progress_store", "compact_lock");
        PS_CHECK("lock: kernel open", progress_store_open(dir));
        PS_CHECK("lock: projection open", projection_store_open(dir));

        /* Make the store over-bound so compact_if_needed attempts a VACUUM. */
        sqlite3 *pdb = projection_store_db();
        if (pdb) {
            projection_store_tx_lock();
            (void)sqlite3_exec(pdb,
                "CREATE TABLE IF NOT EXISTS lock_churn(k INTEGER PRIMARY KEY, v BLOB)",
                NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            (void)sqlite3_exec(pdb, "BEGIN", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            sqlite3_stmt *ins = NULL;
            if (sqlite3_prepare_v2(pdb,
                    "INSERT INTO lock_churn(k, v) VALUES(?, ?)", -1, &ins,
                    NULL) == SQLITE_OK) {
                static uint8_t payload[2048];
                memset(payload, 0x5a, sizeof(payload));
                for (int i = 0; i < 4000; i++) {
                    sqlite3_reset(ins);
                    sqlite3_bind_int(ins, 1, i);
                    sqlite3_bind_blob(ins, 2, payload, sizeof(payload),
                                      SQLITE_STATIC);
                    (void)sqlite3_step(ins);  // raw-sql-ok:test-fixture-seeding
                }
                sqlite3_finalize(ins);
            }
            (void)sqlite3_exec(pdb, "COMMIT", NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            (void)sqlite3_exec(pdb, "DELETE FROM lock_churn WHERE k >= 40",
                               NULL, NULL, NULL);  // raw-sql-ok:test-fixture-seeding
            projection_store_tx_unlock();
        }

        struct pc_lock_holder_arg holder = { false, false, 300 };
        pthread_t thread;
        int spawn_rc = pthread_create(&thread, NULL, pc_lock_holder, &holder);
        PS_CHECK("lock: holder thread spawned", spawn_rc == 0);

        if (spawn_rc == 0) {
            /* Wait for the holder to own the lock before racing
             * compact_if_needed against it. */
            for (int spins = 0; spins < 2000 && !atomic_load(&holder.started);
                 spins++)
                lo_sleep_ms(1);
            PS_CHECK("lock: holder confirmed it holds the tx lock",
                     atomic_load(&holder.started));

            struct projection_store_usage before, after;
            bool compacted = projection_store_compact_if_needed(
                1024 * 1024, 250, &before, &after);

            /* The call above returns only after acquiring the blocking tx
             * lock, which the holder releases when `released` flips true; a
             * concurrent VACUUM would show `released` still false here. */
            PS_CHECK("compact: never observed as running before the holder "
                     "released the lock",
                     atomic_load(&holder.released));
            PS_CHECK("compact: still compacted correctly after the wait",
                     compacted && after.file_bytes <= before.file_bytes);

            pthread_join(thread, NULL);
        }

        projection_store_close();
        progress_store_close();
        test_cleanup_tmpdir(dir);
    }
    return failures;
}

#ifndef _WIN32
static int ps_test_existing_other_directory(int dirfd)
{
    int failures = 0; char other[256];
    test_make_tmpdir(other, sizeof(other), "progress_store", "existing_other");
    int otherfd = open(other, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    struct stat original = {0}, different = {0};
    bool distinct = dirfd >= 0 && otherfd >= 0 && fstat(dirfd, &original) == 0 &&
        fstat(otherfd, &different) == 0 && S_ISDIR(original.st_mode) && S_ISDIR(different.st_mode) &&
        different.st_uid == geteuid() && !(different.st_mode & 077) &&
        (original.st_dev != different.st_dev || original.st_ino != different.st_ino);
    sqlite3 *retained = progress_store_db();
    PS_CHECK("existing-only second directory is distinct", distinct);
    PS_CHECK("existing-only rejects different directory", distinct && retained &&
        !progress_store_directory_matches_fd(retained, otherfd));
    PS_CHECK("existing-only retains original singleton and directory", retained &&
        progress_store_db() == retained && progress_store_directory_matches_fd(retained, dirfd));
    if (otherfd >= 0) close(otherfd);
    test_cleanup_tmpdir(other);
    return failures;
}
#endif

static atomic_uint ps_denied_scans;
static atomic_bool ps_allow_first_scan;

static int ps_deny_quickcheck(void *arg, int action, const char *name,
                              const char *value, const char *db, const char *source)
{
    (void)arg; (void)value; (void)db; (void)source;
    if (action == SQLITE_PRAGMA && name && sqlite3_stricmp(name, "quick_check") == 0) {
        if (atomic_exchange(&ps_allow_first_scan, false)) return SQLITE_OK;
        atomic_fetch_add(&ps_denied_scans, 1u);
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static int ps_authorize_connection(sqlite3 *db, char **error,
                                   const sqlite3_api_routines *api)
{
    (void)error; (void)api;
    return sqlite3_set_authorizer(db, ps_deny_quickcheck, NULL);
}

#ifndef _WIN32
static int ps_test_fresh_projection_check_denied(void)
{
    int failures = 0;
    char dir[256], path[512], events[1024];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "fresh_denied");
    snprintf(path, sizeof(path), "%s/progress.kv", dir);
    PS_CHECK("seed corrupt projection", ps_seed_projection_without_receipt(dir, path) &&
             ps_corrupt_projection_page(path));
    event_log_init();
    atomic_store(&ps_allow_first_scan, true);
    atomic_store(&ps_denied_scans, 0u);
    bool armed = sqlite3_auto_extension((void (*)(void))ps_authorize_connection) == SQLITE_OK;
    PS_CHECK("install fresh scan authorizer", armed);
    bool opened = projection_store_open(dir);
    if (opened) projection_store_close();
    if (armed) (void)sqlite3_cancel_auto_extension((void (*)(void))ps_authorize_connection);
    atomic_store(&ps_allow_first_scan, false);
    PS_CHECK("confirmed corrupt original archived", ps_count_corrupt_projection(dir) > 0);
    PS_CHECK("fresh check denied exactly once", !opened && atomic_load(&ps_denied_scans) == 1u);
    size_t n = event_dump_json_filtered(events, sizeof(events), 1, event_type_name(EV_RECOVERY_ACTION));
    PS_CHECK("latest recovery event identifies incomplete fresh scan",
             n > 0 && n < sizeof(events) &&
             strstr(events, "action=projection_store_check_incomplete reason=quick_check_incomplete") != NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}
#endif

static bool ps_integrity_witness_present(sqlite3 *db)
{
    sqlite3_stmt *stmt = NULL;
    bool found = sqlite3_prepare_v2(db, "SELECT v FROM integrity_witness", -1, &stmt, NULL) == SQLITE_OK &&
                 sqlite3_step(stmt) == SQLITE_ROW && sqlite3_column_int(stmt, 0) == 37;
    sqlite3_finalize(stmt);
    return found;
}

static int ps_test_incomplete_check(bool projection)
{
    int failures = 0;
    char dir[256], path[512], receipt[544];
    struct stat before = {0}, after = {0};
    bool (*open_store)(const char *) = projection ? projection_store_open : progress_store_open;
    void (*close_store)(void) = projection ? projection_store_close : progress_store_close;
    sqlite3 *(*store_db)(void) = projection ? projection_store_db : progress_store_db;
    test_make_tmpdir(dir, sizeof(dir), "progress_store", projection ? "projection_denied" : "consensus_denied");
    snprintf(path, sizeof(path), "%s/%s", dir, projection ? "progress.kv" : "consensus.db");
    snprintf(receipt, sizeof(receipt), "%s.clean", path);
    bool seeded = open_store(dir) && sqlite3_exec(store_db(),
        "CREATE TABLE integrity_witness(v INTEGER); INSERT INTO integrity_witness VALUES(37)",
        NULL, NULL, NULL) == SQLITE_OK;
    close_store();
    PS_CHECK("valid store seeded before denied scan", seeded && stat(path, &before) == 0);
    if (projection) PS_CHECK("require projection scan", unlink(receipt) == 0);
    atomic_store(&ps_denied_scans, 0u);
    bool armed = sqlite3_auto_extension((void (*)(void))ps_authorize_connection) == SQLITE_OK;
    PS_CHECK("authorizer installed", armed);
    bool opened = open_store(dir);
    if (opened) close_store();
    if (armed) (void)sqlite3_cancel_auto_extension((void (*)(void))ps_authorize_connection);
    PS_CHECK("incomplete check refuses open", !opened && atomic_load(&ps_denied_scans) == 1u);
    PS_CHECK("original path accessible after denied scan", stat(path, &after) == 0);
    PS_CHECK("incomplete check preserves original file", before.st_dev == after.st_dev && before.st_ino == after.st_ino);
    PS_CHECK("incomplete check creates no quarantine archive",
             (projection ? ps_count_corrupt_projection(dir) : ps_count_corrupt(dir)) == 0);
    bool readable = open_store(dir) && ps_integrity_witness_present(store_db());
    PS_CHECK("original data accessible after scan authority returns", readable);
    close_store();
    test_cleanup_tmpdir(dir);
    return failures;
}

static int ps_test_existing_only(void)
{
    int failures = 0;
    char dir[256], path[512];
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "existing_only");
    snprintf(path, sizeof(path), "%s/consensus.db", dir);
    PS_CHECK("existing-only refuses missing", !progress_store_open_existing(dir));
    PS_CHECK("missing file not created", access(path, F_OK) != 0);
    PS_CHECK("existing fixture create", progress_store_open(dir));
    char err[256] = {0};
    PS_CHECK("current marker written", consensus_db_write_schema_marker(progress_store_db(), err, sizeof(err)));
    progress_store_close();
    PS_CHECK("current kernel opens", progress_store_open_existing(dir));
#ifndef _WIN32
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
    PS_CHECK("retained directory matches", dirfd >= 0 && progress_store_directory_matches_fd(progress_store_db(), dirfd));
    failures += ps_test_existing_other_directory(dirfd);
    if (dirfd >= 0) close(dirfd);
#endif
    progress_store_close();
#ifndef _WIN32
    char linkdir[256], linkpath[512];
    test_make_tmpdir(linkdir, sizeof(linkdir), "progress_store", "existing_link");
    snprintf(linkpath, sizeof(linkpath), "%s/consensus.db", linkdir);
    PS_CHECK("symlink fixture created", symlink(path, linkpath) == 0);
    PS_CHECK("symlink kernel refused", !progress_store_open_existing(linkdir));
    unlink(linkpath);
    test_cleanup_tmpdir(linkdir);
    PS_CHECK("symlink target remains valid", progress_store_open_existing(dir));
    progress_store_close();
#endif
    sqlite3 *db = NULL;
    PS_CHECK("old schema fixture open", sqlite3_open(path, &db) == SQLITE_OK);
    const unsigned char old[4] = {0};
    PS_CHECK("old marker write", progress_meta_set(db, CONSENSUS_DB_SCHEMA_VERSION_KEY, old, sizeof(old)));
    if (db) sqlite3_close(db);
    PS_CHECK("old schema refused", !progress_store_open_existing(dir));
    db = NULL;
    PS_CHECK("old schema still present", sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    unsigned char out[4] = {1}; size_t got = 0; bool found = false;
    PS_CHECK("old marker preserved", db && progress_meta_get_blob_exact(db, CONSENSUS_DB_SCHEMA_VERSION_KEY, out, sizeof(out), &got, &found) && found && got == sizeof(old) && memcmp(out, old, sizeof(old)) == 0);
    if (db) sqlite3_close(db);
    test_cleanup_tmpdir(dir);
    test_make_tmpdir(dir, sizeof(dir), "progress_store", "existing_corrupt");
    snprintf(path, sizeof(path), "%s/consensus.db", dir);
    FILE *fp = fopen(path, "wb");
    bool wrote = fp && fwrite("broken", 1, 6, fp) == 6;
    if (fp && fclose(fp) != 0) wrote = false;
    PS_CHECK("corrupt fixture created", wrote);
    PS_CHECK("corrupt kernel refused", !progress_store_open_existing(dir));
    char bytes[7] = {0};
    fp = fopen(path, "rb");
    bool preserved = fp && fread(bytes, 1, 6, fp) == 6 && memcmp(bytes, "broken", 6) == 0;
    if (fp) fclose(fp);
    PS_CHECK("corrupt kernel preserved", preserved);
    test_cleanup_tmpdir(dir);
    return failures;
}

int test_progress_store(void)
{
    printf("\n=== progress_store tests ===\n");
    int failures = 0;

    blocker_module_init();

    /* ── open creates file + table, idempotent on same path ────────── */
    failures += ps_test_open_creates_store();
    failures += ps_test_checked_busy_close();
    failures += ps_test_checkpoint_busy_close();

    /* ── cursor persistence: stage cursor survives close + reopen ──── */
    failures += ps_test_cursor_persist();

    /* ── dump_state_json shape ─────────────────────────────────────── */
    failures += ps_test_dump_state_shape();

    /* ── input validation ──────────────────────────────────────────── */
    failures += ps_test_input_validation();

    /* ── progress_meta k/v API (S-4b) ───────────────────────────────── */
    failures += ps_test_progress_meta();

    /* ── integrity quick_check + quarantine self-heal ──────────────────────
     * On open the store runs PRAGMA quick_check; a non-"ok" verdict
     * quarantines the file aside (rename -> progress.kv.corrupt.<ts>...) and
     * reopens a FRESH, empty store so boot can re-seed and re-fold; mirrors
     * node.db's node_db_quick_check_ok path. Proves three things:
     *   (a) a HEALTHY store reopens with NO quarantine (no false positive),
     *   (b) a page-garbled store is detected, quarantined, and reopens as a
     *       fresh, queryable, EMPTY store,
     *   (c) it is auto-terminating (one quarantine, not a loop). */
    failures += ps_test_consensus_quarantine();

    /* ── FUTURE schema marker (binary downgrade) refuses the open ──────────
     * A consensus.db written by a NEWER binary (schema marker version >
     * CONSENSUS_DB_SCHEMA_VERSION) must refuse the open outright (see
     * consensus_db_schema_is_downgrade() / progress_store_open()). Proves:
     * (1) a current-version marker opens, (2) a future-version marker makes
     * the NEXT open fail (no handle), (3) the file is untouched: a refusal,
     * not a quarantine or a rewrite. */
    failures += ps_test_future_schema_refusal();

    /* ── projection_store integrity quick_check + quarantine self-heal ────
     * projection_store's progress.kv projection tables (address_index /
     * txindex / created_outputs) are rebuildable, but a corrupt file left in
     * place would surface as a mid-fold SQLITE_CORRUPT with no named blocker.
     * Both stores run the SAME shared gate (sqlite_integrity_gate.c). Proves:
     *   (a) a HEALTHY store reopens with NO quarantine,
     *   (b) a page-garbled store is detected, quarantined, and reopens as a
     *       fresh, queryable, EMPTY store,
     *   (c) it is auto-terminating (one quarantine, not a loop). */
    for (unsigned receipt_version = 1; receipt_version <= 3; receipt_version++) {
        failures += ps_test_projection_quarantine(receipt_version);
    }

    /* ── projection_store split: independent connection + lock-order
     *    concurrency ────────────────────────────────────────────────
     * The projection handle is a SECOND sqlite3 connection to the SAME
     * progress.kv file. Two threads writing concurrently (kernel handle under
     * progress_store_tx_lock, projection handle under projection_store_tx_lock)
     * must not deadlock (disjoint mutex domains; WAL single-writer resolved by
     * busy_timeout) and both must commit their own row. */
    failures += ps_test_projection_split();

    /* ── progress.kv stays inside its size bound under churn ─────────
     * Compaction keeps the file from tracking the high-water mark of
     * everything ever indexed. Fill a projection table, delete almost all of
     * it, and prove the FILE shrinks, not just the row count. */
    failures += ps_test_progress_compact();

    /* ── compaction never runs a VACUUM while a writer holds the tx lock ──
     * projection_store_compact_if_needed() calls the BLOCKING
     * projection_store_tx_lock(), the same recursive mutex every writer
     * (address_index_service, txindex_projection_service) takes via
     * projection_store_tx_trylock(), so it can only block until the writer
     * releases. A background thread holds the lock across a sleep; the
     * compaction call here must not observe the lock as free (and start its
     * VACUUM) until that thread has released it. */
    failures += ps_test_compact_under_lock();

    /* The integrity scan, off the boot thread — each fixture is its own
     * function so this one stays inside the complexity cap. */
    failures += ps_test_projection_scan_deferred();
    failures += ps_test_projection_scan_unfinished();
    failures += ps_test_projection_scan_after_close();
    failures += ps_test_projection_scan_quarantine();
    failures += ps_test_projection_receipt_reader_blocked();

    failures += ps_test_incomplete_check(false);
    failures += ps_test_incomplete_check(true);
#ifndef _WIN32
    failures += ps_test_fresh_projection_check_denied();
#endif
    failures += ps_test_existing_only();
    printf("progress_store: %d failures\n", failures);

    return failures;
}

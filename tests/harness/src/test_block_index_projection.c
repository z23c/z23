/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for the block_index_projection
 * (engine/modules/storage/src/block_index_projection.c).
 *
 * Coverage matrix (one run_* function below per numbered case):
 *   1. open_close_clean       — open empty, close, reopen, offset=0
 *   2. single_header_consumed — emit 1 header event; catch_up; get() returns it
 *   3. get_by_height          — insert 3 entries at heights 100/200/300
 *   4. iterate_canonical      — iterate returns entries in (height, hash) order
 *   5. replay_idempotent      — second catch_up is a no-op
 *   6. reorg_replace          — INSERT then INSERT (same hash, different
 *                                nStatus); final state reflects second write
 *   7. commitment_canonical   — 3 entries in scrambled insertion order;
 *                                commitment matches a 4th projection that
 *                                inserted in different order
 *   8. resume_from_partial    — emit 1000 events; rewind last_consumed_offset
 *                                to mid-stream; reopen; catch_up consumes only
 *                                the suffix
 *   9. collision_accounting_cached_stmt — re-inserting the SAME hash bumps
 *                                replace_collisions_total; a fresh distinct
 *                                hash right after does NOT (proves the
 *                                was_present check isn't stuck on a stale
 *                                cached statement)
 *  10. payload_roundtrip     — EV_BLOCK_HEADER serialize/parse preserves
 *                                every field, including the variable-length
 *                                solution bytes
 *  11. bound_dirty_delta     — exact flat identity admits only post-bind
 *                                unique hashes; tamper falls back
 *  12. catch_up_wal_budget   — enough headers to cross a lowered WAL budget
 *                                more than once; peak -wal stays within one
 *                                batch of the bound; final TRUNCATE still 0
 *  13. catch_up_wal_reader   — get() from a second thread during catch-up;
 *                                no deadlock, budget still held
 *  14. page_cache_pragmas    — open applies PRAGMA cache_size=-BIP_PAGE_CACHE_KIB;
 *                                ZCL_BIP_PAGE_CACHE_KIB=4096 → -4096;
 *                                out-of-range override is ignored
 *  15. replay_resume_after_kill — SIGKILL-style exit mid-replay; reopen resumes
 *                                from the last commit, no loss, no duplicate
 *  16. passive_checkpoint_then_close — PASSIVE checkpoint after catch-up keeps
 *                                the db readable; close leaves no WAL bytes
 *  31. release_steady_cache   — rss-trim release arm resets cache_size to
 *                                BIP_STEADY_PAGE_CACHE_KIB; valid env override
 *                                still wins; mmap stays at BIP_MMAP_BYTES;
 *                                a real progress store's PRAGMA cache_size/
 *                                mmap_size match the PROGRESS_STORE_*_CEIL
 *                                clamps from storage/memory_profile.h
 *
 * Scratch files live under ./test-tmp/bip_<pid>_<tag>/ in line with the
 * project's no-/tmp convention. */

#include "test/test_core.h"

#include "platform/time_compat.h"
#include "platform/os_proc.h"
#include "util/storage_pacing.h"
#include "util/boot_scan.h"
#include "util/hw_profile.h"
#include "util/mem_pressure.h"
#include "storage/block_index_projection.h"
#include "storage/progress_store.h"
#include "storage/memory_profile.h"
#include "storage/event_log.h"
#include "storage/event_log_payloads.h"
#include "test_group_catalog.h"
#include "../../../engine/modules/storage/src/block_index_projection_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <sys/wait.h>

#define BIP_CHECK(name, expr) do { \
    printf("block_index_projection: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); (*failures)++; } \
} while (0)

/* ── Tmpdir helpers ────────────────────────────────────────────────── */

static int bip_mkdir_p(const char *p)
{
    if (mkdir(p, 0700) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

static void bip_ensure_root(void)
{
    bip_mkdir_p("./test-tmp");
}

static void bip_cleanup_dir(const char *dir)
{
    test_cleanup_tmpdir(dir);
}

static off_t bip_file_size(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? st.st_size : (off_t)-1;
}

/* Build a synthetic ev_block_header. `seed` differentiates every field
 * so collisions are obvious. */
static void make_header(struct ev_block_header *h, uint8_t *solution,
                        size_t solution_size, uint32_t seed,
                        int32_t height, uint32_t nStatus)
{
    memset(h, 0, sizeof(*h));
    /* hash: seed in first 4 bytes, repeat for visual debug */
    for (int i = 0; i < 32; i++)
        h->hash[i] = (uint8_t)((seed >> ((i % 4) * 8)) & 0xFF);
    for (int i = 0; i < 32; i++)
        h->hashPrev[i] = (uint8_t)((seed + 1) >> ((i % 4) * 8) & 0xFF);
    h->height        = height;
    h->nStatus       = nStatus;
    h->nFile         = (int32_t)(seed % 16);
    h->nDataPos      = seed * 4 + 100;
    h->nUndoPos      = seed * 4 + 200;
    h->nTime         = 1700000000u + seed;
    h->nBits         = 0x1d00ffffu;
    for (int i = 0; i < 32; i++) h->nNonce[i] = (uint8_t)(seed + i);
    for (int i = 0; i < 32; i++) h->hashMerkleRoot[i] = (uint8_t)(seed * 2 + i);
    for (int i = 0; i < 32; i++) h->hashFinalSaplingRoot[i] = 0;
    h->nVersion      = 4;
    h->nTx           = 1;
    h->nSolutionSize = (uint16_t)solution_size;
    for (size_t i = 0; i < solution_size; i++)
        solution[i] = (uint8_t)((seed + i) & 0xFF);
}

static bool emit_header(event_log_t *log, const struct ev_block_header *h,
                        const uint8_t *solution)
{
    size_t bufcap = ev_block_header_wire_size(h->nSolutionSize);
    uint8_t buf[256 + 1344];
    if (bufcap > sizeof(buf)) return false;
    size_t written = 0;
    if (!ev_block_header_serialize(h, solution, buf, bufcap, &written))
        return false;
    return event_log_append(log, EV_BLOCK_HEADER, buf, written) != UINT64_MAX;
}

static bool emit_status(event_log_t *log, const struct ev_block_header *h)
{
    struct ev_block_status status = {
        .nStatus = h->nStatus, .nFile = h->nFile,
        .nDataPos = h->nDataPos, .nUndoPos = h->nUndoPos, .nTx = h->nTx,
    };
    memcpy(status.hash, h->hash, 32);
    uint8_t wire[EV_BLOCK_STATUS_WIRE_LEN];
    return ev_block_status_serialize(&status, wire) &&
           event_log_append(log, EV_BLOCK_STATUS, wire, sizeof(wire)) !=
               UINT64_MAX;
}

/* ── Test 1: open_close_clean ──────────────────────────────────────── */

static bool store_cursor_text(const char *path, const char *text, int len)
{
    sqlite3 *raw = NULL;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_open_v2(path, &raw, SQLITE_OPEN_READWRITE, NULL);
    if (rc == SQLITE_OK)
        rc = sqlite3_prepare_v2(raw,
            "INSERT OR REPLACE INTO projection_meta(k,v) "
            "VALUES('last_consumed_offset',?)", -1, &stmt, NULL);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_text(stmt, 1, text, len, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    int close_rc = raw ? sqlite3_close(raw) : SQLITE_OK;
    return rc == SQLITE_DONE && close_rc == SQLITE_OK;
}

static void check_cursor_text(const char *path, event_log_t *log, int *failures)
{
    static const struct {
        const char *label, *text;
        int len;
        uint64_t expected;
    } cases[] = {
        {"cursor: trailing junk defaults", "7junk", 5, 0},
        {"cursor: embedded NUL defaults", "7\0x", 3, 0},
        {"cursor: negative defaults", "-1", 2, 0},
        {"cursor: overflow defaults", "18446744073709551616", 20, 0},
        {"cursor: empty defaults", "", 0, 0},
        {"cursor: leading space defaults", " 7", 2, 0},
        {"cursor: plus sign defaults", "+7", 2, 0},
        {"cursor: trailing space defaults", "7 ", 2, 0},
        {"cursor: leading zero retained", "007", 3, 7},
        {"cursor: zero retained", "0", 1, 0},
        {"cursor: nonzero retained", "7", 1, 7},
        {"cursor: maximum retained", "18446744073709551615", 20, UINT64_MAX},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool stored = store_cursor_text(path, cases[i].text, cases[i].len);
        BIP_CHECK("cursor: exact-length fixture stored", stored);
        if (!stored) continue;
        block_index_projection_t *p = block_index_projection_open(path, log);
        BIP_CHECK("cursor: reopen succeeds", p != NULL);
        if (p) {
            /* Observe the production-restored cursor, not read_meta_u64. */
            BIP_CHECK(cases[i].label, p->last_consumed_offset == cases[i].expected);
            block_index_projection_close(p);
        }
    }
}

static int run_open_close_clean(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "open_close");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    BIP_CHECK("open_close: event log opens", log != NULL);
    if (!log) goto done;

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    BIP_CHECK("open_close: projection opens cleanly", p != NULL);
    if (!p) { event_log_close(log); goto done; }

    BIP_CHECK("open_close: count=0 on fresh",
              block_index_projection_count(p) == 0);

    uint64_t off = block_index_projection_catch_up(p);
    BIP_CHECK("open_close: catch_up returns 0 (empty log)", off == 0);

    block_index_projection_close(p);

    /* Reopen — cursor should still be 0. */
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("open_close: reopen succeeds", p != NULL);
    if (p) {
        BIP_CHECK("open_close: reopen count=0",
                  block_index_projection_count(p) == 0);
        block_index_projection_close(p);
    }
    check_cursor_text(db_path, log, failures);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 2: single_header_consumed ────────────────────────────────── */

#if !defined(_WIN32)
static bool bip_test_cancel(void *ctx) { return *(bool *)ctx; }
static void bip_snapshot_isolation(block_index_projection_t *p, int fd, const struct ev_block_header *h, bip_existing_snapshot_t *reader, int *failures)
{
    struct disk_block_index out;
    bool saved = sqlite3_exec(p->db, "CREATE TEMP TABLE bip_saved AS SELECT blob FROM block_index", NULL, NULL, NULL) == SQLITE_OK;
    bool updated = saved && sqlite3_exec(p->db, "UPDATE block_index SET blob=CAST(substr(blob,1,68)||x'78563412'||substr(blob,73) AS BLOB)", NULL, NULL, NULL) == SQLITE_OK;
    BIP_CHECK("snapshot retains original committed row", updated && block_index_projection_snapshot_lookup(reader, h->hash, &out) == BIP_SNAPSHOT_PRESENT && out.nStatus == h->nStatus);
    bip_existing_snapshot_t *newer = NULL;
    bool opened_new = updated && block_index_projection_snapshot_open(fd, NULL, NULL, &newer) == BIP_SNAPSHOT_OK;
    BIP_CHECK("new snapshot sees committed change", opened_new && block_index_projection_snapshot_lookup(newer, h->hash, &out) == BIP_SNAPSHOT_PRESENT && out.nStatus == 0x12345678u);
    if (newer) BIP_CHECK("new snapshot closes", block_index_projection_snapshot_close(newer));
    BIP_CHECK("restore exact original row", saved && sqlite3_exec(p->db, "UPDATE block_index SET blob=(SELECT blob FROM bip_saved); DROP TABLE bip_saved", NULL, NULL, NULL) == SQLITE_OK);
}
static void bip_snapshot_consistency(block_index_projection_t *p, int fd, const struct ev_block_header *h, int *failures)
{
    bip_existing_snapshot_t *reader = NULL;
    bool stop = false;
    struct disk_block_index out, before;
    memset(&out, 0x5a, sizeof(out)); before = out;
    BIP_CHECK("snapshot opens retained projection", fd >= 0 &&
        block_index_projection_snapshot_open(fd, bip_test_cancel, &stop, &reader) == BIP_SNAPSHOT_OK);
    if (reader) {
        BIP_CHECK("snapshot returns exact row", block_index_projection_snapshot_lookup(reader, h->hash, &out) == BIP_SNAPSHOT_PRESENT && out.nHeight == h->height);
        uint8_t missing[32]; memset(missing, 0x7e, sizeof(missing)); out = before;
        BIP_CHECK("snapshot missing preserves output", block_index_projection_snapshot_lookup(reader, missing, &out) == BIP_SNAPSHOT_ABSENT && memcmp(&out, &before, sizeof(out)) == 0);
        bip_snapshot_isolation(p, fd, h, reader, failures);
        out = before;
        bool moved = renameat(fd, "block_index_projection.db", fd, "moved.db") == 0;
        BIP_CHECK("snapshot detects replaced namespace", moved && block_index_projection_snapshot_lookup(reader, h->hash, &out) == BIP_SNAPSHOT_LOOKUP_ERROR);
        BIP_CHECK("snapshot restores fixture namespace", moved && renameat(fd, "moved.db", fd, "block_index_projection.db") == 0);
        stop = true;
        BIP_CHECK("snapshot stop preserves output", block_index_projection_snapshot_lookup(reader, h->hash, &out) == BIP_SNAPSHOT_LOOKUP_STOPPED && memcmp(&out, &before, sizeof(out)) == 0);
        BIP_CHECK("snapshot closes", block_index_projection_snapshot_close(reader));
    }
}
static void bip_snapshot_missing_shm(int fd, int *failures)
{
    bip_existing_snapshot_t *other = NULL;
    struct stat ignored;
    bool have_wal = fstatat(fd, "block_index_projection.db-wal", &ignored, AT_SYMLINK_NOFOLLOW) == 0;
    bool moved_shm = have_wal && renameat(fd, "block_index_projection.db-shm", fd, "saved.shm") == 0;
    other = NULL;
    BIP_CHECK("WAL without SHM refused before open", moved_shm && block_index_projection_snapshot_open(fd, NULL, NULL, &other) == BIP_SNAPSHOT_ERROR && other == NULL && fstatat(fd, "block_index_projection.db-shm", &ignored, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT);
    BIP_CHECK("restore SHM fixture", moved_shm && renameat(fd, "saved.shm", fd, "block_index_projection.db-shm") == 0);
}
static void bip_snapshot_namespace(int fd, int *failures)
{
    bip_existing_snapshot_t *moved_reader = NULL;
    bool opened_moved = block_index_projection_snapshot_open(fd, NULL, NULL, &moved_reader) == BIP_SNAPSHOT_OK;
    bool moved_for_close = opened_moved && renameat(fd, "block_index_projection.db", fd, "moved.db") == 0;
    BIP_CHECK("snapshot close refuses changed identity", moved_for_close && !block_index_projection_snapshot_close(moved_reader));
    if (opened_moved && !moved_for_close) (void)block_index_projection_snapshot_close(moved_reader);
    BIP_CHECK("restore database name after close", moved_for_close && renameat(fd, "moved.db", fd, "block_index_projection.db") == 0);
    bool made_wrong = mkdirat(fd, "wrong", 0700) == 0;
    int wrong = made_wrong ? openat(fd, "wrong", O_RDONLY | O_DIRECTORY | O_CLOEXEC) : -1;
    bip_existing_snapshot_t *other = NULL;
    BIP_CHECK("snapshot rejects wrong namespace", wrong >= 0 && block_index_projection_snapshot_open(wrong, NULL, NULL, &other) == BIP_SNAPSHOT_ERROR && other == NULL);
    bip_snapshot_missing_shm(fd, failures);
    if (wrong >= 0) close(wrong);
    if (made_wrong) (void)unlinkat(fd, "wrong", AT_REMOVEDIR);
    bool stop = true;
    bip_existing_snapshot_t *reader = NULL;
    BIP_CHECK("snapshot open observes stop", block_index_projection_snapshot_open(fd, bip_test_cancel, &stop, &reader) == BIP_SNAPSHOT_STOPPED && reader == NULL);
}
static void bip_snapshot_cases(block_index_projection_t *p, const char *dir, const struct ev_block_header *h, int *failures)
{
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    bip_snapshot_consistency(p, fd, h, failures);
    bip_snapshot_namespace(fd, failures);
    if (fd >= 0) close(fd);
}
#endif

#if !defined(_WIN32)
static void bip_snapshot_oversize(block_index_projection_t *p, int dirfd, const struct ev_block_header *h, int *failures)
{
    struct disk_block_index got;
    char sql[256];
    snprintf(sql, sizeof(sql), "UPDATE block_index SET blob=CAST(substr(blob,1,%u)||x'4105'||x'0000'||zeroblob(1345) AS BLOB)", (unsigned)EV_BLOCK_HEADER_FIXED_BYTES - 4);
    bool original_saved = sqlite3_exec(p->db, "CREATE TEMP TABLE bip_oversize_saved AS SELECT blob FROM block_index", NULL, NULL, NULL) == SQLITE_OK;
    bool oversized = original_saved && sqlite3_exec(p->db, sql, NULL, NULL, NULL) == SQLITE_OK;
    bip_existing_snapshot_t *oversize_reader = NULL;
    bool opened_oversize = oversized && block_index_projection_snapshot_open(dirfd, NULL, NULL, &oversize_reader) == BIP_SNAPSHOT_OK;
    BIP_CHECK("snapshot refuses oversized solution", opened_oversize && block_index_projection_snapshot_lookup(oversize_reader, h->hash, &got) == BIP_SNAPSHOT_LOOKUP_ERROR);
    if (oversize_reader) BIP_CHECK("oversize snapshot closes", block_index_projection_snapshot_close(oversize_reader));
    BIP_CHECK("restore exact solution fixture", original_saved && sqlite3_exec(p->db, "UPDATE block_index SET blob=(SELECT blob FROM bip_oversize_saved); DROP TABLE bip_oversize_saved", NULL, NULL, NULL) == SQLITE_OK);
}
#endif

static void bip_strict_lookup_cases(block_index_projection_t *p, const char *dir,
                                    const struct ev_block_header *h, int *failures)
{
    struct disk_block_index got;
#if !defined(_WIN32)
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    uint8_t hashes[1][32]; memcpy(hashes[0], h->hash, 32);
    BIP_CHECK("strict window reads existing retained projection", dirfd >= 0 &&
        block_index_projection_read_window_existing(dirfd, (const uint8_t (*)[32])hashes, 1, &got));
#else
    (void)dir;
    bip_existing_snapshot_t *unsupported = NULL;
    BIP_CHECK("snapshot Windows unsupported", block_index_projection_snapshot_open(-1, NULL, NULL, &unsupported) == BIP_SNAPSHOT_UNSUPPORTED && unsupported == NULL);
#endif
    BIP_CHECK("strict lookup accepts exact serialized header",
              block_index_projection_get_strict(p, h->hash, &got) && got.nHeight == h->height);
    bool appended = sqlite3_exec(p->db,
        "UPDATE block_index SET blob=CAST(blob || x'00' AS BLOB)", NULL, NULL, NULL) == SQLITE_OK;
    BIP_CHECK("strict lookup refuses trailing bytes", appended &&
              !block_index_projection_get_strict(p, h->hash, &got));
#if !defined(_WIN32)
    BIP_CHECK("strict window refuses trailing bytes", dirfd >= 0 &&
        !block_index_projection_read_window_existing(dirfd, (const uint8_t (*)[32])hashes, 1, &got));
    bip_existing_snapshot_t *bad_reader = NULL;
    bool opened_bad = block_index_projection_snapshot_open(dirfd, NULL, NULL, &bad_reader) == BIP_SNAPSHOT_OK;
    BIP_CHECK("snapshot refuses malformed row", opened_bad && block_index_projection_snapshot_lookup(bad_reader, h->hash, &got) == BIP_SNAPSHOT_LOOKUP_ERROR);
    if (bad_reader) BIP_CHECK("malformed snapshot closes", block_index_projection_snapshot_close(bad_reader));
#endif
    bool restored = sqlite3_exec(p->db,
        "UPDATE block_index SET blob=substr(blob,1,length(blob)-1)", NULL, NULL, NULL) == SQLITE_OK;
    BIP_CHECK("strict lookup accepts restored payload", restored &&
              block_index_projection_get_strict(p, h->hash, &got));
#if !defined(_WIN32)
    bip_snapshot_oversize(p, dirfd, h, failures);
#endif
    bool changed = sqlite3_exec(p->db,
        "UPDATE block_index SET blob=CAST(x'ff' || substr(blob,2) AS BLOB)", NULL, NULL, NULL) == SQLITE_OK;
    BIP_CHECK("strict lookup refuses mismatched embedded hash", changed &&
              !block_index_projection_get_strict(p, h->hash, &got));
#if !defined(_WIN32)
    if (dirfd >= 0) close(dirfd);
#endif
}

static int run_single_header_consumed(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "single");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/block_index_projection.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; printf("single: event_log_open FAIL\n"); goto done; }

    struct ev_block_header h;
    uint8_t sol[16];
    make_header(&h, sol, sizeof(sol), 0xABCD, 42, 0x01);

    BIP_CHECK("single: emit OK", emit_header(log, &h, sol));

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }

    uint64_t off = block_index_projection_catch_up(p);
    BIP_CHECK("single: catch_up returns non-zero", off > 0);
    BIP_CHECK("single: count=1", block_index_projection_count(p) == 1);
    char wal_path[336]; snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    BIP_CHECK("single: catch_up truncates committed WAL",
              bip_file_size(wal_path) == 0);

    struct disk_block_index got;
    disk_block_index_init(&got);
    BIP_CHECK("single: get(hash) succeeds",
              block_index_projection_get(p, h.hash, &got));
    BIP_CHECK("single: height matches", got.nHeight == 42);
    BIP_CHECK("single: nStatus matches", got.nStatus == 0x01);
    BIP_CHECK("single: nDataPos matches",
              got.nDataPos == h.nDataPos);
#if !defined(_WIN32)
    bip_snapshot_cases(p, dir, &h, failures);
#endif
    bip_strict_lookup_cases(p, dir, &h, failures);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 3: get_by_height ─────────────────────────────────────────── */

static int run_get_by_height(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "by_height");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    int heights[3] = {100, 200, 300};
    struct ev_block_header h[3];
    uint8_t sol[3][8];
    for (int i = 0; i < 3; i++) {
        make_header(&h[i], sol[i], sizeof(sol[i]),
                    (uint32_t)(0x1000 + i), heights[i], 0x40);
        emit_header(log, &h[i], sol[i]);
    }

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    (void)block_index_projection_catch_up(p);
    BIP_CHECK("by_height: count=3", block_index_projection_count(p) == 3);

    struct disk_block_index got;
    for (int i = 0; i < 3; i++) {
        disk_block_index_init(&got);
        BIP_CHECK("by_height: get_by_height succeeds",
                  block_index_projection_get_by_height(p, heights[i], &got));
        BIP_CHECK("by_height: returned height matches request",
                  got.nHeight == heights[i]);
        BIP_CHECK("by_height: returned nDataPos matches insertion",
                  got.nDataPos == h[i].nDataPos);
    }

    /* Lookup of a height that wasn't inserted. */
    disk_block_index_init(&got);
    BIP_CHECK("by_height: missing height returns false",
              !block_index_projection_get_by_height(p, 999, &got));

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 4: iterate_canonical ─────────────────────────────────────── */

struct iter_ctx {
    int n;
    int heights[8];
    uint8_t hashes[8][32];
};

static bool iter_cb(const uint8_t hash[32],
                    const struct disk_block_index *idx, void *user)
{
    struct iter_ctx *c = (struct iter_ctx *)user;
    if (c->n >= 8) return false;
    c->heights[c->n] = idx->nHeight;
    memcpy(c->hashes[c->n], hash, 32);
    c->n++;
    return true;
}

static int run_iterate_canonical(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "iterate");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    /* Insert in scrambled order: heights 50, 10, 30. */
    int order[3] = {50, 10, 30};
    struct ev_block_header h[3];
    uint8_t sol[3][8];
    for (int i = 0; i < 3; i++) {
        make_header(&h[i], sol[i], sizeof(sol[i]),
                    (uint32_t)(0x2000 + order[i]), order[i], 0);
        emit_header(log, &h[i], sol[i]);
    }

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    (void)block_index_projection_catch_up(p);

    struct iter_ctx c = {0};
    BIP_CHECK("iterate: returns 0",
              block_index_projection_iterate(p, iter_cb, &c) == 0);
    BIP_CHECK("iterate: visited all 3", c.n == 3);
    BIP_CHECK("iterate: heights ascending h[0]<h[1]",
              c.n >= 2 && c.heights[0] < c.heights[1]);
    BIP_CHECK("iterate: heights ascending h[1]<h[2]",
              c.n >= 3 && c.heights[1] < c.heights[2]);
    BIP_CHECK("iterate: first height is 10",
              c.n >= 1 && c.heights[0] == 10);
    BIP_CHECK("iterate: last height is 50",
              c.n >= 3 && c.heights[2] == 50);

    struct iter_ctx storage = {0};
    BIP_CHECK("storage-order iterate: returns 0",
              block_index_projection_iterate_storage_order(
                  p, iter_cb, &storage) == 0);
    BIP_CHECK("storage-order iterate: visited all 3", storage.n == 3);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 5: replay_idempotent ─────────────────────────────────────── */

static int run_replay_idempotent(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "replay");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    for (int i = 0; i < 10; i++) {
        struct ev_block_header h;
        uint8_t sol[8];
        make_header(&h, sol, sizeof(sol),
                    (uint32_t)(0x3000 + i), i, 0);
        emit_header(log, &h, sol);
    }

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }

    uint64_t off1 = block_index_projection_catch_up(p);
    uint64_t cnt1 = block_index_projection_count(p);
    BIP_CHECK("replay: first catch_up has entries", cnt1 == 10);

    /* Second catch_up — log unchanged, projection should not change. */
    uint64_t off2 = block_index_projection_catch_up(p);
    uint64_t cnt2 = block_index_projection_count(p);
    BIP_CHECK("replay: offset stable across no-op catch_up", off1 == off2);
    BIP_CHECK("replay: count stable across no-op catch_up", cnt1 == cnt2);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 6: reorg_replace ─────────────────────────────────────────── */

static int run_reorg_replace(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "reorg");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    /* Emit same hash twice, different nStatus. */
    struct ev_block_header h1, h2;
    uint8_t sol[8] = {0};
    make_header(&h1, sol, sizeof(sol), 0x4000, 500, 0x04);
    make_header(&h2, sol, sizeof(sol), 0x4000, 500, 0x80);  /* same seed → same hash */
    BIP_CHECK("reorg: hashes are equal",
              memcmp(h1.hash, h2.hash, 32) == 0);
    emit_header(log, &h1, sol);
    emit_header(log, &h2, sol);

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    (void)block_index_projection_catch_up(p);

    BIP_CHECK("reorg: count=1 after replace",
              block_index_projection_count(p) == 1);

    struct disk_block_index got;
    disk_block_index_init(&got);
    BIP_CHECK("reorg: get succeeds",
              block_index_projection_get(p, h1.hash, &got));
    BIP_CHECK("reorg: nStatus is the SECOND write",
              got.nStatus == 0x80);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 7: commitment_canonical ──────────────────────────────────── */

static int run_commitment_canonical(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "commitment");
    char el_path1[320]; snprintf(el_path1, sizeof(el_path1), "%s/log1.bin", dir);
    char el_path2[320]; snprintf(el_path2, sizeof(el_path2), "%s/log2.bin", dir);
    char db_path1[320]; snprintf(db_path1, sizeof(db_path1), "%s/p1.db", dir);
    char db_path2[320]; snprintf(db_path2, sizeof(db_path2), "%s/p2.db", dir);

    /* Build the same 3 entries; insert in different orders into two
     * separate projections; commitment must be identical. */
    int orders1[3] = {7, 3, 5};   /* heights, scrambled */
    int orders2[3] = {5, 7, 3};   /* same heights, different order */

    event_log_t *log1 = event_log_open(el_path1);
    event_log_t *log2 = event_log_open(el_path2);
    if (!log1 || !log2) { *failures += 1; goto done; }

    for (int i = 0; i < 3; i++) {
        struct ev_block_header h;
        uint8_t sol[8] = {0};
        make_header(&h, sol, sizeof(sol),
                    (uint32_t)(0x5000 + orders1[i]),
                    orders1[i], 0x40);
        emit_header(log1, &h, sol);
    }
    for (int i = 0; i < 3; i++) {
        struct ev_block_header h;
        uint8_t sol[8] = {0};
        make_header(&h, sol, sizeof(sol),
                    (uint32_t)(0x5000 + orders2[i]),
                    orders2[i], 0x40);
        emit_header(log2, &h, sol);
    }

    block_index_projection_t *p1 = block_index_projection_open(db_path1, log1);
    block_index_projection_t *p2 = block_index_projection_open(db_path2, log2);
    if (!p1 || !p2) {
        if (p1) block_index_projection_close(p1);
        if (p2) block_index_projection_close(p2);
        event_log_close(log1); event_log_close(log2);
        *failures += 1;
        goto done;
    }
    (void)block_index_projection_catch_up(p1);
    (void)block_index_projection_catch_up(p2);

    uint8_t c1[32], c2[32];
    BIP_CHECK("commitment: p1 commitment succeeds",
              block_index_projection_commitment(p1, c1) == 0);
    BIP_CHECK("commitment: p2 commitment succeeds",
              block_index_projection_commitment(p2, c2) == 0);
    BIP_CHECK("commitment: identical across insertion order",
              memcmp(c1, c2, 32) == 0);

    block_index_projection_close(p1);
    block_index_projection_close(p2);
    event_log_close(log1);
    event_log_close(log2);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 8: resume_from_partial ──────────────────────────────────── */

static int run_resume_from_partial(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "resume");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    /* Emit 200 events (faster than 1000 in test; same property). Track
     * the offset of event index 100 so we can rewind to that point. */
    uint64_t midpoint_offset = 0;
    for (int i = 0; i < 200; i++) {
        struct ev_block_header h;
        uint8_t sol[8] = {0};
        make_header(&h, sol, sizeof(sol),
                    (uint32_t)(0x6000 + i), 1000 + i, 0x20);
        /* event_log_append returns the offset of THIS event. The next
         * event starts at offset + 16 + payload_len + 16. We want the
         * offset AFTER event 99 (which is the start of event 100). */
        size_t bufcap = ev_block_header_wire_size(h.nSolutionSize);
        uint8_t buf[256 + 1344];
        size_t written = 0;
        ev_block_header_serialize(&h, sol, buf, bufcap, &written);
        uint64_t off = event_log_append(log, EV_BLOCK_HEADER, buf, written);
        if (i == 100) midpoint_offset = off;
    }
    BIP_CHECK("resume: midpoint offset captured", midpoint_offset > 0);

    /* First projection: consume everything. */
    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    (void)block_index_projection_catch_up(p);
    BIP_CHECK("resume: first catch_up has 200 entries",
              block_index_projection_count(p) == 200);
    block_index_projection_close(p);

    /* Manually rewind last_consumed_offset to midpoint by editing
     * projection_meta. We open a raw sqlite3 handle for this. */
    sqlite3 *raw = NULL;
    int rc = sqlite3_open_v2(db_path, &raw,
                             SQLITE_OPEN_READWRITE, NULL);
    if (rc != SQLITE_OK) {
        printf("resume: sqlite open for rewind FAIL: %s\n",
               raw ? sqlite3_errmsg(raw) : sqlite3_errstr(rc));
        if (raw) sqlite3_close(raw);
        event_log_close(log);
        *failures += 1;
        goto done;
    }
    /* Also clear the block_index so we can prove catch_up only re-
     * consumes the suffix (entries 100..199). */
    sqlite3_exec(raw, "DELETE FROM block_index", NULL, NULL, NULL);
    sqlite3_stmt *stmt = NULL;
    char val[32];
    snprintf(val, sizeof(val), "%" PRIu64, midpoint_offset);
    sqlite3_prepare_v2(raw,
        "INSERT OR REPLACE INTO projection_meta(k, v) "
        "VALUES('last_consumed_offset', ?)", -1, &stmt, NULL);
    sqlite3_bind_text(stmt, 1, val, -1, SQLITE_TRANSIENT);
    sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    sqlite3_close(raw);

    /* Reopen, catch_up — should consume only entries 100..199 (100 of them). */
    p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    BIP_CHECK("resume: reopen entry_count starts at 0 (we cleared)",
              block_index_projection_count(p) == 0);
    uint64_t off = block_index_projection_catch_up(p);
    BIP_CHECK("resume: catch_up after rewind returns valid offset",
              off != (uint64_t)-1 && off > midpoint_offset);
    BIP_CHECK("resume: only suffix entries consumed (100 entries)",
              block_index_projection_count(p) == 100);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 9: collision_accounting_cached_stmt ──────────────────────── */

/* The exists-check statement is prepared once per catch_up() call. Confirms
 * replace_collisions_total accounting across calls: a fresh hash is not a
 * collision, a re-inserted (same) hash is. */
static uint64_t read_meta_u64(const char *db_path, const char *key)
{
    sqlite3 *raw = NULL;
    if (sqlite3_open_v2(db_path, &raw, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (raw) sqlite3_close(raw);
        return (uint64_t)-1;
    }
    sqlite3_stmt *stmt = NULL;
    uint64_t result = (uint64_t)-1;
    if (sqlite3_prepare_v2(raw,
            "SELECT v FROM projection_meta WHERE k = ?", -1, &stmt, NULL)
            == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const unsigned char *txt = sqlite3_column_text(stmt, 0);
            if (txt) result = (uint64_t)strtoull((const char *)txt, NULL, 10);
        }
        sqlite3_finalize(stmt);
    }
    sqlite3_close(raw);
    return result;
}

static int run_collision_accounting_cached_stmt(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "collision");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }

    /* Round 1: one brand-new hash. Must NOT be counted as a collision. */
    struct ev_block_header hA1;
    uint8_t solA[8] = {0};
    make_header(&hA1, solA, sizeof(solA), 0x7000, 700, 0x01);
    BIP_CHECK("collision: emit A(v1) OK", emit_header(log, &hA1, solA));
    (void)block_index_projection_catch_up(p);

    BIP_CHECK("collision: count=1 after fresh insert",
              block_index_projection_count(p) == 1);
    BIP_CHECK("collision: collisions=0 after fresh insert",
              read_meta_u64(db_path, "replace_collisions_total") == 0);
    BIP_CHECK("collision: events_consumed_total=1 after fresh insert",
              read_meta_u64(db_path, "events_consumed_total") == 1);

    /* Round 2: same hash again (same seed => same hash), different
     * nStatus — a genuine INSERT OR REPLACE collision. Must be counted. */
    struct ev_block_header hA2;
    uint8_t solA2[8] = {0};
    make_header(&hA2, solA2, sizeof(solA2), 0x7000, 700, 0x80);
    BIP_CHECK("collision: hashes match across rounds",
              memcmp(hA1.hash, hA2.hash, 32) == 0);
    BIP_CHECK("collision: emit A(v2) OK", emit_header(log, &hA2, solA2));
    (void)block_index_projection_catch_up(p);

    BIP_CHECK("collision: count stays 1 (same hash replaced)",
              block_index_projection_count(p) == 1);
    BIP_CHECK("collision: collisions=1 after re-inserting same hash",
              read_meta_u64(db_path, "replace_collisions_total") == 1);

    struct disk_block_index got;
    disk_block_index_init(&got);
    BIP_CHECK("collision: get reflects second write",
              block_index_projection_get(p, hA1.hash, &got) &&
              got.nStatus == 0x80);

    /* Round 3: a fresh, distinct hash. Must NOT bump the collision
     * counter (proves was_present isn't stuck true/false from a stale
     * cached statement). */
    struct ev_block_header hB;
    uint8_t solB[8] = {0};
    make_header(&hB, solB, sizeof(solB), 0x7001, 701, 0x01);
    BIP_CHECK("collision: emit B OK", emit_header(log, &hB, solB));
    (void)block_index_projection_catch_up(p);

    BIP_CHECK("collision: count=2 after second fresh insert",
              block_index_projection_count(p) == 2);
    BIP_CHECK("collision: collisions stays 1 after fresh insert of B",
              read_meta_u64(db_path, "replace_collisions_total") == 1);
    BIP_CHECK("collision: events_consumed_total=3 across 3 catch_up calls",
              read_meta_u64(db_path, "events_consumed_total") == 3);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── EV_BLOCK_HEADER round-trip (covers Task 1) ────────────────────── */

static int run_payload_roundtrip(int *failures)
{
    int start_failures = *failures;

    struct ev_block_header h;
    uint8_t sol[64];
    make_header(&h, sol, sizeof(sol), 0xDEAD, 12345, 0x05);

    size_t cap = ev_block_header_wire_size(h.nSolutionSize);
    uint8_t buf[256 + 1344];
    size_t written = 0;
    BIP_CHECK("payload: serialize OK",
              ev_block_header_serialize(&h, sol, buf, cap, &written));
    BIP_CHECK("payload: written == wire_size", written == cap);

    struct ev_block_header h2;
    const uint8_t *sol2 = NULL;
    BIP_CHECK("payload: parse OK",
              ev_block_header_parse(buf, written, &h2, &sol2));
    BIP_CHECK("payload: hash roundtrips",
              memcmp(h.hash, h2.hash, 32) == 0);
    BIP_CHECK("payload: height roundtrips", h.height == h2.height);
    BIP_CHECK("payload: nStatus roundtrips", h.nStatus == h2.nStatus);
    BIP_CHECK("payload: nFile roundtrips", h.nFile == h2.nFile);
    BIP_CHECK("payload: nDataPos roundtrips", h.nDataPos == h2.nDataPos);
    BIP_CHECK("payload: nUndoPos roundtrips", h.nUndoPos == h2.nUndoPos);
    BIP_CHECK("payload: nTime roundtrips", h.nTime == h2.nTime);
    BIP_CHECK("payload: nBits roundtrips", h.nBits == h2.nBits);
    BIP_CHECK("payload: nVersion roundtrips", h.nVersion == h2.nVersion);
    BIP_CHECK("payload: nSolutionSize roundtrips",
              h.nSolutionSize == h2.nSolutionSize);
    BIP_CHECK("payload: solution roundtrips",
              sol2 != NULL && memcmp(sol, sol2, h.nSolutionSize) == 0);

    return *failures - start_failures;
}

struct dirty_count_ctx {
    size_t count;
};

static bool count_dirty_cb(const uint8_t hash[32],
                           const struct disk_block_index *idx, void *user)
{
    (void)hash;
    (void)idx;
    ((struct dirty_count_ctx *)user)->count++;
    return true;
}

/* Emit the first two headers, catch up, bind the matching flat identity,
 * and check the clean-delta and mismatch fallback paths. */
static void dirty_delta_bind_initial_flat(event_log_t *log,
                                          block_index_projection_t *p,
                                          struct ev_block_header *a,
                                          uint8_t digest[32],
                                          struct dirty_count_ctx *dc,
                                          int *failures)
{
    struct ev_block_header b;
    uint8_t sol[8];
    make_header(a, sol, sizeof(sol), 101, 10, 1);
    make_header(&b, sol, sizeof(sol), 102, 11, 1);
    BIP_CHECK("dirty: initial headers emit",
              emit_header(log, a, sol) && emit_header(log, &b, sol));
    BIP_CHECK("dirty: initial catch-up",
              block_index_projection_catch_up(p) != UINT64_MAX);
    memset(digest, 0x5a, 32);
    BIP_CHECK("dirty: bind matching two-row flat",
              block_index_projection_bind_flat(p, digest, 4096, 2));
    BIP_CHECK("dirty: bound clean snapshot uses delta path",
              block_index_projection_iterate_dirty_if_bound(
                  p, digest, 4096, 2, count_dirty_cb, dc) == 1 &&
              dc->count == 0);
    BIP_CHECK("dirty: size mismatch forces full fallback",
              block_index_projection_iterate_dirty_if_bound(
                  p, digest, 4097, 2, count_dirty_cb, dc) == 0);
    BIP_CHECK("dirty: count mismatch forces full fallback",
              block_index_projection_iterate_dirty_if_bound(
                  p, digest, 4096, 3, count_dirty_cb, dc) == 0);
}

/* Patch the first header's status, add a third header, and check the
 * delta path plus the tampered-identity fallback. */
static void dirty_delta_apply_status_patch(event_log_t *log,
                                           block_index_projection_t *p,
                                           struct ev_block_header *a,
                                           struct ev_block_header *c,
                                           uint8_t digest[32],
                                           struct dirty_count_ctx *dc,
                                           int *failures)
{
    uint8_t sol[8];
    a->nStatus = 3;
    make_header(c, sol, sizeof(sol), 103, 12, 1);
    BIP_CHECK("dirty: status patch and new header emit",
              emit_status(log, a) && emit_header(log, c, sol));
    BIP_CHECK("dirty: delta catch-up",
              block_index_projection_catch_up(p) != UINT64_MAX);
    dc->count = 0;
    BIP_CHECK("dirty: two unique changed hashes iterated",
              block_index_projection_iterate_dirty_if_bound(
                  p, digest, 4096, 2, count_dirty_cb, dc) == 1 &&
              dc->count == 2);
    uint8_t tampered[32];
    memcpy(tampered, digest, sizeof(tampered));
    tampered[0] ^= 1u;
    BIP_CHECK("dirty: tampered flat identity falls back",
              block_index_projection_iterate_dirty_if_bound(
                  p, tampered, 4096, 2, count_dirty_cb, dc) == 0);
}

/* Reopen the projection and check one iterate_dirty_if_bound result. */
static void dirty_delta_reopen_and_check(const char *db_path, event_log_t *log,
                                         uint8_t digest[32],
                                         struct dirty_count_ctx *dc,
                                         int expected, const char *label,
                                         int *failures)
{
    block_index_projection_t *p = block_index_projection_open(db_path, log);
    BIP_CHECK(label, p && block_index_projection_iterate_dirty_if_bound(
                  p, digest, 4096, 2, count_dirty_cb, dc) == expected);
    if (p) block_index_projection_close(p);
}

/* Corrupt one bound row's blob through raw sqlite and confirm the
 * delta path fails hard on the malformed row. */
static void dirty_delta_corrupt_bound_blob(const char *db_path,
                                           event_log_t *log,
                                           const uint8_t hash[32],
                                           uint8_t digest[32],
                                           struct dirty_count_ctx *dc,
                                           int *failures)
{
    sqlite3 *raw = NULL;
    BIP_CHECK("dirty: raw handle opens for corruption probes",
              sqlite3_open_v2(db_path, &raw, SQLITE_OPEN_READWRITE, NULL) ==
                  SQLITE_OK);
    if (raw) {
        sqlite3_stmt *stmt = NULL;
        int rc = sqlite3_prepare_v2(raw,
            "UPDATE block_index SET blob=x'00' WHERE hash=?", -1,
            &stmt, NULL);
        if (rc == SQLITE_OK) {
            sqlite3_bind_blob(stmt, 1, hash, 32, SQLITE_TRANSIENT);
            rc = sqlite3_step(stmt); // raw-sql-ok:test-fixture-corruption
        }
        sqlite3_finalize(stmt);
        BIP_CHECK("dirty: malformed dirty blob injected", rc == SQLITE_DONE);
        sqlite3_close(raw);
    }
    dc->count = 0;
    dirty_delta_reopen_and_check(db_path, log, digest, dc, -1,
                                 "dirty: malformed bound row fails hard",
                                 failures);
}

/* Delete one bound row through raw sqlite and confirm the delta path
 * fails hard on the missing row. */
static void dirty_delta_delete_bound_row(const char *db_path,
                                         event_log_t *log,
                                         const uint8_t hash[32],
                                         uint8_t digest[32],
                                         struct dirty_count_ctx *dc,
                                         int *failures)
{
    sqlite3 *raw = NULL;
    int missing_rc = SQLITE_ERROR;
    if (sqlite3_open_v2(db_path, &raw, SQLITE_OPEN_READWRITE, NULL) ==
        SQLITE_OK) {
        sqlite3_stmt *stmt = NULL;
        missing_rc = sqlite3_prepare_v2(raw,
            "DELETE FROM block_index WHERE hash=?", -1, &stmt, NULL);
        if (missing_rc == SQLITE_OK) {
            sqlite3_bind_blob(stmt, 1, hash, 32, SQLITE_TRANSIENT);
            missing_rc = sqlite3_step(stmt); // raw-sql-ok:test-fixture-corruption
        }
        sqlite3_finalize(stmt);
        sqlite3_close(raw);
    }
    BIP_CHECK("dirty: projection row deletion injected",
              missing_rc == SQLITE_DONE);
    dc->count = 0;
    dirty_delta_reopen_and_check(db_path, log, digest, dc, -1,
                                 "dirty: missing bound projection row fails hard",
                                 failures);
}

/* Corrupt the stored flat_payload_size metadata and confirm the
 * projection falls back to a full iteration. */
static void dirty_delta_corrupt_flat_size_meta(const char *db_path,
                                               event_log_t *log,
                                               uint8_t digest[32],
                                               struct dirty_count_ctx *dc,
                                               int *failures)
{
    sqlite3 *raw = NULL;
    if (sqlite3_open_v2(db_path, &raw, SQLITE_OPEN_READWRITE, NULL) ==
        SQLITE_OK) {
        (void)sqlite3_exec(raw, "UPDATE projection_meta SET v='4096junk' "
                          "WHERE k='flat_payload_size'", NULL, NULL, NULL);
        sqlite3_close(raw);
    }
    dirty_delta_reopen_and_check(db_path, log, digest, dc, 0,
                                 "dirty: numeric metadata trailing junk "
                                 "forces fallback",
                                 failures);
}

static int run_bound_dirty_delta(int *failures)
{
    int start_failures = *failures;
    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "dirty_delta");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(el_path);
    block_index_projection_t *p = log
        ? block_index_projection_open(db_path, log) : NULL;
    if (!p) { *failures += 1; goto done; }

    struct ev_block_header a, c;
    uint8_t digest[32];
    struct dirty_count_ctx dc = {0};
    dirty_delta_bind_initial_flat(log, p, &a, digest, &dc, failures);
    dirty_delta_apply_status_patch(log, p, &a, &c, digest, &dc, failures);

    block_index_projection_close(p);
    p = block_index_projection_open(db_path, log);
    dc.count = 0;
    BIP_CHECK("dirty: delta survives reopen",
              p && block_index_projection_iterate_dirty_if_bound(
                  p, digest, 4096, 2, count_dirty_cb, &dc) == 1 &&
              dc.count == 2);
    if (p) block_index_projection_close(p);

    dirty_delta_corrupt_bound_blob(db_path, log, c.hash, digest, &dc, failures);
    dirty_delta_delete_bound_row(db_path, log, c.hash, digest, &dc, failures);
    dirty_delta_corrupt_flat_size_meta(db_path, log, digest, &dc, failures);
done:
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - start_failures;
}

/* One batch of small-solution headers is far under the production 32 MiB
 * bound, so tests lower wal_budget_bytes. Slack is one 1000-row batch of
 * 4 KiB WAL frames plus headroom. */
#define BIP_TEST_WAL_BUDGET_BYTES  (64u * 1024u)
#define BIP_TEST_WAL_BATCH_SLACK   (8u * 1024u * 1024u)
#define BIP_TEST_WAL_BATCHES       5


static bool emit_n_headers(event_log_t *log, uint32_t seed0, int n)
{
    /* These records are projection input, not an event-log durability test.
     * Publish the same complete wire once before catch_up instead of paying
     * two fsync barriers for each of thousands of synthetic events. */
    event_log_set_deferred_sync(log, true);
    bool appended = true;
    for (int i = 0; i < n; i++) {
        struct ev_block_header h;
        uint8_t sol[8] = {0};
        make_header(&h, sol, sizeof(sol), seed0 + (uint32_t)i, i, 0x20);
        if (!emit_header(log, &h, sol)) {
            appended = false;
            break;
        }
    }
    bool flushed = event_log_flush(log);
    event_log_set_deferred_sync(log, false);
    return appended && flushed;
}

static int run_catch_up_wal_budget(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "wal_budget");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    int n = BIP_TEST_WAL_BATCHES * BIP_BATCH_EVENTS;
    BIP_CHECK("wal_budget: emit headers", emit_n_headers(log, 0xA000u, n));

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    p->wal_budget_bytes = BIP_TEST_WAL_BUDGET_BYTES;
    p->commit_events = BIP_BATCH_EVENTS;   /* pin the 1000-row WAL slack */

    uint64_t off = block_index_projection_catch_up(p);
    BIP_CHECK("wal_budget: catch_up succeeds", off != (uint64_t)-1);
    BIP_CHECK("wal_budget: row count matches emitted headers",
              block_index_projection_count(p) == (uint64_t)n);
    BIP_CHECK("wal_budget: crossed the bound more than once",
              p->wal_passive_checkpoints >= 2);
    BIP_CHECK("wal_budget: peak WAL exceeded the lowered bound",
              p->max_wal_bytes_seen > BIP_TEST_WAL_BUDGET_BYTES);
    BIP_CHECK("wal_budget: peak WAL stayed within one batch of the bound",
              p->max_wal_bytes_seen <= BIP_TEST_WAL_BUDGET_BYTES +
                  BIP_TEST_WAL_BATCH_SLACK);

    char wal_path[336]; snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    BIP_CHECK("wal_budget: final TRUNCATE still leaves WAL at 0",
              bip_file_size(wal_path) == 0);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* ── Test 16: passive_checkpoint_then_close ─────────────────────────── */

static int run_passive_checkpoint_then_close(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "passive_ckpt");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    char wal_path[336]; snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }
    const int n = 64;
    BIP_CHECK("passive_ckpt: emit headers", emit_n_headers(log, 0xC000u, n));

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    uint64_t off = block_index_projection_catch_up(p);
    BIP_CHECK("passive_ckpt: catch_up succeeds", off != (uint64_t)-1);

    int rc = block_index_projection_checkpoint_passive(p);
    BIP_CHECK("passive_ckpt: passive checkpoint returns OK with no reader",
              rc == SQLITE_OK);
    BIP_CHECK("passive_ckpt: db still readable after passive checkpoint",
              block_index_projection_count(p) == (uint64_t)n);

    block_index_projection_close(p);
    /* The last connection's clean close removes the -wal file (SQLite's
     * default), so after close "no WAL bytes" means removed or empty. */
    BIP_CHECK("passive_ckpt: close leaves no WAL bytes",
              bip_file_size(wal_path) == 0 ||
                  (bip_file_size(wal_path) < 0 && errno == ENOENT));

    p = block_index_projection_open(db_path, log);
    BIP_CHECK("passive_ckpt: reopen succeeds", p != NULL);
    if (p) {
        BIP_CHECK("passive_ckpt: reopen keeps every row",
                  block_index_projection_count(p) == (uint64_t)n);
        block_index_projection_close(p);
    }
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

struct wal_reader_arg {
    block_index_projection_t *p;
    uint8_t hash[32];
    atomic_int stop;
    atomic_uint_least64_t gets;
};

static void *wal_reader_main(void *user)
{
    struct wal_reader_arg *a = (struct wal_reader_arg *)user;
    while (!atomic_load_explicit(&a->stop, memory_order_acquire)) {
        struct disk_block_index got;
        disk_block_index_init(&got);
        (void)block_index_projection_get(a->p, a->hash, &got);
        atomic_fetch_add_explicit(&a->gets, 1, memory_order_relaxed);
    }
    return NULL;
}

static int run_catch_up_wal_reader(int *failures)
{
    int start_failures = *failures;

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "wal_reader");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    if (!log) { *failures += 1; goto done; }

    int n = 3 * BIP_BATCH_EVENTS;
    BIP_CHECK("wal_reader: emit headers", emit_n_headers(log, 0xB000u, n));

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { event_log_close(log); *failures += 1; goto done; }
    p->wal_budget_bytes = BIP_TEST_WAL_BUDGET_BYTES;
    p->commit_events = BIP_BATCH_EVENTS;   /* pin the 1000-row WAL slack */

    struct wal_reader_arg arg;
    memset(&arg, 0, sizeof(arg));
    arg.p = p;
    pthread_t th;
    int th_rc = pthread_create(&th, NULL, wal_reader_main, &arg);
    BIP_CHECK("wal_reader: reader thread starts", th_rc == 0);

    int64_t t0 = 0;
    {
        struct timespec ts;
        platform_time_monotonic_timespec(&ts);
        t0 = (int64_t)ts.tv_sec * 1000 + (int64_t)ts.tv_nsec / 1000000;
    }
    uint64_t off = block_index_projection_catch_up(p);
    {
        struct timespec ts;
        platform_time_monotonic_timespec(&ts);
        int64_t elapsed = (int64_t)ts.tv_sec * 1000 +
                          (int64_t)ts.tv_nsec / 1000000 - t0;
        BIP_CHECK("wal_reader: catch_up did not block past 30s",
                  elapsed < 30000);
    }

    atomic_store_explicit(&arg.stop, 1, memory_order_release);
    if (th_rc == 0)
        BIP_CHECK("wal_reader: reader joins", pthread_join(th, NULL) == 0);

    BIP_CHECK("wal_reader: catch_up succeeds with a concurrent get()",
              off != (uint64_t)-1);
    BIP_CHECK("wal_reader: row count matches emitted headers",
              block_index_projection_count(p) == (uint64_t)n);
    BIP_CHECK("wal_reader: mid-run PASSIVE checkpoints still fired",
              p->wal_passive_checkpoints >= 2);
    BIP_CHECK("wal_reader: peak WAL stayed within one batch of the bound",
              p->max_wal_bytes_seen <= BIP_TEST_WAL_BUDGET_BYTES +
                  BIP_TEST_WAL_BATCH_SLACK);

    char wal_path[336]; snprintf(wal_path, sizeof(wal_path), "%s-wal", db_path);
    BIP_CHECK("wal_reader: final TRUNCATE still leaves WAL at 0",
              bip_file_size(wal_path) == 0);

    block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - start_failures;
}

/* Read PRAGMA cache_size on the projection's own sqlite handle. Per-connection
 * (a second sqlite3_open of the same file would see SQLite's default cache). */
static int64_t bip_pragma_cache_size(block_index_projection_t *p)
{
    sqlite3_stmt *stmt = NULL;
    int64_t v = 0;
    if (!p || sqlite3_prepare_v2(p->db, "PRAGMA cache_size", -1, &stmt, NULL)
            != SQLITE_OK)
        return 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) // raw-sql-ok:test-pragma-read
        v = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return v;
}

/* Same shape and caveat as bip_pragma_cache_size: reads PRAGMA mmap_size on
 * the projection's own sqlite handle. */
static int64_t bip_pragma_mmap_bytes(block_index_projection_t *p)
{
    sqlite3_stmt *stmt = NULL;
    int64_t v = 0;
    if (!p || sqlite3_prepare_v2(p->db, "PRAGMA mmap_size", -1, &stmt, NULL)
            != SQLITE_OK)
        return 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) // raw-sql-ok:test-pragma-read
        v = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return v;
}

/* Read any single-value PRAGMA off a raw connection the caller already
 * leases (progress_store_tx_lock or equivalent). 0 on error, matching the
 * helpers above. */
static int64_t bip_raw_pragma_int64(sqlite3 *db, const char *pragma)
{
    char sql[64];
    snprintf(sql, sizeof(sql), "PRAGMA %s", pragma);
    sqlite3_stmt *stmt = NULL;
    int64_t v = 0;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) // raw-sql-ok:test-pragma-read
        v = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    return v;
}

static int run_page_cache_pragmas(int *failures)
{
    int start_failures = *failures;

    char saved[64];
    bool had = false;
    {
        const char *cur = getenv("ZCL_BIP_PAGE_CACHE_KIB");
        if (cur) {
            snprintf(saved, sizeof(saved), "%s", cur);
            had = true;
        }
    }
    unsetenv("ZCL_BIP_PAGE_CACHE_KIB");

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "page_cache");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    BIP_CHECK("page_cache: event log opens", log != NULL);
    if (!log) goto done;

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    BIP_CHECK("page_cache: projection opens", p != NULL);
    if (!p) { event_log_close(log); goto done; }
    BIP_CHECK("page_cache: default cache_size",
              bip_pragma_cache_size(p) == -(int64_t)BIP_PAGE_CACHE_KIB);
    block_index_projection_close(p);

    setenv("ZCL_BIP_PAGE_CACHE_KIB", "4096", 1);
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("page_cache: override 4096",
              p && bip_pragma_cache_size(p) == -4096);
    if (p) block_index_projection_close(p);

    setenv("ZCL_BIP_PAGE_CACHE_KIB", "1", 1);
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("page_cache: out-of-range ignored",
              p && bip_pragma_cache_size(p) == -(int64_t)BIP_PAGE_CACHE_KIB);
    if (p) block_index_projection_close(p);

    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    if (had)
        setenv("ZCL_BIP_PAGE_CACHE_KIB", saved, 1);
    else
        unsetenv("ZCL_BIP_PAGE_CACHE_KIB");
    return *failures - start_failures;
}

static int run_cache_budget(int *failures)
{
    int start = *failures;
    const int64_t gib = INT64_C(1073741824);
    struct os_proc_mem mem = {
        .sys_total_bytes = 16 * gib, .sys_avail_bytes = 12 * gib,
        .cgroup_high = -1, .cgroup_max = -1, .cgroup_current = -1,
    };
    BIP_CHECK("cache: bounded working set",
              block_index_projection_cache_budget((uint64_t)gib, &mem)
              == (uint64_t)(gib + gib / 4));
    BIP_CHECK("cache: small file keeps baseline",
              block_index_projection_cache_budget(4096, &mem) == 0);
    BIP_CHECK("cache: oversized file skipped",
              block_index_projection_cache_budget(UINT64_MAX, &mem) == 0);
    BIP_CHECK("cache: missing memory skipped",
              block_index_projection_cache_budget((uint64_t)gib, NULL) == 0);
    mem.sys_avail_bytes = gib;
    BIP_CHECK("cache: low available memory skipped",
              block_index_projection_cache_budget((uint64_t)gib, &mem) == 0);
    mem.sys_avail_bytes = 12 * gib;
    mem.cgroup_max = 4 * gib;
    mem.cgroup_current = gib;
    BIP_CHECK("cache: cgroup headroom respected",
              block_index_projection_cache_budget((uint64_t)gib, &mem) == 0);
    mem.cgroup_max = -1;
    mem.cgroup_high = 4 * gib;
    BIP_CHECK("cache: cgroup high respected",
              block_index_projection_cache_budget((uint64_t)gib, &mem) == 0);
    mem.cgroup_current = -1;
    BIP_CHECK("cache: unknown constrained usage skipped",
              block_index_projection_cache_budget((uint64_t)gib, &mem) == 0);
    return *failures - start;
}

typedef struct {
    sqlite3_file file;
    sqlite3_int64 next;
    int reads;
    int fail_read;
    bool invalid;
} bip_prefetch_fixture_t;

static int bip_prefetch_read(sqlite3_file *file, void *buffer, int amount,
                             sqlite3_int64 offset)
{
    bip_prefetch_fixture_t *f = (bip_prefetch_fixture_t *)file;
    f->reads++;
    if (offset != f->next || amount <= 0 || amount > 65536) {
        f->invalid = true;
        return SQLITE_IOERR;
    }
    if (f->reads == f->fail_read) return SQLITE_IOERR;
    memset(buffer, 0, (size_t)amount);
    f->next += amount;
    return SQLITE_OK;
}

static int run_cache_prefetch(int *failures)
{
    int start = *failures;
    const sqlite3_io_methods methods = { .iVersion = 1,
                                         .xRead = bip_prefetch_read };
    bip_prefetch_fixture_t f = { .file = { .pMethods = &methods } };
    BIP_CHECK("prefetch: exact sequential reads and tail",
              block_index_projection_cache_warm(&f.file, 131079) == 131079
              && f.reads == 3 && f.next == 131079 && !f.invalid);
    f.next = 0; f.reads = 0; f.fail_read = 2;
    BIP_CHECK("prefetch: I/O error stops without retry storm",
              block_index_projection_cache_warm(&f.file, 131079) == 65536
              && f.reads == 2 && !f.invalid);
    BIP_CHECK("prefetch: oversized input performs no I/O",
              block_index_projection_cache_warm(&f.file, UINT64_MAX) == 0
              && f.reads == 2);
    BIP_CHECK("prefetch: absent handle falls back",
              block_index_projection_cache_warm(NULL, 65536) == 0);
    return *failures - start;
}

static int run_cache_file(int *failures)
{
    int start = *failures;
    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "prefetch");
    char path[320]; snprintf(path, sizeof(path), "%s/p.db", dir);
    sqlite3 *db = NULL;
    BIP_CHECK("prefetch file: opens",
              sqlite3_open(path, &db) == SQLITE_OK);
    if (!db) return *failures - start;
    int rc = sqlite3_exec(db,
        "CREATE TABLE fixture(v BLOB);"
        "INSERT INTO fixture VALUES(zeroblob(33554432));",
        NULL, NULL, NULL);
    BIP_CHECK("prefetch file: materialized pages", rc == SQLITE_OK);
    if (rc == SQLITE_OK) {
        struct os_proc_mem mem = {
            .sys_total_bytes = INT64_C(17179869184),
            .sys_avail_bytes = INT64_C(12884901888),
            .cgroup_high = -1, .cgroup_max = -1, .cgroup_current = -1,
        };
        os_proc_mem_set_override(&mem);
        storage_pacing_force_class_for_testing(PLATFORM_STORAGE_CLASS_ROTATIONAL);
        block_index_projection_cache_prepare(db);
        block_index_projection_t view = { .db = db };
        BIP_CHECK("prefetch file: cache policy applied",
                  bip_pragma_cache_size(&view) == -BIP_PAGE_CACHE_KIB);
        sqlite3_stmt *stmt = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT length(v) FROM fixture",
                                -1, &stmt, NULL);
        BIP_CHECK("prefetch file: data preserved",
                  rc == SQLITE_OK && sqlite3_step(stmt) == SQLITE_ROW
                  && sqlite3_column_int64(stmt, 0) == 33554432);
        sqlite3_finalize(stmt);
        os_proc_mem_set_override(NULL);
        storage_pacing_reset_for_testing();
    }
    sqlite3_close(db);
    bip_cleanup_dir(dir);
    return *failures - start;
}

/* 31. release_steady_cache — the rss-trim release arm resets cache_size to
 * BIP_STEADY_PAGE_CACHE_KIB (not the open-time ceiling), a valid
 * ZCL_BIP_PAGE_CACHE_KIB override still wins on release, mmap stays at
 * BIP_MMAP_BYTES, and a real progress store connection reports exactly the
 * folding PRAGMA values the PROGRESS_STORE_{CACHE,MMAP}_CEIL_* clamps
 * (storage/memory_profile.h) produce for this host's measured RAM — so
 * widening or deleting those ceilings turns this case red. */
static void bip_pressure_tick(int64_t used)
{
    struct os_proc_mem mem = {
        .rss_bytes = used, .cgroup_current = used,
        .cgroup_high = 1000, .cgroup_max = -1,
        .sys_total_bytes = -1, .sys_avail_bytes = -1,
    };
    os_proc_mem_set_override(&mem);
    mem_pressure_poll_tick();
}

static void bip_pressure_pages(block_index_projection_t *p, int64_t used,
                               int *failures)
{
    BIP_CHECK("pressure: populate disposable page cache",
        sqlite3_exec(p->db,
            "PRAGMA cache_size=-65536;"
            "CREATE TABLE IF NOT EXISTS pressure_fixture(v BLOB);"
            "DELETE FROM pressure_fixture;"
            "INSERT INTO pressure_fixture VALUES(zeroblob(1048576));"
            "SELECT v FROM pressure_fixture;", NULL, NULL, NULL) == SQLITE_OK);
    int before = 0, after = 0, high = 0;
    BIP_CHECK("pressure: read populated cache bytes",
        sqlite3_db_status(p->db, SQLITE_DBSTATUS_CACHE_USED,
                          &before, &high, 0) == SQLITE_OK);
    bip_pressure_tick(used);
    BIP_CHECK("pressure: high/critical selects registered sink",
        mem_pressure_current() == (used == 800 ? MEM_HIGH : MEM_CRITICAL));
    BIP_CHECK("pressure: lowers ceiling to steady",
        bip_pragma_cache_size(p) == -(int64_t)BIP_STEADY_PAGE_CACHE_KIB);
    BIP_CHECK("pressure: releases resident SQLite pages",
        sqlite3_db_status(p->db, SQLITE_DBSTATUS_CACHE_USED,
                          &after, &high, 0) == SQLITE_OK && after < before);
}

static void bip_pressure_lifecycle(block_index_projection_t *p, int *failures)
{
    bip_pressure_tick(100);
    BIP_CHECK("pressure: nominal keeps elevated cache",
        mem_pressure_current() == MEM_NOMINAL &&
        bip_pragma_cache_size(p) == -(int64_t)BIP_PAGE_CACHE_KIB);
    bip_pressure_tick(600);
    BIP_CHECK("pressure: elevated keeps elevated cache",
        mem_pressure_current() == MEM_ELEVATED &&
        bip_pragma_cache_size(p) == -(int64_t)BIP_PAGE_CACHE_KIB);
    pthread_mutex_lock(&p->mu);
    int64_t start = platform_time_monotonic_ms();
    bip_pressure_tick(950);
    int64_t elapsed = platform_time_monotonic_ms() - start;
    pthread_mutex_unlock(&p->mu);
    BIP_CHECK("pressure: busy projection skips immediately",
        elapsed >= 0 && elapsed < 1000 &&
        bip_pragma_cache_size(p) == -(int64_t)BIP_PAGE_CACHE_KIB);
    bip_pressure_pages(p, 800, failures);
    bip_pressure_pages(p, 950, failures);
}

static int run_release_steady_cache(int *failures)
{
    int start_failures = *failures;

    char saved[64];
    bool had = false;
    {
        const char *cur = getenv("ZCL_BIP_PAGE_CACHE_KIB");
        if (cur) {
            snprintf(saved, sizeof(saved), "%s", cur);
            had = true;
        }
    }
    unsetenv("ZCL_BIP_PAGE_CACHE_KIB");
    mem_pressure_reset_for_testing();

    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "steady");
    char el_path[320]; snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    char db_path[320]; snprintf(db_path, sizeof(db_path), "%s/p.db", dir);

    event_log_t *log = event_log_open(el_path);
    BIP_CHECK("steady: event log opens", log != NULL);
    if (!log) goto done;

    block_index_projection_t *p = block_index_projection_open(db_path, log);
    BIP_CHECK("steady: projection opens", p != NULL);
    if (!p) { event_log_close(log); goto done; }
    BIP_CHECK("steady: open applies full ceiling",
              bip_pragma_cache_size(p) == -(int64_t)BIP_PAGE_CACHE_KIB);
    bip_pressure_lifecycle(p, failures);
    BIP_CHECK("steady: release succeeds",
              block_index_projection_release_cache(p) >= 0);
    BIP_CHECK("steady: release resets to steady ceiling",
              bip_pragma_cache_size(p) == -(int64_t)BIP_STEADY_PAGE_CACHE_KIB);
    BIP_CHECK("steady: mmap stays at BIP_MMAP_BYTES",
              bip_pragma_mmap_bytes(p) == (int64_t)BIP_MMAP_BYTES);
    block_index_projection_close(p);
    bip_pressure_tick(950);
    BIP_CHECK("pressure: closed handle safely detached",
              mem_pressure_current() == MEM_CRITICAL);

    setenv("ZCL_BIP_PAGE_CACHE_KIB", "4096", 1);
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("steady: override opens", p != NULL);
    if (p) {
        BIP_CHECK("steady: valid override wins on release",
                  block_index_projection_release_cache(p) >= 0 &&
                  bip_pragma_cache_size(p) == -4096);
        block_index_projection_close(p);
    }

    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    os_proc_mem_set_override(NULL);
    mem_pressure_reset_for_testing();
    if (had)
        setenv("ZCL_BIP_PAGE_CACHE_KIB", saved, 1);
    else
        unsetenv("ZCL_BIP_PAGE_CACHE_KIB");

    /* Folding ceilings are observable on a real connection: progress_store
     * clamps hw_profile's RAM-scaled sizing through the
     * PROGRESS_STORE_{CACHE,MMAP}_CEIL_* constants (storage/memory_profile.h)
     * when it applies its open PRAGMAs. Open a fresh store, read back the
     * connection's actual PRAGMA cache_size/mmap_size, and assert they equal
     * the same clamp recomputed here against those constants — so widening
     * or deleting them changes what a real connection reports (on any host
     * whose RAM ratio exceeds the ceiling) and this case goes red. */
    char pdir[256];
    test_make_tmpdir(pdir, sizeof(pdir), "bip", "steady_ps");
    BIP_CHECK("steady: progress store opens", progress_store_open(pdir));
    sqlite3 *ps = progress_store_db();
    BIP_CHECK("steady: progress store handle present", ps != NULL);
    if (ps) {
        progress_store_tx_lock();
        const int64_t ps_cache = bip_raw_pragma_int64(ps, "cache_size");
        const int64_t ps_mmap = bip_raw_pragma_int64(ps, "mmap_size");
        progress_store_tx_unlock();
        hw_profile_init(NULL);
        const int64_t ram = hw_profile_ram_bytes();
        const int64_t want_cache = hw_profile_sqlite_cache_kib(
            ram, PROGRESS_STORE_CACHE_FLOOR_KIB,
            PROGRESS_STORE_CACHE_CEIL_KIB);
        const int64_t want_mmap = hw_profile_sqlite_mmap_bytes(
            ram, PROGRESS_STORE_MMAP_FLOOR_BYTES,
            PROGRESS_STORE_MMAP_CEIL_BYTES);
        BIP_CHECK("steady: folding cache_size at memory_profile ceiling",
                  ps_cache == -want_cache);
        BIP_CHECK("steady: folding mmap_size at memory_profile ceiling",
                  ps_mmap == want_mmap);

        /* Fixed anchors: the checks above compare the connection against a
         * clamp computed from the same constants progress_store applies, so
         * they alone cannot see the constants move. Two anchors go red if
         * the ceilings are widened back to the old hw_profile defaults
         * (1 GiB / 2 GiB): literals pinning the bounded design values, and —
         * on hosts with more than 32 GiB RAM, where the hw_profile ratios
         * (ram/32768 KiB cache, ram/16 mmap) already exceed those old
         * defaults — the connection's own readback. On smaller hosts the
         * constant references above still break the build if the constants
         * are deleted. */
        BIP_CHECK("steady: cache ceiling stays bounded at 256 MiB",
                  PROGRESS_STORE_CACHE_CEIL_KIB == 256 * 1024);
        BIP_CHECK("steady: mmap ceiling stays bounded at 512 MiB",
                  PROGRESS_STORE_MMAP_CEIL_BYTES == 512LL * 1024 * 1024);
        if (ram > INT64_C(34359738368) /* 32 GiB */) {
            BIP_CHECK("steady: folding cache pinned to 256 MiB on big-RAM host",
                      ps_cache == -(256 * 1024));
            BIP_CHECK("steady: folding mmap pinned to 512 MiB on big-RAM host",
                      ps_mmap == 512LL * 1024 * 1024);
        }
    }
    progress_store_close();
    bip_cleanup_dir(pdir);
    return *failures - start_failures;
}


/* 15. A killed replay resumes from its last commit: rows and offset commit
 * together, nothing is replayed twice, nothing is lost, progress is logged. */
static void bip_kill_hook(uint64_t n) { if (n == 450) _exit(137); }

static void bip_kill_child(const char *el, const char *db)
{   /* small batches, then die before applying event 450 */
    event_log_t *cl = event_log_open(el);
    block_index_projection_t *c = cl ? block_index_projection_open(db, cl) : NULL;
    if (c) { c->commit_events = 100; c->event_hook = bip_kill_hook;
             (void)block_index_projection_catch_up(c); }
    _exit(0);
}

static void bip_check_byte_cadence(event_log_t *log, const char *db, int n, int *failures)
{   /* huge event cap, quarter-log byte cap */
    block_index_projection_t *p = block_index_projection_open(db, log);
    if (!p) { *failures += 1; return; }
    p->commit_events = 1u << 30; p->commit_bytes = event_log_size(log) / 4;
    (void)block_index_projection_catch_up(p);
    BIP_CHECK("kill: log-byte cadence commits mid-replay",
              p->batches_committed >= 4 && block_index_projection_count(p) == (uint64_t)n);
    block_index_projection_close(p);
}

static int bip_dirty_count(block_index_projection_t *p)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(p->db, "SELECT COUNT(*) FROM block_index_dirty", -1, &stmt, NULL) != SQLITE_OK)
        return -1;
    int count = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : -1;
    if (sqlite3_finalize(stmt) != SQLITE_OK) return -1;
    return count;
}

static bool g_bip_stop_on_event;
static uint64_t g_bip_stop_at_event = 1;
static bool bip_stop_flag(void *ctx)
{
    (void)ctx;
    return g_bip_stop_on_event;
}
static void bip_request_stop_on_event(uint64_t n)
{
    if (n == g_bip_stop_at_event) g_bip_stop_on_event = true;
}

static int run_stoppable_sql_failure(int *failures)
{
    int before = *failures;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "stop_sql");
    snprintf(log_path, sizeof(log_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *p = NULL;
    if (!log || !emit_n_headers(log, 0xE000u, 1)) {
        (*failures)++;
        goto done;
    }
    p = block_index_projection_open(db_path, log);
    if (!p) {
        (*failures)++;
        goto done;
    }
    bool trigger = sqlite3_exec(p->db,
        "CREATE TRIGGER stop_fail BEFORE INSERT ON block_index_dirty "
        "BEGIN SELECT RAISE(FAIL, 'injected'); END", NULL, NULL, NULL) == SQLITE_OK;
    g_bip_stop_on_event = false;
    g_bip_stop_at_event = 1;
    p->event_hook = bip_request_stop_on_event;
    BIP_CHECK("stop: simultaneous SQL failure wins", trigger &&
        block_index_projection_catch_up_until(p, bip_stop_flag, NULL, NULL) == BIP_CATCH_UP_ERROR &&
        g_bip_stop_on_event && p->last_consumed_offset == 0 && block_index_projection_count(p) == 0);
    p->event_hook = NULL;
    block_index_projection_close(p);
done:
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - before;
}

static bool g_bip_sql_interrupted;
static int bip_interrupt_read(void *ctx)
{
    (void)ctx;
    if (!g_bip_stop_on_event || g_bip_sql_interrupted) return 0;
    g_bip_sql_interrupted = true;
    return 1;
}

static void bip_check_read_interruption(block_index_projection_t *p, bool status_case, int *failures)
{
    uint64_t offset = p->last_consumed_offset;
    g_bip_stop_on_event = false;
    g_bip_sql_interrupted = false;
    g_bip_stop_at_event = status_case ? 1 : 2;
    p->event_hook = bip_request_stop_on_event;
    sqlite3_progress_handler(p->db, 1, bip_interrupt_read, NULL);
    enum bip_catch_up_status result = block_index_projection_catch_up_until(p, bip_stop_flag, NULL, NULL);
    sqlite3_progress_handler(p->db, 0, NULL, NULL);
    p->event_hook = NULL;
    BIP_CHECK("stop: interrupted read fails without cursor advance", result == BIP_CATCH_UP_ERROR &&
        g_bip_stop_on_event && g_bip_sql_interrupted && p->last_consumed_offset == offset &&
        block_index_projection_count(p) == (status_case ? 1u : 0u));
}

static int bip_stoppable_read_failure(int *failures, bool status_case)
{
    int before = *failures;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "stop_read");
    snprintf(log_path, sizeof(log_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *p = NULL;
    if (!log) { (*failures)++; goto done; }
    struct ev_block_header h;
    uint8_t sol[8] = {0};
    make_header(&h, sol, sizeof(sol), 0xE100u, 42, 1);
    if (!emit_header(log, &h, sol)) { (*failures)++; goto done; }
    p = block_index_projection_open(db_path, log);
    if (!p || (status_case && (block_index_projection_catch_up(p) == UINT64_MAX || !emit_status(log, &h))) ||
        (!status_case && !emit_header(log, &h, sol))) {
        (*failures)++;
        goto done;
    }
    bip_check_read_interruption(p, status_case, failures);
done:
    if (p) block_index_projection_close(p);
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - before;
}

static int run_stoppable_read_failure(int *failures)
{
    int before = *failures;
    (void)bip_stoppable_read_failure(failures, false);
    (void)bip_stoppable_read_failure(failures, true);
    return *failures - before;
}

static bool bip_stop_now(void *ctx)
{
    (void)ctx;
    return true;
}

static int run_stoppable_corruption(int *failures)
{
    int before = *failures;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "stop_corrupt");
    snprintf(log_path, sizeof(log_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *p = NULL;
    if (!log || !emit_n_headers(log, 0xF000u, 1)) {
        (*failures)++;
        goto done;
    }
    p = block_index_projection_open(db_path, log);
    if (!p) {
        (*failures)++;
        goto done;
    }
    int fd = open(log_path, O_WRONLY);
    unsigned char invalid = 0xff;
    uint64_t size = event_log_size(log);
    bool damaged = fd >= 0 && size > 0 && pwrite(fd, &invalid, 1, (off_t)(size - 1)) == 1;
    if (fd >= 0) close(fd);
    BIP_CHECK("stop: corrupted frame is failure", damaged &&
        block_index_projection_catch_up_until(p, bip_stop_now, NULL, NULL) == BIP_CATCH_UP_ERROR &&
        p->last_consumed_offset == 0 && block_index_projection_count(p) == 0);
    block_index_projection_close(p);
done:
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - before;
}

static bool bip_stop_after(void *ctx)
{
    unsigned *calls = ctx;
    return ++*calls == 6;
}

static int run_stoppable_prefix(int *failures)
{
    int before = *failures;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "stop");
    snprintf(log_path, sizeof(log_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *p = NULL;
    if (!log || !emit_n_headers(log, 0xD000u, 10)) {
        (*failures)++;
        goto done;
    }
    p = block_index_projection_open(db_path, log);
    if (!p) {
        (*failures)++;
        goto done;
    }
    unsigned calls = 0;
    uint64_t offset = 0;
    BIP_CHECK("stop: committed prefix", block_index_projection_catch_up_until(
        p, bip_stop_after, &calls, &offset) == BIP_CATCH_UP_STOPPED &&
        block_index_projection_count(p) == 5 && offset > 0 && offset < event_log_size(log));
    block_index_projection_close(p);
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("stop: cursor and rows survive reopen", p &&
        p->last_consumed_offset == offset && block_index_projection_count(p) == 5 &&
        bip_dirty_count(p) == 5);
    if (p) {
        BIP_CHECK("stop: resume consumes suffix", block_index_projection_catch_up(p) != UINT64_MAX &&
            block_index_projection_count(p) == 10);
        block_index_projection_close(p);
    }
done:
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - before;
}

#ifndef _WIN32
static void bip_stop_crash_child(const char *log_path, const char *db_path, int fd)
{
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *p = log ? block_index_projection_open(db_path, log) : NULL;
    unsigned calls = 0;
    uint64_t offset = 0;
    if (!p || block_index_projection_catch_up_until(p, bip_stop_after, &calls, &offset) !=
                  BIP_CATCH_UP_STOPPED || write(fd, &offset, sizeof(offset)) != (ssize_t)sizeof(offset))
        _exit(1);
    _exit(0); /* Simulated crash: no projection or event-log close. */
}

static void bip_stop_crash_verify(const char *log_path, const char *db_path,
                                  bool exited, ssize_t bytes, uint64_t offset, int *failures)
{
    event_log_t *log = event_log_open(log_path);
    block_index_projection_t *p = log ? block_index_projection_open(db_path, log) : NULL;
    BIP_CHECK("stop crash: prefix rows, dirty set and cursor", exited && bytes == (ssize_t)sizeof(offset) && p &&
        p->last_consumed_offset == offset && block_index_projection_count(p) == 5 && bip_dirty_count(p) == 5);
    if (p) {
        BIP_CHECK("stop crash: resume", block_index_projection_catch_up(p) != UINT64_MAX &&
            block_index_projection_count(p) == 10);
        block_index_projection_close(p);
    }
    if (log) event_log_close(log);
}

static int run_stoppable_crash(int *failures)
{
    int before = *failures;
    char dir[256], log_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "stop_crash");
    snprintf(log_path, sizeof(log_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(log_path);
    bool seeded = log && emit_n_headers(log, 0xD100u, 10);
    if (log) event_log_close(log);
    int fds[2];
    if (!seeded || pipe(fds) != 0) { (*failures)++; goto done; }
    pid_t child = fork();
    if (child == 0) { close(fds[0]); bip_stop_crash_child(log_path, db_path, fds[1]); }
    close(fds[1]);
    uint64_t offset = 0;
    ssize_t bytes = read(fds[0], &offset, sizeof(offset));
    close(fds[0]);
    int status = 0;
    bool exited = child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0;
    bip_stop_crash_verify(log_path, db_path, exited, bytes, offset, failures);
done:
    bip_cleanup_dir(dir);
    return *failures - before;
}
#endif

static int run_replay_resume_after_kill(int *failures)
{
    int start_failures = *failures;
    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "kill");
    char el[320], db[320], db2[320];
    snprintf(el, sizeof(el), "%s/log.bin", dir); snprintf(db, sizeof(db), "%s/p.db", dir);
    snprintf(db2, sizeof(db2), "%s/p2.db", dir);
    const int n = 1000;
    event_log_t *log = event_log_open(el);
    bool ok = log && emit_n_headers(log, 0xB000u, n);
    if (log) event_log_close(log);
    pid_t pid = ok ? fork() : -1;
    if (pid == 0) bip_kill_child(el, db);
    int st = 0;
    BIP_CHECK("kill: child died mid-replay", pid > 0 && waitpid(pid, &st, 0) == pid &&
              WIFEXITED(st) && WEXITSTATUS(st) == 137);
    log = event_log_open(el);
    block_index_projection_t *p = log ? block_index_projection_open(db, log) : NULL;
    if (!p) { *failures += 1; goto done; }
    BIP_CHECK("kill: only whole committed batches survive (400 rows, offset 400 events)",
              block_index_projection_count(p) == 400 && p->events_consumed_total == 400 &&
              p->last_consumed_offset > 0 && p->last_consumed_offset < event_log_size(log));
    p->progress_ms = 0; p->progress_pct = 0;
    uint64_t seen0 = boot_scan_value("block_index_projection.catch_up_events");
    BIP_CHECK("kill: resume succeeds", block_index_projection_catch_up(p) != (uint64_t)-1);
    BIP_CHECK("kill: no missing rows after resume", block_index_projection_count(p) == (uint64_t)n);
    BIP_CHECK("kill: no duplicate replay (only the 600 uncommitted events re-applied)",
              p->events_consumed_total == (uint64_t)n &&
              boot_scan_value("block_index_projection.catch_up_events") - seen0 == 600);
    BIP_CHECK("kill: progress line emitted", p->progress_lines >= 1);
    block_index_projection_close(p);
    bip_check_byte_cadence(log, db2, n, failures);
done:
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - start_failures;
}

/* 16. The replay WAL bound: the huge event/byte cadence leaves WAL size as
 * the only commit trigger. Sampled before every event (the hook) and after
 * every commit (max_wal_bytes_seen), the -wal never passes the replay budget
 * plus one 256-event poll interval of frames. */
#define BIP_TEST_REPLAY_WAL_BUDGET (1024u * 1024u)
#define BIP_TEST_REPLAY_WAL_SLACK  (4u * 1024u * 1024u)
static char g_bip_replay_wal[336];
static uint64_t g_bip_replay_wal_peak;
static block_index_projection_t *g_bip_replay_projection;
static int64_t g_bip_replay_limit;
static sqlite3 *g_bip_replay_reader;
static bool g_bip_replay_reader_released;

static void bip_replay_wal_hook(uint64_t n)
{
    if (n == 1) {
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(g_bip_replay_projection->db, "PRAGMA journal_size_limit", -1, &stmt, NULL) == SQLITE_OK &&
            sqlite3_step(stmt) == SQLITE_ROW)
            g_bip_replay_limit = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (n == 3000 && g_bip_replay_reader) {
        g_bip_replay_reader_released = sqlite3_exec(g_bip_replay_reader, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK;
        g_bip_replay_reader_released = sqlite3_close(g_bip_replay_reader) == SQLITE_OK && g_bip_replay_reader_released;
        g_bip_replay_reader = NULL;
    }
    uint64_t sz = (uint64_t)bip_file_size(g_bip_replay_wal);
    if (sz > g_bip_replay_wal_peak) g_bip_replay_wal_peak = sz;
}

static int run_replay_wal_bound(int *failures)
{
    int start_failures = *failures;
    char dir[256]; test_make_tmpdir(dir, sizeof(dir), "bip", "replay_wal");
    char el[320], db[320];
    snprintf(el, sizeof(el), "%s/log.bin", dir); snprintf(db, sizeof(db), "%s/p.db", dir);
    snprintf(g_bip_replay_wal, sizeof(g_bip_replay_wal), "%s-wal", db);
    g_bip_replay_wal_peak = 0;
    const int n = 20000;
    event_log_t *log = event_log_open(el);
    block_index_projection_t *p = NULL;
    if (!log || !emit_n_headers(log, 0xC000u, n)) { *failures += 1; goto done; }
    p = block_index_projection_open(db, log);
    if (!p) { *failures += 1; goto done; }
    p->wal_budget_bytes = BIP_TEST_WAL_BUDGET_BYTES;
    p->replay_wal_budget_bytes = BIP_TEST_REPLAY_WAL_BUDGET;
    g_bip_replay_projection = p;
    g_bip_replay_limit = -1;
    BIP_CHECK("replay_wal: seed retained WAL",
              sqlite3_exec(p->db, "CREATE TABLE retention_seed(x BLOB);"
                  "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<500) "
                  "INSERT INTO retention_seed SELECT zeroblob(1024) FROM n;"
                  "PRAGMA wal_checkpoint(PASSIVE);", NULL, NULL, NULL) == SQLITE_OK &&
              bip_file_size(g_bip_replay_wal) > BIP_TEST_WAL_BUDGET_BYTES);
    g_bip_replay_reader = NULL;
    g_bip_replay_reader_released = false;
    BIP_CHECK("replay_wal: pin external reader",
              sqlite3_open(db, &g_bip_replay_reader) == SQLITE_OK &&
              sqlite3_exec(g_bip_replay_reader, "BEGIN; SELECT count(*) FROM retention_seed;", NULL, NULL, NULL) == SQLITE_OK);
    p->commit_events = 1u << 30; p->commit_bytes = UINT64_MAX;
    p->commit_ms = INT64_MAX / 2;
    p->event_hook = bip_replay_wal_hook;
    BIP_CHECK("replay_wal: catch_up succeeds",
              block_index_projection_catch_up(p) != (uint64_t)-1 &&
              block_index_projection_count(p) == (uint64_t)n);
    BIP_CHECK("replay_wal: pinned reader released during replay", g_bip_replay_reader_released);
    BIP_CHECK("replay_wal: retention matches effective checkpoint budget",
              g_bip_replay_limit == BIP_TEST_WAL_BUDGET_BYTES);
    BIP_CHECK("replay_wal: WAL size alone forced mid-replay commits",
              p->batches_committed >= 3);
    BIP_CHECK("replay_wal: WAL (sampled per event) stayed within budget + slack",
              g_bip_replay_wal_peak <=
                  BIP_TEST_REPLAY_WAL_BUDGET + BIP_TEST_REPLAY_WAL_SLACK);
    BIP_CHECK("replay_wal: WAL (sampled per commit) stayed within budget + slack",
              p->max_wal_bytes_seen <=
                  BIP_TEST_REPLAY_WAL_BUDGET + BIP_TEST_REPLAY_WAL_SLACK);
    BIP_CHECK("replay_wal: cursor reaches end", p->last_consumed_offset == event_log_size(log));
    block_index_projection_close(p);
    p = block_index_projection_open(db, log);
    BIP_CHECK("replay_wal: reopen preserves rows and cursor", p &&
              block_index_projection_count(p) == (uint64_t)n &&
              p->last_consumed_offset == event_log_size(log));
done:
    if (g_bip_replay_reader) { sqlite3_close(g_bip_replay_reader); g_bip_replay_reader = NULL; }
    if (p) block_index_projection_close(p);
    if (log) event_log_close(log);
    bip_cleanup_dir(dir);
    return *failures - start_failures;
}

static bool bip_timing_emit(event_log_t *log, int count, int rounds, bool headers, bool identical)
{
    bool ok = true;
    event_log_set_deferred_sync(log, true);
    for (int i = 0; headers && i < count && ok; ++i) {
        struct ev_block_header h; uint8_t sol[8];
        make_header(&h, sol, sizeof(sol), 0x70000u + (uint32_t)i, i, 0x20);
        ok = emit_header(log, &h, sol);
    }
    for (int r = 0; r < rounds && ok; ++r) {
        for (int i = 0; i < count && ok; ++i) {
            struct ev_block_header h; uint8_t sol[8];
            uint32_t status = identical ? 0x49u : 0x40u + (uint32_t)r;
            make_header(&h, sol, sizeof(sol), 0x70000u + (uint32_t)i, i, status);
            ok = emit_status(log, &h);
        }
    }
    bool flushed = event_log_flush(log);
    event_log_set_deferred_sync(log, false);
    return ok && flushed;
}

static bool bip_timing_header_matches(const struct disk_block_index *got,
                                      const struct ev_block_header *h, const uint8_t sol[8])
{
    return got->nVersion == h->nVersion && got->nTime == h->nTime && got->nBits == h->nBits &&
        memcmp(got->hashPrev.data, h->hashPrev, 32) == 0 &&
        memcmp(got->hashMerkleRoot.data, h->hashMerkleRoot, 32) == 0 &&
        memcmp(got->hashFinalSaplingRoot.data, h->hashFinalSaplingRoot, 32) == 0 &&
        memcmp(got->nNonce.data, h->nNonce, 32) == 0 &&
        got->nSolutionSize == 8 && memcmp(got->nSolution, sol, 8) == 0;
}

static bool bip_timing_row_matches(block_index_projection_t *p, int i, uint32_t status)
{
    struct ev_block_header h; uint8_t sol[8]; struct disk_block_index got;
    make_header(&h, sol, sizeof(sol), 0x70000u + (uint32_t)i, i, status);
    disk_block_index_init(&got);
    return block_index_projection_get(p, h.hash, &got) &&
        got.nHeight == h.height && got.nStatus == h.nStatus && got.nTx == h.nTx &&
        got.nFile == h.nFile && got.nDataPos == h.nDataPos && got.nUndoPos == h.nUndoPos &&
        bip_timing_header_matches(&got, &h, sol);
}

static bool bip_timing_rows(block_index_projection_t *p, int count, uint32_t status)
{
    if (block_index_projection_count(p) != (uint64_t)count) return false;
    for (int i = 0; i < count; ++i)
        if (!bip_timing_row_matches(p, i, status)) return false;
    return true;
}

static uint64_t bip_timing_catch(block_index_projection_t *p, const char *label)
{
    int64_t start = platform_time_monotonic_us();
    uint64_t off = block_index_projection_catch_up(p);
    int64_t total = platform_time_monotonic_us() - start;
    printf("projection timing: %s total_us=%lld internal_ms=%lld residual_us=%lld\n",
           label, (long long)total, (long long)p->last_catch_up_ms,
           (long long)(total - p->last_catch_up_ms * 1000));
    return off;
}

static bool bip_timing_phase(block_index_projection_t *p, event_log_t *log,
                             const char *label, bool headers, bool identical, uint32_t status)
{
    bool emitted = bip_timing_emit(log, 1000, headers ? 0 : 10, headers, identical);
    uint64_t expected = event_log_size(log);
    uint64_t off = bip_timing_catch(p, label);
    return emitted && off == expected && bip_timing_rows(p, 1000, status);
}

static int run_catch_up_timing(int *failures)
{
    int before = *failures;
    char dir[256], el_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "timing");
    snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(el_path);
    if (!log) { (*failures)++; goto done; }
    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { (*failures)++; event_log_close(log); goto done; }
    uint64_t empty = bip_timing_catch(p, "empty");
    BIP_CHECK("timing: empty offset and rows", empty == event_log_size(log) && block_index_projection_count(p) == 0);
    BIP_CHECK("timing: header phase", bip_timing_phase(p, log, "1000_headers", true, false, 0x20));
    BIP_CHECK("timing: changed status phase", bip_timing_phase(p, log, "10000_changed_status", false, false, 0x49));
    uint64_t before_equal = p->last_consumed_offset;
    BIP_CHECK("timing: identical status phase", bip_timing_phase(p, log, "10000_identical_status", false, true, 0x49) &&
              p->last_consumed_offset > before_equal);
    uint64_t off = p->last_consumed_offset;
    uint64_t noop = bip_timing_catch(p, "empty_after_backlog");
    BIP_CHECK("timing: repeat is a no-op", noop == off && bip_timing_rows(p, 1000, 0x49));
    block_index_projection_close(p);
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("timing: reopen preserves cursor and rows", p && p->last_consumed_offset == off &&
              bip_timing_rows(p, 1000, 0x49));
    if (p) block_index_projection_close(p);
    event_log_close(log);
    bip_cleanup_dir(dir);
done:
    return *failures - before;
}

struct bip_status_trace { int rows, dirty; };
static int bip_status_trace_cb(unsigned event, void *opaque, void *stmt, void *unused)
{
    (void)unused;
    if (event == SQLITE_TRACE_STMT) {
        const char *sql = sqlite3_sql(stmt);
        struct bip_status_trace *trace = opaque;
        if (sql && (strstr(sql, "INSERT INTO block_index") ||
                    strstr(sql, "INSERT OR REPLACE INTO block_index"))) trace->rows++;
        if (sql && strstr(sql, "INSERT OR IGNORE INTO block_index_dirty")) trace->dirty++;
    }
    return 0;
}

static void bip_change_one_field(struct ev_block_header *h, int field)
{
    if (field == 0) h->nStatus++;
    if (field == 1) h->nFile++;
    if (field == 2) h->nDataPos++;
    if (field == 3) h->nUndoPos++;
    if (field == 4) h->nTx++;
}

static bool bip_noop_dirty(block_index_projection_t *p, const uint8_t digest[32], size_t expected)
{
    struct dirty_count_ctx dirty = {0};
    return block_index_projection_iterate_dirty_if_bound(p, digest, 4096, 1, count_dirty_cb, &dirty) == 1 &&
           dirty.count == expected;
}
static bool bip_noop_counters(block_index_projection_t *p, event_log_t *log,
                              uint64_t offset, uint64_t events, uint64_t collisions, uint64_t scans)
{
    return offset == event_log_size(log) && p->events_consumed_total == events &&
           p->replace_collisions_total == collisions &&
           boot_scan_value("block_index_projection.catch_up_events") == scans && bip_timing_rows(p, 1, 0x20);
}
static bool bip_noop_reopened(block_index_projection_t *p, const uint8_t digest[32],
                              uint64_t offset, uint64_t events, uint64_t collisions)
{
    return p && p->last_consumed_offset == offset && p->events_consumed_total == events &&
           p->replace_collisions_total == collisions && bip_timing_rows(p, 1, 0x20) && bip_noop_dirty(p, digest, 1);
}

static bool bip_noop_retained(block_index_projection_t *p, event_log_t *log,
                              const struct bip_status_trace *trace, const uint8_t digest[32],
                              uint64_t offset, uint64_t events, uint64_t collisions, uint64_t scans)
{
    return trace->rows == 10 && trace->dirty == 10 && bip_noop_dirty(p, digest, 1) &&
           bip_noop_counters(p, log, offset, events, collisions, scans);
}

static int run_status_noop(int *failures)
{
    int before = *failures;
    char dir[256], el_path[320], db_path[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "status_noop");
    snprintf(el_path, sizeof(el_path), "%s/log.bin", dir);
    snprintf(db_path, sizeof(db_path), "%s/p.db", dir);
    event_log_t *log = event_log_open(el_path);
    if (!log) { (*failures)++; goto done; }
    block_index_projection_t *p = block_index_projection_open(db_path, log);
    if (!p) { (*failures)++; event_log_close(log); goto done; }
    struct ev_block_header original; uint8_t sol[8];
    make_header(&original, sol, sizeof(sol), 0x70000u, 0, 0x20);
    BIP_CHECK("status noop: initial header", emit_header(log, &original, sol) &&
              block_index_projection_catch_up(p) == event_log_size(log));
    uint8_t digest[32]; memset(digest, 0x5a, sizeof(digest));
    BIP_CHECK("status noop: bind clean baseline", block_index_projection_bind_flat(p, digest, 4096, 1));
    struct bip_status_trace trace = {0};
    BIP_CHECK("status noop: trace enabled", sqlite3_trace_v2(p->db, SQLITE_TRACE_STMT, bip_status_trace_cb, &trace) == SQLITE_OK);
    uint64_t events = p->events_consumed_total, collisions = p->replace_collisions_total;
    uint64_t scans = boot_scan_value("block_index_projection.catch_up_events");
    uint64_t old_offset = p->last_consumed_offset;
    BIP_CHECK("status noop: identical event emitted", emit_status(log, &original));
    uint64_t offset = block_index_projection_catch_up(p);
    BIP_CHECK("status noop: no row or dirty write", trace.rows == 0 && trace.dirty == 0 &&
              bip_noop_dirty(p, digest, 0));
    BIP_CHECK("status noop: exact cursor and counters", offset > old_offset &&
              bip_noop_counters(p, log, offset, events + 1, collisions, scans + 1));
    bool emitted = true;
    for (int i = 0; i < 5 && emitted; ++i) {
        struct ev_block_header changed = original;
        bip_change_one_field(&changed, i);
        emitted = emit_status(log, &changed) && emit_status(log, &changed) && emit_status(log, &original);
    }
    BIP_CHECK("status noop: field changes, repeats and reversions emitted", emitted);
    offset = block_index_projection_catch_up(p);
    BIP_CHECK("status noop: only changed rows written", trace.rows == 10 && trace.dirty == 10 &&
              bip_noop_dirty(p, digest, 1));
    BIP_CHECK("status noop: mixed cursor and counters",
              bip_noop_counters(p, log, offset, events + 16, collisions + 10, scans + 16));
    BIP_CHECK("status noop: post-dirty identical emitted", emit_status(log, &original));
    offset = block_index_projection_catch_up(p);
    BIP_CHECK("status noop: prior dirty remains without writes",
              bip_noop_retained(p, log, &trace, digest, offset, events + 17, collisions + 10, scans + 17));
    BIP_CHECK("status noop: trace removed", sqlite3_trace_v2(p->db, 0, NULL, NULL) == SQLITE_OK);
    block_index_projection_close(p);
    p = block_index_projection_open(db_path, log);
    BIP_CHECK("status noop: reopen retains row, cursor, counts and dirty",
              bip_noop_reopened(p, digest, offset, events + 17, collisions + 10));
    if (p) block_index_projection_close(p);
    event_log_close(log); bip_cleanup_dir(dir);
done:
    return *failures - before;
}

static bool bip_set_blob(sqlite3 *db, const uint8_t key[32], const struct ev_block_header *h, const uint8_t sol[8])
{
    uint8_t wire[1600]; size_t n = 0; sqlite3_stmt *s = NULL;
    bool ok = ev_block_header_serialize(h, sol, wire, sizeof(wire), &n) &&
        sqlite3_prepare_v2(db, "UPDATE block_index SET blob=? WHERE hash=?", -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, wire, (int)n, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_blob(s, 2, key, 32, SQLITE_TRANSIENT) == SQLITE_OK && sqlite3_step(s) == SQLITE_DONE &&
        sqlite3_changes(db) == 1;
    sqlite3_finalize(s); return ok;
}

static bool bip_upsert_columns(sqlite3 *db, const struct ev_block_header *h)
{
    const int64_t expected[] = {h->height, h->nStatus, h->nFile, h->nDataPos,
        h->nUndoPos, h->nTime, h->nBits, h->nVersion, h->nTx};
    sqlite3_stmt *s = NULL;
    bool ok = sqlite3_prepare_v2(db, "SELECT height,n_status,n_file,n_data_pos,n_undo_pos,n_time,n_bits,n_version,n_tx FROM block_index WHERE hash=?", -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, h->hash, 32, SQLITE_TRANSIENT) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW;
    for (int i = 0; ok && i < 9; ++i) ok = sqlite3_column_int64(s, i) == expected[i];
    sqlite3_finalize(s); return ok;
}
static bool bip_upsert_row(block_index_projection_t *p, const struct ev_block_header *h, const uint8_t sol[8])
{
    struct disk_block_index d; disk_block_index_init(&d);
    return block_index_projection_get(p, h->hash, &d) && d.nHeight == h->height && d.nStatus == h->nStatus &&
        d.nFile == h->nFile && d.nDataPos == h->nDataPos && d.nUndoPos == h->nUndoPos && d.nTx == h->nTx &&
        bip_timing_header_matches(&d, h, sol) && bip_upsert_columns(p->db, h);
}

static bool bip_blob_matches(sqlite3 *db, const uint8_t key[32], const struct ev_block_header *h, const uint8_t sol[8])
{
    uint8_t wire[1600]; size_t n = 0; sqlite3_stmt *s = NULL;
    bool ok = ev_block_header_serialize(h, sol, wire, sizeof(wire), &n) &&
        sqlite3_prepare_v2(db, "SELECT blob FROM block_index WHERE hash=?", -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, key, 32, SQLITE_TRANSIENT) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW &&
        sqlite3_column_bytes(s, 0) == (int)n && memcmp(sqlite3_column_blob(s, 0), wire, n) == 0;
    sqlite3_finalize(s); return ok;
}
static bool bip_dirty_has(sqlite3 *db, const uint8_t key[32])
{
    sqlite3_stmt *s = NULL;
    bool ok = sqlite3_prepare_v2(db, "SELECT 1 FROM block_index_dirty WHERE hash=?", -1, &s, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(s, 1, key, 32, SQLITE_TRANSIENT) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW;
    sqlite3_finalize(s); return ok;
}

static bool bip_upsert_target(block_index_projection_t *p, event_log_t *log,
                              const struct ev_block_header *h, const uint8_t sol[8],
                              uint64_t off, uint64_t events, uint64_t collisions)
{
    return off == event_log_size(log) && bip_upsert_row(p, h, sol) &&
        block_index_projection_count(p) == 2 && p->events_consumed_total == events + 1 &&
        p->replace_collisions_total == collisions + 1;
}
static bool bip_upsert_dirty(block_index_projection_t *p, const uint8_t digest[32],
                             const uint8_t key[32], bool target_exists)
{
    struct dirty_count_ctx dirty = {0};
    return bip_dirty_has(p->db, key) && block_index_projection_iterate_dirty_if_bound(
        p, digest, 4096, target_exists ? 2 : 1, count_dirty_cb, &dirty) == 1 && dirty.count == 1;
}

static bool bip_upsert_seed(block_index_projection_t *p, event_log_t *log,
                            const struct ev_block_header *a, const uint8_t sa[8],
                            const struct ev_block_header *b, const uint8_t sb[8], bool target_exists)
{
    return emit_header(log, a, sa) && (!target_exists || emit_header(log, b, sb)) &&
           block_index_projection_catch_up(p) == event_log_size(log);
}

static int bip_upsert_hash_case(int *failures, bool target_exists)
{
    int before = *failures; char dir[256], el[320], db[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", target_exists ? "upsert_present" : "upsert_absent");
    snprintf(el, sizeof(el), "%s/log.bin", dir); snprintf(db, sizeof(db), "%s/p.db", dir);
    event_log_t *log = event_log_open(el); block_index_projection_t *p = log ? block_index_projection_open(db, log) : NULL;
    if (!p) { (*failures)++; if (log) event_log_close(log); goto done; }
    struct ev_block_header a, b; uint8_t sa[8], sb[8];
    make_header(&a, sa, sizeof(sa), 501, 41, 0x20);
    make_header(&b, sb, sizeof(sb), 502, 42, 0x21);
    bool ready = bip_upsert_seed(p, log, &a, sa, &b, sb, target_exists);
    uint8_t digest[32]; memset(digest, 0x65, sizeof(digest));
    ready = ready && block_index_projection_bind_flat(p, digest, 4096, target_exists ? 2 : 1);
    /* The selected key is A while its stored blob reconstructs B. */
    b.height = 333; b.nTime++; b.nBits++; b.nVersion++;
    ready = ready && bip_set_blob(p->db, a.hash, &b, sb);
    struct ev_block_header stored = b;
    struct ev_block_header update = a; update.nStatus = 0x47;
    uint64_t events = p->events_consumed_total, collisions = p->replace_collisions_total;
    ready = ready && emit_status(log, &update);
    uint64_t off = block_index_projection_catch_up(p);
    b.nStatus = update.nStatus; b.nFile = update.nFile; b.nDataPos = update.nDataPos;
    b.nUndoPos = update.nUndoPos; b.nTx = update.nTx;
    BIP_CHECK("upsert mismatch: target row rebuilt", ready &&
              bip_upsert_target(p, log, &b, sb, off, events, collisions));
    BIP_CHECK("upsert mismatch: source blob unchanged", bip_blob_matches(p->db, a.hash, &stored, sb));
    BIP_CHECK("upsert mismatch: target marked dirty", bip_upsert_dirty(p, digest, b.hash, target_exists));
    block_index_projection_close(p); p = block_index_projection_open(db, log);
    BIP_CHECK("upsert mismatch: reopen retains row and cursor", p && p->last_consumed_offset == off && bip_upsert_row(p, &b, sb));
    if (p) block_index_projection_close(p);
    event_log_close(log); bip_cleanup_dir(dir);
done:
    return *failures - before;
}

static int run_upsert_mismatch_absent(int *failures) { return bip_upsert_hash_case(failures, false); }
static int run_upsert_mismatch_present(int *failures) { return bip_upsert_hash_case(failures, true); }

static int run_upsert_failure(int *failures)
{
    int before = *failures; char dir[256], el[320], db[320];
    test_make_tmpdir(dir, sizeof(dir), "bip", "upsert_failure");
    snprintf(el, sizeof(el), "%s/log.bin", dir); snprintf(db, sizeof(db), "%s/p.db", dir);
    event_log_t *log = event_log_open(el); block_index_projection_t *p = log ? block_index_projection_open(db, log) : NULL;
    if (!p) { (*failures)++; if (log) event_log_close(log); goto done; }
    struct ev_block_header h; uint8_t sol[8]; make_header(&h, sol, sizeof(sol), 601, 7, 0x20);
    bool ready = emit_header(log, &h, sol) && block_index_projection_catch_up(p) == event_log_size(log);
    uint64_t offset = p->last_consumed_offset, events = p->events_consumed_total;
    uint64_t collisions = p->replace_collisions_total;
    struct ev_block_header prior = h;
    bool trigger = sqlite3_exec(p->db, "CREATE TRIGGER upsert_fail BEFORE UPDATE ON block_index BEGIN SELECT RAISE(ABORT, \x27injected\x27); END", NULL, NULL, NULL) == SQLITE_OK;
    h.nStatus = 0x21; ready = ready && emit_status(log, &h);
    BIP_CHECK("upsert failure: rollback retains cursor and row", ready && trigger &&
              block_index_projection_catch_up(p) == UINT64_MAX && p->last_consumed_offset == offset &&
              p->events_consumed_total == events && p->replace_collisions_total == collisions &&
              block_index_projection_count(p) == 1 && bip_upsert_row(p, &prior, sol));
    bool dropped = sqlite3_exec(p->db, "DROP TRIGGER upsert_fail", NULL, NULL, NULL) == SQLITE_OK;
    BIP_CHECK("upsert failure: retry consumes event", dropped && block_index_projection_catch_up(p) == event_log_size(log) && bip_upsert_row(p, &h, sol));
    block_index_projection_close(p); event_log_close(log); bip_cleanup_dir(dir);
done:
    return *failures - before;
}

static bool bip_always_stop_cb(void *ctx)
{
    (void)ctx;
    return true;
}

static bool bip_verify_legacy_dirty_recreate(const char *dir)
{
    char el[320], db[320];
    snprintf(el, sizeof(el), "%s/legacy.log", dir);
    snprintf(db, sizeof(db), "%s/legacy.db", dir);
    event_log_t *log = event_log_open(el);
    block_index_projection_t *p = log ? block_index_projection_open(db, log) : NULL;
    if (!p) { if (log) event_log_close(log); return false; }
    bool dropped = sqlite3_exec(p->db, "DROP TABLE block_index_dirty",
                                NULL, NULL, NULL) == SQLITE_OK;
    block_index_projection_close(p);
    p = dropped ? block_index_projection_open(db, log) : NULL;
    bool recreated = p && sqlite3_exec(p->db,
        "SELECT COUNT(*) FROM block_index_dirty", NULL, NULL, NULL) == SQLITE_OK;
    if (p) block_index_projection_close(p);
    event_log_close(log);
    return recreated;
}

static void bip_check_reopen_idle(const char *db, event_log_t *log,
                                  uint64_t end_off, int *failures)
{
    block_index_projection_t *p = log ? block_index_projection_open(db, log) : NULL;
    BIP_CHECK("warm_ro: reopen performs zero schema writes",
              p && sqlite3_total_changes(p->db) == 0);
    uint64_t idle_off = p ? block_index_projection_catch_up(p) : (uint64_t)-1;
    BIP_CHECK("warm_ro: idle catch-up keeps offset with zero SQLite writes",
              p && idle_off == end_off && sqlite3_total_changes(p->db) == 0);
    uint64_t stop_off = 0;
    enum bip_catch_up_status st = p
        ? block_index_projection_catch_up_until(p, bip_always_stop_cb, NULL, &stop_off)
        : BIP_CATCH_UP_ERROR;
    BIP_CHECK("warm_ro: idle catch-up honors stop callback",
              st == BIP_CATCH_UP_STOPPED && stop_off == end_off);
    if (p) block_index_projection_close(p);
}

static int run_warm_reopen_readonly_and_idle_catchup(int *failures)
{
    int start = *failures;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "bip", "warm_ro");
    char el[320], db[320];
    snprintf(el, sizeof(el), "%s/events.log", dir);
    snprintf(db, sizeof(db), "%s/p.db", dir);
    event_log_t *log = event_log_open(el);
    block_index_projection_t *p = (log && emit_n_headers(log, 0xD100u, 5))
        ? block_index_projection_open(db, log) : NULL;
    uint64_t end_off = p ? block_index_projection_catch_up(p) : (uint64_t)-1;
    BIP_CHECK("warm_ro: initial catch-up succeeded",
              p && end_off == event_log_size(log) &&
              block_index_projection_count(p) == 5);
    if (p) block_index_projection_close(p);

    bip_check_reopen_idle(db, log, end_off, failures);
    if (log) event_log_close(log);

    BIP_CHECK("warm_ro: missing table forces DDL recreate despite schema_version",
              bip_verify_legacy_dirty_recreate(dir));
    bip_cleanup_dir(dir);
    return *failures - start;
}

/* One case table is the coverage authority for the eight forked groups.
 * Every case owns a PID-specific database directory; the process-local memory,
 * storage and environment overrides cannot cross shard children. */
#define BIP_SHARD_COUNT 8u
struct bip_case {
    const char *name;
    int (*run)(int *failures);
    unsigned shard;
};

static const struct bip_case g_bip_cases[] = {
    {"payload_roundtrip", run_payload_roundtrip, 0},
    {"open_close_clean", run_open_close_clean, 1},
    {"page_cache_pragmas", run_page_cache_pragmas, 2},
    {"cache_budget", run_cache_budget, 3},
    {"cache_prefetch", run_cache_prefetch, 4},
    {"cache_file", run_cache_file, 5},
    {"release_steady_cache", run_release_steady_cache, 5},
    {"single_header_consumed", run_single_header_consumed, 6},
    {"get_by_height", run_get_by_height, 7},
    {"iterate_canonical", run_iterate_canonical, 0},
    {"replay_idempotent", run_replay_idempotent, 1},
    {"reorg_replace", run_reorg_replace, 2},
    {"commitment_canonical", run_commitment_canonical, 3},
    {"resume_from_partial", run_resume_from_partial, 4},
    {"collision_accounting_cached_stmt", run_collision_accounting_cached_stmt, 5},
    {"bound_dirty_delta", run_bound_dirty_delta, 6},
    {"catch_up_wal_budget", run_catch_up_wal_budget, 7},
    {"catch_up_timing", run_catch_up_timing, 6},
    {"status_noop", run_status_noop, 6},
    {"upsert_mismatch_absent", run_upsert_mismatch_absent, 6},
    {"upsert_mismatch_present", run_upsert_mismatch_present, 6},
    {"upsert_failure", run_upsert_failure, 6},
    {"passive_checkpoint_then_close", run_passive_checkpoint_then_close, 6},
    {"catch_up_wal_reader", run_catch_up_wal_reader, 0},
    {"stoppable_sql_failure", run_stoppable_sql_failure, 1},
    {"stoppable_read_failure", run_stoppable_read_failure, 1},
    {"stoppable_corruption", run_stoppable_corruption, 1},
    {"stoppable_prefix", run_stoppable_prefix, 1},
#ifndef _WIN32
    {"stoppable_crash", run_stoppable_crash, 1},
#endif
    {"replay_resume_after_kill", run_replay_resume_after_kill, 1},
    {"replay_wal_bound", run_replay_wal_bound, 2},
    {"warm_reopen_readonly_and_idle_catchup", run_warm_reopen_readonly_and_idle_catchup, 0},
};

#define BIP_CASE_COUNT (sizeof(g_bip_cases) / sizeof(g_bip_cases[0]))

static const char *const g_bip_env_keys[] = {
    "HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "TMPDIR",
};

struct bip_saved_env {
    char *value[sizeof(g_bip_env_keys) / sizeof(g_bip_env_keys[0])];
    bool present[sizeof(g_bip_env_keys) / sizeof(g_bip_env_keys[0])];
};

static bool bip_restore_env(struct bip_saved_env *saved)
{
    bool ok = true;
    for (size_t i = 0; i < sizeof(g_bip_env_keys) / sizeof(g_bip_env_keys[0]); i++) {
        int rc = saved->present[i]
            ? setenv(g_bip_env_keys[i], saved->value[i], 1)
            : unsetenv(g_bip_env_keys[i]);
        if (rc != 0) ok = false;
        free(saved->value[i]);
        saved->value[i] = NULL;
    }
    return ok;
}

static bool bip_private_env(struct bip_saved_env *saved, const char *root)
{
    for (size_t i = 0; i < sizeof(g_bip_env_keys) / sizeof(g_bip_env_keys[0]); i++) {
        const char *value = getenv(g_bip_env_keys[i]);
        saved->present[i] = value != NULL;
        if (value) {
            saved->value[i] = strdup(value);
            if (!saved->value[i]) {
                for (size_t j = 0; j < i; j++) free(saved->value[j]);
                return false;
            }
        }
    }
    for (size_t i = 0; i < sizeof(g_bip_env_keys) / sizeof(g_bip_env_keys[0]); i++) {
        if (setenv(g_bip_env_keys[i], root, 1) != 0) {
            (void)bip_restore_env(saved);
            return false;
        }
    }
    return true;
}

static int bip_run_shard(unsigned shard)
{
    int failures = 0;
    char private_root[PATH_MAX];
    if (!test_mkdtemp(private_root, sizeof(private_root), "bip_shard")) {
        perror("block_index_projection: private shard directory");
        return 1;
    }
    struct bip_saved_env saved = {0};
    if (!bip_private_env(&saved, private_root)) {
        fprintf(stderr, "block_index_projection: private environment failed\n");
        (void)test_rm_rf_recursive(private_root);
        return 1;
    }
    printf("\n=== block_index_projection shard %u pid=%ld ===\n",
           shard + 1u, (long)getpid());
    bool private_ok = true;
    for (size_t i = 0; i < sizeof(g_bip_env_keys) / sizeof(g_bip_env_keys[0]); i++) {
        const char *value = getenv(g_bip_env_keys[i]);
        if (!value || strcmp(value, private_root) != 0) private_ok = false;
    }
    printf("block_index_projection: private HOME/state/cache/config/TMPDIR... %s\n",
           private_ok ? "OK" : "FAIL");
    if (!private_ok) failures++;
    bip_ensure_root();
    for (size_t i = 0; i < BIP_CASE_COUNT; i++) {
        if (g_bip_cases[i].shard != shard) continue;
        int64_t start = platform_time_monotonic_ms();
        (void)g_bip_cases[i].run(&failures);
        int64_t end = platform_time_monotonic_ms();
        printf("[bip-case] shard=%u name=%s ms=%" PRId64 " failures=%d\n",
               shard + 1u, g_bip_cases[i].name,
               end >= start ? end - start : -1, failures);
    }
    if (!bip_restore_env(&saved)) failures++;
    if (test_rm_rf_recursive(private_root) != 0) failures++;
    printf("block_index_projection shard %u: %d failures\n",
           shard + 1u, failures);
    return failures;
}

int test_block_index_projection(void)
{
    int failed = 0;
    int *failures = &failed;
    /* The exact group runs here; shard-only cases are not selected by it. */
    (void)run_open_close_clean(failures);
    unsigned counts[BIP_SHARD_COUNT] = {0};
    bool unique = true;
    for (size_t i = 0; i < BIP_CASE_COUNT; i++) {
        if (g_bip_cases[i].shard >= BIP_SHARD_COUNT) {
            unique = false;
            continue;
        }
        counts[g_bip_cases[i].shard]++;
        for (size_t j = 0; j < i; j++)
            if (g_bip_cases[i].run == g_bip_cases[j].run ||
                strcmp(g_bip_cases[i].name, g_bip_cases[j].name) == 0)
                unique = false;
    }
    size_t owned = 0;
    for (unsigned i = 0; i < BIP_SHARD_COUNT; i++) owned += counts[i];
#ifdef _WIN32
    const size_t expected_cases = 31;
#else
    const size_t expected_cases = 32;
#endif
    BIP_CHECK("partition: all cases have one owner",
              BIP_CASE_COUNT == expected_cases && owned == BIP_CASE_COUNT && unique);
    bool nonempty = true;
    for (unsigned i = 0; i < BIP_SHARD_COUNT; i++) nonempty &= counts[i] > 0;
    BIP_CHECK("partition: every shard carries work", nonempty);
    const char *plans[] = {"block_index_projection"};
    char expanded[BIP_SHARD_COUNT + 1u][ZCL_TEST_GROUP_FULL_MAX];
    bool truncated = false;
    size_t selected = zcl_test_group_expand_plan(plans, 1, expanded,
                                                  BIP_SHARD_COUNT + 1u,
                                                  &truncated);
    BIP_CHECK("partition: proof plan names all eight registered shards",
              selected == BIP_SHARD_COUNT + 1u && !truncated);
    return failed;
}

int test_block_index_projection_shard_01(void) { return bip_run_shard(0); }
int test_block_index_projection_shard_02(void) { return bip_run_shard(1); }
int test_block_index_projection_shard_03(void) { return bip_run_shard(2); }
int test_block_index_projection_shard_04(void) { return bip_run_shard(3); }
int test_block_index_projection_shard_05(void) { return bip_run_shard(4); }
int test_block_index_projection_shard_06(void) { return bip_run_shard(5); }
int test_block_index_projection_shard_07(void) { return bip_run_shard(6); }
int test_block_index_projection_shard_08(void) { return bip_run_shard(7); }

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_mint_anchor_preflight — proves boot_mint_anchor_preflight_run_all()
 * (engine/composition/src/boot_mint_anchor_preflight.c) names every unmet -mint-anchor
 * producer precondition in one call.
 *
 *   (a) a fresh empty datadir reports AT LEAST the legacy-block-index and
 *       bodies-present holes in ONE run_all call (both named, both ok=false,
 *       and run_all itself returns false).
 *   (b) a datadir built to satisfy every check returns true with every
 *       table entry ok=true.
 *   (c) every table entry (pass or fail) carries a non-empty remedy string.
 *
 * Uses checkpoints_set_sha3_override_for_test to pin a tiny anchor height (5)
 * so the fixture datadir does not need a multi-million-row block index. */

#include "test/test_core.h"

#include "chain/checkpoints.h"
#include "config/boot.h"
#include "config/boot_error.h"
#include "json/json.h"
#include "models/database.h"
#include "config/mint_anchor_progress.h"
#include "services/disk_monitor.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAP_CHECK(name, expr) do { \
    printf("mint_anchor_preflight: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

static int mkdir_p(const char *p)
{
    if (mkdir(p, 0700) == 0) return 0;
    if (errno == EEXIST) return 0;
    return -1;
}

/* Remove the <dir>/blocks subdirectory + <dir>/node.db family +
 * test_cleanup_tmpdir's plain top-level sweep — test_cleanup_tmpdir alone
 * does not descend into subdirectories. */
static void map_cleanup_dir(const char *dir)
{
    char blocks_dir[600], blk[700];
    snprintf(blocks_dir, sizeof(blocks_dir), "%s/blocks", dir);
    snprintf(blk, sizeof(blk), "%s/blk00000.dat", blocks_dir);
    unlink(blk);
    rmdir(blocks_dir);
    test_cleanup_tmpdir(dir);
}

static const struct json_value *map_find_check(const struct json_value *report,
                                                const char *name)
{
    const struct json_value *checks = json_get(report, "checks");
    if (!checks)
        return NULL;
    for (size_t i = 0; i < json_size(checks); i++) {
        const struct json_value *row = json_at(checks, i);
        const struct json_value *row_name = row ? json_get(row, "name") : NULL;
        const char *n = row_name ? json_get_str(row_name) : NULL;
        if (n && strcmp(n, name) == 0)
            return row;
    }
    return NULL;
}

static bool map_check_ok(const struct json_value *report, const char *name)
{
    const struct json_value *row = map_find_check(report, name);
    const struct json_value *ok = row ? json_get(row, "ok") : NULL;
    return ok && json_get_bool(ok);
}

static bool map_check_has_remedy(const struct json_value *row)
{
    const struct json_value *remedy = row ? json_get(row, "remedy") : NULL;
    const char *r = remedy ? json_get_str(remedy) : NULL;
    return r && r[0] != '\0';
}

static int test_preflight_fresh_datadir_names_all_holes(void)
{
    int failures = 0;
    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "fresh");
    mkdir_p("./test-tmp");
    mkdir_p(dir);

    /* Hermetic: the bodies check falls back to the legacy zclassicd source
     * ($HOME/.zclassic/blocks) which EXISTS on a dev box — point it at an
     * empty dir so "fresh datadir" means fresh everywhere. */
    char empty_legacy[300];
    snprintf(empty_legacy, sizeof(empty_legacy), "%s/empty-legacy", dir);
    mkdir_p(empty_legacy);
    setenv("ZCL_MINT_PREFLIGHT_LEGACY_BLOCKS_DIR", empty_legacy, 1);

    struct json_value report;
    json_init(&report);
    boot_error_reset_for_testing();
    bool all_ok = boot_mint_anchor_preflight_run_all(dir, &report);
    unsetenv("ZCL_MINT_PREFLIGHT_LEGACY_BLOCKS_DIR");
    MAP_CHECK("fresh datadir: run_all returns false", !all_ok);
    char rendered[BOOT_ERROR_RENDER_MAX];
    memset(rendered, 0, sizeof(rendered));
    (void)boot_error_last_render(rendered, sizeof(rendered));
    MAP_CHECK("fresh datadir: typed refusal names stage and cause",
              boot_error_reported() &&
              strcmp(boot_error_first_code(),
                     "BOOT_MINT_ANCHOR_PREFLIGHT_CHECKS_REFUSED") == 0 &&
              strstr(rendered, "mint.preflight.checks") != NULL &&
              strstr(rendered, "stage=unmet_preconditions") != NULL &&
              strstr(rendered, "legacy_block_index_covers_anchor") != NULL);
    MAP_CHECK("fresh datadir: report has all_ok=false",
              json_get(&report, "all_ok") &&
              !json_get_bool(json_get(&report, "all_ok")));
    MAP_CHECK("fresh datadir: legacy_block_index_covers_anchor named and failed",
              map_find_check(&report, "legacy_block_index_covers_anchor") &&
              !map_check_ok(&report, "legacy_block_index_covers_anchor"));
    MAP_CHECK("fresh datadir: bodies_present_sampled named and failed",
              map_find_check(&report, "bodies_present_sampled") &&
              !map_check_ok(&report, "bodies_present_sampled"));
    /* Both holes surfaced in the SAME call — the whole point of run_all. */
    MAP_CHECK("fresh datadir: both holes surfaced together (no short-circuit)",
              !map_check_ok(&report, "legacy_block_index_covers_anchor") &&
              !map_check_ok(&report, "bodies_present_sampled"));

    json_free(&report);
    map_cleanup_dir(dir);
    boot_error_reset_for_testing();
    return failures;
}

/* Build a node.db `blocks` row at height >= the (overridden) anchor and a
 * non-trivial blk00000.dat so every check passes. */
static bool map_build_passing_fixture(const char *dir)
{
    if (mkdir_p("./test-tmp") != 0 || mkdir_p(dir) != 0)
        return false;

    char blocks_dir[600];
    snprintf(blocks_dir, sizeof(blocks_dir), "%s/blocks", dir);
    if (mkdir_p(blocks_dir) != 0)
        return false;

    char blk[700];
    snprintf(blk, sizeof(blk), "%s/blk00000.dat", blocks_dir);
    FILE *f = fopen(blk, "wb");
    if (!f)
        return false;
    uint8_t pad[4096] = {0};
    bool wrote = fwrite(pad, 1, sizeof(pad), f) == sizeof(pad);
    fclose(f);
    if (!wrote)
        return false;

    char node_db_path[700];
    snprintf(node_db_path, sizeof(node_db_path), "%s/node.db", dir);
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    if (!node_db_open(&ndb, node_db_path))
        return false;
    bool ok = node_db_exec(&ndb,
        "INSERT INTO blocks(hash,height,prev_hash,version,merkle_root,time,"
        "bits,nonce,solution,chain_work) VALUES "
        "(X'01',5,X'00',1,X'00',0,0,X'00',X'00',X'00')");
    node_db_close(&ndb);
    return ok;
}

static int test_preflight_passing_datadir_all_ok(void)
{
    int failures = 0;
    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "passing");

    struct sha3_utxo_checkpoint cp;
    memset(&cp, 0, sizeof(cp));
    cp.height = 5;
    cp.utxo_count = 1;
    cp.total_supply = 1;
    checkpoints_set_sha3_override_for_test(&cp);

    MAP_CHECK("passing datadir: fixture builds", map_build_passing_fixture(dir));

    struct json_value report;
    json_init(&report);
    disk_monitor_set_free_bytes_for_test((int64_t)200 << 30);
    boot_error_reset_for_testing();
    bool all_ok = boot_mint_anchor_preflight_run_all(dir, &report);
    disk_monitor_set_free_bytes_for_test(-1);
    MAP_CHECK("passing datadir: run_all returns true", all_ok);
    MAP_CHECK("passing datadir: a passing run does not latch",
              !boot_error_reported());
    const struct json_value *checks = json_get(&report, "checks");
    MAP_CHECK("passing datadir: checks array present", checks != NULL);
    bool every_ok = checks != NULL;
    size_t n = checks ? json_size(checks) : 0;
    MAP_CHECK("passing datadir: at least one check ran", n > 0);
    for (size_t i = 0; i < n; i++) {
        const struct json_value *row = json_at(checks, i);
        const struct json_value *ok = row ? json_get(row, "ok") : NULL;
        if (!ok || !json_get_bool(ok))
            every_ok = false;
    }
    MAP_CHECK("passing datadir: every table entry ok=true", every_ok);

    json_free(&report);
    checkpoints_reset_sha3_override_for_test();
    map_cleanup_dir(dir);
    return failures;
}

static int test_preflight_every_entry_has_remedy(void)
{
    int failures = 0;
    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "remedy");
    mkdir_p("./test-tmp");
    mkdir_p(dir);

    struct json_value report;
    json_init(&report);
    (void)boot_mint_anchor_preflight_run_all(dir, &report);
    const struct json_value *checks = json_get(&report, "checks");
    MAP_CHECK("remedy: checks array present", checks != NULL);
    size_t n = checks ? json_size(checks) : 0;
    MAP_CHECK("remedy: at least one check ran", n > 0);
    bool all_have_remedy = checks != NULL;
    for (size_t i = 0; i < n; i++) {
        const struct json_value *row = json_at(checks, i);
        if (!map_check_has_remedy(row))
            all_have_remedy = false;
    }
    MAP_CHECK("remedy: every table entry (pass or fail) has a non-empty remedy",
              all_have_remedy);

    json_free(&report);
    map_cleanup_dir(dir);
    return failures;
}

static int test_preflight_dumpstate_reflects_last_run(void)
{
    int failures = 0;
    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "dumpstate");
    mkdir_p("./test-tmp");
    mkdir_p(dir);

    (void)boot_mint_anchor_preflight_run_all(dir, NULL);

    struct json_value state;
    json_init(&state);
    bool dumped = boot_mint_anchor_preflight_dump_state_json(&state, NULL);
    MAP_CHECK("dumpstate: dump function succeeds", dumped);
    const struct json_value *have_report = json_get(&state, "have_report");
    MAP_CHECK("dumpstate: have_report is true after a run",
              have_report && json_get_bool(have_report));
    MAP_CHECK("dumpstate: reflects the failing last run (all_ok=false)",
              json_get(&state, "all_ok") &&
              !json_get_bool(json_get(&state, "all_ok")));
    MAP_CHECK("dumpstate: checks array present",
              json_get(&state, "checks") != NULL);

    json_free(&state);
    map_cleanup_dir(dir);
    return failures;
}


#if !defined(_WIN32)

/* ---- normal-boot producer preflight: live read-only path ---------------- */

struct map_file_state {
    bool exists;
    struct stat st;
    uint64_t hash;
};

static uint64_t map_hash_file(const char *path)
{
    uint64_t h = 1469598103934665603ull;
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    uint8_t buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        for (size_t i = 0; i < n; i++)
            h = (h ^ buf[i]) * 1099511628211ull;
    fclose(f);
    return h;
}

static void map_capture(const char *dir, const char *suffix, struct map_file_state *out)
{
    char path[600];
    snprintf(path, sizeof(path), "%s/consensus.db%s", dir, suffix);
    out->exists = lstat(path, &out->st) == 0;
    out->hash = out->exists ? map_hash_file(path) : 0;
}

static bool map_state_same(const struct map_file_state *a, const struct map_file_state *b)
{
    if (a->exists != b->exists)
        return false;
    return !a->exists ||
           (a->hash == b->hash && a->st.st_ino == b->st.st_ino && a->st.st_size == b->st.st_size &&
            a->st.st_mtim.tv_sec == b->st.st_mtim.tv_sec && a->st.st_mtim.tv_nsec == b->st.st_mtim.tv_nsec &&
            a->st.st_ctim.tv_sec == b->st.st_ctim.tv_sec && a->st.st_ctim.tv_nsec == b->st.st_ctim.tv_nsec);
}

static sqlite3 *map_open_kernel(const char *dir, bool autocheckpoint)
{
    char path[600];
    snprintf(path, sizeof(path), "%s/consensus.db", dir);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK ||
        sqlite3_exec(db, "PRAGMA journal_mode=WAL", NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(db, autocheckpoint ? "PRAGMA wal_autocheckpoint=1000" : "PRAGMA wal_autocheckpoint=0", NULL, NULL,
                     NULL) != SQLITE_OK ||
        sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS progress_meta(key TEXT PRIMARY KEY,value BLOB NOT NULL)", NULL, NULL,
                     NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static bool map_put_marker(sqlite3 *db, const char *key, const char *hex_value)
{
    char sql[300];
    snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO progress_meta(key,value) VALUES('%s',X'%s')", key, hex_value);
    return sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
}

/* Run the preflight and report whether every family file kept its exact
 * bytes, inode, size and mtime/ctime, and no file appeared. */
static bool map_preflight_untouched(const char *dir, bool *verdict)
{
    static const char *const suffixes[] = {"", "-wal", "-shm", "-journal"};
    struct map_file_state before[4], after[4];
    for (size_t i = 0; i < 4; i++)
        map_capture(dir, suffixes[i], &before[i]);
    /* In-place WAL reads may rewrite a pre-existing derived -shm. A missing
     * -shm selects the copy fallback, which must leave the whole family intact. */
    bool shm_may_change = before[1].exists && before[1].st.st_size > 0 && before[2].exists;
    *verdict = boot_mint_anchor_normal_boot_preflight(dir);
    bool same = true;
    for (size_t i = 0; i < 4; i++) {
        map_capture(dir, suffixes[i], &after[i]);
        same = same && (map_state_same(&before[i], &after[i]) || (shm_may_change && i == 2));
    }
    return same;
}

/* Capture existing timing output while checking source immutability. */
static bool map_capture_preflight(const char *dir, bool *verdict, char *text, size_t cap)
{
    FILE *capture = tmpfile();
    if (!capture) return false;
    int saved = dup(STDOUT_FILENO);
    if (saved < 0) { fclose(capture); return false; }
    fflush(stdout);
    if (dup2(fileno(capture), STDOUT_FILENO) < 0) {
        close(saved); fclose(capture); return false;
    }
    bool unchanged = map_preflight_untouched(dir, verdict);
    fflush(stdout);
    bool restored = dup2(saved, STDOUT_FILENO) >= 0;
    close(saved);
    rewind(capture);
    size_t n = fread(text, 1, cap - 1, capture);
    text[n] = 0;
    bool read_ok = !ferror(capture);
    if (fclose(capture) != 0) read_ok = false;
    return unchanged && restored && read_ok;
}

static bool map_marked_preflight(const char *dir, bool *verdict)
{
    char text[4096];
    if (!map_capture_preflight(dir, verdict, text, sizeof text)) return false;
    return strstr(text, "mint_preflight.live_inspect ") &&
        (strstr(text, "mint_preflight.live_stability ") != NULL) == *verdict &&
        !strstr(text, "mint_preflight.temp_create ") &&
        !strstr(text, "mint_preflight.main_copy") && !strstr(text, "mint_preflight.copy ") &&
        !strstr(text, "mint_preflight.copy_open ") &&
        !strstr(text, "mint_preflight.copy_query_only ") &&
        !strstr(text, "mint_preflight.copy_gate ") &&
        !strstr(text, "mint_preflight.copy_close ");
}

static int test_normal_preflight_live_verdicts(void)
{
    int failures = 0;
    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "live_verdicts");
    mkdir_p("./test-tmp");
    mkdir_p(dir);
    bool verdict = false;

    /* Clean: checkpointed, closed, no -wal/-shm left behind. */
    sqlite3 *db = map_open_kernel(dir, true);
    MAP_CHECK("live: clean fixture builds", db && map_put_marker(db, "ordinary_serving_marker", "01"));
    if (db)
        sqlite3_close(db);
    MAP_CHECK("live: clean datadir is allowed and no byte/mtime changes",
              map_marked_preflight(dir, &verdict) && verdict);

    /* Empty -wal beside a clean main file takes the live path too. */
    char wal[600];
    snprintf(wal, sizeof(wal), "%s/consensus.db-wal", dir);
    int fd = open(wal, O_CREAT | O_WRONLY, 0600);
    MAP_CHECK("live: empty wal fixture", fd >= 0);
    if (fd >= 0)
        close(fd);
    MAP_CHECK("live: empty wal is allowed and untouched", map_preflight_untouched(dir, &verdict) && verdict);
    unlink(wal);

    /* Marker checkpointed into the main file. */
    db = map_open_kernel(dir, true);
    MAP_CHECK("live: in-progress marker written", db && map_put_marker(db, MINT_ANCHOR_IN_PROGRESS_KEY, "5a414d31"));
    if (db)
        sqlite3_close(db);
    MAP_CHECK("live: in-progress marker is refused and nothing changes",
              map_preflight_untouched(dir, &verdict) && !verdict);

    /* Lane binding instead of the marker. */
    db = map_open_kernel(dir, true);
    MAP_CHECK("live: marker removed, lane bound",
              db && sqlite3_exec(db, "DELETE FROM progress_meta WHERE key='" MINT_ANCHOR_IN_PROGRESS_KEY "'", NULL, NULL,
                                 NULL) == SQLITE_OK &&
                  map_put_marker(db, MINT_ANCHOR_PRODUCER_LANE_KEY, "02"));
    if (db)
        sqlite3_close(db);
    MAP_CHECK("live: bound producer lane is refused and nothing changes",
              map_preflight_untouched(dir, &verdict) && !verdict);

    /* Orphan WAL without a main database (no consensus.db, so the kernel name
     * resolves to the legacy progress.kv family). */
    char main_path[600], orphan[600];
    snprintf(main_path, sizeof(main_path), "%s/consensus.db", dir);
    snprintf(orphan, sizeof(orphan), "%s/progress.kv-wal", dir);
    unlink(main_path);
    unlink(wal);
    fd = open(orphan, O_CREAT | O_WRONLY, 0600);
    MAP_CHECK("live: orphan wal fixture", fd >= 0);
    if (fd >= 0)
        close(fd);
    MAP_CHECK("live: orphan wal without main db is refused", !boot_mint_anchor_normal_boot_preflight(dir));
    unlink(orphan);
    map_cleanup_dir(dir);
    return failures;
}

/* The case that makes the live read-only open unsafe without its guard: the
 * marker is committed only in the -wal (autocheckpoint off, connection still
 * open, so -wal and -shm both exist and the main file has not seen it). */
static int map_alternate_temp_root(const char *dir, sqlite3 *db)
{
    int failures = 0;
    bool verdict = true;
    char temp_root[600];
    const char *old = getenv("TMPDIR");
    char *saved = old ? strdup(old) : NULL;
    bool root_ready = (!old || saved) &&
        test_mkdtemp(temp_root, sizeof(temp_root), "z23-preflight-test") != NULL;
    MAP_CHECK("wal-only: alternate temporary root created", root_ready);
    if (root_ready) {
        MAP_CHECK("wal-only: alternate root selected", setenv("TMPDIR", temp_root, 1) == 0);
        MAP_CHECK("wal-only: alternate root sees marker, source untouched",
                  map_preflight_untouched(dir, &verdict) && !verdict);
        MAP_CHECK("wal-only: remove producer marker", sqlite3_exec(db,
            "DELETE FROM progress_meta WHERE key='" MINT_ANCHOR_IN_PROGRESS_KEY "'",
            NULL, NULL, NULL) == SQLITE_OK);
        MAP_CHECK("wal-only: ordinary WAL is allowed, source untouched",
                  map_marked_preflight(dir, &verdict) && verdict);
        struct stat dir_stat;
        bool have_path = dir[0] == '/' && stat(dir, &dir_stat) == 0 && S_ISDIR(dir_stat.st_mode);
        MAP_CHECK("wal-only: datadir alias selected", have_path && setenv("TMPDIR", dir, 1) == 0);
        MAP_CHECK("wal-only: datadir temporary-root alias refused, source untouched",
                  have_path && map_preflight_untouched(dir, &verdict) && !verdict);
        MAP_CHECK("wal-only: restore temporary environment",
                  saved ? setenv("TMPDIR", saved, 1) == 0 : unsetenv("TMPDIR") == 0);
        MAP_CHECK("wal-only: alternate root left empty", rmdir(temp_root) == 0);
    }
    free(saved);
    return failures;
}

/* tmpfile() follows TMPDIR on macOS (glibc ignores it), and several cases
 * point TMPDIR at a file or a missing root on purpose, so the capture file is
 * made with TMPDIR pinned to a private test-tmp directory and the case's value
 * is put back. tmpfile() unlinks the file at once, so the directory empties. */
static FILE *map_capture_file(void)
{
    char root[600];
    if (!test_mkdtemp(root, sizeof(root), "z23-preflight-capture"))
        return NULL;
    const char *old = getenv("TMPDIR");
    char *saved = old ? strdup(old) : NULL;
    FILE *capture = (!old || saved) && setenv("TMPDIR", root, 1) == 0 ? tmpfile() : NULL;
    bool restored = saved ? setenv("TMPDIR", saved, 1) == 0 : unsetenv("TMPDIR") == 0;
    free(saved);
    if (rmdir(root) != 0)
        fprintf(stderr, "map_capture_file: could not remove %s: errno=%d\n", root, errno);
    if (!restored && capture) {
        fclose(capture);
        return NULL;
    }
    return capture;
}

/* Run the preflight with stderr captured so the refusal text can be asserted. */
static bool map_capture_refusal(const char *dir, bool *verdict, char *text, size_t cap)
{
    FILE *capture = map_capture_file();
    if (!capture) return false;
    int saved = dup(STDERR_FILENO);
    if (saved < 0) { fclose(capture); return false; }
    fflush(stderr);
    if (dup2(fileno(capture), STDERR_FILENO) < 0) {
        close(saved); fclose(capture); return false;
    }
    *verdict = boot_mint_anchor_normal_boot_preflight(dir);
    fflush(stderr);
    bool restored = dup2(saved, STDERR_FILENO) >= 0;
    close(saved);
    rewind(capture);
    size_t n = fread(text, 1, cap - 1, capture);
    text[n] = 0;
    bool read_ok = !ferror(capture);
    if (fclose(capture) != 0) read_ok = false;
    return restored && read_ok;
}

static bool map_refused_with(const char *dir, const char *needle)
{
    char text[8192];
    bool verdict = true;
    char want[200];
    snprintf(want, sizeof(want), "refused before datadir mutation: %s", needle);
    return map_capture_refusal(dir, &verdict, text, sizeof text) && !verdict && strstr(text, want) != NULL &&
           !strstr(text, "could not be proven stable");
}

#ifdef ZCL_TESTING
static void map_touch_wal_hook(const char *stage, void *ctx)
{
    const char *dir = ctx;
    char path[600];
    snprintf(path, sizeof(path), "%s/consensus.db-wal", dir);
    struct timespec times[2] = {{.tv_sec = 1000000000, .tv_nsec = 0}, {.tv_sec = 1000000000, .tv_nsec = 0}};
    if (strcmp(stage, "copied") == 0)
        (void)utimensat(AT_FDCWD, path, times, 0);
}
#endif

/* The silent refusal on r5: every false path of the copy path must name its
 * stage instead of the generic "could not be proven stable" text. */
static int map_failure_reasons(const char *dir)
{
    int failures = 0;
    const char *old = getenv("TMPDIR");
    char *saved = old ? strdup(old) : NULL;
    char not_a_dir[600], missing[600];
    snprintf(not_a_dir, sizeof(not_a_dir), "%s/not-a-directory", dir);
    snprintf(missing, sizeof(missing), "%s/no-such-root", dir);
    FILE *f = fopen(not_a_dir, "w");
    MAP_CHECK("reasons: regular file prepared as an unusable temporary root", f && fclose(f) == 0);

    MAP_CHECK("reasons: unusable temporary root selected", setenv("TMPDIR", not_a_dir, 1) == 0);
    /* /…/not-a-directory is a file: stat succeeds, mkdir under it is ENOTDIR */
    MAP_CHECK("reasons: temp directory creation failure names stage and errno",
              map_refused_with(dir, "temp_create_failed errno=20 dir="));

    MAP_CHECK("reasons: missing temporary root selected", setenv("TMPDIR", missing, 1) == 0);
    MAP_CHECK("reasons: missing temporary root names its stage",
              map_refused_with(dir, "temp_root_unusable op=stat errno=2 dir="));

    MAP_CHECK("reasons: restore temporary environment",
              saved ? setenv("TMPDIR", saved, 1) == 0 : unsetenv("TMPDIR") == 0);
    free(saved);
    (void)unlink(not_a_dir);

#ifdef ZCL_TESTING
    boot_mint_anchor_preflight_stage_hook_for_test(map_touch_wal_hook, (void *)dir);
    MAP_CHECK("reasons: source changed during the copy names field and file",
              map_refused_with(dir, "source_changed stage=copy field=mtime file=consensus.db-wal"));
    boot_mint_anchor_preflight_stage_hook_for_test(NULL, NULL);
#endif
    return failures;
}

static int test_normal_preflight_marker_only_in_wal(void)
{
    int failures = 0;
    char dir[256];
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "wal_only");
    mkdir_p("./test-tmp");
    mkdir_p(dir);
    bool verdict = true;

    sqlite3 *db = map_open_kernel(dir, false);
    bool seeded = db && sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL, NULL) == SQLITE_OK &&
                  map_put_marker(db, MINT_ANCHOR_IN_PROGRESS_KEY, "5a414d31");
    MAP_CHECK("wal-only: marker committed to the WAL", seeded);
    struct map_file_state wal_state;
    map_capture(dir, "-wal", &wal_state);
    MAP_CHECK("wal-only: -wal holds frames, main file does not have the marker", wal_state.exists && wal_state.st.st_size > 0);
    MAP_CHECK("wal-only: marker seen in the WAL is refused, nothing changes",
              map_marked_preflight(dir, &verdict) && !verdict);
    failures += map_alternate_temp_root(dir, db);
    if (db)
        sqlite3_close(db);
    map_cleanup_dir(dir);
    return failures;
}

/* Missing path refuses through the typed boot error. An empty directory
 * is allowed and must not latch a fatal. */
static int map_preflight_typed_refusal(void)
{
    int failures = 0;
    char missing[600];
    char empty[600];
    char rendered[BOOT_ERROR_RENDER_MAX];
    const char *code = NULL;
    size_t rendered_n = 0;

    test_fmt_tmpdir(missing, sizeof(missing), "mint_anchor_preflight", "absent");
    boot_error_reset_for_testing();
    MAP_CHECK("typed: missing datadir returns false",
              boot_mint_anchor_normal_boot_preflight(missing) == false);
    MAP_CHECK("typed: refusal is reported", boot_error_reported() == true);
    code = boot_error_first_code();
    MAP_CHECK("typed: code is BOOT_MINT_ANCHOR_PREFLIGHT_REFUSED",
              code != NULL &&
              strcmp(code, "BOOT_MINT_ANCHOR_PREFLIGHT_REFUSED") == 0);
    rendered_n = boot_error_last_render(rendered, sizeof(rendered));
    MAP_CHECK("typed: render is present", rendered_n > 0);
    MAP_CHECK("typed: phase is mint.preflight",
              strstr(rendered, "mint.preflight") != NULL);
    MAP_CHECK("typed: stage is datadir_open_failed",
              strstr(rendered, "datadir_open_failed") != NULL);
    MAP_CHECK("typed: missing path is named",
              strstr(rendered, missing) != NULL);

    boot_error_reset_for_testing();
    test_fmt_tmpdir(empty, sizeof(empty), "mint_anchor_preflight", "emptyok");
    MAP_CHECK("typed: test-tmp root exists", mkdir_p("./test-tmp") == 0);
    MAP_CHECK("typed: empty directory created", mkdir_p(empty) == 0);
    MAP_CHECK("typed: empty directory is allowed",
              boot_mint_anchor_normal_boot_preflight(empty) == true);
    MAP_CHECK("typed: allow path latches nothing",
              boot_error_reported() == false);
    map_cleanup_dir(empty);
    return failures;
}


/* Build the state a kill -9 leaves: a child commits to the WAL with
 * autocheckpoint off (map_open_kernel(dir, false) sets wal_autocheckpoint=0)
 * and dies without closing, so -wal holds frames the main file lacks and a
 * stale -shm remains. */
static bool map_crash_after_commit(const char *dir, const char *sql)
{
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (pid == 0) {
        sqlite3 *db = map_open_kernel(dir, false);
        bool ok = db && sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL, NULL, NULL) == SQLITE_OK &&
                  sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool map_crash_fixture(const char *dir, const char *marker_key)
{
    char sql[256];
    int len = snprintf(sql, sizeof(sql),
        "INSERT OR REPLACE INTO progress_meta(key,value) VALUES('%s',X'5a414d31');", marker_key);
    return len > 0 && (size_t)len < sizeof(sql) && map_crash_after_commit(dir, sql);
}

/* The preflight must read the WAL in place: no private copy, the main file and
 * the -wal keep their exact bytes, inode, size and mtime/ctime. Only the
 * derived -shm may be rebuilt. */
static bool map_wal_read_in_place(const char *dir, bool *verdict)
{
    struct map_file_state main_before, wal_before, main_after, wal_after;
    map_capture(dir, "", &main_before);
    map_capture(dir, "-wal", &wal_before);
    char text[4096];
    bool marked = map_capture_preflight(dir, verdict, text, sizeof text);
    map_capture(dir, "", &main_after);
    map_capture(dir, "-wal", &wal_after);
    return marked && wal_before.exists && wal_before.st.st_size > 0 && map_state_same(&main_before, &main_after) &&
           map_state_same(&wal_before, &wal_after) && strstr(text, "mint_preflight.live_inspect ") &&
           !strstr(text, "mint_preflight.temp_create ") && !strstr(text, "mint_preflight.main_copy") &&
           !strstr(text, "mint_preflight.copy ");
}

static int test_normal_preflight_crashed_wal_read_in_place(void)
{
    int failures = 0;
    char dir[256];
    bool verdict = true;
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "crashed_wal");
    mkdir_p("./test-tmp");
    mkdir_p(dir);
    MAP_CHECK("crashed: ordinary WAL fixture", map_crash_fixture(dir, "ordinary_serving_marker"));
    MAP_CHECK("crashed: ordinary WAL allowed, read in place, main and wal untouched",
              map_wal_read_in_place(dir, &verdict) && verdict);
    map_cleanup_dir(dir);
    mkdir_p(dir);
    MAP_CHECK("crashed: producer marker fixture", map_crash_fixture(dir, MINT_ANCHOR_IN_PROGRESS_KEY));
    MAP_CHECK("crashed: marker only in the WAL refused, read in place, main and wal untouched",
              map_wal_read_in_place(dir, &verdict) && !verdict);
    map_cleanup_dir(dir);
    return failures;
}

/* The copy fallback must keep its timing marks and must never fsync the
 * throwaway copy (that flush cost 697 s of an 877 s warm restart on r1), and
 * it must reach the same verdict as the in-place read. */
static bool map_copy_marks(const char *text, bool verdict)
{
    bool final = strstr(text, "mint_preflight.final_stability ") != NULL;
    return strstr(text, "mint_preflight.temp_create ") &&
        strstr(text, "mint_preflight.copy ") &&
        strstr(text, "mint_preflight.copy_stability ") &&
        strstr(text, "mint_preflight.copy_inspect ") &&
        strstr(text, "mint_preflight.cleanup_check ") &&
        !strstr(text, "mint_preflight.main_fsync") &&
        !strstr(text, "mint_preflight.wal_fsync") &&
        !strstr(text, "mint_preflight.live_inspect ") && final == verdict;
}

static bool map_copy_fallback(const char *dir, bool *verdict)
{
    char text[4096];
    return map_capture_preflight(dir, verdict, text, sizeof text) && map_copy_marks(text, *verdict);
}

static void map_remove_shm(const char *dir)
{
    char shm[600];
    snprintf(shm, sizeof(shm), "%s/consensus.db-shm", dir);
    (void)unlink(shm);
}

static int test_normal_preflight_validation_evidence(void)
{
    int failures = 0;
    char dir[256];
    bool verdict = false;
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "validation_evidence");
    mkdir_p("./test-tmp");
    mkdir_p(dir);
    sqlite3 *db = map_open_kernel(dir, true);
    bool seeded = db && sqlite3_exec(db,
        "CREATE TABLE proof_validate_log(ok INTEGER, status TEXT);"
        "INSERT INTO proof_validate_log VALUES(1,'verified');",
        NULL, NULL, NULL) == SQLITE_OK;
    if (db) sqlite3_close(db);
    MAP_CHECK("validation evidence: checkpointed verified row allowed without writes",
              seeded && map_marked_preflight(dir, &verdict) && verdict);
    MAP_CHECK("validation evidence: incompatible row committed only to WAL",
              map_crash_after_commit(dir,
                  "INSERT INTO proof_validate_log VALUES(1,CAST('verified' AS BLOB));"));
    MAP_CHECK("validation evidence: dirty WAL row refused without main/WAL changes",
              map_wal_read_in_place(dir, &verdict) && !verdict);
    map_remove_shm(dir);
    MAP_CHECK("validation evidence: same WAL row refused via copy without source changes",
              map_copy_fallback(dir, &verdict) && !verdict);
    map_cleanup_dir(dir);
    return failures;
}

/* A WAL with frames but no -shm takes the copy path (the live open would
 * create a file in the datadir). Same verdicts as the in-place read. The
 * live-open-failure fallback is not forced here: an unreadable -shm is refused
 * earlier by source_open (fail closed) and no other fixture fails the open. */
static int test_normal_preflight_copy_fallbacks(void)
{
    int failures = 0;
    char dir[256];
    bool verdict = true;
    test_fmt_tmpdir(dir, sizeof(dir), "mint_anchor_preflight", "copy_fallback");
    mkdir_p("./test-tmp");
    mkdir_p(dir);
    MAP_CHECK("no-shm: ordinary WAL fixture", map_crash_fixture(dir, "ordinary_serving_marker"));
    map_remove_shm(dir);
    MAP_CHECK("no-shm: ordinary WAL allowed via copy, no fsync, source untouched",
              map_copy_fallback(dir, &verdict) && verdict);
    failures += map_failure_reasons(dir);
    map_cleanup_dir(dir);
    mkdir_p(dir);
    MAP_CHECK("no-shm: producer marker fixture", map_crash_fixture(dir, MINT_ANCHOR_IN_PROGRESS_KEY));
    map_remove_shm(dir);
    MAP_CHECK("no-shm: marker only in the WAL refused via copy, no fsync, source untouched",
              map_copy_fallback(dir, &verdict) && !verdict);
    map_cleanup_dir(dir);
    return failures;
}

#endif /* !_WIN32 */

int test_mint_anchor_preflight(void);
int test_mint_anchor_preflight(void)
{
    int failures = 0;
    printf("\n=== test_mint_anchor_preflight: ONE preflight names ALL unmet "
           "-mint-anchor preconditions ===\n");

    failures += test_preflight_fresh_datadir_names_all_holes();
    failures += test_preflight_passing_datadir_all_ok();
    failures += test_preflight_every_entry_has_remedy();
    failures += test_preflight_dumpstate_reflects_last_run();
#if !defined(_WIN32)
    failures += test_normal_preflight_live_verdicts();
    failures += test_normal_preflight_marker_only_in_wal();
    failures += test_normal_preflight_crashed_wal_read_in_place();
    failures += test_normal_preflight_copy_fallbacks();
    failures += test_normal_preflight_validation_evidence();
    failures += map_preflight_typed_refusal();
#endif

    printf("=== test_mint_anchor_preflight complete: %d failure(s) ===\n",
           failures);
    return failures;
}

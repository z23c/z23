/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Projection clean-close receipt v3: the content digest is taken over fixed
 * chunks on a pool of threads, and its value must not depend on the pool size.
 * A small chunk size (test seam) lets a ~100 KiB progress.kv span many chunks.
 * The shutdown stage bounds the close-time digest by the stagewatch clock.
 */

#include "test/test_core.h"

#include "config/boot_internal.h"
#include "platform/positioned_file.h"
#include "storage/projection_store.h"
#include "util/shutdown_stagewatch.h"

#include <sqlite3.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PR_CHUNK 4096u

extern void projection_store_verdict_hook_for_test(void (*hook)(void));

#define PR_CHECK(name, expr) do { \
    printf("projection_receipt: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

static bool pr_defer_probe_yes(const char *path)
{
    return path != NULL;
}

static void pr_wipe(const char *dir)
{
    static const char *const names[] = {
        "progress.kv", "progress.kv-wal", "progress.kv-shm", "progress.kv.clean"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char path[512];
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        (void)unlink(path);
    }
}

/* Seed a store large enough for many 4 KiB chunks, close it cleanly (which
 * writes the receipt), and leave the receipt in place. */
static bool pr_seed(const char *dir)
{
    pr_wipe(dir);
    if (!projection_store_open(dir))
        return false;
    sqlite3 *db = projection_store_db();
    bool ok = db &&
        sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS pr_rows"
                         "(k INTEGER PRIMARY KEY, v BLOB NOT NULL)",
                     NULL, NULL, NULL) == SQLITE_OK;
    for (int i = 0; ok && i < 200; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO pr_rows(k,v) VALUES (%d, randomblob(400))", i);
        ok = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
    }
    projection_store_close();
    return ok;
}

static bool pr_read_all(const char *path, char *buf, size_t cap)
{
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return false;
    size_t got = fread(buf, 1, cap - 1, fp);
    bool ok = !ferror(fp) && feof(fp) && got > 0;
    fclose(fp);
    buf[ok ? got : 0] = '\0';
    return ok;
}

static bool pr_flip_byte(const char *path, long offset)
{
    FILE *fp = fopen(path, "r+b");
    if (!fp)
        return false;
    int c = fseek(fp, offset, SEEK_SET) == 0 ? fgetc(fp) : EOF;
    bool ok = c != EOF && fseek(fp, offset, SEEK_SET) == 0 &&
              fputc(c ^ 0x5a, fp) != EOF;
    return fclose(fp) == 0 && ok;
}

/* Rewrite the receipt with the file's current timestamps (so only the digest
 * can reject it) and the given version line. */
static bool pr_rewrite_receipt(const char *path, const char *receipt,
                               unsigned version)
{
    struct platform_positioned_file file;
    struct platform_positioned_file_snapshot snap;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path))
        return false;
    bool ok = platform_positioned_file_snapshot(&file, &snap);
    platform_positioned_file_close(&file);
    char text[768];
    if (!ok || !pr_read_all(receipt, text, sizeof(text)))
        return false;
    FILE *fp = fopen(receipt, "wb");
    if (!fp)
        return false;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (strncmp(line, "version=", 8) == 0)
            fprintf(fp, "version=%u\n", version);
        else if (strncmp(line, "mtime_sec=", 10) == 0)
            fprintf(fp, "mtime_sec=%lld\n", (long long)snap.modified_seconds);
        else if (strncmp(line, "mtime_nsec=", 11) == 0)
            fprintf(fp, "mtime_nsec=%lld\n", (long long)snap.modified_nanoseconds);
        else if (strncmp(line, "ctime_sec=", 10) == 0)
            fprintf(fp, "ctime_sec=%lld\n", (long long)snap.changed_seconds);
        else if (strncmp(line, "ctime_nsec=", 11) == 0)
            fprintf(fp, "ctime_nsec=%lld\n", (long long)snap.changed_nanoseconds);
        else
            fprintf(fp, "%s\n", line);
    }
    return fclose(fp) == 0;
}

/* Reopen with the deferred-scan probe: the integrity scan is owed exactly when
 * no receipt was accepted. Always closes the store; the receipt is consumed. */
static bool pr_reopen_owes_scan(const char *dir, bool *owes)
{
    char pending[1024];
    projection_store_set_quick_check_defer_probe(pr_defer_probe_yes);
    bool opened = projection_store_open(dir);
    *owes = opened && projection_store_integrity_pending(pending,
                                                         sizeof(pending));
    projection_store_close();
    projection_store_set_quick_check_defer_probe(NULL);
    return opened;
}

static int pr_test_digest_independent_of_workers(const char *dir,
                                                 const char *fpath,
                                                 const char *receipt)
{
    int failures = 0;
    char d1[65], d3[65], d8[65], dflt[65], text[768];
    PR_CHECK("seed store spans many chunks",
             pr_seed(dir) && access(receipt, F_OK) == 0);
    struct stat st;
    PR_CHECK("fixture has at least 8 chunks",
             stat(fpath, &st) == 0 && st.st_size >= (off_t)(8 * PR_CHUNK));

    projection_store_receipt_chunk_bytes_for_test(0);
    PR_CHECK("default-chunk digest equals the receipt the close wrote",
             projection_store_receipt_digest_for_test(fpath, dflt) &&
             pr_read_all(receipt, text, sizeof(text)) &&
             strstr(text, "version=3\n") && strstr(text, dflt));

    projection_store_receipt_chunk_bytes_for_test(PR_CHUNK);
    projection_store_receipt_workers_for_test(1);
    bool a = projection_store_receipt_digest_for_test(fpath, d1);
    projection_store_receipt_workers_for_test(3);
    bool b = projection_store_receipt_digest_for_test(fpath, d3);
    projection_store_receipt_workers_for_test(8);
    bool c = projection_store_receipt_digest_for_test(fpath, d8);
    projection_store_receipt_workers_for_test(0);
    projection_store_receipt_chunk_bytes_for_test(0);
    PR_CHECK("digest computes with 1, 3 and 8 workers", a && b && c);
    PR_CHECK("1 worker and 8 workers give the same digest",
             a && c && strcmp(d1, d8) == 0);
    PR_CHECK("3 workers give the same digest", a && b && strcmp(d1, d3) == 0);
    PR_CHECK("the chunk size is part of the digest", strcmp(d1, dflt) != 0);
    return failures;
}

/* Flip one byte at `offset` and show both the digest and the receipt notice
 * it. Returns the failure count. */
static int pr_flip_case(const char *dir, const char *fpath,
                        const char *receipt, const char *name, int which)
{
    int failures = 0;
    char before[65], after[65], label[96];
    bool seeded = pr_seed(dir);
    struct stat st;
    long size = stat(fpath, &st) == 0 ? (long)st.st_size : 0;
    long offset = which == 0 ? 2000 : which == 1
        ? (size / 2 / PR_CHUNK) * PR_CHUNK + 17 : size - 1;
    bool d0 = projection_store_receipt_digest_for_test(fpath, before);
    bool flipped = pr_flip_byte(fpath, offset);
    bool d1 = projection_store_receipt_digest_for_test(fpath, after);
    snprintf(label, sizeof(label), "%s chunk: digest changes", name);
    PR_CHECK(label, seeded && d0 && flipped && d1 &&
                    strcmp(before, after) != 0);

    /* Isolate the digest: make the receipt agree with the file on every
     * timestamp, leaving the old digest. */
    bool owes = false;
    bool aligned = pr_rewrite_receipt(fpath, receipt, 3);
    bool opened = pr_reopen_owes_scan(dir, &owes);
    snprintf(label, sizeof(label), "%s chunk: receipt rejects, scan owed", name);
    PR_CHECK(label, aligned && opened && owes);
    snprintf(label, sizeof(label), "%s chunk: receipt consumed", name);
    PR_CHECK(label, access(receipt, F_OK) != 0);
    return failures;
}

static int pr_test_old_version_rejected(const char *dir, const char *fpath,
                                        const char *receipt)
{
    int failures = 0;
    bool seeded = pr_seed(dir);
    bool aligned = pr_rewrite_receipt(fpath, receipt, 2);
    bool owes = false;
    bool opened = pr_reopen_owes_scan(dir, &owes);
    PR_CHECK("a version=2 receipt with the right bytes is rejected",
             seeded && aligned && opened && owes);
    PR_CHECK("and consumed", access(receipt, F_OK) != 0);
    return failures;
}

static int pr_test_clean_roundtrip(const char *dir)
{
    int failures = 0;
    bool owes = true;
    bool seeded = pr_seed(dir);
    bool opened = pr_reopen_owes_scan(dir, &owes);
    PR_CHECK("clean close then reopen skips the quick_check",
             seeded && opened && !owes);
    return failures;
}

static bool pr_write_text(const char *path, const char *text, size_t size)
{
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return false;
    bool ok = fwrite(text, 1, size, fp) == size;
    return fclose(fp) == 0 && ok;
}

static const char *pr_wrapped_value(const char *value, const char *replacement,
                                    char wrapped[64])
{
    unsigned long long number = strtoull(value, NULL, 10);
    if (!replacement) {
        snprintf(wrapped, 64, "%llu", number + 4294967296ULL);
        return wrapped;
    }
    if (strcmp(replacement, "-") == 0) {
        snprintf(wrapped, 64, "-%llu", 0ULL - number);
        return wrapped;
    }
    return replacement;
}

static bool pr_replace_field(const char *receipt, const char *key,
                              const char *replacement)
{
    char text[768], changed[1024];
    if (!pr_read_all(receipt, text, sizeof(text)))
        return false;
    char *value = strstr(text, key);
    if (!value)
        return false;
    value += strlen(key);
    char *end = strchr(value, '\n');
    if (!end)
        return false;
    /* The wrapped value would be accepted by the old %u conversion. */
    char wrapped[64];
    replacement = pr_wrapped_value(value, replacement, wrapped);
    int n = snprintf(changed, sizeof(changed), "%.*s%s%s",
                     (int)(value - text), text, replacement, end);
    if (n <= 0 || (size_t)n >= sizeof(changed))
        return false;
    return pr_write_text(receipt, changed, (size_t)n);
}

static int pr_test_negative_timestamp(const char *dir, const char *path,
                                      const char *receipt)
{
    int failures = 0;
    bool seeded = pr_seed(dir) && projection_store_open(dir);
    const struct timespec times[2] = {{.tv_sec = -1}, {.tv_sec = -1}};
    bool stamped = utimensat(AT_FDCWD, path, times, 0) == 0;
    projection_store_close();
    char text[768];
    bool negative = pr_read_all(receipt, text, sizeof(text)) &&
                    strstr(text, "mtime_sec=-1\n") != NULL;
    bool owes = true;
    bool opened = pr_reopen_owes_scan(dir, &owes);
    PR_CHECK("negative signed timestamp roundtrip skips scan",
             seeded && stamped && negative && opened && !owes);
    return failures;
}

static int pr_test_malformed_numbers(const char *dir, const char *receipt)
{
    static const struct { const char *key; const char *value; } cases[] = {
        {"dev=", "-"}, {"ino=", "18446744073709551616"},
        {"size=", "9223372036854775808"},
        {"mtime_sec=", "-9223372036854775809"},
        {"change_counter=", NULL}, {"version_valid_for=", "-1"},
        {"change_counter=", " 0"}, {"size=", "+0"},
        {"mtime_nsec=", "0\n\n"}, {"ctime_nsec=", "0junk"},
        {"content_sha3=", "0123"},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        bool seeded = pr_seed(dir);
        bool rewritten = pr_replace_field(receipt, cases[i].key, cases[i].value);
        bool owes = false;
        bool opened = pr_reopen_owes_scan(dir, &owes);
        PR_CHECK("malformed receipt rejects and owes scan",
                 seeded && rewritten && opened && owes);
        PR_CHECK("malformed receipt consumed", access(receipt, F_OK) != 0);
    }
    return failures;
}

static int pr_test_trailing_bytes(const char *dir, const char *receipt)
{
    int failures = 0;
    static const char suffixes[] = {'\n', 'x', '\0'};
    for (size_t i = 0; i < sizeof(suffixes); i++) {
        char text[768] = {0};
        bool seeded = pr_seed(dir);
        bool read = pr_read_all(receipt, text, sizeof(text));
        size_t length = strlen(text);
        text[length] = suffixes[i];
        bool written = pr_write_text(receipt, text, length + 1);
        bool owes = false;
        bool opened = pr_reopen_owes_scan(dir, &owes);
        PR_CHECK("trailing receipt byte rejects and owes scan",
                 seeded && read && written && opened && owes);
    }
    return failures;
}

/* ---- Close budget: the shutdown stage bounds the digest ----------------
 * The stage hands the close the stagewatch clock. With a clock whose every
 * reading is one second later, the first sampled chunk projects a whole
 * digest far over the 2 s budget, so the close stops after that chunk and
 * publishes no receipt; with a frozen clock the same close hashes every
 * byte and publishes one. Neither waits on real time. */
static int64_t g_pr_now_us;

static int64_t pr_clock_step(void)
{
    g_pr_now_us += 1000000;
    return g_pr_now_us;
}

static int64_t pr_clock_frozen(void)
{
    return g_pr_now_us;
}

/* Seed, reopen (consuming the seed's receipt), then close through the
 * shutdown stage with `clock` as the stagewatch clock. */
static bool pr_stage_close(const char *dir, shutdown_stagewatch_clock_fn clock,
                           uint64_t *size, uint64_t *hashed, bool *over)
{
    bool seeded = pr_seed(dir) && projection_store_open(dir);
    shutdown_stagewatch_set_clock_for_test(clock);
    boot_stop_projection_storage();
    shutdown_stagewatch_set_clock_for_test(NULL);
    return seeded && projection_store_receipt_last_for_test(size, hashed, over);
}

static int pr_test_stage_budget(const char *dir, const char *fpath,
                                const char *receipt)
{
    int failures = 0;
    uint64_t size = 0, hashed = 0;
    bool over = false, owes = false;
    struct stat st;
    projection_store_receipt_chunk_bytes_for_test(PR_CHUNK);
    projection_store_receipt_sample_bytes_for_test(PR_CHUNK);
    projection_store_receipt_workers_for_test(1);

    bool closed = pr_stage_close(dir, pr_clock_step, &size, &hashed, &over);
    PR_CHECK("slow digest: the stage stops after the sampled chunk",
             closed && over && hashed == PR_CHUNK &&
             stat(fpath, &st) == 0 && size == (uint64_t)st.st_size &&
             size >= 8u * PR_CHUNK);
    PR_CHECK("slow digest: no receipt is published",
             access(receipt, F_OK) != 0);
    PR_CHECK("slow digest: the next open owes the integrity scan",
             pr_reopen_owes_scan(dir, &owes) && owes);

    closed = pr_stage_close(dir, pr_clock_frozen, &size, &hashed, &over);
    PR_CHECK("digest within budget: the stage hashes every byte",
             closed && !over && hashed == size && size > 0);
    PR_CHECK("digest within budget: the receipt is published",
             access(receipt, F_OK) == 0);
    PR_CHECK("digest within budget: the next open skips the scan",
             pr_reopen_owes_scan(dir, &owes) && !owes);

    shutdown_stagewatch_set_clock_for_test(pr_clock_step);
    bool seeded = pr_seed(dir);
    shutdown_stagewatch_set_clock_for_test(NULL);
    PR_CHECK("outside the stage the close hashes in full",
             seeded && access(receipt, F_OK) == 0 &&
             projection_store_receipt_last_for_test(&size, &hashed, &over) &&
             !over && hashed == size);

    projection_store_receipt_workers_for_test(0);
    projection_store_receipt_sample_bytes_for_test(0);
    projection_store_receipt_chunk_bytes_for_test(0);
    return failures;
}

static int pr_test_deferred_close(const char *dir, const char *receipt)
{
    int failures = 0;
    PR_CHECK("busy-close fixture", pr_seed(dir) && projection_store_open(dir));
    sqlite3 *db = projection_store_db();
    sqlite3_stmt *stmt = NULL;
    PR_CHECK("borrowed statement prepared", db && sqlite3_prepare_v2(db,
             "SELECT v FROM pr_rows", -1, &stmt, NULL) == SQLITE_OK);
    projection_store_close();
    PR_CHECK("close with statement withholds handle and receipt",
             projection_store_db() == NULL && access(receipt, F_OK) != 0);
    PR_CHECK("borrower can finalize after deferred close",
             sqlite3_finalize(stmt) == SQLITE_OK);
    PR_CHECK("store reopens after last borrower releases",
             projection_store_open(dir));
    projection_store_close();
    PR_CHECK("fully closed store earns receipt", access(receipt, F_OK) == 0);
    return failures;
}

static const char *pr_verdict_dir;
static bool pr_verdict_reopened;

static void pr_reopen_before_verdict(void)
{
    projection_store_close();
    pr_verdict_reopened = projection_store_open(pr_verdict_dir);
}

/* Force both verdicts across close+reopen after consuming the old pending
 * flag, before publishing verification or writing the quarantine sidecar. */
static int pr_test_verdict_generation(const char *dir, const char *receipt,
                                       bool verdict)
{
    int failures = 0;
    char pending[1024], armed[544];
    snprintf(armed, sizeof(armed), "%s/progress.kv.quarantine", dir);
    PR_CHECK("generation fixture seeded", pr_seed(dir));
    (void)unlink(receipt);
    projection_store_set_quick_check_defer_probe(pr_defer_probe_yes);
    PR_CHECK("old open owes scan", projection_store_open(dir) &&
             projection_store_integrity_pending(pending, sizeof(pending)));
    pr_verdict_dir = dir;
    pr_verdict_reopened = false;
    projection_store_verdict_hook_for_test(pr_reopen_before_verdict);
    projection_store_integrity_scan_result(verdict);
    projection_store_verdict_hook_for_test(NULL);
    PR_CHECK("new open still owes its own scan", pr_verdict_reopened &&
             projection_store_integrity_pending(pending, sizeof(pending)));
    PR_CHECK("old verdict cannot condemn new open",
             projection_store_db() != NULL && access(armed, F_OK) != 0);
    projection_store_close();
    PR_CHECK("old verdict cannot verify new open", access(receipt, F_OK) != 0);
    projection_store_set_quick_check_defer_probe(NULL);
    pr_verdict_dir = NULL;
    return failures;
}

static int pr_test_idle_open_cache(const char *dir, const char *receipt)
{
    int failures = 0;
    PR_CHECK("idle-open fixture seeded", pr_seed(dir));
    (void)unlink(receipt); /* exercise the synchronous integrity scan */
    PR_CHECK("idle-open fixture opened", projection_store_open(dir));
    sqlite3 *db = projection_store_db();
    int before = -1, after = -1, high = 0;
    PR_CHECK("idle-open cache measured", db && sqlite3_db_status(db,
             SQLITE_DBSTATUS_CACHE_USED, &before, &high, 0) == SQLITE_OK);
    PR_CHECK("second cache release succeeds",
             db && sqlite3_db_release_memory(db) == SQLITE_OK);
    PR_CHECK("open already released all reclaimable scan pages",
             db && sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_USED,
                 &after, &high, 0) == SQLITE_OK && before == after);
    projection_store_close();
    return failures;
}

int test_projection_receipt(void)
{
    int failures = 0;
    char dir[256], fpath[512], receipt[544];
    test_make_tmpdir(dir, sizeof(dir), "projection_receipt", "v3");
    snprintf(fpath, sizeof(fpath), "%s/progress.kv", dir);
    snprintf(receipt, sizeof(receipt), "%s.clean", fpath);

    failures += pr_test_digest_independent_of_workers(dir, fpath, receipt);
    projection_store_receipt_chunk_bytes_for_test(PR_CHUNK);
    failures += pr_flip_case(dir, fpath, receipt, "first", 0);
    failures += pr_flip_case(dir, fpath, receipt, "middle", 1);
    failures += pr_flip_case(dir, fpath, receipt, "last", 2);
    projection_store_receipt_chunk_bytes_for_test(0);
    failures += pr_test_old_version_rejected(dir, fpath, receipt);
    failures += pr_test_clean_roundtrip(dir);
    failures += pr_test_malformed_numbers(dir, receipt);
    failures += pr_test_negative_timestamp(dir, fpath, receipt);
    failures += pr_test_trailing_bytes(dir, receipt);
    failures += pr_test_stage_budget(dir, fpath, receipt);
    failures += pr_test_deferred_close(dir, receipt);
    failures += pr_test_verdict_generation(dir, receipt, true);
    failures += pr_test_verdict_generation(dir, receipt, false);
    failures += pr_test_idle_open_cache(dir, receipt);
    test_cleanup_tmpdir(dir);
    return failures;
}

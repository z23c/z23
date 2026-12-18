/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for the utxo_reimport_flag storage primitive
 * (engine/modules/storage/src/utxo_reimport_flag.c).
 *
 * Coverage:
 *   1. Flag absent  → check_and_clear returns false, no side effect.
 *   2. Flag set '1' → check_and_clear returns true + removes file.
 *   3. Flag set '0' → check_and_clear returns false but STILL removes
 *      the file (unconditional clear preserves the prior behaviour).
 *   4. set → check_and_clear round-trip returns true and clears.
 *
 * Each case uses a unique temp directory under ./test-tmp/ and cleans
 * up after itself. Tests do not depend on each other.
 */

#include "test/test_core.h"
#include "storage/utxo_reimport_flag.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define URF_CHECK(name, expr) do {              \
    printf("urf: %s... ", (name));              \
    if ((expr)) printf("OK\n");                 \
    else { printf("FAIL\n"); failures++; }      \
} while (0)

static bool urf_make_tmpdir(char *out, size_t cap)
{
    /* Unique suffix via a counter; path-build + stale-cleanup + mkdir
     * delegate to the shared helper. */
    static _Atomic int seq = 0;
    int s = atomic_fetch_add(&seq, 1);
    char tag[16];
    snprintf(tag, sizeof(tag), "%d", s);
    test_make_tmpdir(out, cap, "urf", tag);
    return true;
}

static bool urf_file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static void urf_write_byte(const char *path, char c)
{
    FILE *f = fopen(path, "w");
    if (f) {
        fputc(c, f);
        fclose(f);
    }
}

static int urf_check_path_bounds(void)
{
    int failures = 0;
    char dir[PATH_MAX];
    if (!urf_make_tmpdir(dir, sizeof(dir)))
        return 1;
    char padded[601];
    size_t len = strlen(dir);
    if (len > 496) {
        rmdir(dir);
        return 1;
    }
    memcpy(padded, dir, len);
    memset(padded + len, '/', sizeof(padded) - len - 1);
    padded[496] = '\0';
    URF_CHECK("maximum fitting marker path writes", utxo_reimport_flag_set(padded));
    URF_CHECK("maximum fitting marker path clears", utxo_reimport_flag_check_and_clear(padded));

    /* One byte too long: the old implementation used needs_reimpor. */
    padded[496] = '/';
    padded[497] = '\0';
    char decoy[PATH_MAX + 32];
    int n = snprintf(decoy, sizeof(decoy), "%s/needs_reimpor", dir);
    if (n < 0 || (size_t)n >= sizeof(decoy)) {
        rmdir(dir);
        return failures + 1;
    }
    urf_write_byte(decoy, '0');
    URF_CHECK("truncated-path fixture exists", urf_file_exists(decoy));
    URF_CHECK("one-byte overflow write rejected", !utxo_reimport_flag_set(padded));
    FILE *f = fopen(decoy, "r");
    int byte = f ? fgetc(f) : EOF;
    if (f) fclose(f);
    URF_CHECK("rejected write preserves adjacent file", byte == '0');
    urf_write_byte(decoy, '1');
    URF_CHECK("one-byte overflow read rejected", !utxo_reimport_flag_check_and_clear(padded));
    URF_CHECK("rejected read preserves adjacent file", urf_file_exists(decoy));
    memset(padded + 497, '/', sizeof(padded) - 498);
    padded[600] = '\0';
    URF_CHECK("oversized datadir write rejected", !utxo_reimport_flag_set(padded));
    URF_CHECK("oversized datadir read rejected", !utxo_reimport_flag_check_and_clear(padded));
    remove(decoy);
    rmdir(dir);
    return failures;
}

int test_utxo_reimport_flag(void)
{
    printf("\n=== utxo_reimport_flag tests ===\n");
    int failures = urf_check_path_bounds();

    /* ── 1. Absent flag → false, no side effect ─────────────────── */
    {
        char dir[PATH_MAX];
        if (!urf_make_tmpdir(dir, sizeof(dir))) {
            printf("urf: mkdtemp FAIL\n");
            return 1;
        }
        char flag[128];
        snprintf(flag, sizeof(flag), "%s/needs_reimport", dir);

        bool found = utxo_reimport_flag_check_and_clear(dir);
        URF_CHECK("absent → false", !found);
        URF_CHECK("absent → file still absent", !urf_file_exists(flag));

        rmdir(dir);
    }

    /* ── 2. Set with '1' → true + cleared ───────────────────────── */
    {
        char dir[PATH_MAX];
        if (!urf_make_tmpdir(dir, sizeof(dir))) {
            printf("urf: mkdtemp FAIL\n");
            return 1;
        }
        char flag[128];
        snprintf(flag, sizeof(flag), "%s/needs_reimport", dir);
        urf_write_byte(flag, '1');

        bool found = utxo_reimport_flag_check_and_clear(dir);
        URF_CHECK("present '1' → true", found);
        URF_CHECK("present '1' → file removed", !urf_file_exists(flag));

        rmdir(dir);
    }

    /* ── 3. Set with '0' → false BUT cleared ────────────────────── */
    {
        char dir[PATH_MAX];
        if (!urf_make_tmpdir(dir, sizeof(dir))) {
            printf("urf: mkdtemp FAIL\n");
            return 1;
        }
        char flag[128];
        snprintf(flag, sizeof(flag), "%s/needs_reimport", dir);
        urf_write_byte(flag, '0');

        bool found = utxo_reimport_flag_check_and_clear(dir);
        URF_CHECK("present '0' → false", !found);
        URF_CHECK("present '0' → file still removed",
                  !urf_file_exists(flag));

        rmdir(dir);
    }

    /* ── 4. set() then check_and_clear round-trip ───────────────── */
    {
        char dir[PATH_MAX];
        if (!urf_make_tmpdir(dir, sizeof(dir))) {
            printf("urf: mkdtemp FAIL\n");
            return 1;
        }
        char flag[128];
        snprintf(flag, sizeof(flag), "%s/needs_reimport", dir);

        bool wrote = utxo_reimport_flag_set(dir);
        URF_CHECK("set() returns true", wrote);
        URF_CHECK("set() created the file", urf_file_exists(flag));

        bool found = utxo_reimport_flag_check_and_clear(dir);
        URF_CHECK("round-trip → true", found);
        URF_CHECK("round-trip → file removed", !urf_file_exists(flag));

        rmdir(dir);
    }

    /* ── 5. NULL datadir is rejected, not crashy ────────────────── */
    {
        bool r1 = utxo_reimport_flag_check_and_clear(NULL);
        bool r2 = utxo_reimport_flag_set(NULL);
        URF_CHECK("NULL datadir check → false", !r1);
        URF_CHECK("NULL datadir set → false", !r2);
    }

    if (failures == 0)
        printf("=== utxo_reimport_flag tests: ALL PASS ===\n\n");
    else
        printf("=== utxo_reimport_flag tests: %d FAILURE(S) ===\n\n",
               failures);
    return failures;
}

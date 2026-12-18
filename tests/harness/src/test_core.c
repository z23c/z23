/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Core module tests: uint256, hashing, serialization, amount. */

#include "test/test_core.h"
#include "core/random.h"
#include "encoding/utilmoneystr.h"
#include "core/serialize.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif
#include <unistd.h>

/* Test-only hook exposed by random.c via weak linkage, not a header. */
extern void zcl_random_test_force_fail(bool on);

#if defined(_WIN32)
static int test_core_windows_fork_role(const char *fork_role)
{
    if (strcmp(fork_role, "rng_abort") == 0) {
        zcl_win_suppress_abort_dialog();
        zcl_random_test_force_fail(true);
        uint8_t b[32] = {0};
        GetRandBytes(b, sizeof(b));
        return 17; /* unreachable unless the silent zero-fill regresses */
    }
    return 97;
}
#endif

static int test_core_uint256_checks(void)
{
    int failures = 0;

    printf("uint256 set/get hex roundtrip... ");
    {
        struct uint256 v;
        uint256_set_hex(&v, "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789");
        char hex[65];
        uint256_get_hex(&v, hex);
        bool ok = (strcmp(hex, "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789") == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL (%s)\n", hex); failures++; }
    }

    printf("uint256 null check... ");
    {
        struct uint256 v;
        uint256_set_null(&v);
        bool ok = uint256_is_null(&v);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("uint256 comparison equal... ");
    {
        struct uint256 a, b;
        uint256_set_hex(&a, "1111111111111111111111111111111111111111111111111111111111111111");
        uint256_set_hex(&b, "1111111111111111111111111111111111111111111111111111111111111111");
        bool ok = (uint256_cmp(&a, &b) == 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("uint256 comparison less... ");
    {
        struct uint256 a, b;
        uint256_set_hex(&a, "0000000000000000000000000000000000000000000000000000000000000001");
        uint256_set_hex(&b, "0000000000000000000000000000000000000000000000000000000000000002");
        bool ok = (uint256_cmp(&a, &b) < 0);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("uint256 eq/neq... ");
    {
        struct uint256 a, b, c;
        memset(a.data, 0x42, 32);
        memset(b.data, 0x42, 32);
        memset(c.data, 0x43, 32);
        bool ok = uint256_eq(&a, &b) && !uint256_eq(&a, &c);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int test_core_money_and_stream_roundtrip(void)
{
    int failures = 0;

    printf("MoneyRange accepts valid... ");
    {
        bool ok = MoneyRange(0) && MoneyRange(100000000LL) && MoneyRange(MAX_MONEY);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("MoneyRange rejects invalid... ");
    {
        bool ok = !MoneyRange(-1) && !MoneyRange(MAX_MONEY + 1);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("byte_stream write/read roundtrip... ");
    {
        struct byte_stream s;
        stream_init(&s, 64);
        stream_write_u8(&s, 0x42);
        stream_write_u32_le(&s, 0xDEADBEEF);
        stream_write_u64_le(&s, 0x123456789ABCDEF0ULL);
        stream_write_compact_size(&s, 300);

        struct byte_stream rs;
        stream_init_from_data(&rs, s.data, s.size);
        uint8_t v8 = 0;
        stream_read(&rs, &v8, 1);
        uint32_t v32 = 0;
        stream_read_u32_le(&rs, &v32);
        uint64_t v64 = 0;
        stream_read_u64_le(&rs, &v64);
        uint64_t vcs = 0;
        stream_read_compact_size(&rs, &vcs);

        bool ok = (v8 == 0x42) && (v32 == 0xDEADBEEF) &&
                  (v64 == 0x123456789ABCDEF0ULL) && (vcs == 300);
        stream_free(&s);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int test_core_compact_edges_and_getrand(void)
{
    int failures = 0;

    printf("compact_size encoding edge cases... ");
    {
        struct byte_stream s;
        stream_init(&s, 64);

        /* 0xFC = 252 (1 byte) */
        stream_write_compact_size(&s, 252);
        /* 0xFD = 253 (3 bytes) */
        stream_write_compact_size(&s, 253);
        /* 0x10000 = 65536 (5 bytes) */
        stream_write_compact_size(&s, 65536);

        struct byte_stream rs;
        stream_init_from_data(&rs, s.data, s.size);
        uint64_t a, b, c;
        stream_read_compact_size(&rs, &a);
        stream_read_compact_size(&rs, &b);
        stream_read_compact_size(&rs, &c);

        bool ok = (a == 252) && (b == 253) && (c == 65536);
        stream_free(&s);
        if (ok) printf("OK\n");
        else { printf("FAIL (a=%llu b=%llu c=%llu)\n",
            (unsigned long long)a, (unsigned long long)b, (unsigned long long)c);
            failures++; }
    }

    printf("GetRand produces different values... ");
    {
        uint64_t a = GetRand(UINT64_MAX);
        uint64_t b = GetRand(UINT64_MAX);
        uint64_t c = GetRand(UINT64_MAX);
        bool ok = (a != b) || (b != c); /* astronomically unlikely to collide */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("GetRandBytes fills buffer... ");
    {
        uint8_t buf[32] = {0};
        GetRandBytes(buf, 32);
        bool nonzero = false;
        for (int i = 0; i < 32; i++) if (buf[i]) nonzero = true;
        if (nonzero) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

#if defined(_WIN32)
static int test_core_getrandbytes_abort_windows(void)
{
    int failures = 0;
    /* Re-exec child runs the rng_abort role above; UCRT abort() exits
     * with code 3 — the signal-death analogue of WTERMSIG==SIGABRT. */
    void *hp = test_spawn_self_with_role("test_core", "rng_abort",
                                         "test-tmp/rng_abort_child.log");
    int wcode = hp ? test_self_child_wait(hp) : -1;
    if (wcode == 3) {
        printf("OK\n");
    } else if (wcode == 17) {
        printf("FAIL (child returned normally with %d — "
               "silent zero-fill regression)\n", wcode);
        failures++;
    } else {
        printf("FAIL (unexpected child exit %d)\n", wcode);
        failures++;
    }
    return failures;
}
#else
static int test_core_getrandbytes_abort_posix(void)
{
    int failures = 0;
    pid_t pid = fork();
    if (pid < 0) { printf("FAIL (fork: %s)\n", strerror(errno)); failures++; }
    else if (pid == 0) {
        /* Child: silence the abort noise so the parent terminal
         * stays clean, then trip the forced-failure path. Writing
         * to /dev/null (not close()) keeps fprintf(stderr, ...)
         * valid inside abort's cleanup. */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        zcl_random_test_force_fail(true);
        uint8_t b[32] = {0};
        GetRandBytes(b, sizeof(b));
        /* Must never reach here. If we do, write a non-zero exit
         * code so the parent flags a regression. */
        _exit(17);
    } else {
        int status = 0;
        if (waitpid(pid, &status, 0) != pid) {
            printf("FAIL (waitpid)\n"); failures++;
        } else if (WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT) {
            printf("OK\n");
#ifdef COVERAGE_BUILD
        } else if (WIFEXITED(status) &&
                   WEXITSTATUS(status) == (128 + SIGABRT)) {
            /* The coverage runtime may intercept an aborting child,
             * flush gcov state, and translate the fatal path into
             * the conventional 128+signal exit code. That's still
             * the intended "hard fail" behavior here. */
            printf("OK\n");
#endif
        } else if (WIFEXITED(status)) {
            printf("FAIL (child exited cleanly with %d — "
                   "silent zero-fill regression)\n", WEXITSTATUS(status));
            failures++;
        } else {
            printf("FAIL (unexpected status 0x%x)\n", status);
            failures++;
        }
    }
    return failures;
}
#endif

static int test_core_getrandbytes_abort(void)
{
    /* When every entropy source is unavailable, GetRandBytes must abort()
     * rather than zero-fill the output. A forked child forces the failure
     * and the parent asserts SIGABRT. */
    printf("GetRandBytes aborts on RNG failure (no silent zero-fill)... ");
#if defined(_WIN32)
    return test_core_getrandbytes_abort_windows();
#else
    return test_core_getrandbytes_abort_posix();
#endif
}

static int test_core_rand_recover_and_compact_size(void)
{
    int failures = 0;

    /* And recovery: clearing the flag returns GetRandBytes to normal
     * behavior in the parent. */
    printf("GetRandBytes recovers after clearing the fault flag... ");
    {
        zcl_random_test_force_fail(false);
        uint8_t b[32] = {0};
        GetRandBytes(b, 32);
        bool nonzero = false;
        for (int i = 0; i < 32; i++) if (b[i]) nonzero = true;
        if (nonzero) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* ================================================================
     * compact_size: canonical encoding roundtrip
     * ================================================================ */
    printf("compact_size: small value roundtrip... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 64);
        stream_write_compact_size(&ws, 42);
        struct byte_stream rs;
        stream_init_from_data(&rs, ws.data, ws.size);
        uint64_t val = 0;
        bool ok = stream_read_compact_size(&rs, &val) && val == 42;
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL (val=%llu)\n", (unsigned long long)val); failures++; }
    }

    printf("compact_size: 16-bit value roundtrip... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 64);
        stream_write_compact_size(&ws, 1000);
        struct byte_stream rs;
        stream_init_from_data(&rs, ws.data, ws.size);
        uint64_t val = 0;
        bool ok = stream_read_compact_size(&rs, &val) && val == 1000;
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL (val=%llu)\n", (unsigned long long)val); failures++; }
    }

    printf("compact_size: 32-bit value roundtrip... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 64);
        stream_write_compact_size(&ws, 100000);
        struct byte_stream rs;
        stream_init_from_data(&rs, ws.data, ws.size);
        uint64_t val = 0;
        bool ok = stream_read_compact_size(&rs, &val) && val == 100000;
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL (val=%llu)\n", (unsigned long long)val); failures++; }
    }

    return failures;
}

static int test_core_compact_edge_values(void)
{
    int failures = 0;

    printf("compact_size: accepts non-canonical encoding (wire compat)... ");
    {
        /* Non-canonical: value 50 encoded as 3-byte (marker=253).
         * Bitcoin wire protocol accepts these for backwards compatibility. */
        uint8_t nc[] = {0xfd, 50, 0};
        struct byte_stream rs;
        stream_init_from_data(&rs, nc, sizeof(nc));
        uint64_t val = 0;
        bool ok = stream_read_compact_size(&rs, &val) && val == 50;
        if (ok) printf("OK\n");
        else { printf("FAIL (val=%llu)\n", (unsigned long long)val); failures++; }
    }

    printf("compact_size: 64-bit value roundtrip... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 64);
        stream_write_compact_size(&ws, 0x200000000ULL);
        struct byte_stream rs;
        stream_init_from_data(&rs, ws.data, ws.size);
        uint64_t val = 0;
        bool ok = stream_read_compact_size(&rs, &val) && val == 0x200000000ULL;
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL (val=%llu)\n", (unsigned long long)val); failures++; }
    }

    printf("compact_size: boundary value 253 roundtrip... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 64);
        stream_write_compact_size(&ws, 253);
        struct byte_stream rs;
        stream_init_from_data(&rs, ws.data, ws.size);
        uint64_t val = 0;
        bool ok = stream_read_compact_size(&rs, &val) && val == 253;
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL (val=%llu)\n", (unsigned long long)val); failures++; }
    }

    return failures;
}

static int test_core_stream_grow_and_varint(void)
{
    int failures = 0;

    /* ================================================================
     * stream_grow: overflow protection
     * ================================================================ */
    printf("stream_grow: handles large allocation gracefully... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 8);
        /* Write enough to trigger growth */
        uint8_t buf[256];
        memset(buf, 0xAA, sizeof(buf));
        bool ok = stream_write(&ws, buf, sizeof(buf));
        ok = ok && (ws.size == 256) && (ws.capacity >= 256);
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("stream_write: rejects write to read-only stream... ");
    {
        uint8_t data[] = {1, 2, 3};
        struct byte_stream rs;
        stream_init_from_data(&rs, data, sizeof(data));
        uint8_t extra[] = {4};
        bool ok = !stream_write(&rs, extra, 1); /* should fail - read-only */
        if (ok) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    /* ================================================================
     * varint roundtrip
     * ================================================================ */
    printf("varint: roundtrip large value... ");
    {
        struct byte_stream ws;
        stream_init(&ws, 64);
        stream_write_varint(&ws, 0xDEADBEEFULL);
        struct byte_stream rs;
        stream_init_from_data(&rs, ws.data, ws.size);
        uint64_t val = 0;
        bool ok = stream_read_varint(&rs, &val) && val == 0xDEADBEEFULL;
        stream_free(&ws);
        if (ok) printf("OK\n");
        else { printf("FAIL (val=0x%llx)\n", (unsigned long long)val); failures++; }
    }

    return failures;
}

#if !defined(_WIN32)
static bool test_core_tmpfile_roundtrip(FILE *f)
{
    const char payload[] = "tmpfile";
    char observed[sizeof(payload)] = {0};
    return fwrite(payload, 1, sizeof(payload), f) == sizeof(payload) &&
           fflush(f) == 0 && fseek(f, 0, SEEK_SET) == 0 &&
           fread(observed, 1, sizeof(observed), f) == sizeof(observed) &&
           memcmp(observed, payload, sizeof(payload)) == 0;
}

static bool test_core_tmpfile_at(const char *dir)
{
    FILE *f = tmpfile();
    if (!f) return false;
    struct stat st;
    bool ok = fstat(fileno(f), &st) == 0 && st.st_nlink == 0;
#if defined(__linux__)
    char fdpath[64], target[PATH_MAX];
    int npath = snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fileno(f));
    ssize_t n = npath > 0 ? readlink(fdpath, target, sizeof(target) - 1) : -1;
    if (n >= 0) target[n] = '\0';
    char prefix[PATH_MAX];
    int nprefix = snprintf(prefix, sizeof(prefix), "%s/z23-test.", dir);
    ok = nprefix > 0 && n > nprefix &&
         strncmp(target, prefix, (size_t)nprefix) == 0 &&
         n >= 10 && strcmp(target + n - 10, " (deleted)") == 0 && ok;
#else
    (void)dir;
#endif
    ok = test_core_tmpfile_roundtrip(f) && ok;
    return fclose(f) == 0 && ok;
}

static bool test_core_tmpfile_slashed(const char *dir)
{
    char slashed[PATH_MAX];
    int n = snprintf(slashed, sizeof(slashed), "%s/", dir);
    return n > 0 && (size_t)n < sizeof(slashed) &&
           setenv("TMPDIR", slashed, 1) == 0 && test_core_tmpfile_at(dir);
}

static bool test_core_tmpfile_nonexistent(const char *dir)
{
    char missing[PATH_MAX];
    int n = snprintf(missing, sizeof(missing), "%s/nonexistent", dir);
    bool env_set = n > 0 && (size_t)n < sizeof(missing) &&
                   setenv("TMPDIR", missing, 1) == 0;
    FILE *f = env_set ? tmpfile() : NULL;
    if (f) fclose(f);
    return !f && env_set;
}

static bool test_core_tmpdir_empty(const char *dir)
{
    DIR *entries = opendir(dir);
    if (!entries) return false;
    bool empty = true;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(entries);
        if (!entry) { empty = errno == 0; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        empty = false;
        break;
    }
    return closedir(entries) == 0 && empty;
}

static bool test_core_tmpfile_cleanup(const char *dir, const char *old,
                                      const char *saved, bool saved_ok, bool created)
{
    bool restored = old ? saved_ok && setenv("TMPDIR", saved, 1) == 0
                        : unsetenv("TMPDIR") == 0;
    bool empty = true, removed = true;
    if (created) {
        empty = test_core_tmpdir_empty(dir);
        removed = rmdir(dir) == 0;
    }
    return restored && empty && removed;
}

static int test_core_tmpfile_tmpdir(void)
{
    int failures = 0;
    printf("tmpfile honors private TMPDIR and unlinks its stream... ");
    char dir[PATH_MAX] = {0}, saved[PATH_MAX];
    const char *old = getenv("TMPDIR");
    int saved_n = old ? snprintf(saved, sizeof(saved), "%s", old) : 0;
    bool saved_ok = !old || (saved_n >= 0 && (size_t)saved_n < sizeof(saved));
    bool created = saved_ok && test_mkdtemp(dir, sizeof(dir), "tmpfile") != NULL;
    bool ready = created;
    if (ready) ready = setenv("TMPDIR", dir, 1) == 0;
    bool ok = ready && test_core_tmpfile_at(dir);
    if (ready) {
        bool slashed = test_core_tmpfile_slashed(dir);
        bool nonexistent = test_core_tmpfile_nonexistent(dir);
        ok = slashed && nonexistent && ok;
    }
    bool clean = test_core_tmpfile_cleanup(dir, old, saved, saved_ok, created);
    if (ok && clean) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}
#endif

int test_core(void)
{
#if defined(_WIN32)
    /* Re-exec'd child lane for the RNG-failure abort case (Windows has no
     * fork()): trip the forced-failure path and let abort() end the
     * process. UCRT abort() exits with code 3, which the parent asserts. */
    const char *fork_role = getenv("ZCL_TEST_FORK_ROLE");
    if (fork_role && fork_role[0]) {
        return test_core_windows_fork_role(fork_role);
    }
#endif
    int failures = 0;

    failures += test_core_uint256_checks();
    failures += test_core_money_and_stream_roundtrip();
    failures += test_core_compact_edges_and_getrand();
    failures += test_core_getrandbytes_abort();
    failures += test_core_rand_recover_and_compact_size();
    failures += test_core_compact_edge_values();
    failures += test_core_stream_grow_and_varint();
#if !defined(_WIN32)
    failures += test_core_tmpfile_tmpdir();
#endif
    return failures;
}

